//! Where each address in a manifest leads, and the reference that brings the client's request for it back through
//! Proteus.
//!
//! Every address is resolved twice: against the URL the target served the manifest from (where it really leads), and
//! against the URL the client asked Proteus for (where the client will go). An address stays as written when the
//! client's resolution comes back through the folder link it came by, to the same file, by a path Proteus accepts.
//! Otherwise it is rewritten, cheapest first:
//!
//! - inside a folder link this manifest already has: a path through that folder link, no new signature;
//! - a folder, which a DASH `BaseURL` or segment template names: a folder link of its own;
//! - any other file: a link for that one file.
//!
//! Through an exact link no address comes back by itself, so every address is rewritten. Through a folder link only
//! the ones that would leave the folder are: an absolute address, one on another host, one rooted at `/`, and every
//! address in a manifest the target redirected out of the folder.

use crate::folder;

/// The origin the client's view is worked out on. Only the path under `/s/` matters, so wherever Proteus is mounted,
/// a reference written from this view resolves the same way on the client.
const RELAY: &str = "https://relay.invalid";
const RELAY_HOST: &str = "relay.invalid";

/// Where addresses are resolved: `truth`, where the target served them from, and `client`, the URL the client
/// resolves them against, on [`RELAY`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) truth: url::Url,
    pub(crate) client: url::Url,
}

impl Place {
    /// The place of a manifest served from `truth` and asked for at `path` (`/s/<link>...`) with this query.
    pub(crate) fn of(truth: url::Url, path: &str, query: Option<&str>) -> Option<Self> {
        Some(Self {
            truth,
            client: relay(path, query)?,
        })
    }
}

/// What an address names, which decides how it is rewritten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// One file: a playlist entry, a segment, a key, an initialization segment.
    File,
    /// A base other addresses resolve against, a DASH `BaseURL`: a folder when it ends in `/`, else a file.
    Base,
    /// A DASH segment template, which the client fills in with `$Number$` and the like.
    Template,
}

/// A link Proteus signs for an address it rewrites: one file, or a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Grant<'u> {
    File(&'u url::Url),
    Folder(&'u url::Url),
}

/// Decides the reference for each address in one manifest, signing links through `sign` as it needs them, and only
/// once for each folder.
pub(crate) struct Referrer<S> {
    /// The link the manifest came through, as the client wrote it.
    link: String,
    /// That link's folder, for a folder link.
    folder: Option<url::Url>,
    sign: S,
    /// Folder links signed for this manifest so far, with their folders.
    folders: Vec<(url::Url, String)>,
}

impl<S: FnMut(Grant<'_>) -> String> Referrer<S> {
    pub(crate) fn new(link: &str, folder: Option<url::Url>, sign: S) -> Self {
        Self {
            link: link.to_string(),
            folder,
            sign,
            folders: Vec::new(),
        }
    }

    /// The reference to write in place of `address`, resolved at `at`, or `None` to leave it as written: it comes
    /// back through Proteus already, or it is not an http or https address, or nothing could bring it back.
    pub(crate) fn refer(&mut self, at: &Place, address: &str, kind: Kind) -> Option<String> {
        let address = address.trim();
        if address.is_empty() {
            return None;
        }
        let template = kind == Kind::Template && address.contains('$');
        let sample = if template {
            fill(address)
        } else {
            address.to_string()
        };
        let mut truth = at.truth.join(&sample).ok()?;
        if !matches!(truth.scheme(), "http" | "https") {
            return None;
        }
        truth.set_fragment(None);
        if plain_relative(address) {
            let client = at.client.join(&sample).ok();
            if client.is_some_and(|client| self.through(&client).as_ref() == Some(&truth)) {
                return None;
            }
        }
        if template {
            // The folder is everything before the first `$` (or query); the client fills in the rest.
            let cut = address.find(['$', '?', '#']).unwrap_or(address.len());
            let split = address[..cut].rfind('/').map_or(0, |slash| slash + 1);
            let (dir, rest) = address.split_at(split);
            let mut dir = at
                .truth
                .join(if dir.is_empty() { "./" } else { dir })
                .ok()?;
            dir.set_query(None);
            dir.set_fragment(None);
            let location = self.folder(&dir)?;
            return Some(format!("{}{rest}", relative(&at.client, &location)));
        }
        let location =
            if kind == Kind::Base && truth.path().ends_with('/') && truth.query().is_none() {
                self.folder(&truth)?
            } else {
                self.file(&truth)?
            };
        Some(relative(&at.client, &location))
    }

    /// The file a client URL fetches through a folder link of this manifest, if it is one.
    fn through(&self, client: &url::Url) -> Option<url::Url> {
        if client.host_str() != Some(RELAY_HOST) || client.port().is_some() {
            return None;
        }
        let (link, rest) = client.path().strip_prefix("/s/")?.split_once('/')?;
        let folder = if link == self.link {
            self.folder.as_ref()?
        } else {
            &self.folders.iter().find(|(_, signed)| signed == link)?.0
        };
        folder::target(folder, rest, client.query())
    }

    /// The client URL that fetches `target` through a folder link this manifest already has.
    fn within(&self, target: &url::Url) -> Option<url::Url> {
        let own = self
            .folder
            .as_ref()
            .map(|folder| (folder, self.link.as_str()));
        let signed = self
            .folders
            .iter()
            .map(|(folder, link)| (folder, link.as_str()));
        own.into_iter().chain(signed).find_map(|(folder, link)| {
            let (rest, query) = folder::rest_of(folder, target)?;
            relay(&format!("/s/{link}/{rest}"), query)
        })
    }

    /// The client URL of a folder: through a folder link this manifest has, else through a new one. `None` when the
    /// folder is not one a link could name (the host's root, a private host).
    fn folder(&mut self, dir: &url::Url) -> Option<url::Url> {
        if let Some(location) = self.within(dir) {
            return Some(location);
        }
        folder::prefix(dir.as_str()).ok()?;
        let link = (self.sign)(Grant::Folder(dir));
        let location = relay(&format!("/s/{link}/"), None)?;
        self.folders.push((dir.clone(), link));
        Some(location)
    }

    /// The client URL of a file: through a folder link this manifest has, else a link for that file, ending in the
    /// file's name for clients that pick a format by the extension.
    fn file(&mut self, target: &url::Url) -> Option<url::Url> {
        if let Some(location) = self.within(target) {
            return Some(location);
        }
        let link = (self.sign)(Grant::File(target));
        let name = target
            .path_segments()
            .and_then(Iterator::last)
            .filter(|name| !name.is_empty());
        let path = match name {
            Some(name) => format!("/s/{link}/{name}"),
            None => format!("/s/{link}"),
        };
        relay(&path, None).or_else(|| relay(&format!("/s/{link}"), None))
    }
}

/// A path and query on [`RELAY`].
fn relay(path: &str, query: Option<&str>) -> Option<url::Url> {
    let mut url = format!("{RELAY}{path}");
    if let Some(query) = query {
        url.push('?');
        url.push_str(query);
    }
    url::Url::parse(&url).ok()
}

/// Whether a client resolves this address the same way whatever it parses URLs with: a relative path with no scheme,
/// not rooted at `/`, with no backslash, no percent-encoded dot and nothing outside visible ASCII. Only such an
/// address may stay as written.
fn plain_relative(address: &str) -> bool {
    let scheme = address
        .find([':', '/', '?', '#'])
        .is_some_and(|at| address.as_bytes()[at] == b':');
    !scheme
        && !address.starts_with('/')
        && address
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
        && !address.to_ascii_lowercase().contains("%2e")
}

/// A segment template with each `$Identifier$` filled in, as a client would, so it can be resolved like an address.
/// `$$` is a literal `$`.
pub(crate) fn fill(template: &str) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('$') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('$') else {
            out.push_str(&rest[start..]);
            return out;
        };
        out.push_str(if end == 0 { "$" } else { "1" });
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// A relative reference from `base` to `target`, both on [`RELAY`], that a client resolves against `base` to
/// `target`. It climbs no higher than the two share, so it never leaves `/s/`.
pub(crate) fn relative(base: &url::Url, target: &url::Url) -> String {
    let base_path = base.path();
    let dir = &base_path[1..base_path.rfind('/').map_or(1, |slash| slash.max(1))];
    let base_dirs: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    let target_segments: Vec<&str> = target.path()[1..].split('/').collect();
    let target_dirs = &target_segments[..target_segments.len() - 1];
    let common = base_dirs
        .iter()
        .zip(target_dirs)
        .take_while(|(base, target)| base == target)
        .count();
    let up = base_dirs.len() - common;
    let rest = target_segments[common..].join("/");
    let mut out = "../".repeat(up);
    // A first segment with a colon would read as a scheme, and an empty reference as the base itself.
    if up == 0
        && (rest.is_empty()
            || rest
                .split('/')
                .next()
                .is_some_and(|first| first.contains(':')))
    {
        out.push_str("./");
    }
    out.push_str(&rest);
    if let Some(query) = target.query() {
        out.push('?');
        out.push_str(query);
    }
    out
}

#[cfg(test)]
#[path = "entries_tests.rs"]
mod entries_tests;
