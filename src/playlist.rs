//! HLS playlists through Proteus, for a link signed with `r: "hls"`. A client resolves each address in a playlist
//! against the playlist's own URL, so a relayed playlist left as sent would send the client to the target directly,
//! or to a path Proteus does not serve. Proteus rewrites every http and https address in such a playlist into a link
//! of its own, written relative to the playlist's link, so the client's next request comes back through Proteus
//! wherever Proteus is mounted. Each entry's link ends in the entry's own file name, for clients that pick a format by
//! the extension.

use std::io::Read as _;

use axum::http::HeaderValue;

/// The content types an HLS playlist is served with.
const HLS_TYPES: [&str; 4] = [
    "application/vnd.apple.mpegurl",
    "application/x-mpegurl",
    "audio/mpegurl",
    "audio/x-mpegurl",
];

/// How the playlist's own link was asked for, which decides how an entry's link is written relative to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Requested {
    /// `/s/<link>`: an entry is written `<entry link>/<name>`.
    Bare,
    /// `/s/<link>/<name>`: an entry is written `../<entry link>/<name>`.
    Named,
}

/// The largest playlist Proteus reads to rewrite. A body past it is streamed on as it came; real playlists are a few
/// hundred KiB at most.
pub(crate) const PLAYLIST_LIMIT: usize = 8 * 1024 * 1024;

/// Whether an answer could be a playlist, from its content type or from a path that ends in `.m3u8` or `.m3u`.
/// The body decides in the end: it must open with `#EXTM3U`.
pub(crate) fn may_be(paths: [&str; 2], content_type: Option<&HeaderValue>) -> bool {
    let typed = content_type
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|essence| {
            HLS_TYPES
                .iter()
                .any(|hls| essence.trim().eq_ignore_ascii_case(hls))
        });
    typed
        || paths.iter().any(|path| {
            let path = path.to_ascii_lowercase();
            path.ends_with(".m3u8") || path.ends_with(".m3u")
        })
}

/// Whether a 206's Content-Range covers the whole body, `bytes 0-<last>/<last + 1>`.
pub(crate) fn covers_whole(content_range: Option<&HeaderValue>) -> bool {
    let Some(range) = content_range
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("bytes 0-"))
    else {
        return false;
    };
    let Some((last, total)) = range.split_once('/') else {
        return false;
    };
    match (last.parse::<u64>(), total.parse::<u64>()) {
        (Ok(last), Ok(total)) => last.checked_add(1) == Some(total),
        _ => false,
    }
}

/// The caller's Accept-Encoding cut to the codings Proteus can read back, gzip and identity, so a playlist always
/// arrives in a form it can rewrite. `None` when nothing is left, which asks the target for the plain body.
pub(crate) fn readable_encodings<'a>(
    values: impl IntoIterator<Item = &'a HeaderValue>,
) -> Option<HeaderValue> {
    let kept: Vec<&str> = values
        .into_iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|coding| {
            let name = coding.split(';').next().unwrap_or("").trim();
            ["gzip", "x-gzip", "identity"]
                .iter()
                .any(|readable| name.eq_ignore_ascii_case(readable))
        })
        .collect();
    if kept.is_empty() {
        return None;
    }
    HeaderValue::from_str(&kept.join(", ")).ok()
}

/// The playlist text in a body sent with this Content-Encoding, or `None` when it is not UTF-8, not gzip or plain,
/// or unpacks past [`PLAYLIST_LIMIT`].
pub(crate) fn decode(raw: &[u8], content_encoding: Option<&HeaderValue>) -> Option<String> {
    let encoding = content_encoding
        .map(|value| value.to_str().ok().map(str::trim))
        .unwrap_or(Some("identity"))?;
    let bytes = if encoding.eq_ignore_ascii_case("identity") {
        raw.to_vec()
    } else if encoding.eq_ignore_ascii_case("gzip") || encoding.eq_ignore_ascii_case("x-gzip") {
        // `take` bounds the output, so a small body that unpacks to gigabytes stops at the limit.
        let mut out = Vec::new();
        flate2::read::MultiGzDecoder::new(raw)
            .take(PLAYLIST_LIMIT as u64 + 1)
            .read_to_end(&mut out)
            .ok()?;
        if out.len() > PLAYLIST_LIMIT {
            return None;
        }
        out
    } else {
        return None;
    };
    String::from_utf8(bytes).ok()
}

/// The playlist with every http and https address replaced by a reference to `link_for` of that address, resolved
/// against `base`, the URL the playlist came from. Address lines and `URI="..."` attributes are rewritten; other
/// schemes (`data:`, `skd:`), comments and line endings stay as they were. `None` when the text is not a playlist.
pub(crate) fn rewrite(
    text: &str,
    base: &url::Url,
    requested: Requested,
    link_for: impl FnMut(&url::Url) -> String,
) -> Option<String> {
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    if !body.trim_start().starts_with("#EXTM3U") {
        return None;
    }
    let mut entries = Entries {
        base,
        requested,
        link_for,
    };
    let mut out = String::with_capacity(body.len() * 2);
    for line in body.split_inclusive('\n') {
        let content = line.trim_end_matches(['\r', '\n']);
        let ending = &line[content.len()..];
        if content.starts_with("#EXT") {
            entries.rewrite_attributes(content, &mut out);
        } else if content.starts_with('#') || content.trim().is_empty() {
            out.push_str(content);
        } else {
            match entries.reference(content.trim()) {
                Some(link) => out.push_str(&link),
                None => out.push_str(content),
            }
        }
        out.push_str(ending);
    }
    Some(out)
}

/// The playlist being rewritten: where it came from, how its link was asked for, and how to sign an entry.
struct Entries<'a, F> {
    base: &'a url::Url,
    requested: Requested,
    link_for: F,
}

impl<F: FnMut(&url::Url) -> String> Entries<'_, F> {
    /// A tag line with each `URI="..."` attribute's address rewritten. Only an attribute named exactly `URI` counts,
    /// so `SERVER-URI` and the like are left alone.
    fn rewrite_attributes(&mut self, tag: &str, out: &mut String) {
        const NAME: &str = "URI=\"";
        let mut copied = 0;
        let mut search = 0;
        while let Some(found) = tag[search..].find(NAME) {
            let start = search + found;
            let value_start = start + NAME.len();
            let Some(len) = tag[value_start..].find('"') else {
                break;
            };
            let value_end = value_start + len;
            search = value_end + 1;
            if !tag[..start].ends_with([':', ',']) {
                continue;
            }
            if let Some(reference) = self.reference(&tag[value_start..value_end]) {
                out.push_str(&tag[copied..value_start]);
                out.push_str(&reference);
                copied = value_end;
            }
        }
        out.push_str(&tag[copied..]);
    }

    /// The reference to one address's Proteus link, relative to the playlist's link, or `None` for a scheme a
    /// client does not fetch over HTTP.
    fn reference(&mut self, address: &str) -> Option<String> {
        let target = self.base.join(address).ok()?;
        if !matches!(target.scheme(), "http" | "https") {
            return None;
        }
        let up = match self.requested {
            Requested::Bare => "",
            Requested::Named => "../",
        };
        let link = (self.link_for)(&target);
        let name = target
            .path_segments()
            .and_then(Iterator::last)
            .filter(|name| !name.is_empty());
        Some(match name {
            Some(name) => format!("{up}{link}/{name}"),
            None => format!("{up}{link}"),
        })
    }
}

#[cfg(test)]
#[path = "playlist_tests.rs"]
mod playlist_tests;
