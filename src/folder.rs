//! Folder links: a link signed with `p` names a folder, and `/s/<link>/<rest>` opens the file at `<folder><rest>`,
//! with the caller's query sent on. A folder link lets a client fetch what a manifest names by a relative address,
//! such as a DASH segment template the client fills in itself, which no one could sign file by file.
//!
//! The folder is the whole grant, so the rest of the path is held to it twice. First the raw path, before anything
//! decodes it: no `.` or `..` segment, no percent-encoded `.`, `/`, `\`, `;`, `%` or control character (so no double
//! encoding either), no `;`, no backslash, nothing outside visible ASCII. Then the joined URL, parsed: the same scheme,
//! host and port as the folder, no userinfo, and a path that starts with the folder's. Neither is a text match on the
//! whole URL, which would let `https://cdn.example/a` grant `https://cdn.example.evil/`.

use crate::Denied;

/// The folder a `p` names, refused unless it is exactly as a URL parser writes it, a public https address, at least
/// one folder deep, ending in `/`, with no userinfo, query or fragment, and a path that passes [`rest_allowed`].
pub(crate) fn prefix(p: &str) -> Result<url::Url, Denied> {
    let folder = url::Url::parse(p).map_err(|_| Denied::BadPrefix)?;
    if !crate::reachable(&folder) {
        return Err(Denied::TargetNotAllowed);
    }
    let path = folder.path();
    let shaped = folder.as_str() == p
        && folder.username().is_empty()
        && folder.password().is_none()
        && folder.query().is_none()
        && folder.fragment().is_none()
        && path.len() > 1
        && path.ends_with('/')
        && rest_allowed(&path[1..]);
    if shaped {
        Ok(folder)
    } else {
        Err(Denied::BadPrefix)
    }
}

/// The file a folder link opens for this raw rest of the path and raw query, or `None` when either breaks a rule.
pub(crate) fn target(folder: &url::Url, rest: &str, query: Option<&str>) -> Option<url::Url> {
    if !rest_allowed(rest) || !query.is_none_or(query_allowed) {
        return None;
    }
    join(folder, rest, query)
}

/// Whether a raw path, as the client sent it, stays where it reads: no `.` or `..` segment, no backslash or `;`, no
/// byte outside visible ASCII, and no percent-encoded `.`, `/`, `\`, `;`, `%` or control character. A `%` must start
/// a full escape. Checked before anything decodes the path, since a parser that decodes `%2e%2e` or turns `\` into `/`
/// would walk out of the folder.
pub(crate) fn rest_allowed(raw: &str) -> bool {
    if raw
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return false;
    }
    let bytes = raw.as_bytes();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'%' => {
                let escaped = bytes
                    .get(at + 1..at + 3)
                    .and_then(|hex| core::str::from_utf8(hex).ok())
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok());
                match escaped {
                    Some(decoded) if !refused_escape(decoded) => at += 3,
                    _ => return false,
                }
            }
            b'\\' | b';' | b'?' | b'#' => return false,
            _ if !byte.is_ascii_graphic() => return false,
            _ => at += 1,
        }
    }
    true
}

/// A byte that may not appear percent-encoded in a path: one that would change where the path leads once a server
/// decodes it, a `%` that would decode twice, or a control character.
fn refused_escape(decoded: u8) -> bool {
    matches!(decoded, b'.' | b'/' | b'\\' | b';' | b'%') || decoded.is_ascii_control()
}

/// Whether a raw query is visible ASCII with no `#`. A query cannot move the path, so nothing else in it is refused.
pub(crate) fn query_allowed(raw: &str) -> bool {
    raw.bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'#')
}

/// `<folder><rest>?<query>` parsed, kept only when it is on the folder's scheme, host and port, with no userinfo or
/// fragment, and its path starts with the folder's. This holds even for a rest [`rest_allowed`] would refuse, as a
/// second wall.
pub(crate) fn join(folder: &url::Url, rest: &str, query: Option<&str>) -> Option<url::Url> {
    let mut joined = format!("{}{rest}", folder.as_str());
    if let Some(query) = query {
        joined.push('?');
        joined.push_str(query);
    }
    let target = url::Url::parse(&joined).ok()?;
    let inside = target.scheme() == folder.scheme()
        && target.host_str() == folder.host_str()
        && target.port_or_known_default() == folder.port_or_known_default()
        && target.username().is_empty()
        && target.password().is_none()
        && target.fragment().is_none()
        && target.path().starts_with(folder.path());
    inside.then_some(target)
}

/// The raw rest and query that open `target` through `folder`, when the target is inside it and a client could ask
/// for it: the inverse of [`target`].
pub(crate) fn rest_of<'u>(
    folder: &url::Url,
    target: &'u url::Url,
) -> Option<(&'u str, Option<&'u str>)> {
    if target.fragment().is_some() {
        return None;
    }
    let rest = target.path().strip_prefix(folder.path())?;
    let query = target.query();
    (self::target(folder, rest, query).as_ref() == Some(target)).then_some((rest, query))
}

#[cfg(test)]
#[path = "folder_tests.rs"]
mod folder_tests;
