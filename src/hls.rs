//! HLS playlists through Proteus, for a link whose `r` names `"hls"`. Each address line and each `URI="..."`
//! attribute is an address a client fetches; [`crate::entries`] decides which of them to rewrite and what to write.

use axum::http::HeaderValue;

/// The content types an HLS playlist is served with.
const TYPES: [&str; 4] = [
    "application/vnd.apple.mpegurl",
    "application/x-mpegurl",
    "audio/mpegurl",
    "audio/x-mpegurl",
];

/// Whether an answer could be a playlist, from its content type or from a path that ends in `.m3u8` or `.m3u`.
/// The body decides in the end: it must open with `#EXTM3U`.
pub(crate) fn may_be(paths: [&str; 2], content_type: Option<&HeaderValue>) -> bool {
    crate::manifest::typed(content_type, &TYPES)
        || crate::manifest::named(paths, &[".m3u8", ".m3u"])
}

/// The playlist with each address replaced by what `refer` gives for it, or left as written when it gives nothing.
/// Address lines and `URI="..."` attributes count; comments and line endings stay as they were. `None` when the text
/// is not a playlist.
pub(crate) fn rewrite(text: &str, mut refer: impl FnMut(&str) -> Option<String>) -> Option<String> {
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    if !body.trim_start().starts_with("#EXTM3U") {
        return None;
    }
    let mut out = String::with_capacity(body.len() * 2);
    for line in body.split_inclusive('\n') {
        let content = line.trim_end_matches(['\r', '\n']);
        let ending = &line[content.len()..];
        if content.starts_with("#EXT") {
            rewrite_attributes(content, &mut refer, &mut out);
        } else if content.starts_with('#') || content.trim().is_empty() {
            out.push_str(content);
        } else {
            match refer(content.trim()) {
                Some(reference) => out.push_str(&reference),
                None => out.push_str(content),
            }
        }
        out.push_str(ending);
    }
    Some(out)
}

/// A tag line with each `URI="..."` attribute's address rewritten. Only an attribute named exactly `URI` counts, so
/// `SERVER-URI` and the like are left alone.
fn rewrite_attributes(tag: &str, refer: &mut impl FnMut(&str) -> Option<String>, out: &mut String) {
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
        if let Some(reference) = refer(&tag[value_start..value_end]) {
            out.push_str(&tag[copied..value_start]);
            out.push_str(&reference);
            copied = value_end;
        }
    }
    out.push_str(&tag[copied..]);
}

#[cfg(test)]
#[path = "hls_tests.rs"]
mod hls_tests;
