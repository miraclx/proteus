//! Manifests through Proteus, for a link signed with `r`. A client resolves each address in an HLS playlist or a DASH
//! manifest against the manifest's own URL, so a manifest left as sent can send the client straight to the target, or
//! to a path Proteus does not serve. Proteus reads such a manifest and rewrites each address that would leave it,
//! ([`crate::entries`] decides which), so the client's next request comes back through Proteus too.
//!
//! An answer counts as a manifest by its content type or by a path ending in the format's extension, and the body
//! decides in the end: an HLS playlist opens with `#EXTM3U`, a DASH manifest's first element is `MPD`.

use std::io::Read as _;

use axum::http::HeaderValue;

use crate::entries::{Kind, Place, Referrer};

/// The largest manifest Proteus reads to rewrite. A body past it is streamed on as it came; real manifests are a few
/// hundred KiB at most.
pub(crate) const LIMIT: usize = 8 * 1024 * 1024;

/// A manifest format Proteus rewrites.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    /// An HLS playlist ([`crate::hls`]).
    Hls,
    /// A DASH manifest ([`crate::dash`]).
    Dash,
}

impl Format {
    /// The manifest with each address that would leave it rewritten, or `None` when the text is not this format.
    pub(crate) fn rewrite<S>(
        self,
        text: &str,
        document: &Place,
        referrer: &mut Referrer<S>,
    ) -> Option<String>
    where
        S: FnMut(crate::entries::Grant<'_>) -> String,
    {
        match self {
            Self::Hls => crate::hls::rewrite(text, |address| {
                referrer.refer(document, address, Kind::File)
            }),
            Self::Dash => crate::dash::rewrite(text, document, |at, address, kind| {
                referrer.refer(at, address, kind)
            }),
        }
    }
}

/// Whether a content type's essence, before any `;`, is one of these.
pub(crate) fn typed(content_type: Option<&HeaderValue>, types: &[&str]) -> bool {
    content_type
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|essence| {
            types
                .iter()
                .any(|known| essence.trim().eq_ignore_ascii_case(known))
        })
}

/// Whether any of these paths ends in one of these extensions, in any case.
pub(crate) fn named(paths: [&str; 2], extensions: &[&str]) -> bool {
    paths.iter().any(|path| {
        let path = path.to_ascii_lowercase();
        extensions.iter().any(|extension| path.ends_with(extension))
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

/// The caller's Accept-Encoding cut to the codings Proteus can read back, gzip and identity, so a manifest always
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

/// The manifest text in a body sent with this Content-Encoding, or `None` when it is not UTF-8, not gzip or plain,
/// or unpacks past [`LIMIT`].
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
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut out)
            .ok()?;
        if out.len() > LIMIT {
            return None;
        }
        out
    } else {
        return None;
    };
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
#[path = "manifest_tests.rs"]
mod manifest_tests;
