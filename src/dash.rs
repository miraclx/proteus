//! DASH manifests through Proteus, for a link whose `r` names `"dash"`. An MPD names its media by `BaseURL`
//! elements, which nest (each resolves against its parent's), and by segment addresses resolved against the nearest
//! `BaseURL`: `SegmentTemplate`'s `media`, `initialization`, `index` and `bitstreamSwitching`, `SegmentURL`'s `media`
//! and `index`, and the `sourceURL` of `Initialization`, `RepresentationIndex` and `BitstreamSwitching`. A `Location`
//! names where to fetch the manifest again. [`crate::entries`] decides which of these to rewrite and what to write.
//!
//! The manifest is read as text, element by element, and only the values that change are replaced, so everything else
//! comes back byte for byte. A `BaseURL` written inside a CDATA section, and `xlink:href` remote elements, are left as
//! written.

use axum::http::HeaderValue;

use crate::entries::{Kind, Place};

/// The content types a DASH manifest is served with.
const TYPES: [&str; 2] = ["application/dash+xml", "video/vnd.mpeg.dash.mpd"];

/// Whether an answer could be a DASH manifest, from its content type or from a path that ends in `.mpd`. The body
/// decides in the end: its first element must be `MPD`.
pub(crate) fn may_be(paths: [&str; 2], content_type: Option<&HeaderValue>) -> bool {
    crate::manifest::typed(content_type, &TYPES) || crate::manifest::named(paths, &[".mpd"])
}

/// The address attributes an element carries, by its local name.
fn addresses(element: &str) -> &'static [(&'static str, Kind)] {
    match element {
        "SegmentTemplate" => &[
            ("media", Kind::Template),
            ("initialization", Kind::Template),
            ("index", Kind::Template),
            ("bitstreamSwitching", Kind::Template),
        ],
        "SegmentURL" => &[("media", Kind::File), ("index", Kind::File)],
        "Initialization" | "RepresentationIndex" | "BitstreamSwitching" => {
            &[("sourceURL", Kind::File)]
        }
        _ => &[],
    }
}

/// An open element and the place addresses inside it resolve at: `inherited` from its parent, and `own` once its
/// first `BaseURL` has set it.
struct Open {
    name: String,
    inherited: Place,
    own: Place,
    based: bool,
}

/// A `BaseURL` or `Location` being read: its text starts at `start` in the output.
struct Text {
    name: &'static str,
    start: usize,
    opaque: bool,
}

/// The manifest with each address replaced by what `refer` gives for it at its place, or left as written when it
/// gives nothing. `None` when the text is not a DASH manifest or is not well formed enough to read.
pub(crate) fn rewrite(
    text: &str,
    document: &Place,
    mut refer: impl FnMut(&Place, &str, Kind) -> Option<String>,
) -> Option<String> {
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = String::with_capacity(body.len() + body.len() / 2);
    let mut open: Vec<Open> = Vec::new();
    let mut reading: Option<Text> = None;
    let mut rooted = false;
    let mut rest = body;
    while let Some(lt) = rest.find('<') {
        out.push_str(&rest[..lt]);
        let tail = &rest[lt..];
        // Markup that is not an element is copied whole.
        let skipped = [
            ("<!--", "-->"),
            ("<![CDATA[", "]]>"),
            ("<?", "?>"),
            ("<!", ">"),
        ]
        .iter()
        .find(|(start, _)| tail.starts_with(start))
        .map(|(start, end)| {
            tail[start.len()..]
                .find(end)
                .map(|at| start.len() + at + end.len())
        });
        if let Some(len) = skipped {
            let len = len?;
            out.push_str(&tail[..len]);
            rest = &tail[len..];
            if let Some(text) = reading.as_mut() {
                text.opaque = true;
            }
            continue;
        }
        let len = tag_len(tail)?;
        let tag = &tail[..len];
        rest = &tail[len..];
        if let Some(closing) = tag.strip_prefix("</") {
            out.push_str(tag);
            let name = local(closing.trim_end_matches('>').trim());
            if let Some(text) = reading.take_if(|text| text.name == name) {
                finish(&mut out, text, &mut open, document, &mut refer);
            } else if let Some(at) = open.iter().rposition(|element| element.name == name) {
                open.truncate(at);
            }
            continue;
        }
        let (name, attributes) = parse_tag(tag);
        let name = local(name);
        if !rooted {
            if name != "MPD" {
                return None;
            }
            rooted = true;
        }
        if let Some(text) = reading.as_mut() {
            text.opaque = true;
        }
        let here = open.last().map_or(document, |element| &element.own);
        write_tag(
            tag,
            &attributes,
            addresses(name),
            here,
            &mut refer,
            &mut out,
        );
        if tag.ends_with("/>") {
            continue;
        }
        match name {
            "BaseURL" | "Location" => {
                reading = Some(Text {
                    name: if name == "BaseURL" {
                        "BaseURL"
                    } else {
                        "Location"
                    },
                    start: out.len(),
                    opaque: false,
                });
            }
            _ => open.push(Open {
                name: name.to_string(),
                inherited: here.clone(),
                own: here.clone(),
                based: false,
            }),
        }
    }
    out.push_str(rest);
    rooted.then_some(out)
}

/// The text of a `BaseURL` or `Location` just closed, rewritten in the output; a `BaseURL` also sets where its
/// parent's addresses resolve, when it is the parent's first.
fn finish(
    out: &mut String,
    text: Text,
    open: &mut [Open],
    document: &Place,
    refer: &mut impl FnMut(&Place, &str, Kind) -> Option<String>,
) {
    let closing = out.rfind("</").unwrap_or(out.len());
    let raw = out[text.start..closing].to_string();
    let Some(address) = (!text.opaque).then(|| unescape(raw.trim())).flatten() else {
        return;
    };
    let parent = open.last_mut();
    let at = parent
        .as_ref()
        .map_or(document, |element| &element.inherited)
        .clone();
    let kind = if text.name == "BaseURL" {
        Kind::Base
    } else {
        Kind::File
    };
    let written = refer(&at, &address, kind);
    if let Some(written) = &written {
        let lead = &raw[..raw.len() - raw.trim_start().len()];
        let trail = &raw[raw.trim_end().len()..];
        let replaced = format!("{lead}{}{trail}", escape(written, None));
        out.replace_range(text.start..closing, &replaced);
    }
    if let (Some(parent), "BaseURL") = (parent, text.name) {
        if parent.based {
            return;
        }
        let client = at.client.join(written.as_deref().unwrap_or(&address));
        if let (Ok(truth), Ok(client)) = (at.truth.join(&address), client) {
            parent.own = Place { truth, client };
            parent.based = true;
        }
    }
}

/// An element's tag copied to the output with each address attribute rewritten.
fn write_tag(
    tag: &str,
    attributes: &[Attribute<'_>],
    wanted: &[(&str, Kind)],
    here: &Place,
    refer: &mut impl FnMut(&Place, &str, Kind) -> Option<String>,
    out: &mut String,
) {
    let mut copied = 0;
    for attribute in attributes {
        let Some((_, kind)) = wanted.iter().find(|(name, _)| *name == attribute.name) else {
            continue;
        };
        let raw = &tag[attribute.value.clone()];
        let Some(written) = unescape(raw).and_then(|value| refer(here, &value, *kind)) else {
            continue;
        };
        out.push_str(&tag[copied..attribute.value.start]);
        out.push_str(&escape(&written, Some(attribute.quote)));
        copied = attribute.value.end;
    }
    out.push_str(&tag[copied..]);
}

/// An attribute in a tag: its name, the byte range of its raw value inside the tag, and the quote around it.
struct Attribute<'t> {
    name: &'t str,
    value: core::ops::Range<usize>,
    quote: char,
}

/// The length of the tag at the start of `text`, up to and including the `>` that closes it outside quotes.
fn tag_len(text: &str) -> Option<usize> {
    let mut quote = None;
    for (at, ch) in text.char_indices().skip(1) {
        match (quote, ch) {
            (None, '"' | '\'') => quote = Some(ch),
            (Some(open), _) if ch == open => quote = None,
            (None, '>') => return Some(at + 1),
            _ => {}
        }
    }
    None
}

/// A start tag's element name and attributes. Reading stops at anything that is not `name="value"`, which keeps
/// what was read so far.
fn parse_tag(tag: &str) -> (&str, Vec<Attribute<'_>>) {
    let is_space = |ch: char| ch.is_ascii_whitespace();
    let inner = &tag[1..];
    let name_len = inner
        .find(|ch: char| is_space(ch) || ch == '/' || ch == '>')
        .unwrap_or(inner.len());
    let name = &inner[..name_len];
    let mut attributes = Vec::new();
    let mut at = 1 + name_len;
    loop {
        let rest = &tag[at..];
        let trimmed = rest.trim_start_matches(is_space);
        at += rest.len() - trimmed.len();
        let Some(eq) = trimmed.find('=') else { break };
        let attribute = trimmed[..eq].trim_end_matches(is_space);
        if attribute.is_empty()
            || attribute.contains(|ch: char| is_space(ch) || ch == '/' || ch == '>')
        {
            break;
        }
        let after = &trimmed[eq + 1..];
        let value = after.trim_start_matches(is_space);
        let Some(quote) = value.chars().next().filter(|ch| matches!(ch, '"' | '\'')) else {
            break;
        };
        let Some(len) = value[1..].find(quote) else {
            break;
        };
        let start = at + eq + 1 + (after.len() - value.len()) + 1;
        attributes.push(Attribute {
            name: attribute,
            value: start..start + len,
            quote,
        });
        at = start + len + 1;
    }
    (name, attributes)
}

/// The local part of an element name, after any namespace prefix.
fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// XML text or an attribute value with its character references read, or `None` for one it does not know.
fn unescape(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let end = after.find(';')?;
        let entity = &after[..end];
        let ch = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    entity.strip_prefix('#')?.parse().ok()?
                };
                char::from_u32(code)?
            }
        };
        out.push(ch);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// A value written as XML text, or as an attribute value inside this quote.
fn escape(value: &str, quote: Option<char>) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if quote == Some('"') => out.push_str("&quot;"),
            '\'' if quote == Some('\'') => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
#[path = "dash_tests.rs"]
mod dash_tests;
