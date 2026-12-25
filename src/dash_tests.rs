use core::cell::RefCell;

use axum::http::HeaderValue;

use super::{escape, may_be, parse_tag, rewrite, unescape};
use crate::entries::{Kind, Place};

fn place(truth: &str) -> Place {
    Place::of(truth.parse().unwrap(), "/s/L0/index.mpd", None).unwrap()
}

/// Each address offered with where it resolves and its kind, and the manifest written when every address becomes
/// `R<n>`.
fn offered(text: &str) -> (Vec<(String, String, Kind)>, Option<String>) {
    let seen = RefCell::new(Vec::new());
    let out = rewrite(
        text,
        &place("https://cdn.example/dash/abc/index.mpd"),
        |at, address, kind| {
            let mut seen = seen.borrow_mut();
            seen.push((at.truth.to_string(), address.to_string(), kind));
            Some(format!("R{}", seen.len()))
        },
    );
    (seen.into_inner(), out)
}

const MOVIEBOX: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- made by a packager -->
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT2H">
  <Period id="0">
    <AdaptationSet mimeType="video/mp4">
      <SegmentTemplate timescale="1000" media="$RepresentationID$/$Number$.m4s" initialization="$RepresentationID$/init.mp4" startNumber="1"/>
      <Representation id="v720" bandwidth="2000000"/>
    </AdaptationSet>
  </Period>
</MPD>
"#;

#[test]
fn every_segment_address_is_offered_as_a_template() {
    let (seen, out) = offered(MOVIEBOX);
    let base = "https://cdn.example/dash/abc/index.mpd".to_string();
    assert_eq!(
        seen,
        [
            (
                base.clone(),
                "$RepresentationID$/$Number$.m4s".to_string(),
                Kind::Template
            ),
            (
                base,
                "$RepresentationID$/init.mp4".to_string(),
                Kind::Template
            ),
        ]
    );
    assert_eq!(
        out.unwrap(),
        MOVIEBOX
            .replace("$RepresentationID$/$Number$.m4s", "R1")
            .replace("$RepresentationID$/init.mp4", "R2")
    );
}

#[test]
fn a_manifest_with_nothing_to_rewrite_comes_back_byte_for_byte() {
    let out = rewrite(
        MOVIEBOX,
        &place("https://cdn.example/dash/abc/index.mpd"),
        |_, _, _| None,
    );
    assert_eq!(out.as_deref(), Some(MOVIEBOX));
}

#[test]
fn base_urls_nest_and_each_address_resolves_against_the_nearest() {
    let text = r#"<MPD><BaseURL>https://media.example/v/</BaseURL><Period><BaseURL> p1/ </BaseURL><BaseURL>alt/</BaseURL>
<AdaptationSet><Representation id="a"><BaseURL>audio/</BaseURL><SegmentList><Initialization sourceURL="init.mp4"/><SegmentURL media="s1.m4s" mediaRange="0-9"/></SegmentList></Representation>
<Representation id="b"><SegmentBase><RepresentationIndex sourceURL="idx.sidx"/></SegmentBase></Representation></AdaptationSet></Period>
<Location>https://cdn.example/dash/abc/index.mpd?again=1</Location></MPD>"#;
    let seen = RefCell::new(Vec::new());
    let out = rewrite(
        text,
        &place("https://cdn.example/dash/abc/index.mpd"),
        |at, address, kind| {
            seen.borrow_mut()
                .push((at.truth.to_string(), address.to_string(), kind));
            None
        },
    );
    assert_eq!(out.as_deref(), Some(text));
    let doc = "https://cdn.example/dash/abc/index.mpd";
    let expect = [
        (doc, "https://media.example/v/", Kind::Base),
        ("https://media.example/v/", "p1/", Kind::Base),
        // A second BaseURL is another choice for the same element, resolved where the first was.
        ("https://media.example/v/", "alt/", Kind::Base),
        ("https://media.example/v/p1/", "audio/", Kind::Base),
        ("https://media.example/v/p1/audio/", "init.mp4", Kind::File),
        ("https://media.example/v/p1/audio/", "s1.m4s", Kind::File),
        ("https://media.example/v/p1/", "idx.sidx", Kind::File),
        (
            doc,
            "https://cdn.example/dash/abc/index.mpd?again=1",
            Kind::File,
        ),
    ];
    let seen = seen.into_inner();
    let seen: Vec<(&str, &str, Kind)> = seen
        .iter()
        .map(|(at, address, kind)| (at.as_str(), address.as_str(), *kind))
        .collect();
    assert_eq!(seen, expect);
}

#[test]
fn a_rewritten_base_url_keeps_its_spacing_and_is_escaped() {
    let text = "<MPD><BaseURL>\n  https://media.example/v/?a=1&amp;b=2\n</BaseURL></MPD>";
    let seen = RefCell::new(String::new());
    let out = rewrite(
        text,
        &place("https://cdn.example/dash/abc/index.mpd"),
        |_, address, _| {
            *seen.borrow_mut() = address.to_string();
            Some("../F/x?a=1&b=<2>".to_string())
        },
    );
    assert_eq!(*seen.borrow(), "https://media.example/v/?a=1&b=2");
    assert_eq!(
        out.unwrap(),
        "<MPD><BaseURL>\n  ../F/x?a=1&amp;b=&lt;2&gt;\n</BaseURL></MPD>"
    );
}

#[test]
fn attribute_values_are_read_and_written_in_their_own_quotes() {
    let text = r#"<MPD><SegmentTemplate media='a&amp;b_$Number$.m4s' initialization="i&quot;.mp4"/></MPD>"#;
    let (seen, _) = offered(text);
    assert_eq!(seen[0].1, "a&b_$Number$.m4s");
    assert_eq!(seen[1].1, "i\".mp4");
    let out = rewrite(
        text,
        &place("https://cdn.example/dash/abc/index.mpd"),
        |_, _, _| Some("x'\"&".to_string()),
    );
    assert_eq!(
        out.unwrap(),
        r#"<MPD><SegmentTemplate media='x&apos;"&amp;' initialization="x'&quot;&amp;"/></MPD>"#
    );
}

#[test]
fn comments_cdata_and_other_attributes_are_left_alone() {
    let text = r#"<MPD><!-- <BaseURL>https://x.example/</BaseURL> --><AdaptationSet bitstreamSwitching="true">
<BaseURL><![CDATA[https://y.example/]]></BaseURL><SegmentTemplate duration="2" media="m.m4s" xlink:href="https://z.example/r.xml"/></AdaptationSet></MPD>"#;
    let (seen, out) = offered(text);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].1, "m.m4s");
    assert_eq!(out.unwrap(), text.replace("\"m.m4s\"", "\"R1\""));
}

#[test]
fn a_namespaced_manifest_is_read_by_local_names() {
    let text = r#"<mpd:MPD xmlns:mpd="urn:mpeg:dash:schema:mpd:2011"><mpd:BaseURL>v/</mpd:BaseURL></mpd:MPD>"#;
    let (seen, _) = offered(text);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].2, Kind::Base);
}

#[test]
fn a_body_that_is_not_a_dash_manifest_is_left_alone() {
    for text in [
        "",
        "#EXTM3U\nseg.ts\n",
        "<html><body>MPD</body></html>",
        "<MPD",
        "<MPD><!-- open",
    ] {
        assert!(
            rewrite(
                text,
                &place("https://cdn.example/a/index.mpd"),
                |_, _, _| None
            )
            .is_none(),
            "{text:?}"
        );
    }
}

#[test]
fn a_dash_manifest_is_known_by_its_type_or_its_extension() {
    let header = |value: &str| HeaderValue::from_str(value).unwrap();
    let none = ["/a/clip", "/a/clip"];
    assert!(may_be(none, Some(&header("application/dash+xml"))));
    assert!(may_be(none, Some(&header("video/vnd.mpeg.dash.mpd"))));
    assert!(may_be(["/a/index_web.MPD", "/a/clip"], None));
    assert!(!may_be(none, Some(&header("application/xml"))));
}

#[test]
fn a_tag_is_read_into_its_name_and_quoted_attributes() {
    let tag = r#"<SegmentURL  media = "a>b.m4s" index='i.sidx' broken/>"#;
    let (name, attributes) = parse_tag(tag);
    assert_eq!(name, "SegmentURL");
    let read: Vec<(&str, &str)> = attributes
        .iter()
        .map(|a| (a.name, &tag[a.value.clone()]))
        .collect();
    assert_eq!(read, [("media", "a>b.m4s"), ("index", "i.sidx")]);
}

#[test]
fn character_references_are_read_and_unknown_ones_refused() {
    assert_eq!(
        unescape("a&amp;b&#47;&#x2F;&lt;").as_deref(),
        Some("a&b//<")
    );
    assert_eq!(unescape("a&nbsp;b"), None);
    assert_eq!(unescape("a&b"), None);
    assert_eq!(escape("<&>", None), "&lt;&amp;&gt;");
}
