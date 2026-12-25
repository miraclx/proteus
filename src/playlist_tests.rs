use std::io::Write as _;

use axum::http::HeaderValue;

use super::{covers_whole, decode, may_be, readable_encodings, rewrite, Requested, PLAYLIST_LIMIT};

/// A stand-in signer: the link for an entry is `L(<entry url>)`, so a test reads which address each line became.
fn link_for(entry: &url::Url) -> String {
    format!("L({entry})")
}

fn base() -> url::Url {
    "https://cdn.example/show/master.m3u8".parse().unwrap()
}

fn rewritten(text: &str) -> String {
    rewrite(text, &base(), Requested::Bare, link_for).unwrap()
}

fn header(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).unwrap()
}

#[test]
fn every_address_line_becomes_a_link_named_for_its_file() {
    let text = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\n720/index.m3u8\n#EXTINF:4,\nhttps://other.example/a/seg1.ts?t=1\n";
    assert_eq!(
        rewritten(text),
        "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nL(https://cdn.example/show/720/index.m3u8)/index.m3u8\n#EXTINF:4,\nL(https://other.example/a/seg1.ts?t=1)/seg1.ts\n"
    );
}

#[test]
fn an_address_is_resolved_against_the_playlist_url() {
    for (address, resolved) in [
        ("seg.ts", "https://cdn.example/show/seg.ts"),
        ("../other/seg.ts", "https://cdn.example/other/seg.ts"),
        ("/root/seg.ts", "https://cdn.example/root/seg.ts"),
        (
            "//elsewhere.example/seg.ts",
            "https://elsewhere.example/seg.ts",
        ),
    ] {
        assert_eq!(
            rewritten(&format!("#EXTM3U\n{address}\n")),
            format!("#EXTM3U\nL({resolved})/seg.ts\n"),
            "{address}"
        );
    }
}

#[test]
fn uri_attributes_are_rewritten_and_other_attributes_kept() {
    let text = "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"key.bin\",IV=0x1\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXT-X-CONTENT-STEERING:SERVER-URI=\"steer.json\"\n";
    assert_eq!(
        rewritten(text),
        "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"L(https://cdn.example/show/key.bin)/key.bin\",IV=0x1\n#EXT-X-MAP:URI=\"L(https://cdn.example/show/init.mp4)/init.mp4\"\n#EXT-X-CONTENT-STEERING:SERVER-URI=\"steer.json\"\n"
    );
}

#[test]
fn addresses_a_client_does_not_fetch_over_http_stay_as_they_are() {
    let text = "#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://key-id\"\n#EXT-X-SESSION-DATA:DATA-ID=\"x\",URI=\"data:text/plain,hi\"\n";
    assert_eq!(rewritten(text), text);
}

#[test]
fn comments_blank_lines_and_line_endings_are_kept() {
    let text = "\u{feff}#EXTM3U\r\n# a comment with URI=\"x.ts\"\r\n\r\nseg.ts\r\n#EXT-X-ENDLIST";
    assert_eq!(
        rewritten(text),
        "#EXTM3U\r\n# a comment with URI=\"x.ts\"\r\n\r\nL(https://cdn.example/show/seg.ts)/seg.ts\r\n#EXT-X-ENDLIST"
    );
}

#[test]
fn a_named_playlist_link_points_its_entries_one_level_up() {
    let text = "#EXTM3U\nseg.ts\n";
    assert_eq!(
        rewrite(text, &base(), Requested::Named, link_for).unwrap(),
        "#EXTM3U\n../L(https://cdn.example/show/seg.ts)/seg.ts\n"
    );
}

#[test]
fn an_entry_without_a_file_name_gets_none() {
    assert_eq!(
        rewritten("#EXTM3U\nhttps://cdn.example/live/\n"),
        "#EXTM3U\nL(https://cdn.example/live/)\n"
    );
}

#[test]
fn a_body_that_is_not_a_playlist_is_left_alone() {
    for text in ["", "<html>", "seg.ts\n#EXTM3U\n"] {
        assert!(
            rewrite(text, &base(), Requested::Bare, link_for).is_none(),
            "{text:?}"
        );
    }
}

#[test]
fn a_playlist_is_known_by_its_type_or_its_extension() {
    let none = ["/a/clip", "/a/clip"];
    assert!(may_be(none, Some(&header("application/vnd.apple.mpegurl"))));
    assert!(may_be(none, Some(&header("Audio/MPEGURL; charset=utf-8"))));
    assert!(may_be(["/a/index.M3U8", "/a/clip"], None));
    assert!(may_be(
        ["/a/clip", "/b/list.m3u"],
        Some(&header("text/plain"))
    ));
    assert!(!may_be(none, Some(&header("video/mp4"))));
    assert!(!may_be(none, None));
}

#[test]
fn only_a_206_that_covers_the_whole_body_counts_as_whole() {
    assert!(covers_whole(Some(&header("bytes 0-99/100"))));
    for partial in [
        "bytes 0-49/100",
        "bytes 10-99/100",
        "bytes 0-99/*",
        "items 0-99/100",
    ] {
        assert!(!covers_whole(Some(&header(partial))), "{partial}");
    }
    assert!(!covers_whole(None));
}

#[test]
fn accept_encoding_keeps_only_what_proteus_can_read() {
    let kept = |values: &[&str]| {
        let values: Vec<HeaderValue> = values.iter().map(|value| header(value)).collect();
        readable_encodings(&values).map(|value| value.to_str().unwrap().to_string())
    };
    assert_eq!(kept(&["gzip, deflate, br"]).as_deref(), Some("gzip"));
    assert_eq!(
        kept(&["br;q=1.0", "gzip;q=0.5, identity"]).as_deref(),
        Some("gzip;q=0.5, identity")
    );
    assert_eq!(kept(&["br, zstd, *"]), None);
    assert_eq!(kept(&[]), None);
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn a_gzipped_playlist_is_read() {
    let packed = gzip(b"#EXTM3U\nseg.ts\n");
    assert_eq!(
        decode(&packed, Some(&header("gzip"))).as_deref(),
        Some("#EXTM3U\nseg.ts\n")
    );
    assert_eq!(decode(b"#EXTM3U\n", None).as_deref(), Some("#EXTM3U\n"));
}

#[test]
fn a_body_proteus_cannot_read_is_not_decoded() {
    assert!(decode(b"#EXTM3U\n", Some(&header("br"))).is_none());
    assert!(decode(b"\xff\xfe", None).is_none());
    assert!(decode(b"not gzip", Some(&header("gzip"))).is_none());
}

#[test]
fn a_gzip_that_unpacks_past_the_limit_is_not_decoded() {
    let packed = gzip(&vec![b'#'; PLAYLIST_LIMIT + 1]);
    assert!(packed.len() < PLAYLIST_LIMIT / 100);
    assert!(decode(&packed, Some(&header("gzip"))).is_none());
}
