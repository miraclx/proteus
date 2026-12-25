use axum::http::HeaderValue;

use super::{may_be, rewrite};

/// A stand-in for the referrer: every address becomes `R(<address>)`, so a test reads which addresses were offered.
fn rewritten(text: &str) -> String {
    rewrite(text, |address| Some(format!("R({address})"))).unwrap()
}

fn header(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).unwrap()
}

#[test]
fn every_address_line_is_offered() {
    let text = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\n720/index.m3u8\n#EXTINF:4,\n  https://other.example/a/seg1.ts?t=1 \n";
    assert_eq!(
        rewritten(text),
        "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\nR(720/index.m3u8)\n#EXTINF:4,\nR(https://other.example/a/seg1.ts?t=1)\n"
    );
}

#[test]
fn uri_attributes_are_offered_and_other_attributes_kept() {
    let text = "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"key.bin\",IV=0x1\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXT-X-CONTENT-STEERING:SERVER-URI=\"steer.json\"\n";
    assert_eq!(
        rewritten(text),
        "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"R(key.bin)\",IV=0x1\n#EXT-X-MAP:URI=\"R(init.mp4)\"\n#EXT-X-CONTENT-STEERING:SERVER-URI=\"steer.json\"\n"
    );
}

#[test]
fn an_address_the_referrer_keeps_stays_as_written() {
    let text = "#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\nseg.ts\nhttps://other.example/seg.ts\n";
    let kept = rewrite(text, |address| {
        address.starts_with("https:").then(|| "R".to_string())
    })
    .unwrap();
    assert_eq!(kept, "#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\nseg.ts\nR\n");
}

#[test]
fn comments_blank_lines_and_line_endings_are_kept() {
    let text = "\u{feff}#EXTM3U\r\n# a comment with URI=\"x.ts\"\r\n\r\nseg.ts\r\n#EXT-X-ENDLIST";
    assert_eq!(
        rewritten(text),
        "#EXTM3U\r\n# a comment with URI=\"x.ts\"\r\n\r\nR(seg.ts)\r\n#EXT-X-ENDLIST"
    );
}

#[test]
fn a_body_that_is_not_a_playlist_is_left_alone() {
    for text in ["", "<html>", "seg.ts\n#EXTM3U\n"] {
        assert!(rewrite(text, |_| None).is_none(), "{text:?}");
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
