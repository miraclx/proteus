use std::io::Write as _;

use axum::http::HeaderValue;

use super::{covers_whole, decode, named, readable_encodings, typed, LIMIT};

fn header(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).unwrap()
}

#[test]
fn a_type_is_matched_by_its_essence_in_any_case() {
    let types = ["application/dash+xml"];
    assert!(typed(Some(&header("application/dash+xml")), &types));
    assert!(typed(
        Some(&header("Application/DASH+XML; charset=utf-8")),
        &types
    ));
    assert!(!typed(Some(&header("application/xml")), &types));
    assert!(!typed(None, &types));
}

#[test]
fn an_extension_is_matched_on_either_path_in_any_case() {
    assert!(named(["/a/index.MPD", "/a/clip"], &[".mpd"]));
    assert!(named(["/a/clip", "/b/index.mpd"], &[".mpd"]));
    assert!(!named(["/a/mpd", "/a/index.mpd.ts"], &[".mpd"]));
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
fn a_gzipped_manifest_is_read() {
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
    let packed = gzip(&vec![b'#'; LIMIT + 1]);
    assert!(packed.len() < LIMIT / 100);
    assert!(decode(&packed, Some(&header("gzip"))).is_none());
}
