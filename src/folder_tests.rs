use super::{join, prefix, rest_allowed, rest_of, target};
use crate::Denied;

fn folder() -> url::Url {
    "https://cdn.example/a/b/".parse().unwrap()
}

fn opened(rest: &str) -> Option<String> {
    target(&folder(), rest, None).map(String::from)
}

#[test]
fn a_rest_inside_the_folder_opens_its_file() {
    for (rest, file) in [
        ("index.mpd", "https://cdn.example/a/b/index.mpd"),
        ("720/seg-1.m4s", "https://cdn.example/a/b/720/seg-1.m4s"),
        ("v1/", "https://cdn.example/a/b/v1/"),
        ("", "https://cdn.example/a/b/"),
        ("a%20b.ts", "https://cdn.example/a/b/a%20b.ts"),
        ("x@y/z.ts", "https://cdn.example/a/b/x@y/z.ts"),
        ("..x/x..", "https://cdn.example/a/b/..x/x.."),
    ] {
        assert_eq!(opened(rest).as_deref(), Some(file), "{rest}");
    }
}

/// Every way out of a folder the relay eval found, and a few more. Each must be refused on the raw path, before
/// anything decodes it.
const ATTACKS: [&str; 34] = [
    "..",
    "../c/x",
    "./x",
    "a/../../x",
    "%2e%2e/x",
    "%2E%2E/x",
    ".%2e/x",
    "%2e./x",
    "%2e/x",
    "..\\x",
    "\\x",
    "..%2fx",
    "..%2Fx",
    "a%2f..%2f..%2fx",
    "%2e%2e%5cx",
    "..%5cx",
    "%252e%252e/x",
    "%25%32%65/x",
    "..;/x",
    "x;y",
    "x%3by",
    "x%00",
    "x%0a",
    "x%7f",
    "%",
    "x%2",
    "x%zz",
    "x y",
    "x\ty",
    "x\u{7f}",
    "caf\u{e9}",
    "x#y",
    "x?y",
    "a/./b",
];

#[test]
fn a_rest_that_could_leave_the_folder_is_refused() {
    for attack in ATTACKS {
        assert!(!rest_allowed(attack), "{attack:?} passed the raw check");
        assert_eq!(opened(attack), None, "{attack:?} opened a file");
    }
}

#[test]
fn the_parsed_url_is_held_to_the_folder_too() {
    // The second wall alone, with the raw check out of the way: a URL parser walks out of the folder on these.
    for rest in ["%2e%2e/x", ".%2e/x", "..\\x", "../bc/x", "../../x"] {
        assert_eq!(join(&folder(), rest, None), None, "{rest:?}");
    }
    // A sibling folder that shares the name's start is outside.
    assert_eq!(
        join(
            &"https://cdn.example/a/b/".parse().unwrap(),
            "../bc/x",
            None
        ),
        None
    );
}

#[test]
fn a_rest_can_not_change_the_host() {
    for rest in ["/evil.example/x", "//evil.example/x", "@evil.example/x"] {
        let file = opened(rest).unwrap();
        assert!(
            file.starts_with("https://cdn.example/a/b/"),
            "{rest} opened {file}"
        );
    }
}

#[test]
fn the_query_is_sent_on() {
    assert_eq!(
        target(&folder(), "seg.ts", Some("t=1&sig=a%2Fb")).map(String::from),
        Some("https://cdn.example/a/b/seg.ts?t=1&sig=a%2Fb".to_string())
    );
    assert_eq!(
        target(&folder(), "seg.ts", Some("")).map(String::from),
        Some("https://cdn.example/a/b/seg.ts?".to_string())
    );
    for query in ["a b", "a#b", "a\u{1}"] {
        assert_eq!(target(&folder(), "seg.ts", Some(query)), None, "{query:?}");
    }
}

#[test]
fn a_folder_must_be_a_canonical_public_https_folder() {
    assert!(prefix("https://cdn.example/a/").is_ok());
    assert!(prefix("https://cdn.example:8443/a/b/").is_ok());
    for bad in [
        "https://cdn.example",
        "https://cdn.example/",
        "https://cdn.example/a",
        "https://cdn.example/a/index.mpd",
        "https://cdn.example/a/?t=1",
        "https://cdn.example/a/?",
        "https://cdn.example/a/#x",
        "https://user@cdn.example/a/",
        "https://user:pw@cdn.example/a/",
        "https://CDN.example/a/",
        "https://cdn.example:443/a/",
        "https://cdn.example/a/../b/",
        "https://cdn.example/a/%2e%2e/",
        "https://cdn.example/a%2F/",
        "https://cdn.example/a;b/",
        "not a url",
    ] {
        assert_eq!(prefix(bad), Err(Denied::BadPrefix), "{bad}");
    }
    for private in [
        "http://cdn.example/a/",
        "https://localhost/a/",
        "https://192.168.1.1/a/",
        "https://[::1]/a/",
    ] {
        assert_eq!(prefix(private), Err(Denied::TargetNotAllowed), "{private}");
    }
}

#[test]
fn a_folder_on_a_host_is_no_grant_on_a_longer_host() {
    // A text prefix match would let "https://cdn.example" open "https://cdn.example.evil/"; a folder can't be named
    // without its path, and the parsed host must match.
    assert_eq!(prefix("https://cdn.example"), Err(Denied::BadPrefix));
    let folder: url::Url = "https://cdn.example/a/".parse().unwrap();
    let longer: url::Url = "https://cdn.example.evil/a/x".parse().unwrap();
    assert_eq!(rest_of(&folder, &longer), None);
}

#[test]
fn a_file_inside_the_folder_has_a_rest_a_client_can_ask_for() {
    let inside = |url: &str| {
        let url: url::Url = url.parse().unwrap();
        rest_of(&folder(), &url).map(|(rest, query)| (rest.to_string(), query.map(String::from)))
    };
    assert_eq!(
        inside("https://cdn.example/a/b/720/seg.ts?t=1"),
        Some(("720/seg.ts".to_string(), Some("t=1".to_string())))
    );
    for outside in [
        "https://cdn.example/a/bc/seg.ts",
        "https://cdn.example/a/seg.ts",
        "https://other.example/a/b/seg.ts",
        "http://cdn.example/a/b/seg.ts",
        "https://cdn.example:8443/a/b/seg.ts",
        "https://cdn.example/a/b/x;y.ts",
        "https://cdn.example/a/b/x%2Fy.ts",
        "https://cdn.example/a/b/seg.ts#t",
    ] {
        assert_eq!(inside(outside), None, "{outside}");
    }
}
