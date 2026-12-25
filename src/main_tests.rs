use core::time::Duration;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use reqwest::ResponseBuilderExt as _;
use sha2::Digest as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zeroize::Zeroizing;

use super::{
    app, caused_by, is_private, parse_methods, reachable, resolve_public, serve, signed_body,
    upstream_client, Blocked, Chain, Config, Denied, Methods, Requested, Rewrite, Secret,
    WeakSecret, HEADER_TIMEOUT, SIGNED_BODY_LIMIT,
};

/// The secret most tests sign with, and another one that is not it.
const SECRET: &[u8] = b"a-test-secret-long-enough-to-be-accepted";
const OTHER: &[u8] = b"another-test-secret-long-enough-to-be-ok";

fn secret(bytes: &[u8]) -> Secret {
    Secret::parse(Zeroizing::new(bytes.to_vec())).unwrap()
}

/// Sign a payload the way a signer does, so the tests exercise the real verify path.
fn mint(secret: &[u8], json: &str) -> String {
    let body = URL_SAFE_NO_PAD.encode(json.as_bytes());
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
    mac.update(body.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{body}.{sig}")
}

/// The `b` value for a body: base64url, no padding, of its SHA-256.
fn body_hash(body: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(body))
}

fn sha256(body: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(body).as_slice().try_into().unwrap()
}

fn denied(key: &[u8], link: &str) -> Denied {
    match secret(key).open(link) {
        Ok(_) => panic!("the link opened"),
        Err(denied) => denied,
    }
}

#[test]
fn a_secret_of_32_bytes_or_more_is_accepted() {
    for len in [32, 43, 64] {
        assert!(
            Secret::parse(Zeroizing::new(vec![b'k'; len])).is_ok(),
            "{len} bytes"
        );
    }
}

#[test]
fn a_secret_under_32_bytes_is_refused() {
    for len in [1, 22, 31] {
        assert!(
            matches!(
                Secret::parse(Zeroizing::new(vec![b'k'; len])),
                Err(WeakSecret::TooShort(got)) if got == len
            ),
            "{len} bytes"
        );
    }
}

#[test]
fn a_secret_with_whitespace_at_its_ends_is_refused() {
    for padded in [
        " a-test-secret-long-enough-to-be-accepted",
        "a-test-secret-long-enough-to-be-accepted\n",
    ] {
        assert!(
            matches!(
                Secret::parse(Zeroizing::new(padded.as_bytes().to_vec())),
                Err(WeakSecret::Padded)
            ),
            "{padded:?}"
        );
    }
}

#[test]
fn a_made_secret_is_accepted() {
    let made = Secret::generate().unwrap();
    assert_eq!(made.len(), 43);
    assert!(Secret::parse(Zeroizing::new(made.as_bytes().to_vec())).is_ok());
}

#[test]
fn the_weak_secret_message_names_the_minimum() {
    assert_eq!(
        WeakSecret::TooShort(22).to_string(),
        "is 22 bytes, and a secret needs at least 32"
    );
}

#[test]
fn a_valid_link_opens() {
    let link = mint(SECRET, r#"{"u":"https://example.com/a","exp":99999999999}"#);
    assert_eq!(
        secret(SECRET).open(&link).unwrap().target.as_str(),
        "https://example.com/a"
    );
}

#[test]
fn a_tampered_signature_is_refused() {
    let link = mint(SECRET, r#"{"u":"https://example.com/a"}"#);
    let bad = if link.ends_with('A') {
        format!("{}B", &link[..link.len() - 1])
    } else {
        format!("{}A", &link[..link.len() - 1])
    };
    assert_eq!(denied(SECRET, &bad), Denied::BadSignature);
}

#[test]
fn a_tampered_body_is_refused() {
    let link = mint(SECRET, r#"{"u":"https://example.com/a"}"#);
    let (_, sig) = link.rsplit_once('.').unwrap();
    let other = URL_SAFE_NO_PAD.encode(r#"{"u":"https://example.com/b"}"#);
    assert_eq!(
        denied(SECRET, &format!("{other}.{sig}")),
        Denied::BadSignature
    );
}

#[test]
fn a_link_signed_with_another_secret_is_refused() {
    let link = mint(SECRET, r#"{"u":"https://example.com/a"}"#);
    assert_eq!(denied(OTHER, &link), Denied::BadSignature);
}

#[test]
fn an_expired_link_is_refused() {
    let link = mint(SECRET, r#"{"u":"https://example.com/a","exp":1}"#);
    assert_eq!(denied(SECRET, &link), Denied::Expired);
}

#[test]
fn a_link_with_no_exp_never_expires() {
    let link = mint(SECRET, r#"{"u":"https://example.com/a"}"#);
    assert!(secret(SECRET).open(&link).is_ok());
}

#[test]
fn malformed_links_are_refused() {
    assert_eq!(denied(SECRET, "nodot"), Denied::Malformed);
    assert_eq!(denied(SECRET, ".sig"), Denied::Malformed);
    assert_eq!(denied(SECRET, "body.not base64!"), Denied::Malformed);
}

#[test]
fn a_signed_body_that_is_not_a_link_is_refused() {
    assert_eq!(
        denied(SECRET, &mint(SECRET, "not json")),
        Denied::BadPayload
    );
    assert_eq!(
        denied(SECRET, &mint(SECRET, r#"{"m":"GET"}"#)),
        Denied::BadPayload
    );
    assert_eq!(
        denied(SECRET, &mint(SECRET, r#"{"u":""}"#)),
        Denied::NoTarget
    );
}

#[test]
fn a_header_http_cannot_carry_is_refused() {
    let link = mint(
        SECRET,
        r#"{"u":"https://example.com/a","h":{"Bad Name":"x"}}"#,
    );
    assert_eq!(denied(SECRET, &link), Denied::BadHeader);
    let link = mint(
        SECRET,
        r#"{"u":"https://example.com/a","h":{"Referer":"a\nb"}}"#,
    );
    assert_eq!(denied(SECRET, &link), Denied::BadHeader);
}

#[test]
fn a_header_that_frames_the_connection_is_refused() {
    for name in [
        "Connection",
        "Transfer-Encoding",
        "Content-Length",
        "Upgrade",
        "TE",
    ] {
        let link = mint(
            SECRET,
            &format!(r#"{{"u":"https://example.com/a","h":{{"{name}":"x"}}}}"#),
        );
        assert_eq!(denied(SECRET, &link), Denied::BadHeader, "{name}");
    }
}

#[test]
fn signed_headers_are_kept() {
    let link = mint(
        SECRET,
        r#"{"u":"https://example.com/a","h":{"Referer":"https://app.example/"}}"#,
    );
    let cap = secret(SECRET).open(&link).unwrap();
    assert_eq!(cap.headers["referer"], "https://app.example/");
}

#[test]
fn a_latin1_header_value_goes_out_as_single_bytes() {
    let link = mint(
        SECRET,
        r#"{"u":"https://example.com/a","h":{"x-fetc-url":"h5sec\u00a0"}}"#,
    );
    let cap = secret(SECRET).open(&link).unwrap();
    assert_eq!(cap.headers["x-fetc-url"].as_bytes(), b"h5sec\xa0");
    let link = mint(
        SECRET,
        r#"{"u":"https://example.com/a","h":{"x-name":"\u0100"}}"#,
    );
    assert_eq!(denied(SECRET, &link), Denied::BadHeader);
}

#[test]
fn the_guard_refuses_private_loopback_and_non_https_targets() {
    let allowed = |url: &str| reachable(&url.parse().unwrap());
    assert!(allowed("https://example.com/x"));
    assert!(allowed("https://8.8.8.8/x"));
    assert!(allowed("https://[2606:4700::1111]/x"));
    for refused in [
        "http://example.com/x",
        "ftp://example.com/x",
        "https://localhost/x",
        "https://localhost./x",
        "https://printer.local/x",
        "https://app.localhost/x",
        "https://127.0.0.1/x",
        "https://2130706433/x",
        "https://0.0.0.0/x",
        "https://10.0.0.1/x",
        "https://172.16.0.1/x",
        "https://192.168.1.5/x",
        "https://169.254.169.254/x",
        "https://100.100.100.100/x",
        "https://224.0.0.1/x",
        "https://255.255.255.255/x",
        "https://[::1]/x",
        "https://[::]/x",
        "https://[::ffff:127.0.0.1]/x",
        "https://[::ffff:192.168.1.1]/x",
        "https://[64:ff9b::a00:1]/x",
        "https://[fd00::1]/x",
        "https://[fe80::1]/x",
        "https://[ff02::1]/x",
    ] {
        assert!(!allowed(refused), "{refused} should be refused");
    }
}

#[test]
fn nat64_reaches_public_addresses_only() {
    assert!(!is_private("64:ff9b::808:808".parse().unwrap()));
    assert!(is_private("64:ff9b::7f00:1".parse().unwrap()));
}

#[tokio::test]
async fn a_name_that_resolves_only_to_private_addresses_is_refused() {
    let Err(error) = resolve_public("localhost".to_string()).await else {
        panic!("localhost resolved to a public address");
    };
    assert!(error.is::<Blocked>());
}

#[tokio::test]
async fn the_client_refuses_a_name_that_resolves_privately() {
    let client = upstream_client().unwrap();
    let error = client.get("https://localhost/").send().await.unwrap_err();
    assert!(caused_by::<Blocked>(&error), "{}", Chain(&error));
}

#[test]
fn methods_default_to_get_and_head() {
    assert_eq!(
        parse_methods(None).unwrap(),
        [Method::GET, Method::HEAD].into_iter().collect()
    );
}

#[test]
fn one_signed_method_is_the_only_one_allowed() {
    assert_eq!(
        parse_methods(Some(Methods::One("post".into()))).unwrap(),
        std::iter::once(Method::POST).collect()
    );
}

#[test]
fn a_signed_get_also_allows_head() {
    assert_eq!(
        parse_methods(Some(Methods::One("GET".into()))).unwrap(),
        [Method::GET, Method::HEAD].into_iter().collect()
    );
}

#[test]
fn many_signed_methods_are_each_allowed() {
    let want: HashSet<Method> = [Method::PUT, Method::POST].into_iter().collect();
    assert_eq!(
        parse_methods(Some(Methods::Many(vec!["put".into(), "post".into()]))).unwrap(),
        want
    );
}

#[test]
fn an_empty_method_list_is_refused() {
    assert!(matches!(
        parse_methods(Some(Methods::Many(vec![]))),
        Err(Denied::BadMethod)
    ));
}

#[test]
fn a_link_without_b_takes_any_body() {
    let link = mint(SECRET, r#"{"u":"https://example.com/a","m":"POST"}"#);
    assert!(secret(SECRET).open(&link).unwrap().body_hash.is_none());
}

#[test]
fn a_b_that_is_not_a_sha256_is_refused() {
    for b in ["not base64!", "AAAA"] {
        let link = mint(
            SECRET,
            &format!(r#"{{"u":"https://example.com/a","m":"POST","b":"{b}"}}"#),
        );
        assert_eq!(denied(SECRET, &link), Denied::BadPayload, "b = {b}");
    }
}

#[tokio::test]
async fn a_body_matching_b_passes_through() {
    let link = mint(
        SECRET,
        &format!(
            r#"{{"u":"https://example.com/a","m":"POST","b":"{}"}}"#,
            body_hash(b"hello")
        ),
    );
    let want = secret(SECRET).open(&link).unwrap().body_hash.unwrap();
    let bytes = signed_body(Body::from("hello"), &want).await.unwrap();
    assert_eq!(&bytes[..], b"hello");
}

#[tokio::test]
async fn a_body_differing_from_b_is_refused() {
    let want = sha256(b"hello");
    let Err((status, reason)) = signed_body(Body::from("hellO"), &want).await else {
        panic!("a different body passed");
    };
    assert_eq!((status, reason), (StatusCode::FORBIDDEN, "body mismatch"));
}

#[tokio::test]
async fn a_body_over_the_limit_is_refused() {
    let want = [0u8; 32];
    let big = vec![0u8; SIGNED_BODY_LIMIT + 1];
    let Err((status, reason)) = signed_body(Body::from(big), &want).await else {
        panic!("an oversized body passed");
    };
    assert_eq!(
        (status, reason),
        (StatusCode::PAYLOAD_TOO_LARGE, "body too large")
    );
}

#[test]
fn the_published_test_vectors_hold() {
    #[derive(serde::Deserialize)]
    struct Vector {
        secret: String,
        #[serde(default)]
        body: Option<String>,
        payload: String,
        capability: String,
    }
    let vectors: Vec<Vector> =
        serde_json::from_str(include_str!("../vectors/capability.json")).unwrap();
    assert_eq!(vectors.len(), 3);
    for vector in &vectors {
        // A signer in any language must reproduce this exact link from the secret and payload bytes.
        assert_eq!(
            mint(vector.secret.as_bytes(), &vector.payload),
            vector.capability
        );
        // And Proteus must accept it.
        let cap = secret(vector.secret.as_bytes())
            .open(&vector.capability)
            .unwrap();
        // The body vector's `b` is the SHA-256 of its body.
        let want = vector.body.as_ref().map(|body| sha256(body.as_bytes()));
        assert_eq!(cap.body_hash, want);
    }
    assert!(!vectors[0].payload.contains(r#""b""#));
    // The third vector asks for its playlist rewritten.
    let rewrites: Vec<Option<Rewrite>> = vectors
        .iter()
        .map(|vector| {
            secret(vector.secret.as_bytes())
                .open(&vector.capability)
                .unwrap()
                .rewrite
        })
        .collect();
    assert_eq!(rewrites, [None, None, Some(Rewrite::Hls)]);
}

#[test]
fn a_link_without_r_rewrites_nothing() {
    let link = mint(SECRET, r#"{"u":"https://example.com/a.m3u8"}"#);
    assert_eq!(secret(SECRET).open(&link).unwrap().rewrite, None);
    let link = mint(SECRET, r#"{"u":"https://example.com/a.m3u8","r":null}"#);
    assert_eq!(secret(SECRET).open(&link).unwrap().rewrite, None);
}

#[test]
fn r_hls_asks_for_a_playlist_rewritten() {
    let link = mint(SECRET, r#"{"u":"https://example.com/a","r":"hls"}"#);
    assert_eq!(
        secret(SECRET).open(&link).unwrap().rewrite,
        Some(Rewrite::Hls)
    );
}

#[test]
fn an_r_naming_no_format_proteus_rewrites_is_refused() {
    for r in ["dash", "HLS", "hls ", ""] {
        let link = mint(
            SECRET,
            &format!(r#"{{"u":"https://example.com/a","r":"{r}"}}"#),
        );
        assert_eq!(denied(SECRET, &link), Denied::BadRewrite, "r = {r:?}");
    }
    for r in ["true", "1", r#"["hls"]"#] {
        let link = mint(
            SECRET,
            &format!(r#"{{"u":"https://example.com/a","r":{r}}}"#),
        );
        assert_eq!(denied(SECRET, &link), Denied::BadPayload, "r = {r}");
    }
}

#[test]
fn a_field_proteus_does_not_know_is_refused() {
    for json in [
        r#"{"u":"https://example.com/a","later":"x"}"#,
        r#"{"u":"https://example.com/a","later":null}"#,
        r#"{"u":"https://example.com/a","U":"https://example.com/b"}"#,
        r#"{"u":"https://example.com/a","m":7,"later":"x"}"#,
    ] {
        assert_eq!(
            denied(SECRET, &mint(SECRET, json)),
            Denied::UnknownField,
            "{json}"
        );
    }
}

#[test]
fn every_field_a_claim_writes_is_one_it_knows() {
    let claim = super::Claim {
        u: "https://example.com/a".to_string(),
        m: Some(Methods::One("GET".to_string())),
        h: [("Referer".to_string(), "https://p.example/".to_string())].into(),
        exp: Some(1),
        b: Some(body_hash(b"x")),
        r: Some("hls".to_string()),
    };
    let written = serde_json::to_value(&claim).unwrap();
    let mut names: Vec<&str> = written
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut known = super::Claim::FIELDS.to_vec();
    names.sort_unstable();
    known.sort_unstable();
    assert_eq!(names, known);
}

/// The capability a playlist link opens to, and the entry link Proteus would write for `entry` in its playlist.
fn entry_of(claim: &str, entry: &str) -> Result<super::Capability, Denied> {
    let parent = secret(SECRET).open(&mint(SECRET, claim)).unwrap();
    let link = secret(SECRET).sign(&parent.entry(&entry.parse().unwrap()));
    secret(SECRET).open(&link)
}

#[test]
fn a_playlist_entry_gets_the_links_headers_and_expiry() {
    let entry = entry_of(
        r#"{"u":"https://cdn.example/a/master.m3u8","h":{"Referer":"https://app.example/","Cookie":"k=v"},"exp":99999999999}"#,
        "https://cdn.example/a/seg1.ts?t=1",
    )
    .unwrap();
    assert_eq!(entry.target.as_str(), "https://cdn.example/a/seg1.ts?t=1");
    assert_eq!(entry.headers["referer"], "https://app.example/");
    assert_eq!(entry.headers["cookie"], "k=v");
    assert_eq!(entry.exp, Some(99999999999));
    assert_eq!(
        entry.methods,
        [Method::GET, Method::HEAD].into_iter().collect()
    );
    assert!(entry.body_hash.is_none());
}

#[test]
fn an_entry_carries_the_links_rewrite() {
    let entry = entry_of(
        r#"{"u":"https://cdn.example/a/master.m3u8","r":"hls"}"#,
        "https://cdn.example/a/720/index.m3u8",
    )
    .unwrap();
    assert_eq!(entry.rewrite, Some(Rewrite::Hls));
    let entry = entry_of(
        r#"{"u":"https://cdn.example/a/master.m3u8"}"#,
        "https://cdn.example/a/720/index.m3u8",
    )
    .unwrap();
    assert_eq!(entry.rewrite, None);
}

#[test]
fn an_entry_on_another_origin_goes_without_credentials() {
    let entry = entry_of(
        r#"{"u":"https://cdn.example/a/master.m3u8","h":{"Referer":"https://app.example/","Cookie":"k=v","Authorization":"Bearer t"}}"#,
        "https://other.example/a/seg1.ts",
    )
    .unwrap();
    assert_eq!(entry.headers["referer"], "https://app.example/");
    assert!(!entry.headers.contains_key("cookie"));
    assert!(!entry.headers.contains_key("authorization"));
}

#[test]
fn an_entry_keeps_header_bytes_above_ascii() {
    let entry = entry_of(
        r#"{"u":"https://cdn.example/a/master.m3u8","h":{"x-sign":"v "}}"#,
        "https://cdn.example/a/seg1.ts",
    )
    .unwrap();
    assert_eq!(entry.headers["x-sign"].as_bytes(), b"v\xa0");
}

#[test]
fn an_entry_to_a_private_or_plain_http_address_is_refused() {
    for entry in [
        "https://192.168.1.1/seg.ts",
        "https://[::1]/seg.ts",
        "https://localhost/seg.ts",
        "http://cdn.example/seg.ts",
    ] {
        for claim in [
            r#"{"u":"https://cdn.example/a/master.m3u8"}"#,
            r#"{"u":"https://cdn.example/a/master.m3u8","r":"hls"}"#,
        ] {
            assert!(
                matches!(entry_of(claim, entry), Err(Denied::TargetNotAllowed)),
                "{entry} from {claim}"
            );
        }
    }
}

#[test]
fn the_same_entry_always_gets_the_same_link() {
    let parent = secret(SECRET)
        .open(&mint(
            SECRET,
            r#"{"u":"https://cdn.example/a/master.m3u8","h":{"b":"2","a":"1","c":"3","Referer":"https://p.example/"}}"#,
        ))
        .unwrap();
    let entry: url::Url = "https://cdn.example/a/seg1.ts".parse().unwrap();
    let first = secret(SECRET).sign(&parent.entry(&entry));
    for _ in 0..8 {
        assert_eq!(secret(SECRET).sign(&parent.entry(&entry)), first);
    }
}

#[test]
fn a_link_proteus_signs_is_the_one_any_signer_makes() {
    let json = r#"{"u":"https://example.com/clip.mp4","m":"GET","h":{"Referer":"https://p.example/"},"exp":4102444800}"#;
    let claim: super::Claim = serde_json::from_str(json).unwrap();
    assert_eq!(secret(SECRET).sign(&claim), mint(SECRET, json));
}

/// A master playlist with one variant, as a target sends it.
const MASTER: &str = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1\n720/index.m3u8\n";

/// The target's answer as the client hands it over: a 200 from `url` with this content type and body, and its length.
fn sent(url: &str, content_type: &str, body: &str) -> reqwest::Response {
    let response = axum::http::Response::builder()
        .url(url.parse().unwrap())
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, body.len())
        .body(body.to_string())
        .unwrap();
    reqwest::Response::from(response)
}

/// What Proteus answers to `method` on the link `claim` signs, when the target answered `upstream`.
async fn replied(
    claim: &str,
    method: Method,
    upstream: reqwest::Response,
) -> (StatusCode, HeaderMap, Bytes) {
    let cap = secret(SECRET).open(&mint(SECRET, claim)).unwrap();
    let response = cap
        .reply(&secret(SECRET), Requested::Bare, &method, upstream, "test")
        .await;
    let (parts, body) = response.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    (parts.status, parts.headers, body)
}

#[tokio::test]
async fn without_r_a_playlist_comes_back_byte_for_byte() {
    for (url, content_type) in [
        (
            "https://cdn.example/a/master.m3u8",
            "application/vnd.apple.mpegurl",
        ),
        ("https://cdn.example/a/master.m3u8", "text/plain"),
        ("https://cdn.example/a/master", "application/x-mpegURL"),
        ("https://cdn.example/a/list.m3u", "audio/mpegurl"),
    ] {
        let claim = format!(r#"{{"u":"{url}"}}"#);
        let (status, headers, body) =
            replied(&claim, Method::GET, sent(url, content_type, MASTER)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], MASTER.as_bytes(), "{url} as {content_type}");
        assert_eq!(headers[header::CONTENT_LENGTH], MASTER.len().to_string());
        assert_eq!(headers[header::CONTENT_TYPE], content_type);
    }
}

#[tokio::test]
async fn without_r_a_head_keeps_the_targets_length() {
    let url = "https://cdn.example/a/master.m3u8";
    let (_, headers, _) = replied(
        &format!(r#"{{"u":"{url}"}}"#),
        Method::HEAD,
        sent(url, "application/vnd.apple.mpegurl", MASTER),
    )
    .await;
    assert_eq!(headers[header::CONTENT_LENGTH], MASTER.len().to_string());
}

#[tokio::test]
async fn with_r_hls_a_head_drops_the_targets_length() {
    let url = "https://cdn.example/a/master.m3u8";
    let (_, headers, _) = replied(
        &format!(r#"{{"u":"{url}","r":"hls"}}"#),
        Method::HEAD,
        sent(url, "application/vnd.apple.mpegurl", MASTER),
    )
    .await;
    assert!(!headers.contains_key(header::CONTENT_LENGTH));
}

/// The link Proteus wrote for the one address in a rewritten playlist, opened.
fn the_entry(body: &[u8]) -> super::Capability {
    let text = core::str::from_utf8(body).unwrap();
    let line = text
        .lines()
        .find(|line| !line.starts_with('#'))
        .expect("an address line");
    let (link, _name) = line.split_once('/').expect("a named entry link");
    secret(SECRET).open(link).unwrap()
}

#[tokio::test]
async fn with_r_hls_a_playlist_and_its_variants_come_back_rewritten() {
    let master = "https://cdn.example/a/master.m3u8";
    let (status, _, body) = replied(
        &format!(r#"{{"u":"{master}","r":"hls"}}"#),
        Method::GET,
        sent(master, "application/vnd.apple.mpegurl", MASTER),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.ends_with(b"/index.m3u8\n"), "{body:?}");
    let variant = the_entry(&body);
    assert_eq!(
        variant.target.as_str(),
        "https://cdn.example/a/720/index.m3u8"
    );
    assert_eq!(variant.rewrite, Some(Rewrite::Hls));

    // The variant playlist, opened from the link the master's entry became, is rewritten in turn.
    let media = "#EXTM3U\n#EXTINF:4,\nseg1.ts\n";
    let response = variant
        .reply(
            &secret(SECRET),
            Requested::Named,
            &Method::GET,
            sent(
                variant.target.as_str(),
                "application/vnd.apple.mpegurl",
                media,
            ),
            "test",
        )
        .await;
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = core::str::from_utf8(&body).unwrap();
    let line = text.lines().nth(2).unwrap();
    let link = line
        .strip_prefix("../")
        .and_then(|line| line.strip_suffix("/seg1.ts"))
        .expect("a named entry link, one level up");
    let segment = secret(SECRET).open(link).unwrap();
    assert_eq!(segment.target.as_str(), "https://cdn.example/a/720/seg1.ts");
}

#[tokio::test]
async fn with_r_hls_a_file_still_comes_back_as_sent() {
    let url = "https://cdn.example/a/seg1.ts";
    let (_, headers, body) = replied(
        &format!(r#"{{"u":"{url}","r":"hls"}}"#),
        Method::GET,
        sent(url, "video/mp2t", MASTER),
    )
    .await;
    assert_eq!(&body[..], MASTER.as_bytes());
    assert_eq!(headers[header::CONTENT_LENGTH], MASTER.len().to_string());
}

#[test]
fn accept_encoding_goes_whole_without_r_and_cut_to_gzip_with_it() {
    let mut incoming = HeaderMap::new();
    incoming.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("br, gzip, zstd"),
    );
    let sent_for = |claim: &str| {
        secret(SECRET)
            .open(&mint(SECRET, claim))
            .unwrap()
            .target_headers(&Method::GET, &incoming)
    };
    assert_eq!(
        sent_for(r#"{"u":"https://cdn.example/a.m3u8"}"#)[header::ACCEPT_ENCODING],
        "br, gzip, zstd"
    );
    assert_eq!(
        sent_for(r#"{"u":"https://cdn.example/a.m3u8","r":"hls"}"#)[header::ACCEPT_ENCODING],
        "gzip"
    );
}

/// Serve the routes on a free local port and return their base URL.
async fn serve_on_free_port(key: &[u8]) -> String {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = Arc::new(Config {
        secret: secret(key),
        client: upstream_client().unwrap(),
    });
    tokio::spawn(serve(listener, app(cfg), HEADER_TIMEOUT));
    format!("http://{addr}")
}

#[tokio::test]
async fn a_connection_that_sends_no_headers_is_closed() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = Arc::new(Config {
        secret: secret(SECRET),
        client: upstream_client().unwrap(),
    });
    tokio::spawn(serve(listener, app(cfg), Duration::from_millis(200)));

    let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
    idle.write_all(b"GET /healthz HTTP/1.1\r\n").await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), idle.read_to_end(&mut rest))
        .await
        .expect("the idle connection stayed open")
        .unwrap();
}

/// The status, `Allow` header and body a request gets.
async fn call(method: Method, url: String, body: &'static str) -> (u16, Option<String>, String) {
    let response = reqwest::Client::new()
        .request(method, url)
        .body(body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let allow = response
        .headers()
        .get(header::ALLOW)
        .map(|value| value.to_str().unwrap().to_string());
    (status, allow, response.text().await.unwrap())
}

#[tokio::test]
async fn the_http_surface_answers_plainly() {
    let base = serve_on_free_port(SECRET).await;
    let link = |json: &str| format!("{base}/s/{}", mint(SECRET, json));

    let cases = [
        (Method::GET, format!("{base}/healthz"), "", 200, "ok"),
        (
            Method::GET,
            format!("{base}/s/nodot"),
            "",
            400,
            "malformed\n",
        ),
        (
            Method::GET,
            format!(
                "{base}/s/{}",
                mint(OTHER, r#"{"u":"https://example.com/"}"#)
            ),
            "",
            403,
            "bad signature\n",
        ),
        (
            Method::GET,
            link(r#"{"u":"https://example.com/","exp":1}"#),
            "",
            403,
            "expired\n",
        ),
        (
            Method::GET,
            format!(
                "{}/video.m3u8",
                link(r#"{"u":"https://example.com/","exp":1}"#)
            ),
            "",
            403,
            "expired\n",
        ),
        (
            Method::GET,
            link(r#"{"u":"https://example.com/","r":"dash"}"#),
            "",
            400,
            "bad rewrite\n",
        ),
        (
            Method::GET,
            link(r#"{"u":"https://example.com/","later":"x"}"#),
            "",
            400,
            "unknown field\n",
        ),
        (
            Method::GET,
            link(r#"{"u":"https://192.168.1.1/"}"#),
            "",
            403,
            "target not allowed\n",
        ),
        (
            Method::GET,
            link(r#"{"u":"https://[::ffff:127.0.0.1]/"}"#),
            "",
            403,
            "target not allowed\n",
        ),
        (
            Method::POST,
            link(&format!(
                r#"{{"u":"https://example.com/","m":"POST","b":"{}"}}"#,
                body_hash(b"signed")
            )),
            "tampered",
            403,
            "body mismatch\n",
        ),
    ];
    for (method, url, body, status, text) in cases {
        let (got_status, _, got_text) = call(method, url.clone(), body).await;
        assert_eq!((got_status, got_text.as_str()), (status, text), "{url}");
    }

    let (status, allow, text) =
        call(Method::POST, link(r#"{"u":"https://example.com/"}"#), "").await;
    assert_eq!(status, 405);
    assert_eq!(allow.as_deref(), Some("GET, HEAD"));
    assert_eq!(text, "method not allowed\n");
}
