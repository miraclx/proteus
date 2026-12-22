use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};

use super::*;

/// Sign a payload the way the hub does, so the tests exercise the real verify path.
fn mint(secret: &[u8], json: &str) -> String {
    let body = URL_SAFE_NO_PAD.encode(json.as_bytes());
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
    mac.update(body.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{body}.{sig}")
}

#[test]
fn a_valid_capability_opens() {
    let secret = b"secret";
    let cap = mint(secret, r#"{"u":"https://example.com/a","exp":99999999999}"#);
    assert_eq!(
        open(secret, &cap).unwrap().target.as_str(),
        "https://example.com/a"
    );
}

#[test]
fn a_tampered_signature_is_refused() {
    let secret = b"secret";
    let cap = mint(secret, r#"{"u":"https://example.com/a"}"#);
    let bad = if cap.ends_with('A') {
        format!("{}B", &cap[..cap.len() - 1])
    } else {
        format!("{}A", &cap[..cap.len() - 1])
    };
    assert!(matches!(open(secret, &bad), Err(Denied::BadSignature)));
}

#[test]
fn a_capability_signed_with_another_secret_is_refused() {
    let cap = mint(b"secret", r#"{"u":"https://example.com/a"}"#);
    assert!(matches!(open(b"other", &cap), Err(Denied::BadSignature)));
}

#[test]
fn an_expired_capability_is_refused() {
    let secret = b"secret";
    let cap = mint(secret, r#"{"u":"https://example.com/a","exp":1}"#);
    assert!(matches!(open(secret, &cap), Err(Denied::Expired)));
}

#[test]
fn a_capability_with_no_dot_is_malformed() {
    assert!(matches!(open(b"secret", "nodot"), Err(Denied::Malformed)));
}

#[test]
fn the_guard_refuses_private_loopback_and_non_https_targets() {
    assert!(reachable(&"https://example.com/x".parse().unwrap()));
    assert!(
        !reachable(&"http://example.com/x".parse().unwrap()),
        "http refused"
    );
    assert!(
        !reachable(&"https://127.0.0.1/x".parse().unwrap()),
        "loopback v4"
    );
    assert!(
        !reachable(&"https://localhost/x".parse().unwrap()),
        "localhost"
    );
    assert!(
        !reachable(&"https://192.168.1.5/x".parse().unwrap()),
        "private v4"
    );
    assert!(
        !reachable(&"https://10.0.0.1/x".parse().unwrap()),
        "private v4"
    );
    assert!(
        !reachable(&"https://169.254.1.1/x".parse().unwrap()),
        "link-local v4"
    );
    assert!(
        !reachable(&"https://[::1]/x".parse().unwrap()),
        "loopback v6"
    );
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
fn many_signed_methods_are_each_allowed() {
    let want: HashSet<Method> = [Method::GET, Method::POST].into_iter().collect();
    assert_eq!(
        parse_methods(Some(Methods::Many(vec!["get".into(), "post".into()]))).unwrap(),
        want
    );
}

#[test]
fn the_published_test_vector_holds() {
    #[derive(serde::Deserialize)]
    struct Vector {
        secret: String,
        payload: String,
        capability: String,
    }
    let vector: Vector = serde_json::from_str(include_str!("../vectors/capability.json")).unwrap();
    // A minter in any language must reproduce this exact capability from the secret and payload bytes.
    assert_eq!(
        mint(vector.secret.as_bytes(), &vector.payload),
        vector.capability
    );
    // And Proteus must accept it.
    assert_eq!(
        open(vector.secret.as_bytes(), &vector.capability)
            .unwrap()
            .target
            .as_str(),
        "https://example.com/clip.mp4"
    );
}
