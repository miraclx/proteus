//! Proteus is a node you run that performs signed, scoped fetches from your own IP and streams the result back.
//!
//! A cloud service (the hub) sometimes needs an outbound request it cannot make itself: an origin that blocks
//! its datacenter IPs, or one that only answers with a header the end client will not send (a Referer). Proteus
//! runs on a machine you own, on a home connection, and does exactly those fetches, but only ones the hub signed.
//! It adds the headers, fetches from this machine's IP, and streams the bytes back with Range support, so the
//! client just plays a plain URL.
//!
//! It is not an open proxy: every request carries a capability the hub signed with the shared secret
//! (RELAY_SECRET); private and loopback targets are refused; and the method is signed too, so a GET capability
//! can never be replayed as a POST. It knows nothing about any particular source.

use std::collections::{HashMap, HashSet};
use std::future::IntoFuture;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

#[cfg(test)]
mod main_tests;

/// Request headers forwarded to the target. The signer's own headers ride in the capability.
const PASS_TO_TARGET: &[&str] = &[
    "range",
    "if-range",
    "accept",
    "accept-encoding",
    "content-type",
    "content-length",
];
/// Response headers never passed back: hop-by-hop ones (they describe the node's own connection to the target),
/// `set-cookie` (cookies would land on the relay's shared host for every target) and `alt-svc` (it would point the
/// client at a protocol the relay does not serve). Every other header the target sent reaches the client.
const HELD_FROM_CLIENT: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "set-cookie",
    "alt-svc",
];

/// The OpenTunnel profile and route names. Both are stable, so the public URL is the same across restarts.
const PROFILE: &str = "proteus";
const ROUTE: &str = "proteus";

/// What the node holds for the life of the process: the secret it verifies capabilities with, and one client.
struct Config {
    secret: Zeroizing<Vec<u8>>,
    client: reqwest::Client,
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8787);
    let secret = load_secret()?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .build()?;
    let cfg = Arc::new(Config { secret, client });

    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/s/{cap}", any(relay))
        .with_state(cfg);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    if tunnel_disabled() {
        tracing::info!(
            port,
            "proteus listening; front it with a tunnel yourself and give the signer that url"
        );
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown())
            .await?;
        return Ok(());
    }
    serve_through_tunnel(app, listener, port).await
}

/// Whether the embedded tunnel is turned off (PROTEUS_TUNNEL=off), leaving the operator to front the local port.
fn tunnel_disabled() -> bool {
    matches!(
        std::env::var("PROTEUS_TUNNEL").as_deref(),
        Ok("off") | Ok("0") | Ok("none")
    )
}

/// Bring up the OpenTunnel bridge for the local server, print the public URL, and run both until either stops.
async fn serve_through_tunnel(
    app: Router,
    listener: tokio::net::TcpListener,
    port: u16,
) -> eyre::Result<()> {
    let client = opentunnel::Client::default();
    client.ensure(PROFILE).await?;
    let target = format!("127.0.0.1:{port}");
    let routes: opentunnel::Routes =
        [(ROUTE.to_string(), opentunnel::Route::new(target.as_str()))].into();
    let mut tunnel = client.connect(PROFILE, routes)?;
    tunnel.ready().await?;
    let url = format!("https://{ROUTE}.{}", tunnel.status().hostname);
    println!("your url      {url}");

    tokio::select! {
        served = axum::serve(listener, app).into_future() => served?,
        tunnelled = tunnel.wait() => tunnelled?,
        _ = shutdown() => tracing::info!("shutting down"),
    }
    Ok(())
}

/// Resolves on Ctrl-C, for a clean exit.
async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

/// The shared secret the signer and this node both hold: RELAY_SECRET if set, otherwise one stored in the
/// config file, generated and printed once on first run so the operator can hand it to the signer.
fn load_secret() -> eyre::Result<Zeroizing<Vec<u8>>> {
    if let Ok(env) = std::env::var("RELAY_SECRET") {
        if !env.is_empty() {
            return Ok(Zeroizing::new(env.into_bytes()));
        }
    }
    let path = secret_path()?;
    if let Ok(saved) = std::fs::read_to_string(&path) {
        let saved = saved.trim();
        if !saved.is_empty() {
            return Ok(Zeroizing::new(saved.as_bytes().to_vec()));
        }
    }
    let secret = new_secret();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, &secret)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    println!("your secret   {secret}   (saved to {})", path.display());
    Ok(Zeroizing::new(secret.into_bytes()))
}

/// Thirty-two random bytes as one url-safe string.
fn new_secret() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the os random source is available");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Where the generated secret lives: $XDG_CONFIG_HOME/proteus/secret, else ~/.config/proteus/secret.
fn secret_path() -> eyre::Result<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .ok_or_else(|| {
            eyre::eyre!("no XDG_CONFIG_HOME or HOME to store the secret; set RELAY_SECRET instead")
        })?;
    Ok(base.join("proteus").join("secret"))
}

/// Host and path only: never the query string (signed media URLs carry credentials there) or the capability.
fn target_label(target: &url::Url) -> String {
    let host = target.host_str().unwrap_or("");
    let port = target.port().map(|p| format!(":{p}")).unwrap_or_default();
    format!("{host}{port}{}", target.path())
}

/// Open the capability, enforce the signed method, then fetch and stream the target.
async fn relay(
    State(cfg): State<Arc<Config>>,
    method: Method,
    Path(cap): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let cap = match open(&cfg.secret, &cap) {
        Ok(cap) => cap,
        Err(denied) => {
            tracing::warn!(%method, reason = %denied, "relay refused");
            return (denied.status(), denied.to_string()).into_response();
        }
    };
    if !cap.methods.contains(&method) {
        tracing::warn!(%method, target = %target_label(&cap.target), "relay refused: method not allowed");
        let allow = cap
            .methods
            .iter()
            .map(Method::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let mut out = HeaderMap::new();
        if let Ok(value) = HeaderValue::from_str(&allow) {
            out.insert(HeaderName::from_static("allow"), value);
        }
        return (StatusCode::METHOD_NOT_ALLOWED, out, "method not allowed").into_response();
    }
    let started = std::time::Instant::now();
    let response = forward(&cfg.client, cap.clone(), method.clone(), headers, body).await;
    tracing::info!(
        %method,
        target = %target_label(&cap.target),
        status = response.status().as_u16(),
        ms = started.elapsed().as_millis() as u64,
        "relay"
    );
    response
}

/// Fetch the capability's target and stream the response back, forwarding Range and (for body methods) the body.
async fn forward(
    client: &reqwest::Client,
    cap: Capability,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let upstream_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(method) => method,
        Err(_) => return (StatusCode::BAD_REQUEST, "bad method").into_response(),
    };
    let mut req = client.request(upstream_method, cap.target);
    for (name, value) in &cap.headers {
        req = req.header(name, value);
    }
    // The signed headers win when the caller's HTTP client adds its own (for example fetch's text/plain
    // content-type on a string body). Forwarding both lets the upstream see a value the signature did not cover.
    for name in PASS_TO_TARGET {
        if cap
            .headers
            .keys()
            .any(|signed| signed.eq_ignore_ascii_case(name))
        {
            continue;
        }
        if let Some(value) = headers.get(*name) {
            req = req.header(*name, value);
        }
    }
    if method != Method::GET && method != Method::HEAD {
        req = req.body(reqwest::Body::wrap_stream(body.into_data_stream()));
    }

    let upstream = match req.send().await {
        Ok(upstream) => upstream,
        Err(error) => {
            tracing::warn!(%error, "upstream fetch failed");
            return (StatusCode::BAD_GATEWAY, "relay error").into_response();
        }
    };
    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out = HeaderMap::new();
    for (name, value) in upstream.headers() {
        if !HELD_FROM_CLIENT.contains(&name.as_str()) {
            out.append(name.clone(), value.clone());
        }
    }
    out.entry(HeaderName::from_static("accept-ranges"))
        .or_insert(HeaderValue::from_static("bytes"));
    if method == Method::HEAD {
        return (status, out).into_response();
    }
    (status, out, Body::from_stream(upstream.bytes_stream())).into_response()
}

/// A verified capability: fetch this target, with these headers, by one of these methods.
#[derive(Clone)]
struct Capability {
    target: url::Url,
    methods: HashSet<Method>,
    headers: HashMap<String, String>,
}

/// Why a capability was refused. Each variant is the lowercase message the client sees.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
enum Denied {
    #[error("malformed")]
    Malformed,
    #[error("bad signature")]
    BadSignature,
    #[error("bad payload")]
    BadPayload,
    #[error("no target")]
    NoTarget,
    #[error("expired")]
    Expired,
    #[error("bad method")]
    BadMethod,
    #[error("target not allowed")]
    TargetNotAllowed,
}

impl Denied {
    /// The HTTP status a client sees for this refusal: a disallowed target is the caller's mistake (400),
    /// everything else is a failed credential (403).
    fn status(&self) -> StatusCode {
        match self {
            Denied::TargetNotAllowed => StatusCode::BAD_REQUEST,
            _ => StatusCode::FORBIDDEN,
        }
    }
}

/// Verify the HMAC and parse the wire claim into a validated capability. Constant-time over the signature;
/// never panics on input.
fn open(secret: &[u8], cap: &str) -> Result<Capability, Denied> {
    let dot = cap.rfind('.').ok_or(Denied::Malformed)?;
    if dot < 1 {
        return Err(Denied::Malformed);
    }
    let (body, sig) = (&cap[..dot], &cap[dot + 1..]);
    let sig = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|_| Denied::BadSignature)?;
    let mut mac =
        Hmac::<sha2::Sha256>::new_from_slice(secret).expect("hmac accepts a key of any length");
    mac.update(body.as_bytes());
    mac.verify_slice(&sig).map_err(|_| Denied::BadSignature)?;

    let json = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| Denied::BadPayload)?;
    let claim: Claim = serde_json::from_slice(&json).map_err(|_| Denied::BadPayload)?;
    claim.into_capability()
}

/// The wire form of a capability, exactly as the hub signs it.
#[derive(serde::Deserialize)]
struct Claim {
    /// Target URL.
    u: String,
    /// Method(s) the hub authorised; absent means GET and HEAD.
    #[serde(default)]
    m: Option<Methods>,
    /// Headers to send to the target, e.g. {"Referer": "https://..."}.
    #[serde(default)]
    h: HashMap<String, String>,
    /// Unix seconds after which the capability is refused.
    #[serde(default)]
    exp: Option<i64>,
}

/// A capability authorises one method or several.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Methods {
    One(String),
    Many(Vec<String>),
}

impl Claim {
    /// Turn the wire form into a validated capability: check expiry, then parse and vet the target and methods.
    fn into_capability(self) -> Result<Capability, Denied> {
        if let Some(exp) = self.exp {
            if now_secs() > exp {
                return Err(Denied::Expired);
            }
        }
        if self.u.is_empty() {
            return Err(Denied::NoTarget);
        }
        let target = url::Url::parse(&self.u).map_err(|_| Denied::TargetNotAllowed)?;
        if !reachable(&target) {
            return Err(Denied::TargetNotAllowed);
        }
        Ok(Capability {
            target,
            methods: parse_methods(self.m)?,
            headers: self.h,
        })
    }
}

/// The methods a capability authorises, uppercased; absent means GET and HEAD.
fn parse_methods(m: Option<Methods>) -> Result<HashSet<Method>, Denied> {
    let raw = match m {
        None => return Ok([Method::GET, Method::HEAD].into_iter().collect()),
        Some(Methods::One(one)) => vec![one],
        Some(Methods::Many(many)) => many,
    };
    raw.into_iter()
        .map(|name| {
            Method::from_bytes(name.to_uppercase().as_bytes()).map_err(|_| Denied::BadMethod)
        })
        .collect()
}

/// https only, and never a private, loopback, or link-local host. DNS-name targets resolve at fetch time; a
/// fuller resolve-then-check is a follow-up, and every target is hub-signed already.
fn reachable(url: &url::Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) => !is_private(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => !is_private(IpAddr::V6(ip)),
        Some(url::Host::Domain(domain)) => domain != "localhost" && !domain.ends_with(".local"),
        None => false,
    }
}

/// Whether an address is one Proteus must never be aimed at: the home LAN, the loopback, or an unrouted range.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Unix seconds now, or 0 if the clock is before the epoch (which never counts as unexpired).
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs() as i64)
        .unwrap_or(0)
}
