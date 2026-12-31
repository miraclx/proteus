//! Proteus makes web requests from a machine you own, for links you sign.
//!
//! A link names its target, methods, headers and expiry, signed with HMAC-SHA256 under a secret this machine shares
//! with the signer. Proteus checks the signature, fetches the target from this machine, and streams the response back
//! as the target sent it, Range requests included. A link names one file with `u`, or a folder with `p`, opened as
//! `/s/<link>/<rest>` ([`folder`]). A link that asks for it with `r` gets an HLS playlist or a DASH manifest back with
//! each address that would leave Proteus rewritten ([`manifest`]). Proteus fetches public https addresses only: a
//! private, loopback or link-local address is refused whether the link names it, a DNS answer points at it, a redirect
//! leads to it, or a manifest lists it.

use core::error::Error as StdError;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::time::Duration;
use std::collections::{BTreeMap, HashSet};
use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{ErrorKind, IsTerminal, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use eyre::WrapErr as _;
use futures_util::StreamExt as _;
use hmac::{Hmac, Mac};
use sha2::Digest as _;
use zeroize::Zeroizing;

use crate::entries::{Grant, Place, Referrer};
use crate::manifest::Format;
use crate::running::{Port, Running, Socket};

mod dash;
mod entries;
mod folder;
mod hls;
mod manifest;
mod running;

#[cfg(test)]
mod main_tests;

const HELP: &str = "\
Make web requests from a machine you own, so your servers can reach what their own IP can't

Usage: proteus

Prints a url and a secret; links signed with the secret fetch from this machine.
Run it again while it runs to see the url and where the secret is.

Environment:
  RELAY_SECRET    the signing secret [default: saved in ~/.config/proteus/secret]
  PROTEUS_TUNNEL  off serves on 127.0.0.1 with no tunnel, to front it yourself
  PORT            the local port [default: 8787]
  RUST_LOG        the log filter [default: info]

Options:
  -h, --help     Print help
  -V, --version  Print version

Docs: https://github.com/miraclx/proteus
";

/// The local port when PORT is unset.
const DEFAULT_PORT: u16 = 8787;

/// Request headers taken from the caller and sent to the target, unless the link signs its own value for one. For a
/// link that asks for a rewrite, Accept-Encoding goes cut to the codings Proteus can read back
/// ([`manifest::readable_encodings`]).
static PASS_TO_TARGET: [HeaderName; 4] = [
    header::RANGE,
    header::IF_RANGE,
    header::ACCEPT,
    header::ACCEPT_ENCODING,
];
/// Request headers that describe a body, sent to the target only for a method that carries one.
static PASS_WITH_BODY: [HeaderName; 2] = [header::CONTENT_TYPE, header::CONTENT_LENGTH];
/// Response headers never passed back: hop-by-hop ones (they describe the node's own connection to the target),
/// `set-cookie` (cookies would land on the node's shared host for every target) and `alt-svc` (it would point the
/// client at a protocol the node does not serve). Every other header the target sent reaches the client.
static HELD_FROM_CLIENT: [HeaderName; 10] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    header::SET_COOKIE,
    header::ALT_SVC,
];

/// Headers a link may not sign: they describe the connection to the target and how its body is framed, which
/// Proteus sets itself. HTTP/2 refuses most of them outright.
static UNSIGNABLE: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::CONTENT_LENGTH,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

/// How long a client may take to send a request's headers before its connection is closed, so connections that
/// send nothing cannot pile up until the node runs out of file descriptors.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a connection to the target may take to open, and how long the target may go quiet mid-answer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Redirects followed per request, each checked like the link's own target.
const MAX_REDIRECTS: usize = 10;
/// The largest request body a link with `b` accepts: Proteus holds it in memory to hash it before sending it on.
const SIGNED_BODY_LIMIT: usize = 8 * 1024 * 1024;

/// The OpenTunnel profile and route names. Both are stable, so the public URL is the same across restarts.
const PROFILE: &str = "proteus";
const ROUTE: &str = "proteus";

/// What the node holds for the life of the process: the secret it verifies links with, and one client.
struct Config {
    secret: Secret,
    client: reqwest::Client,
}

fn main() -> ExitCode {
    if let Some(arg) = std::env::args_os().nth(1) {
        return match arg.to_str() {
            Some("-h" | "--help") => {
                print!("{HELP}");
                ExitCode::SUCCESS
            }
            Some("-V" | "--version") => {
                println!("proteus {}", env!("CARGO_PKG_VERSION"));
                ExitCode::SUCCESS
            }
            _ => {
                eprintln!(
                    "proteus: unexpected argument '{}'\nRun 'proteus --help' for usage.",
                    arg.to_string_lossy()
                );
                ExitCode::from(2)
            }
        };
    }

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();

    let outcome = tokio::runtime::Runtime::new()
        .wrap_err("could not start the async runtime")
        .and_then(|runtime| runtime.block_on(run()));
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("proteus: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// Listen locally, load the secret, open the tunnel unless it is turned off, and serve until Ctrl-C. When a Proteus
/// already holds the port, print its url and where its secret comes from instead, and stop.
async fn run() -> eyre::Result<()> {
    let port = port()?;
    let socket = config_dir().map(|dir| running::socket_path(&dir, port));
    let listener = match running::listen(port, socket.as_deref()).await? {
        Port::Free(listener) => listener,
        Port::Taken(running) => {
            print!("{}", running.lines());
            return Ok(());
        }
    };
    let (secret, secret_from) = Secret::load()?;
    let cfg = Arc::new(Config {
        secret,
        client: upstream_client()?,
    });
    // Bound before the tunnel opens, so a later start meanwhile learns a Proteus is starting.
    let socket = socket.and_then(|path| {
        Socket::bind(path)
            .inspect_err(|error| tracing::warn!(%error, "a later start will not find this one"))
            .ok()
    });

    let (mut tunnel, url) = if tunnel_disabled() {
        (None, format!("http://127.0.0.1:{port}"))
    } else {
        let (tunnel, url) = open_tunnel(port).await?;
        (Some(tunnel), url)
    };
    println!("your url      {url}");
    let running = Running { url, secret_from };

    tokio::select! {
        () = serve(listener, app(cfg), HEADER_TIMEOUT) => {}
        closed = tunnel_closed(tunnel.as_mut()) => closed?,
        () = running::answer(socket.as_ref(), &running) => {}
        () = shutdown() => tracing::info!("shutting down"),
    }
    Ok(())
}

/// The routes: `/healthz` answers `ok`, `/s/<link>` relays a signed link, and `/s/<link>/<rest>` relays it with the
/// rest of the path: for a folder link, the file to open inside the folder; for a file link, a name Proteus ignores,
/// so a client that picks a format by the extension can see one.
fn app(cfg: Arc<Config>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/s/{*path}",
            any(
                |State(cfg): State<Arc<Config>>,
                 uri: Uri,
                 method: Method,
                 headers: HeaderMap,
                 body: Body| async move {
                    match Asked::parse(&uri) {
                        Some(asked) => relay(&cfg, asked, method, headers, body).await,
                        None => answer(Denied::Malformed.status(), Denied::Malformed),
                    }
                },
            ),
        )
        .with_state(cfg)
}

/// How a link was asked for: `/s/<link>`, or `/s/<link>/<rest>`, with the rest of the path and the query exactly as
/// the client sent them, before anything decodes them.
#[derive(Clone, Copy, Debug)]
struct Asked<'a> {
    link: &'a str,
    rest: Option<&'a str>,
    query: Option<&'a str>,
}

impl<'a> Asked<'a> {
    fn parse(uri: &'a Uri) -> Option<Self> {
        let path = uri.path().strip_prefix("/s/")?;
        let (link, rest) = match path.split_once('/') {
            Some((link, rest)) => (link, Some(rest)),
            None => (path, None),
        };
        Some(Self {
            link,
            rest,
            query: uri.query(),
        })
    }

    /// Where the client stands: the manifest's place, for working out references the client resolves against the
    /// URL it asked for. A file link's query reaches no one, so only a folder link's is part of it.
    fn place(&self, truth: url::Url, folder: bool) -> Option<Place> {
        let mut path = format!("/s/{}", self.link);
        if let Some(rest) = self.rest {
            path.push('/');
            path.push_str(rest);
        }
        Place::of(truth, &path, self.query.filter(|_| folder))
    }
}

/// Accept connections until the task is dropped, giving each `header_timeout` to send every request's headers.
async fn serve(listener: tokio::net::TcpListener, app: Router, header_timeout: Duration) {
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(header_timeout);
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            // Out of file descriptors, most often: wait for open connections to finish rather than spin.
            Err(error) => {
                tracing::warn!(%error, "could not accept a connection");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let connection = http.serve_connection(
            hyper_util::rt::TokioIo::new(stream),
            hyper_util::service::TowerToHyperService::new(app.clone()),
        );
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%error, "connection ended");
            }
        });
    }
}

/// PORT if set, else the default. A value that is not a port is an error, never a silent fallback.
fn port() -> eyre::Result<u16> {
    let Some(value) = std::env::var_os("PORT").filter(|value| !value.is_empty()) else {
        return Ok(DEFAULT_PORT);
    };
    value
        .to_str()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            eyre::eyre!(
                "PORT must be a number from 1 to 65535, got '{}'",
                value.to_string_lossy()
            )
        })
}

/// Whether the embedded tunnel is turned off (PROTEUS_TUNNEL=off), leaving the operator to front the local port.
fn tunnel_disabled() -> bool {
    matches!(
        std::env::var("PROTEUS_TUNNEL").as_deref(),
        Ok("off" | "0" | "none")
    )
}

/// Bring up the OpenTunnel bridge to the local port and return it with its public URL.
async fn open_tunnel(port: u16) -> eyre::Result<(opentunnel::Tunnel, String)> {
    const FAILED: &str = "could not open the tunnel (PROTEUS_TUNNEL=off serves without one)";
    let client = opentunnel::Client::default();
    client.ensure(PROFILE).await.wrap_err(FAILED)?;
    let target = format!("127.0.0.1:{port}");
    let routes: opentunnel::Routes =
        [(ROUTE.to_string(), opentunnel::Route::new(target.as_str()))].into();
    let tunnel = client.connect(PROFILE, routes).wrap_err(FAILED)?;
    tunnel.ready().await.wrap_err(FAILED)?;
    let url = format!("https://{ROUTE}.{}", tunnel.status().hostname);
    Ok((tunnel, url))
}

/// Resolves when the tunnel stops; never, when there is no tunnel.
async fn tunnel_closed(tunnel: Option<&mut opentunnel::Tunnel>) -> eyre::Result<()> {
    match tunnel {
        Some(tunnel) => tunnel.wait().await.wrap_err("the tunnel closed"),
        None => core::future::pending().await,
    }
}

/// Resolves on Ctrl-C. Open streams are dropped rather than drained, so a long download never holds the exit.
async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

/// The key links are signed with, held by this machine and by whoever signs links for it. It is at least
/// [`Secret::MIN_LEN`] bytes, so a short, guessable secret never reaches the verifier.
struct Secret(Zeroizing<Vec<u8>>);

/// Why a secret was refused.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
enum WeakSecret {
    #[error("is {0} bytes, and a secret needs at least {min}", min = Secret::MIN_LEN)]
    TooShort(usize),
    #[error("starts or ends with whitespace")]
    Padded,
}

impl Secret {
    /// The shortest secret Proteus accepts. The one it makes is 43 characters; `openssl rand -base64 32` gives 44.
    const MIN_LEN: usize = 32;

    /// RELAY_SECRET if set, otherwise the one saved in the config file, generated and printed once on first run so
    /// the operator can hand it to the signer. With it, where it comes from, as the start-up line words it.
    fn load() -> eyre::Result<(Self, String)> {
        if let Some(env) = std::env::var_os("RELAY_SECRET").filter(|env| !env.is_empty()) {
            let secret = Self::parse(Zeroizing::new(env.into_encoded_bytes())).map_err(|weak| {
                let fix = match weak {
                    WeakSecret::TooShort(_) => "`openssl rand -base64 32` makes one",
                    WeakSecret::Padded => {
                        "remove it, so Proteus and your signer hold the same secret"
                    }
                };
                eyre::eyre!("RELAY_SECRET {weak} ({fix})")
            })?;
            let from = "from RELAY_SECRET".to_string();
            println!("your secret   {from}");
            return Ok((secret, from));
        }
        Self::load_from(&secret_path()?)
    }

    /// The secret saved at `path`, made and saved there when there is none.
    fn load_from(path: &Path) -> eyre::Result<(Self, String)> {
        let from = format!("saved in {}", shown(path));
        match std::fs::read(path) {
            Ok(saved) => {
                let saved = Zeroizing::new(saved);
                let saved = Zeroizing::new(saved.trim_ascii().to_vec());
                if !saved.is_empty() {
                    let secret = Self::parse(saved).map_err(|weak| {
                        eyre::eyre!(
                            "the secret in {} {weak} (delete the file to make a new one, or set RELAY_SECRET)",
                            shown(path)
                        )
                    })?;
                    println!("your secret   {from}");
                    return Ok((secret, from));
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            // Any other failure stops here: making a new secret would silently break every signer holding the old one.
            Err(error) => {
                return Err(error)
                    .wrap_err_with(|| format!("could not read the secret in {}", shown(path)))
            }
        }
        let made = Self::generate()?;
        save_secret(path, &made).wrap_err_with(|| {
            format!(
                "could not save the secret to {} (set RELAY_SECRET instead)",
                shown(path)
            )
        })?;
        println!(
            "your secret   {}   (saved to {})",
            made.as_str(),
            shown(path)
        );
        Ok((Self(Zeroizing::new(made.as_bytes().to_vec())), from))
    }

    /// The secret in these bytes, refused when it is short or carries whitespace a signer would not copy.
    fn parse(bytes: Zeroizing<Vec<u8>>) -> Result<Self, WeakSecret> {
        if bytes.trim_ascii().len() != bytes.len() {
            return Err(WeakSecret::Padded);
        }
        if bytes.len() < Self::MIN_LEN {
            return Err(WeakSecret::TooShort(bytes.len()));
        }
        Ok(Self(bytes))
    }

    /// Thirty-two random bytes as one url-safe string of 43 characters.
    fn generate() -> eyre::Result<Zeroizing<String>> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(bytes.as_mut_slice())
            .map_err(|error| eyre::eyre!("the system random source failed: {error}"))?;
        Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice())))
    }

    /// Verify the HMAC, then parse the signed body into a capability. The signature is checked in constant time and
    /// before anything in the body is read; nothing here panics on input.
    fn open(&self, link: &str) -> Result<Capability, Denied> {
        let (body, sig) = link
            .rsplit_once('.')
            .filter(|(body, _)| !body.is_empty())
            .ok_or(Denied::Malformed)?;
        let sig = URL_SAFE_NO_PAD.decode(sig).map_err(|_| Denied::Malformed)?;
        let mut mac = self.mac();
        mac.update(body.as_bytes());
        mac.verify_slice(&sig).map_err(|_| Denied::BadSignature)?;

        let json = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| Denied::BadPayload)?;
        let claim: Claim = serde_json::from_slice(&json).map_err(|_| Claim::refusal(&json))?;
        claim.into_capability()
    }

    /// The link for a claim, `<body>.<sig>`, made the way any signer makes one.
    fn sign(&self, claim: &Claim) -> String {
        let json = serde_json::to_vec(claim)
            .expect("a claim is strings and integers, which always serialize");
        let body = URL_SAFE_NO_PAD.encode(json);
        let mut mac = self.mac();
        mac.update(body.as_bytes());
        format!(
            "{body}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        )
    }

    fn mac(&self) -> Hmac<sha2::Sha256> {
        Hmac::new_from_slice(&self.0).expect("hmac accepts a key of any length")
    }
}

/// Write the secret readable by this user only, from the moment the file exists, with no newline after it, so the
/// file copies as the exact secret.
fn save_secret(path: &Path, secret: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // `mode` applies only when the file is created; an existing empty file keeps its old bits otherwise.
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(secret.as_bytes())
}

/// Where the generated secret lives: $XDG_CONFIG_HOME/proteus/secret, else ~/.config/proteus/secret.
fn secret_path() -> eyre::Result<PathBuf> {
    config_dir().map(|dir| dir.join("secret")).ok_or_else(|| {
        eyre::eyre!("no XDG_CONFIG_HOME or HOME to save the secret in (set RELAY_SECRET instead)")
    })
}

/// Proteus's own folder: $XDG_CONFIG_HOME/proteus, else ~/.config/proteus.
fn config_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
    Some(base.join("proteus"))
}

/// A path as the operator would type it, with the home directory shown as `~`.
fn shown(path: &Path) -> String {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
    match home
        .as_deref()
        .and_then(|home| path.strip_prefix(home).ok())
    {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

/// Host and path only: never the query string (signed media URLs carry credentials there), the userinfo, or the
/// link itself.
fn target_label(target: &url::Url) -> String {
    let host = target.host_str().unwrap_or("");
    let port = target.port().map(|p| format!(":{p}")).unwrap_or_default();
    format!("{host}{port}{}", target.path())
}

/// Open the link, find the file it opens for this path, enforce its signed methods, then fetch and stream the target.
async fn relay(
    cfg: &Config,
    asked: Asked<'_>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let opened = cfg
        .secret
        .open(asked.link)
        .and_then(|cap| Ok((cap.target(asked.rest, asked.query)?, cap)));
    let (target, cap) = match opened {
        Ok(opened) => opened,
        Err(denied) => {
            tracing::warn!(%method, reason = %denied, "refused");
            return answer(denied.status(), denied);
        }
    };
    let label = target_label(&target);
    if !cap.methods.contains(&method) {
        tracing::warn!(%method, target = %label, reason = "method not allowed", "refused");
        return method_not_allowed(&cap.methods);
    }
    // A checked body is already in memory, so it goes on as bytes the client can send again after a 307 or 308.
    let body = match cap.body_hash {
        Some(want) => match signed_body(body, &want).await {
            Ok(bytes) => reqwest::Body::from(bytes),
            Err((status, reason)) => {
                tracing::warn!(%method, target = %label, reason, "refused");
                return answer(status, reason);
            }
        },
        None => reqwest::Body::wrap_stream(body.into_data_stream()),
    };
    let started = Instant::now();
    let response = forward(cfg, &cap, &target, asked, &method, headers, body, &label).await;
    tracing::info!(
        %method,
        target = %label,
        status = response.status().as_u16(),
        ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "relayed"
    );
    response
}

/// Read the whole request body and check it against the signed SHA-256, before anything reaches the target.
async fn signed_body(body: Body, want: &[u8; 32]) -> Result<Bytes, (StatusCode, &'static str)> {
    let bytes = match axum::body::to_bytes(body, SIGNED_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(error) if caused_by::<http_body_util::LengthLimitError>(&error) => {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "body too large"))
        }
        Err(_) => return Err((StatusCode::BAD_REQUEST, "body unreadable")),
    };
    if sha2::Sha256::digest(&bytes).as_slice() != want.as_slice() {
        return Err((Denied::BodyMismatch.status(), "body mismatch"));
    }
    Ok(bytes)
}

/// A one-line plain-text answer the caller can match on.
fn answer(status: StatusCode, reason: impl fmt::Display) -> Response {
    (status, format!("{reason}\n")).into_response()
}

/// 405, with `Allow` naming the methods the link does take.
fn method_not_allowed(methods: &HashSet<Method>) -> Response {
    let mut allowed: Vec<&str> = methods.iter().map(Method::as_str).collect();
    allowed.sort_unstable();
    let mut response = answer(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    if let Ok(value) = HeaderValue::from_str(&allowed.join(", ")) {
        response.headers_mut().insert(header::ALLOW, value);
    }
    response
}

/// Fetch the target and stream the response back, forwarding Range and, for body methods, the body.
#[expect(
    clippy::too_many_arguments,
    reason = "one request's parts, passed straight through"
)]
async fn forward(
    cfg: &Config,
    cap: &Capability,
    target: &url::Url,
    asked: Asked<'_>,
    method: &Method,
    incoming: HeaderMap,
    body: reqwest::Body,
    label: &str,
) -> Response {
    let mut req = cfg
        .client
        .request(method.clone(), target.clone())
        .headers(cap.target_headers(method, &incoming));
    if carries_body(method) {
        req = req.body(body);
    }
    match req.send().await {
        Ok(upstream) => {
            cap.reply(&cfg.secret, asked, target, method, upstream, label)
                .await
        }
        Err(error) => upstream_failed(error, method, label),
    }
}

/// Whether a request by this method sends its body on to the target.
fn carries_body(method: &Method) -> bool {
    method != Method::GET && method != Method::HEAD
}

/// Read a body that may be a manifest and answer with it rewritten, or with the bytes as they came when it is not
/// one after all.
#[expect(
    clippy::too_many_arguments,
    reason = "one answer's parts, passed straight through"
)]
async fn relay_manifest(
    secret: &Secret,
    cap: &Capability,
    asked: Asked<'_>,
    format: Format,
    mut upstream: reqwest::Response,
    mut out: HeaderMap,
    method: &Method,
    label: &str,
) -> Response {
    let status = upstream.status();
    let base = upstream.url().clone();
    let mut raw = Vec::new();
    loop {
        match upstream.chunk().await {
            Ok(Some(chunk)) => raw.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(error) => return upstream_failed(error, method, label),
        }
        if raw.len() > manifest::LIMIT {
            let read = futures_util::stream::once(core::future::ready(Ok(Bytes::from(raw))));
            let body = Body::from_stream(read.chain(upstream.bytes_stream()));
            return (status, out, body).into_response();
        }
    }
    let folder = match &cap.scope {
        Scope::Folder(folder) => Some(folder.clone()),
        Scope::File(_) => None,
    };
    let document = asked.place(base, folder.is_some());
    let mut referrer = Referrer::new(asked.link, folder, |grant| match grant {
        Grant::File(file) => secret.sign(&cap.entry(file)),
        Grant::Folder(folder) => secret.sign(&cap.folder_entry(folder)),
    });
    let rewritten = document.and_then(|document| {
        let text = manifest::decode(&raw, out.get(header::CONTENT_ENCODING))?;
        format.rewrite(&text, &document, &mut referrer)
    });
    let Some(text) = rewritten else {
        return (status, out, Body::from(raw)).into_response();
    };
    // The rewritten text is a new body: its length, encoding and byte ranges are no longer the target's.
    for name in [
        header::CONTENT_LENGTH,
        header::CONTENT_ENCODING,
        header::CONTENT_RANGE,
        header::ACCEPT_RANGES,
    ] {
        out.remove(name);
    }
    (StatusCode::OK, out, Body::from(text)).into_response()
}

/// The answer for a request to the target that failed: refused, timed out, or unreachable.
fn upstream_failed(error: reqwest::Error, method: &Method, label: &str) -> Response {
    let error = error.without_url();
    let (status, reason) = if caused_by::<Blocked>(&error) {
        (StatusCode::FORBIDDEN, Denied::TargetNotAllowed.to_string())
    } else if error.is_timeout() {
        (StatusCode::GATEWAY_TIMEOUT, "target timed out".to_string())
    } else {
        (StatusCode::BAD_GATEWAY, "target unreachable".to_string())
    };
    tracing::warn!(%method, target = %label, %reason, error = %Chain(&error), "failed");
    answer(status, reason)
}

/// A target refused after the link was opened: a DNS answer or a redirect that leads somewhere private.
#[derive(thiserror::Error, Debug)]
enum Blocked {
    #[error("{0} resolves to private addresses only")]
    PrivateName(String),
    #[error("redirect to a target that is not allowed")]
    Redirect,
}

/// Whether an error of type `E` appears anywhere in this error's chain of causes.
fn caused_by<E: StdError + 'static>(error: &(dyn StdError + 'static)) -> bool {
    let mut next = Some(error);
    while let Some(error) = next {
        if error.is::<E>() {
            return true;
        }
        next = error.source();
    }
    false
}

/// An error and its causes on one line, `a: b: c`.
struct Chain<'a>(&'a (dyn StdError + 'static));

impl fmt::Display for Chain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = self.0.source();
        while let Some(cause) = source {
            write!(f, ": {cause}")?;
            source = cause.source();
        }
        Ok(())
    }
}

/// The client every fetch goes through. It dials only public addresses (checked on the exact addresses DNS
/// returns, so a name cannot rebind to the LAN between check and connect), follows only redirects a link could
/// have named, and ignores proxy settings so every fetch leaves from this machine.
fn upstream_client() -> eyre::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .https_only(true)
        .no_proxy()
        .dns_resolver(Arc::new(PublicOnly))
        .redirect(reqwest::redirect::Policy::custom(follow_redirect))
        .build()
        .wrap_err("could not build the http client")
}

/// Follow a redirect only to a target a link itself could name.
fn follow_redirect(attempt: reqwest::redirect::Attempt) -> reqwest::redirect::Action {
    // `previous` starts with the original URL, so it holds one more entry than the redirects taken so far.
    if attempt.previous().len() > MAX_REDIRECTS {
        attempt.error("too many redirects")
    } else if !reachable(attempt.url()) {
        attempt.error(Blocked::Redirect)
    } else {
        attempt.follow()
    }
}

/// Resolves names the system way, then drops every private address, so a DNS answer cannot aim Proteus at the LAN.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(resolve_public(name.as_str().to_owned()))
    }
}

/// The public addresses a name resolves to, or an error if it has none.
async fn resolve_public(
    host: String,
) -> Result<reqwest::dns::Addrs, Box<dyn StdError + Send + Sync>> {
    // Port 0 is a placeholder: the connector sets the URL's port on each address.
    let public: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
        .await?
        .filter(|addr| !is_private(addr.ip()))
        .collect();
    if public.is_empty() {
        return Err(Box::new(Blocked::PrivateName(host)));
    }
    Ok(Box::new(public.into_iter()))
}

/// A verified link: fetch this file, or a file inside this folder, with these headers, by one of these methods, with
/// this exact body when `body_hash` is set, until `exp`, and pass the answer back as sent unless `rewrite` names a
/// format to rewrite.
struct Capability {
    scope: Scope,
    methods: HashSet<Method>,
    headers: HeaderMap,
    body_hash: Option<[u8; 32]>,
    exp: Option<i64>,
    rewrite: Option<Rewrite>,
}

/// What a link opens: one file (`u`), or any file inside a folder (`p`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope {
    File(url::Url),
    Folder(url::Url),
}

impl Scope {
    /// The URL the link signs: the file, or the folder.
    fn signed(&self) -> &url::Url {
        match self {
            Self::File(url) | Self::Folder(url) => url,
        }
    }
}

/// The formats whose addresses Proteus rewrites in the target's answer, so the client's next requests come back
/// through Proteus too. A link names one with `r`, or a list of them; without it, the answer comes back byte for byte
/// as the target sent it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rewrite {
    /// `"hls"`: an HLS playlist ([`hls`]).
    hls: bool,
    /// `"dash"`: a DASH manifest ([`dash`]).
    dash: bool,
}

impl Rewrite {
    #[cfg(test)]
    const HLS: Self = Self {
        hls: true,
        dash: false,
    };
    #[cfg(test)]
    const DASH: Self = Self {
        hls: false,
        dash: true,
    };
    #[cfg(test)]
    const BOTH: Self = Self {
        hls: true,
        dash: true,
    };

    /// The formats an `r` names. An empty list, or a name Proteus does not rewrite, is refused, so a link never
    /// quietly gets less than it asked for.
    fn parse(r: Names) -> Result<Self, Denied> {
        let names = r.into_vec();
        if names.is_empty() {
            return Err(Denied::BadRewrite);
        }
        let mut rewrite = Self {
            hls: false,
            dash: false,
        };
        for name in names {
            match name.as_str() {
                "hls" => rewrite.hls = true,
                "dash" => rewrite.dash = true,
                _ => return Err(Denied::BadRewrite),
            }
        }
        Ok(rewrite)
    }

    /// The `r` that names these formats: one name, or the list of both.
    fn names(self) -> Names {
        match (self.hls, self.dash) {
            (true, true) => Names::Many(vec!["hls".to_string(), "dash".to_string()]),
            (false, true) => Names::One("dash".to_string()),
            _ => Names::One("hls".to_string()),
        }
    }

    /// The format an answer may be in, by its content type or path, among the ones this rewrite covers.
    fn format(self, paths: [&str; 2], content_type: Option<&HeaderValue>) -> Option<Format> {
        if self.hls && hls::may_be(paths, content_type) {
            Some(Format::Hls)
        } else if self.dash && dash::may_be(paths, content_type) {
            Some(Format::Dash)
        } else {
            None
        }
    }
}

/// Headers that carry the signer's credentials for the link's own target. An entry on another origin goes without
/// them, as it would through a redirect or in a browser.
static CREDENTIALS: [HeaderName; 3] = [
    header::AUTHORIZATION,
    header::COOKIE,
    header::PROXY_AUTHORIZATION,
];

impl Capability {
    /// The file this link opens for the raw rest of the path and query the client asked with: a file link's own
    /// target, with a one-segment name Proteus ignores, or the file at `<folder><rest>` with the query sent on for a
    /// folder link. Refused as `bad path`: a file link's name with a `/` in it (it would name a file the link does
    /// not open), and a folder link with no rest or one that breaks a rule in [`folder`].
    fn target(&self, rest: Option<&str>, query: Option<&str>) -> Result<url::Url, Denied> {
        match &self.scope {
            Scope::File(_) if rest.is_some_and(|name| name.contains('/')) => Err(Denied::BadPath),
            Scope::File(file) => Ok(file.clone()),
            Scope::Folder(folder) => rest
                .and_then(|rest| folder::target(folder, rest, query))
                .ok_or(Denied::BadPath),
        }
    }

    /// The headers to send the target: the signed ones, then the caller's [`PASS_TO_TARGET`] (and [`PASS_WITH_BODY`]
    /// for a method that carries a body) where the link signs none. The signed headers win over the caller's (for
    /// example fetch's text/plain content-type on a string body): forwarding both would let the target see a value
    /// the signature did not cover.
    fn target_headers(&self, method: &Method, incoming: &HeaderMap) -> HeaderMap {
        let mut headers = self.headers.clone();
        let passed = PASS_TO_TARGET
            .iter()
            .chain(PASS_WITH_BODY.iter().filter(|_| carries_body(method)));
        for name in passed {
            if headers.contains_key(name) {
                continue;
            }
            // A body Proteus rewrites has to arrive in a coding it can read.
            if name == header::ACCEPT_ENCODING && self.rewrite.is_some() {
                if let Some(value) = manifest::readable_encodings(incoming.get_all(name)) {
                    headers.insert(name.clone(), value);
                }
                continue;
            }
            for value in incoming.get_all(name) {
                headers.append(name.clone(), value.clone());
            }
        }
        headers
    }

    /// The answer for the target's response: its status, its headers less [`HELD_FROM_CLIENT`], and its body as
    /// sent. Only a link with `rewrite` gets a manifest back rewritten, so its addresses are fetched through Proteus
    /// too.
    async fn reply(
        &self,
        secret: &Secret,
        asked: Asked<'_>,
        target: &url::Url,
        method: &Method,
        upstream: reqwest::Response,
        label: &str,
    ) -> Response {
        let status = upstream.status();
        let mut out = HeaderMap::with_capacity(upstream.headers().len());
        for (name, value) in upstream.headers() {
            if !HELD_FROM_CLIENT.contains(name) {
                out.append(name.clone(), value.clone());
            }
        }
        // A 206 proves the target serves ranges; say so for clients that look for the header before they seek.
        if status == StatusCode::PARTIAL_CONTENT {
            out.entry(header::ACCEPT_RANGES)
                .or_insert(HeaderValue::from_static("bytes"));
        }
        let format = self.rewrite.and_then(|rewrite| {
            // Clients ask for a manifest with `Range: bytes=0-`, and a 206 that holds the whole body is the whole
            // manifest.
            let whole = status == StatusCode::OK
                || (status == StatusCode::PARTIAL_CONTENT
                    && manifest::covers_whole(out.get(header::CONTENT_RANGE)));
            let paths = [target.path(), upstream.url().path()];
            rewrite
                .format(paths, out.get(header::CONTENT_TYPE))
                .filter(|_| whole)
        });
        if method == Method::HEAD {
            // A rewritten manifest is longer than the one the target measured.
            if format.is_some() {
                out.remove(header::CONTENT_LENGTH);
            }
            return (status, out).into_response();
        }
        if let Some(format) = format {
            return relay_manifest(secret, self, asked, format, upstream, out, method, label).await;
        }
        (status, out, Body::from_stream(upstream.bytes_stream())).into_response()
    }

    /// The claim for a file a manifest names: a `GET` of `file` with this link's headers, expiry and rewrite, less
    /// [`CREDENTIALS`] when the file is on another origin. The rewrite carries over so a master playlist's variant
    /// playlists come back rewritten too. Opening it checks the file like any target.
    fn entry(&self, file: &url::Url) -> Claim {
        Claim {
            u: Some(file.to_string()),
            p: None,
            m: None,
            h: self.inherited_headers(file),
            exp: self.exp,
            b: None,
            r: self.rewrite.map(Rewrite::names),
        }
    }

    /// The claim for a folder a manifest names, a DASH `BaseURL` or the folder of a segment template, inheriting like
    /// [`Capability::entry`].
    fn folder_entry(&self, folder: &url::Url) -> Claim {
        Claim {
            u: None,
            p: Some(folder.to_string()),
            m: None,
            h: self.inherited_headers(folder),
            exp: self.exp,
            b: None,
            r: self.rewrite.map(Rewrite::names),
        }
    }

    /// This link's headers as a claim writes them, less [`CREDENTIALS`] when `to` is on another origin.
    fn inherited_headers(&self, to: &url::Url) -> BTreeMap<String, String> {
        let same_origin = to.origin() == self.scope.signed().origin();
        self.headers
            .iter()
            .filter(|(name, _)| same_origin || !CREDENTIALS.contains(name))
            // The inverse of `parse_headers`: each byte back to the character up to U+00FF it came from.
            .map(|(name, value)| {
                let value = value.as_bytes().iter().map(|&byte| char::from(byte));
                (name.as_str().to_string(), value.collect())
            })
            .collect()
    }
}

/// Why a link was refused. Each message is the exact one-line body the caller gets, so it is a stable contract.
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
    #[error("bad header")]
    BadHeader,
    #[error("bad rewrite")]
    BadRewrite,
    #[error("bad prefix")]
    BadPrefix,
    #[error("bad path")]
    BadPath,
    #[error("unknown field")]
    UnknownField,
    #[error("target not allowed")]
    TargetNotAllowed,
    #[error("body mismatch")]
    BodyMismatch,
}

impl Denied {
    /// The HTTP status for this refusal: a link or path that cannot be read is a bad request (400); a readable link
    /// this node will not honour (wrong secret, past its expiry, a target it refuses) is forbidden (403).
    fn status(&self) -> StatusCode {
        match self {
            Denied::BadSignature
            | Denied::Expired
            | Denied::TargetNotAllowed
            | Denied::BodyMismatch => StatusCode::FORBIDDEN,
            Denied::Malformed
            | Denied::BadPayload
            | Denied::NoTarget
            | Denied::BadMethod
            | Denied::BadHeader
            | Denied::BadRewrite
            | Denied::BadPrefix
            | Denied::BadPath
            | Denied::UnknownField => StatusCode::BAD_REQUEST,
        }
    }
}

/// The signed body of a link, exactly as the signer writes it, and as Proteus writes one for an address in a
/// manifest. The headers are ordered, so the same entry always gets the same link and a client sees it as the same
/// segment. A field Proteus does not know is refused: a signed link it cannot fully read must not grant more than the
/// signer meant.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    /// The target URL: one file. A claim has this or `p`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    u: Option<String>,
    /// A folder URL ending in `/`: any file inside it, opened as `/s/<link>/<rest>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p: Option<String>,
    /// Method(s) the signer allows; absent means GET.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    m: Option<Names>,
    /// Headers to send to the target, e.g. {"Referer": "https://..."}.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    h: BTreeMap<String, String>,
    /// Unix seconds after which the link is refused; absent means it never expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exp: Option<i64>,
    /// base64url (no padding) SHA-256 of the exact request body; absent means any body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    b: Option<String>,
    /// The format(s) whose addresses to rewrite in the answer, `"hls"`, `"dash"` or a list; absent means the answer
    /// comes back as sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    r: Option<Names>,
}

/// One name or a list of them, as `m` and `r` take.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(untagged)]
enum Names {
    One(String),
    Many(Vec<String>),
}

impl Names {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(one) => vec![one],
            Self::Many(many) => many,
        }
    }
}

impl Claim {
    /// Every field a claim may carry.
    const FIELDS: [&str; 7] = ["u", "p", "m", "h", "exp", "b", "r"];

    /// Why a signed body is not a claim: a field Proteus does not know, else a body it cannot read.
    fn refusal(json: &[u8]) -> Denied {
        let fields = serde_json::from_slice::<BTreeMap<String, serde::de::IgnoredAny>>(json);
        match fields {
            Ok(fields)
                if fields
                    .keys()
                    .any(|name| !Self::FIELDS.contains(&name.as_str())) =>
            {
                Denied::UnknownField
            }
            _ => Denied::BadPayload,
        }
    }

    /// Check the expiry, then parse and vet the target or folder, methods, headers, body hash and rewrite. A folder
    /// link reads only: `GET` and `HEAD`, no body.
    fn into_capability(self) -> Result<Capability, Denied> {
        if self.exp.is_some_and(|exp| now_secs() > exp) {
            return Err(Denied::Expired);
        }
        let scope = match (self.u, self.p) {
            (Some(_), Some(_)) => return Err(Denied::BadPayload),
            (None, None) => return Err(Denied::NoTarget),
            (Some(u), None) => {
                if u.is_empty() {
                    return Err(Denied::NoTarget);
                }
                let target = url::Url::parse(&u).map_err(|_| Denied::TargetNotAllowed)?;
                if !reachable(&target) {
                    return Err(Denied::TargetNotAllowed);
                }
                Scope::File(target)
            }
            (None, Some(p)) => {
                if p.is_empty() {
                    return Err(Denied::NoTarget);
                }
                Scope::Folder(folder::prefix(&p)?)
            }
        };
        let methods = parse_methods(self.m)?;
        if let Scope::Folder(_) = scope {
            if methods
                .iter()
                .any(|method| method != Method::GET && method != Method::HEAD)
            {
                return Err(Denied::BadMethod);
            }
            if self.b.is_some() {
                return Err(Denied::BadPayload);
            }
        }
        Ok(Capability {
            scope,
            methods,
            headers: parse_headers(self.h)?,
            body_hash: self.b.as_deref().map(parse_body_hash).transpose()?,
            exp: self.exp,
            rewrite: self.r.map(Rewrite::parse).transpose()?,
        })
    }
}

/// The methods a link allows, uppercased. Absent means GET, and GET always brings HEAD with it.
fn parse_methods(m: Option<Names>) -> Result<HashSet<Method>, Denied> {
    let raw = m.map_or_else(|| vec!["GET".to_string()], Names::into_vec);
    let mut methods = raw
        .into_iter()
        .map(|name| {
            Method::from_bytes(name.to_uppercase().as_bytes()).map_err(|_| Denied::BadMethod)
        })
        .collect::<Result<HashSet<_>, _>>()?;
    if methods.is_empty() {
        return Err(Denied::BadMethod);
    }
    if methods.contains(&Method::GET) {
        methods.insert(Method::HEAD);
    }
    Ok(methods)
}

/// A signed body hash: base64url, no padding, of exactly 32 bytes.
fn parse_body_hash(b: &str) -> Result<[u8; 32], Denied> {
    let bytes = URL_SAFE_NO_PAD.decode(b).map_err(|_| Denied::BadPayload)?;
    bytes.try_into().map_err(|_| Denied::BadPayload)
}

/// The signed headers as a header map, refusing any name or value HTTP cannot carry and any header in
/// [`UNSIGNABLE`]. A value goes out byte for byte as fetch sends one: each character up to U+00FF as that single
/// byte (Latin-1), so a signed `\u00a0` reaches the target as 0xA0. A character above U+00FF, or a control byte, is
/// refused.
fn parse_headers(h: BTreeMap<String, String>) -> Result<HeaderMap, Denied> {
    let mut headers = HeaderMap::with_capacity(h.len());
    for (name, value) in h {
        let name = HeaderName::from_bytes(name.as_bytes())
            .ok()
            .filter(|name| !UNSIGNABLE.contains(name))
            .ok_or(Denied::BadHeader)?;
        let bytes = value
            .chars()
            .map(|ch| u8::try_from(u32::from(ch)).map_err(|_| Denied::BadHeader))
            .collect::<Result<Vec<u8>, _>>()?;
        let value = HeaderValue::from_bytes(&bytes).map_err(|_| Denied::BadHeader)?;
        headers.append(name, value);
    }
    Ok(headers)
}

/// https only, and never a private, loopback or link-local host. A name is checked again on every address it
/// resolves to, at connect time ([`PublicOnly`]).
fn reachable(url: &url::Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) => !is_private(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => !is_private(IpAddr::V6(ip)),
        Some(url::Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.');
            domain != "localhost" && !domain.ends_with(".localhost") && !domain.ends_with(".local")
        }
        None => false,
    }
}

/// Whether an address is one Proteus must never be aimed at: the home LAN, the loopback, a shared or reserved
/// range, or an IPv6 form that carries one of those.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                // 100.64.0.0/10, carrier-grade NAT and Tailscale.
                || (a == 100 && (b & 0xc0) == 64)
                // 192.0.0.0/24, IETF protocol assignments.
                || (a == 192 && b == 0 && c == 0)
                // 198.18.0.0/15, benchmarking.
                || (a == 198 && (b & 0xfe) == 18)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private(IpAddr::V4(v4));
            }
            let s = v6.segments();
            // 64:ff9b::/96, NAT64: the IPv4 address in the last 32 bits is the one reached.
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let v4 = Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7]));
                return is_private(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // ::/96, the retired IPv4-compatible form.
                || s[..6] == [0; 6]
                // 64:ff9b:1::/48, local-use NAT64.
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)
                // fc00::/7, unique local.
                || (s[0] & 0xfe00) == 0xfc00
                // fe80::/10, link-local.
                || (s[0] & 0xffc0) == 0xfe80
                // fec0::/10, the retired site-local range.
                || (s[0] & 0xffc0) == 0xfec0
        }
    }
}

/// Unix seconds now. A clock set before 1970 reads as 0.
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| i64::try_from(since.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
