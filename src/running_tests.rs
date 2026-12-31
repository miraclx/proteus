use core::net::Ipv4Addr;
use core::time::Duration;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::AsyncReadExt as _;
use tokio::net::{TcpListener, UnixStream};

use super::{answer, ask, listen, socket_path, Holder, Port, Running, Socket};
use crate::{app, serve, upstream_client, Config, Secret, HEADER_TIMEOUT};

/// A config folder of the test's own that does not exist yet, under the system's temporary folder.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join(format!("proteus-{}-{name}", std::process::id()))
        .join("proteus");
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    dir
}

fn cleanup(dir: &std::path::Path) {
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}

/// A port on 127.0.0.1 held by a listener that is not Proteus.
async fn held_port() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn error_of(port: eyre::Result<Port>) -> String {
    match port {
        Ok(Port::Free(_)) => panic!("the port was free"),
        Ok(Port::Taken(running)) => panic!("a proteus answered: {running:?}"),
        Err(error) => format!("{error:#}"),
    }
}

#[tokio::test]
async fn a_later_start_gets_the_url_and_where_the_secret_is_never_the_secret() {
    let dir = scratch("later");
    let (secret, secret_from) = Secret::load_from(&dir.join("secret")).unwrap();
    let running = Running {
        url: "http://127.0.0.1:9".to_string(),
        secret_from,
    };
    let (_held, port) = held_port().await;
    let path = socket_path(&dir, port);
    let socket = Socket::bind(path.clone()).unwrap();
    let answered = running.clone();
    tokio::spawn(async move { answer(Some(&socket), &answered).await });

    let Port::Taken(got) = listen(port, Some(&path)).await.unwrap() else {
        panic!("the port was free");
    };
    assert_eq!(got, running);
    assert!(got.secret_from.starts_with("saved in "), "{got:?}");
    assert!(got.secret_from.ends_with("/proteus/secret"), "{got:?}");
    assert_eq!(
        got.lines(),
        format!(
            "proteus is already running\nyour url      http://127.0.0.1:9\nyour secret   {}\n",
            got.secret_from
        )
    );

    let mut raw = Vec::new();
    UnixStream::connect(&path)
        .await
        .unwrap()
        .read_to_end(&mut raw)
        .await
        .unwrap();
    let fields: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        fields.keys().map(String::as_str).collect::<Vec<_>>(),
        ["secret_from", "url"]
    );
    assert!(
        !raw.windows(secret.0.len())
            .any(|window| window == secret.0.as_slice()),
        "the answer carries the secret"
    );
    cleanup(&dir);
}

#[tokio::test]
async fn a_later_start_hears_where_relay_secret_is_used() {
    let dir = scratch("env");
    let running = Running {
        url: "http://127.0.0.1:9".to_string(),
        secret_from: "from RELAY_SECRET".to_string(),
    };
    let (_held, port) = held_port().await;
    let path = socket_path(&dir, port);
    let socket = Socket::bind(path.clone()).unwrap();
    let answered = running.clone();
    tokio::spawn(async move { answer(Some(&socket), &answered).await });

    let Port::Taken(got) = listen(port, Some(&path)).await.unwrap() else {
        panic!("the port was free");
    };
    assert_eq!(
        got.lines(),
        "proteus is already running\nyour url      http://127.0.0.1:9\nyour secret   from RELAY_SECRET\n"
    );
    cleanup(&dir);
}

#[tokio::test]
async fn the_port_the_tunnel_reaches_never_answers_the_question() {
    // The tunnel opens a TCP connection from this machine to the port, so these requests come from loopback just as
    // the tunnel's do. Nothing on the port answers with the url or the secret's source.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = Arc::new(Config {
        secret: Secret::parse(zeroize::Zeroizing::new(
            b"a-test-secret-long-enough-to-be-accepted".to_vec(),
        ))
        .unwrap(),
        client: upstream_client().unwrap(),
    });
    tokio::spawn(serve(listener, app(cfg), HEADER_TIMEOUT));
    let port = addr.port();
    for path in [
        "/.proteus/self".to_string(),
        "/self".to_string(),
        "/running".to_string(),
        format!("/port-{port}.sock"),
        format!("/.config/proteus/port-{port}.sock"),
    ] {
        let response = reqwest::get(format!("http://{addr}{path}")).await.unwrap();
        assert_eq!(response.status().as_u16(), 404, "{path}");
        let text = response.text().await.unwrap();
        assert!(
            !text.contains("secret") && !text.contains("http"),
            "{path}: {text}"
        );
    }
}

#[tokio::test]
async fn the_socket_and_its_folder_are_this_users_alone() {
    let dir = scratch("modes");
    let path = socket_path(&dir, 9);
    let socket = Socket::bind(path.clone()).unwrap();
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&path), 0o600);
    drop(socket);
    assert!(!path.exists(), "a stopped proteus leaves its socket behind");
    cleanup(&dir);
}

#[tokio::test]
async fn something_else_on_the_port_gets_an_error_naming_it() {
    let dir = scratch("other");
    let (_held, port) = held_port().await;
    let path = socket_path(&dir, port);
    let want = format!(
        "could not listen on 127.0.0.1:{port}: something other than proteus is using it (set PORT to use another port)"
    );

    // No folder to look in, then no socket in it.
    assert_eq!(error_of(listen(port, None).await), want);
    assert_eq!(error_of(listen(port, Some(&path)).await), want);

    // A socket left by a Proteus that stopped without removing it.
    std::fs::create_dir_all(&dir).unwrap();
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    assert!(path.exists());
    assert_eq!(error_of(listen(port, Some(&path)).await), want);

    // A file in its place that is no socket at all.
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, "not a socket").unwrap();
    assert_eq!(error_of(listen(port, Some(&path)).await), want);
    cleanup(&dir);
}

#[tokio::test]
async fn a_proteus_still_opening_its_tunnel_is_told_apart() {
    let dir = scratch("starting");
    let path = socket_path(&dir, 9);
    let _socket = Socket::bind(path.clone()).unwrap();
    assert_eq!(
        ask(Some(&path), Duration::from_millis(200)).await,
        Holder::Starting
    );
    cleanup(&dir);
}

#[tokio::test]
async fn a_new_start_takes_the_place_of_a_socket_left_behind() {
    let dir = scratch("stale");
    let path = socket_path(&dir, 9);
    std::fs::create_dir_all(&dir).unwrap();
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());

    let running = Running {
        url: "http://127.0.0.1:9".to_string(),
        secret_from: "from RELAY_SECRET".to_string(),
    };
    let socket = Socket::bind(path.clone()).unwrap();
    let answered = running.clone();
    tokio::spawn(async move { answer(Some(&socket), &answered).await });
    assert_eq!(
        ask(Some(&path), Duration::from_secs(5)).await,
        Holder::Proteus(running)
    );
    cleanup(&dir);
}

#[tokio::test]
async fn a_free_port_is_taken() {
    let (held, port) = held_port().await;
    drop(held);
    assert!(matches!(listen(port, None).await, Ok(Port::Free(_))));
}
