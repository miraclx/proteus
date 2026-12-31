//! A later start finds the one already running. When the port is taken, Proteus asks whoever holds it for its url and
//! where its secret comes from, prints them, and exits, so typing `proteus` again shows what the first start showed.
//!
//! The question goes over a unix socket in the config folder, never over the port. The tunnel delivers each request
//! as a TCP connection from this machine to 127.0.0.1:<port>, so a loopback peer on the port proves nothing, but the
//! tunnel can only ever reach that TCP port, never a file. The folder is created readable by this user only, the
//! socket too, and the running Proteus answers only a peer of the same user. The answer holds the url and where the
//! secret comes from; [`Running`] has no field for the secret itself.

use core::net::Ipv4Addr;
use core::time::Duration;
use std::fs::{DirBuilder, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use eyre::WrapErr as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UnixListener, UnixStream};

/// How long a later start waits for an answer. A Proteus still opening its tunnel answers once it has its url.
const WAIT: Duration = Duration::from_secs(10);
/// The most a later start reads back: a url and a path fit many times over.
const ANSWER_LIMIT: u64 = 16 * 1024;

/// What a running Proteus tells a later start.
#[derive(serde::Deserialize, serde::Serialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Running {
    pub(crate) url: String,
    /// Where the secret comes from, as the start-up line words it: `saved in <path>` or `from RELAY_SECRET`.
    pub(crate) secret_from: String,
}

impl Running {
    /// The lines a later start prints.
    pub(crate) fn lines(&self) -> String {
        format!(
            "proteus is already running\nyour url      {}\nyour secret   {}\n",
            self.url, self.secret_from
        )
    }
}

/// What listening on the port found.
pub(crate) enum Port {
    /// The port is this process's now.
    Free(TcpListener),
    /// Another Proteus holds it, and said what it serves.
    Taken(Running),
}

/// Who answered on the socket.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    /// A Proteus, with what it serves.
    Proteus(Running),
    /// A Proteus that has not opened its tunnel yet.
    Starting,
    /// No Proteus: no socket, one left behind by a Proteus that stopped, or one that answers nonsense.
    Other,
}

/// Where a Proteus on `port` answers later starts: `<config>/port-<port>.sock`.
pub(crate) fn socket_path(config: &Path, port: u16) -> PathBuf {
    config.join(format!("port-{port}.sock"))
}

/// Listen on 127.0.0.1:`port`. When something holds it, ask the socket at `socket` whether that is a Proteus, and
/// refuse with an error naming the port when it isn't.
pub(crate) async fn listen(port: u16, socket: Option<&Path>) -> eyre::Result<Port> {
    const FIX: &str = "set PORT to use another port";
    let error = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
        Ok(listener) => return Ok(Port::Free(listener)),
        Err(error) => error,
    };
    if error.kind() != ErrorKind::AddrInUse {
        return Err(error)
            .wrap_err_with(|| format!("could not listen on 127.0.0.1:{port} ({FIX})"));
    }
    match ask(socket, WAIT).await {
        Holder::Proteus(running) => Ok(Port::Taken(running)),
        Holder::Starting => Err(eyre::eyre!(
            "could not listen on 127.0.0.1:{port}: a proteus there is still starting (run proteus again in a \
             moment)"
        )),
        Holder::Other => Err(eyre::eyre!(
            "could not listen on 127.0.0.1:{port}: something other than proteus is using it ({FIX})"
        )),
    }
}

/// Ask the Proteus at `socket` what it serves, waiting up to `wait` for it to answer.
pub(crate) async fn ask(socket: Option<&Path>, wait: Duration) -> Holder {
    let Some(path) = socket else {
        return Holder::Other;
    };
    let Ok(Ok(stream)) = tokio::time::timeout(wait, UnixStream::connect(path)).await else {
        return Holder::Other;
    };
    let mut raw = Vec::new();
    let read = tokio::time::timeout(wait, stream.take(ANSWER_LIMIT).read_to_end(&mut raw)).await;
    match read {
        Ok(Ok(_)) => serde_json::from_slice(&raw).map_or(Holder::Other, Holder::Proteus),
        // Something listens on a Proteus socket, so it is one, but it has no url to give yet.
        Err(_) => Holder::Starting,
        Ok(Err(_)) => Holder::Other,
    }
}

/// The socket a running Proteus answers later starts on. Dropping it removes the file.
pub(crate) struct Socket {
    listener: UnixListener,
    path: PathBuf,
    /// The user the socket file belongs to, this process's, the only one it answers.
    owner: u32,
    /// The file's inode, so a drop removes this socket and never one a newer Proteus put in its place.
    inode: u64,
}

impl Socket {
    /// Bind the socket at `path`, replacing one a Proteus that stopped left behind. Called only while this process
    /// holds the port, so no live Proteus answers on the old file.
    pub(crate) fn bind(path: PathBuf) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        let made = std::fs::symlink_metadata(&path)?;
        Ok(Self {
            listener,
            path,
            owner: made.uid(),
            inode: made.ino(),
        })
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let ours = std::fs::symlink_metadata(&self.path).is_ok_and(|now| now.ino() == self.inode);
        if ours {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Answer every later start by this user with `running`, until the task is dropped; never, when there is no socket.
pub(crate) async fn answer(socket: Option<&Socket>, running: &Running) {
    let Some(socket) = socket else {
        return core::future::pending().await;
    };
    let answer = serde_json::to_vec(running).expect("a url and a path always serialize");
    loop {
        let mut stream = match socket.listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "could not accept a later start");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        if !stream
            .peer_cred()
            .is_ok_and(|peer| peer.uid() == socket.owner)
        {
            tracing::warn!("refused a later start by another user");
            continue;
        }
        let answer = answer.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(WAIT, stream.write_all(&answer)).await;
        });
    }
}

#[cfg(test)]
#[path = "running_tests.rs"]
mod running_tests;
