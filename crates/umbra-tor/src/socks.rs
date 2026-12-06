//! A small SOCKS5 server (RFC 1928, with RFC 1929 username/password) on
//! loopback. It speaks only what Umbra's own clients send: `CONNECT`, to a
//! domain name or an IP address. The password keeps other programs on this
//! machine from using it, as with the hop network's proxy.
//!
//! Where a connection goes is up to a [`Connector`]: Tor in the app, plain
//! TCP in tests.

use std::{future::Future, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}
pub type BoxIo = Box<dyn Io>;
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Why a connection could not be made, as SOCKS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The general failure: Tor not ready, a circuit failed, a timeout.
    Failure = 1,
    NotAllowed = 2,
    HostUnreachable = 4,
    Refused = 5,
}

/// Opens a stream to `host:port` for the proxy.
pub trait Connector: Send + Sync + 'static {
    fn connect(&self, host: String, port: u16) -> BoxFuture<Result<BoxIo, (Refusal, String)>>;
}

/// Plain TCP, for tests: the proxy plumbing without a Tor network.
#[derive(Clone, Copy, Default)]
pub struct DirectConnector;

impl Connector for DirectConnector {
    fn connect(&self, host: String, port: u16) -> BoxFuture<Result<BoxIo, (Refusal, String)>> {
        Box::pin(async move {
            match TcpStream::connect((host.as_str(), port)).await {
                Ok(s) => Ok(Box::new(s) as BoxIo),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Err((Refusal::Refused, e.to_string())),
                Err(e) => Err((Refusal::HostUnreachable, e.to_string())),
            }
        })
    }
}

/// How long a client has to finish the SOCKS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a connection through the connector may take. Tor may first
/// have to bootstrap, and an onion service can take a while to answer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(120);

/// A running proxy. Dropping it stops it; connections already made run on.
pub struct SocksServer {
    addr: SocketAddr,
    token: String,
    task: JoinHandle<()>,
}

impl SocksServer {
    /// Listen on a free loopback port. Must be called inside a Tokio runtime.
    pub fn start(connector: Arc<dyn Connector>) -> io::Result<Self> {
        let std = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        std.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std)?;
        let addr = listener.local_addr()?;
        let token = hex::encode(rand_bytes());
        let task = tokio::spawn(accept_loop(listener, connector, token.clone()));
        Ok(Self { addr, token, task })
    }

    /// The address to give a SOCKS5 client, password included.
    pub fn url(&self) -> String {
        format!("socks5h://umbra:{}@{}", self.token, self.addr)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for SocksServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn rand_bytes() -> [u8; 16] {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the OS random source works");
    b
}

async fn accept_loop(listener: TcpListener, connector: Arc<dyn Connector>, token: String) {
    let token = Arc::new(token);
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let (connector, token) = (connector.clone(), token.clone());
        tokio::spawn(async move {
            let _ = serve(sock, connector.as_ref(), &token).await;
        });
    }
}

/// Constant-time comparison, so the password cannot be guessed a byte at a
/// time from how long a refusal takes.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The target of a request: `(host, port)`.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, token: &str) -> io::Result<Result<(String, u16), u8>> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5");
    // Greeting: version, methods.
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(bad());
    }
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await?;
    // Only username/password: without it any program here could use Tor
    // through this proxy, and its traffic would share Umbra's circuits.
    if !methods.contains(&2) {
        s.write_all(&[5, 0xff]).await?;
        return Err(bad());
    }
    s.write_all(&[5, 2]).await?;
    // RFC 1929.
    let mut v = [0u8; 2];
    s.read_exact(&mut v).await?;
    if v[0] != 1 {
        return Err(bad());
    }
    let mut user = vec![0u8; v[1] as usize];
    s.read_exact(&mut user).await?;
    let mut plen = [0u8; 1];
    s.read_exact(&mut plen).await?;
    let mut pass = vec![0u8; plen[0] as usize];
    s.read_exact(&mut pass).await?;
    if !(same(&user, b"umbra") & same(&pass, token.as_bytes())) {
        s.write_all(&[1, 1]).await?;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "wrong proxy password"));
    }
    s.write_all(&[1, 0]).await?;
    // Request.
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != 5 {
        return Err(bad());
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await?;
            let mut d = vec![0u8; n[0] as usize];
            s.read_exact(&mut d).await?;
            String::from_utf8(d).map_err(|_| bad())?
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => return Ok(Err(8)),
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await?;
    // CONNECT only: no BIND, and no UDP (Tor carries none).
    if req[1] != 1 {
        return Ok(Err(7));
    }
    if host.is_empty() {
        return Ok(Err(4));
    }
    Ok(Ok((host, u16::from_be_bytes(port))))
}

async fn reply<S: AsyncWrite + Unpin>(s: &mut S, code: u8) -> io::Result<()> {
    // The bound address is not meaningful through Tor: all zeros.
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

async fn serve(mut sock: TcpStream, connector: &dyn Connector, token: &str) -> io::Result<()> {
    sock.set_nodelay(true)?;
    let target = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&mut sock, token))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS handshake timed out"))??;
    let (host, port) = match target {
        Ok(t) => t,
        Err(code) => return reply(&mut sock, code).await,
    };
    let stream = match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(host.clone(), port)).await {
        Ok(Ok(s)) => s,
        Ok(Err((why, msg))) => {
            tracing::debug!(%host, port, error = %msg, "tor connect failed");
            return reply(&mut sock, why as u8).await;
        }
        Err(_) => return reply(&mut sock, Refusal::Failure as u8).await,
    };
    reply(&mut sock, 0).await?;
    let mut stream = stream;
    let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connects_with_the_password_and_refuses_without() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let proxy = SocksServer::start(Arc::new(DirectConnector)).unwrap();
        let url = url::Url::parse(&proxy.url()).unwrap();
        let addr = proxy.addr();
        let mut s = tokio_socks::tcp::Socks5Stream::connect_with_password(addr, ("localhost", port), "umbra", url.password().unwrap())
            .await
            .unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");

        assert!(tokio_socks::tcp::Socks5Stream::connect_with_password(addr, ("localhost", port), "umbra", "wrong").await.is_err());
        assert!(tokio_socks::tcp::Socks5Stream::connect(addr, ("localhost", port)).await.is_err(), "no password, no proxy");
    }

    #[tokio::test]
    async fn reports_a_refused_connection() {
        // A port nothing listens on.
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let proxy = SocksServer::start(Arc::new(DirectConnector)).unwrap();
        let url = url::Url::parse(&proxy.url()).unwrap();
        let r = tokio_socks::tcp::Socks5Stream::connect_with_password(proxy.addr(), ("127.0.0.1", free), "umbra", url.password().unwrap()).await;
        assert!(r.is_err());
    }
}
