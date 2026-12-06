//! Links between nodes: something to read and write cells on, and a way to
//! open one. Circuits do not care what carries a link.

use std::{future::Future, io, pin::Pin, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

use super::{
    HopError,
    cell::{CELL_SIZE, Cell},
};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}
pub type BoxIo = Box<dyn Io>;
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Opens links to other nodes by their descriptor address.
pub trait Dialer: Send + Sync + 'static {
    fn dial(&self, addr: &str) -> BoxFuture<io::Result<BoxIo>>;
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Links over plain TCP, for nodes that can be reached directly
/// (`tcp://host:port`). The cells on them are already encrypted.
#[derive(Clone, Copy, Default)]
pub struct TcpDialer;

impl Dialer for TcpDialer {
    fn dial(&self, addr: &str) -> BoxFuture<io::Result<BoxIo>> {
        let target = addr.strip_prefix("tcp://").map(str::to_owned);
        Box::pin(async move {
            let target = target.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a tcp:// address"))?;
            let s = tokio::time::timeout(DIAL_TIMEOUT, tokio::net::TcpStream::connect(target))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxIo)
        })
    }
}

/// Links through a SOCKS5 proxy (Tor): the node at the other end sees the
/// proxy's exit, not this device. Used when hop circuits themselves ride
/// on Tor, so not even the first hop learns where the client is.
#[derive(Clone)]
pub struct SocksDialer {
    proxy: url::Url,
}

impl SocksDialer {
    pub fn new(proxy: &str) -> Result<Self, crate::relay::RelayError> {
        Ok(Self { proxy: crate::relay::normalize_proxy(proxy)? })
    }
}

/// Tor can take a while to open a stream, more so while it bootstraps.
const SOCKS_DIAL_TIMEOUT: Duration = Duration::from_secs(90);

impl Dialer for SocksDialer {
    fn dial(&self, addr: &str) -> BoxFuture<io::Result<BoxIo>> {
        let target = addr.strip_prefix("tcp://").map(str::to_owned);
        let p = self.proxy.clone();
        Box::pin(async move {
            let target = target.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a tcp:// address"))?;
            let paddr = format!("{}:{}", p.host_str().unwrap_or_default(), p.port().unwrap_or_default());
            let open = async {
                match p.password() {
                    Some(pw) => tokio_socks::tcp::Socks5Stream::connect_with_password(paddr.as_str(), target.as_str(), p.username(), pw).await,
                    None => tokio_socks::tcp::Socks5Stream::connect(paddr.as_str(), target.as_str()).await,
                }
            };
            let s = tokio::time::timeout(SOCKS_DIAL_TIMEOUT, open)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect through Tor timed out"))?
                .map_err(|e| io::Error::other(format!("through Tor: {e}")))?;
            Ok(Box::new(s.into_inner()) as BoxIo)
        })
    }
}

pub async fn write_cell<W: AsyncWrite + Unpin>(w: &mut W, cell: &Cell) -> Result<(), HopError> {
    w.write_all(&cell.encode()?).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_cell<R: AsyncRead + Unpin>(r: &mut R) -> Result<Cell, HopError> {
    let mut raw = [0u8; CELL_SIZE];
    r.read_exact(&mut raw).await?;
    Cell::decode(&raw)
}

/// Read cells on a task of their own, so a `select!` can wait for the next
/// one without losing half a cell when another branch wins. The channel
/// closes when the link does (or sends nonsense).
pub fn cell_reader<R: AsyncRead + Unpin + Send + 'static>(mut r: R) -> mpsc::Receiver<Cell> {
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Ok(cell) = read_cell(&mut r).await {
            if tx.send(cell).await.is_err() {
                break;
            }
        }
    });
    rx
}
