//! The coordinator changes the listening sockets synchronously with activation.
//! Accepted connections (including the request doing the apply) keep their sockets.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use socket2::{Domain, Socket, Type};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Default)]
pub(crate) struct Listeners(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    sockets: Vec<TcpListener>,
    waiter: Option<Waker>,
}

fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    s.set_reuse_address(true)?;
    // networkd may not have installed the node's address yet at boot.
    #[cfg(target_os = "linux")]
    if !addr.ip().is_unspecified() && !addr.ip().is_loopback() {
        if addr.is_ipv4() {
            s.set_freebind_v4(true)?;
        } else {
            s.set_freebind_v6(true)?;
        }
    }
    s.bind(&addr.into())?;
    s.listen(1024)?;
    s.set_nonblocking(true)?;
    TcpListener::from_std(s.into())
}

/// The errors for an IPv6 socket on a host with IPv6 turned off: no ::1 on
/// lo (`disable_ipv6`), or no IPv6 at all (`ipv6.disable=1`).
fn no_ipv6(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::AddrNotAvailable
        || e.raw_os_error() == Some(rustix::io::Errno::AFNOSUPPORT.raw_os_error())
}

impl Listeners {
    pub(crate) fn configure(&self, endpoint: &str, ips: Option<&[IpAddr]>) -> io::Result<()> {
        let mut state = self.0.lock().unwrap();
        // A wildcard and its replacements can't coexist on the same port.
        // On failure drop the partial set; activation restores the old generation.
        state.sockets.clear();
        let sockets = if let Some(ips) = ips {
            let endpoint = endpoint.parse::<SocketAddr>().map_err(io::Error::other)?;
            if !endpoint.ip().is_unspecified() {
                return Err(io::Error::other(
                    "management.listen.https requires a wildcard --https endpoint",
                ));
            }
            ips.iter()
                .copied()
                .chain([
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ])
                .filter_map(|ip| {
                    let addr = SocketAddr::new(ip, endpoint.port());
                    match bind(addr) {
                        // A host with IPv6 turned off has no ::1 to bind.
                        Err(e) if ip == Ipv6Addr::LOCALHOST && no_ipv6(&e) => None,
                        r => Some(r.map_err(|e| io::Error::other(format!("{addr}: {e}")))),
                    }
                })
                .collect::<io::Result<Vec<_>>>()?
        } else {
            let mut result = Err(io::Error::other("no HTTPS address"));
            for addr in endpoint.to_socket_addrs()? {
                result = bind(addr);
                if result.is_ok() {
                    break;
                }
            }
            vec![result?]
        };
        state.sockets = sockets;
        if let Some(waker) = state.waiter.take() {
            waker.wake();
        }
        Ok(())
    }

    // One accept loop shares the connection budget and health reserve across
    // all addresses. Rotate after each accept so a busy address can't starve others.
    pub(crate) async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        std::future::poll_fn(|cx| {
            let mut state = self.0.lock().unwrap();
            for (i, socket) in state.sockets.iter().enumerate() {
                if let Poll::Ready(result) = socket.poll_accept(cx) {
                    state.sockets.rotate_left(i + 1);
                    return Poll::Ready(result);
                }
            }
            state.waiter = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

#[cfg(test)]
impl From<TcpListener> for Listeners {
    fn from(socket: TcpListener) -> Self {
        let listeners = Self::default();
        listeners.0.lock().unwrap().sockets.push(socket);
        listeners
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rebind_wakes_accept_and_removes_the_wildcard() {
        let listeners = Listeners::default();
        listeners.configure("[::]:0", None).unwrap();
        let port = listeners.0.lock().unwrap().sockets[0]
            .local_addr()
            .unwrap()
            .port();
        let endpoint = format!("[::]:{port}");
        let allowed = "127.0.0.2".parse().unwrap();
        let other = (Ipv4Addr::new(127, 0, 0, 3), port);
        let client = TcpStream::connect(other).await.unwrap();
        let accepted = listeners.accept().await.unwrap();
        let waiting = listeners.clone();
        let task = tokio::spawn(async move { waiting.accept().await });
        tokio::task::yield_now().await;
        listeners.configure(&endpoint, Some(&[allowed])).unwrap();
        assert!(TcpStream::connect(other).await.is_err());
        let _new = TcpStream::connect(SocketAddr::new(allowed, port))
            .await
            .unwrap();
        let (stream, _) = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), allowed);
        // Reconfiguration doesn't cut off the request that made the change.
        client.writable().await.unwrap();
        client.try_write(b"x").unwrap();
        accepted.0.readable().await.unwrap();
        assert_eq!(accepted.0.try_read(&mut [0]).unwrap(), 1);
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let Ok(_client) = TcpStream::connect((ip, port)).await else {
                assert!(ip.is_ipv6() && !ipv6_loopback(), "{ip}");
                continue;
            };
            assert_eq!(
                listeners
                    .accept()
                    .await
                    .unwrap()
                    .0
                    .local_addr()
                    .unwrap()
                    .ip(),
                ip
            );
        }
        listeners.configure(&endpoint, None).unwrap();
        TcpStream::connect(other).await.unwrap();
    }

    fn ipv6_loopback() -> bool {
        std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
    }

    #[test]
    fn ipv6_turned_off_is_recognised() {
        if let Err(e) = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            assert!(no_ipv6(&e), "{e}");
        }
        assert!(!no_ipv6(&io::Error::from(io::ErrorKind::AddrInUse)));
    }

    #[tokio::test]
    async fn conflicting_bind_leaves_no_partial_set() {
        let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = held.local_addr().unwrap().port();
        let listeners = Listeners::default();
        let ips = ["127.0.0.2".parse().unwrap()];
        assert!(
            listeners
                .configure(&format!("[::]:{port}"), Some(&ips))
                .is_err()
        );
        assert!(listeners.0.lock().unwrap().sockets.is_empty());
        assert!(listeners.configure("127.0.0.1:0", Some(&ips)).is_err());
    }
}
