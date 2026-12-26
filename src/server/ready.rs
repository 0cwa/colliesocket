//! Loopback-only operational readiness, never a Signal/device delivery probe.
use crate::{config, push, push_store::PushStore};
use std::{net::Ipv4Addr, sync::atomic::Ordering, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
pub fn healthy(heartbeat: i64, now: i64) -> bool {
    heartbeat > 0 && now >= heartbeat && now - heartbeat < 10
}
/// Names an inherited, already listening loopback TCP socket to serve readiness
/// on instead of binding `ready_port`. A supervisor that cannot inspect another
/// process's sockets (Android 10+ hides /proc/<pid>/net/tcp) binds the port
/// itself and passes the descriptor, so it knows who owns the listener.
#[cfg(unix)]
pub const READY_LISTEN_FD: &str = "READY_LISTEN_FD";

pub async fn bind() -> std::io::Result<TcpListener> {
    #[cfg(unix)]
    if let Some(value) = std::env::var_os(READY_LISTEN_FD) {
        return inherited::take(&value).inspect_err(|_| {
            log::error!("ready_listen_fd_invalid");
        });
    }
    TcpListener::bind((Ipv4Addr::LOCALHOST, config::get_ready_port())).await
}

pub async fn serve(listener: TcpListener) -> std::io::Result<()> {
    serve_on(listener).await
}

async fn serve_on(listener: TcpListener) -> std::io::Result<()> {
    loop {
        let (mut stream, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let mut bytes = [0u8; 1024];
        let count =
            match tokio::time::timeout(Duration::from_secs(1), stream.read(&mut bytes)).await {
                Ok(Ok(n)) => n,
                _ => continue,
            };
        let valid = bytes[..count].starts_with(b"GET /readyz HTTP/1.");
        let ready = valid
            && healthy(push::HEARTBEAT.load(Ordering::Relaxed), push::now())
            && PushStore::open(config::get_db()).is_ok();
        let (status, body) = if !valid {
            ("404 Not Found", "{}\n")
        } else if ready {
            ("200 OK", "{\"ready\":true}\n")
        } else {
            ("503 Service Unavailable", "{\"ready\":false}\n")
        };
        let response=format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            stream.write_all(response.as_bytes()),
        )
        .await;
    }
}
#[cfg(unix)]
mod inherited {
    use std::{
        ffi::OsStr,
        io::{Error, ErrorKind, Result},
        os::fd::{FromRawFd, RawFd},
        sync::atomic::{AtomicBool, Ordering},
    };
    use tokio::net::TcpListener;

    /// The descriptor is adopted (and later closed) at most once per process.
    static TAKEN: AtomicBool = AtomicBool::new(false);

    fn invalid() -> Error {
        Error::new(ErrorKind::InvalidInput, "ready_listen_fd_invalid")
    }

    fn socket_option(fd: RawFd, option: libc::c_int) -> Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: value and length are valid for writes of the sizes given.
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        if result == 0 {
            Ok(value)
        } else {
            Err(invalid())
        }
    }

    /// Checks everything that can be checked before taking ownership, so a
    /// wrong number never closes or adopts a descriptor that is not ours.
    pub(super) fn check(value: &OsStr) -> Result<RawFd> {
        let fd = value
            .to_str()
            .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|text| text.parse::<RawFd>().ok())
            .filter(|fd| *fd > 2)
            .ok_or_else(invalid)?;
        // SAFETY: F_GETFD only queries descriptor flags.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(invalid());
        }
        if socket_option(fd, libc::SO_TYPE)? != libc::SOCK_STREAM
            || socket_option(fd, libc::SO_ACCEPTCONN)? == 0
        {
            return Err(invalid());
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if socket_option(fd, libc::SO_PROTOCOL)? != libc::IPPROTO_TCP {
            return Err(invalid());
        }
        // SAFETY: storage and length describe a writable sockaddr_storage.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if unsafe {
            libc::getsockname(
                fd,
                (&mut storage as *mut libc::sockaddr_storage).cast(),
                &mut length,
            )
        } != 0
        {
            return Err(invalid());
        }
        let loopback = match libc::c_int::from(storage.ss_family) {
            libc::AF_INET => {
                // SAFETY: the family says storage holds a sockaddr_in.
                let address = unsafe {
                    &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>()
                };
                std::net::Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)).is_loopback()
            }
            libc::AF_INET6 => {
                // SAFETY: the family says storage holds a sockaddr_in6.
                let address = unsafe {
                    &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
                };
                std::net::Ipv6Addr::from(address.sin6_addr.s6_addr).is_loopback()
            }
            _ => false,
        };
        if !loopback {
            return Err(invalid());
        }
        Ok(fd)
    }

    pub(super) fn take(value: &OsStr) -> Result<TcpListener> {
        let fd = check(value)?;
        if TAKEN.swap(true, Ordering::SeqCst) {
            return Err(invalid());
        }
        // Inherited descriptors are not close-on-exec; don't pass it further.
        // SAFETY: fd was checked above to be an open listening socket.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        // SAFETY: fd is an open TCP listening socket handed to this process,
        // and TAKEN ensures it is adopted only once.
        let listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
        listener.set_nonblocking(true)?;
        TcpListener::from_std(listener)
    }
}

pub async fn probe() -> Result<(), &'static str> {
    probe_port(config::get_ready_port()).await
}

pub async fn probe_port(port: u16) -> Result<(), &'static str> {
    let response = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|_| "state_unavailable")?
        .get(format!("http://127.0.0.1:{port}/readyz"))
        .send()
        .await
        .map_err(|_| "state_unavailable")?;
    if response.status() != reqwest::StatusCode::OK {
        return Err("state_unavailable");
    }
    let value: serde_json::Value = response.json().await.map_err(|_| "state_unavailable")?;
    if value == serde_json::json!({"ready":true}) {
        Ok(())
    } else {
        Err("state_unavailable")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn heartbeat_age_and_clock_rollback() {
        assert!(healthy(100, 109));
        assert!(!healthy(100, 110));
        assert!(!healthy(100, 99));
        assert!(!healthy(0, 0));
    }

    #[cfg(unix)]
    #[test]
    fn inherited_fd_is_rejected_unless_it_is_a_loopback_tcp_listener() {
        use std::{ffi::OsStr, os::fd::AsRawFd};
        for value in [
            "",
            "abc",
            "-1",
            "+7",
            " 7",
            "0",
            "1",
            "2",
            "99999999999",
            "1048575",
        ] {
            assert!(
                inherited::check(OsStr::new(value)).is_err(),
                "accepted {value:?}"
            );
        }
        let file = std::fs::File::open("/dev/null").unwrap();
        let connected_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream =
            std::net::TcpStream::connect(connected_listener.local_addr().unwrap()).unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let wildcard = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        for fd in [
            file.as_raw_fd(),
            stream.as_raw_fd(),
            udp.as_raw_fd(),
            wildcard.as_raw_fd(),
        ] {
            assert!(inherited::check(OsStr::new(&fd.to_string())).is_err());
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = listener.as_raw_fd().to_string();
        assert_eq!(
            inherited::check(OsStr::new(&fd)).unwrap(),
            listener.as_raw_fd()
        );
        let v6 = std::net::TcpListener::bind("[::1]:0");
        if let Ok(v6) = v6 {
            assert!(inherited::check(OsStr::new(&v6.as_raw_fd().to_string())).is_ok());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn readiness_is_served_on_the_inherited_listener() {
        use std::{ffi::OsStr, os::fd::IntoRawFd};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let fd = listener.into_raw_fd().to_string();
        let listener = inherited::take(OsStr::new(&fd)).unwrap();
        assert_eq!(listener.local_addr().unwrap(), address);
        // A second adoption of any descriptor is refused.
        assert!(inherited::take(OsStr::new(&fd)).is_err());
        let server = tokio::spawn(serve_on(listener));
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET /not-ready HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(
            response.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{response}"
        );
        server.abort();
    }
}
