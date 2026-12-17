//! Outbound Signal provisioning WebSocket, used only to carry one sealed
//! pairing/v1 request from a primary phone to this host.
//!
//! Signal's server assigns a temporary provisioning address with
//! `PUT /v1/address` (a `ProvisioningAddress` protobuf), relays the raw bytes a
//! phone sends to `PUT /v1/provisioning/{address}` as one `PUT /v1/message`,
//! and closes the socket after that message or after its own timeout (90 s on
//! current servers). Signal only relays ciphertext: the pairing/v1 transcript
//! authenticates the request. Nothing here logs addresses, bodies or frames.
use std::{future::Future, time::SystemTime};

use futures_util::{SinkExt, StreamExt};
use prost::Message;
use serde_json::Value;
use tokio::{
    net::TcpStream,
    time::{self, Duration, Instant},
};
use tokio_tungstenite::{
    tungstenite::{self, protocol::WebSocketConfig, ClientRequestBuilder},
    Connector, MaybeTlsStream, WebSocketStream,
};

use super::proto_websocketresources::{
    web_socket_message::Type, WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage,
};
use crate::pairing::MAX_REQUEST_BYTES;

/// Signal's addresses are 16 random bytes in padded base64url (24 bytes);
/// older servers sent a UUID (36 bytes). Anything longer is refused.
pub(crate) const MAX_ADDRESS_BYTES: usize = 64;
/// Bounds every websocket frame before protobuf decoding. A pairing request is
/// at most 11,264 bytes; the request wrapper adds a path and a few headers.
const MAX_FRAME_BYTES: usize = 32 * 1024;
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const KEEPALIVE: Duration = Duration::from_secs(30);
/// A session never needs more addresses than this: Signal closes a socket
/// after 90 s and an offer lives at most 600 s. The bound also limits how
/// many rejected submissions one session can absorb.
const MAX_ADDRESSES: u32 = 32;
const CONNECT_ATTEMPTS: u32 = 3;

type Stream = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Clone, PartialEq, prost::Message)]
struct ProvisioningAddress {
    #[prost(string, optional, tag = "1")]
    address: Option<String>,
}

/// The provisioning endpoint next to the configured Signal websocket URL.
pub(crate) fn url_for(websocket_endpoint: &str) -> String {
    format!("{websocket_endpoint}provisioning/")
}

fn valid_address(address: &str) -> bool {
    (1..=MAX_ADDRESS_BYTES).contains(&address.len())
        && address
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_=".contains(&b))
}

/// Decode the `PUT /v1/address` body. Returns `None` for anything that is not
/// a short base64url or UUID address, so it can be placed in a QR and a URL.
fn parse_address(body: &[u8]) -> Option<String> {
    ProvisioningAddress::decode(body)
        .ok()?
        .address
        .filter(|address| valid_address(address))
}

#[derive(Debug, PartialEq)]
pub(crate) enum Error {
    /// Signal could not be reached, refused the upgrade, or closed early.
    Unavailable,
    /// Signal's server sent something this client does not accept.
    Protocol,
}

impl Error {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Unavailable => "signal_unavailable",
            Self::Protocol => "signal_protocol_error",
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Next {
    /// The exact body of one `PUT /v1/message`, at most 11,264 bytes. Answer
    /// it with [`ProvisioningSocket::finish`].
    Message { id: Option<u64>, body: Vec<u8> },
    /// A `PUT /v1/message` over the pairing/v1 request limit. Its body was
    /// dropped without parsing. Answer it with [`ProvisioningSocket::finish`].
    Oversize { id: Option<u64> },
    /// Signal closed the socket (normally its provisioning timeout).
    Closed,
    /// The caller's deadline passed.
    Expired,
}

enum Request {
    Address(Option<String>),
    Message(Vec<u8>),
    Oversize,
    Unknown,
}

fn classify(request: WebSocketRequestMessage) -> Request {
    match (request.verb.as_deref(), request.path.as_deref()) {
        (Some("PUT"), Some("/v1/address")) => {
            Request::Address(request.body.as_deref().and_then(parse_address))
        }
        (Some("PUT"), Some("/v1/message")) => {
            let body = request.body.unwrap_or_default();
            if body.len() as u64 > MAX_REQUEST_BYTES {
                Request::Oversize
            } else {
                Request::Message(body)
            }
        }
        _ => Request::Unknown,
    }
}

fn response(id: Option<u64>, status: u32) -> tungstenite::Message {
    let message = WebSocketMessage {
        r#type: Some(Type::Response as i32),
        request: None,
        response: Some(WebSocketResponseMessage {
            id,
            status: Some(status),
            message: Some(if status == 200 { "OK" } else { "Unknown" }.into()),
            headers: Vec::new(),
            body: None,
        }),
    };
    tungstenite::Message::binary(message.encode_to_vec())
}

fn keepalive() -> tungstenite::Message {
    let id = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64);
    let message = WebSocketMessage {
        r#type: Some(Type::Request as i32),
        response: None,
        request: Some(WebSocketRequestMessage {
            verb: Some("GET".into()),
            path: Some("/v1/keepalive".into()),
            body: None,
            headers: Vec::new(),
            id: Some(id),
        }),
    };
    tungstenite::Message::binary(message.encode_to_vec())
}

pub(crate) struct ProvisioningSocket {
    stream: Stream,
    address: String,
    opened: Instant,
}

enum Frame {
    Request(Option<u64>, Request),
    Ignored,
    Closed,
}

async fn read(stream: &mut Stream) -> Result<Frame, Error> {
    let Some(message) = stream.next().await else {
        return Ok(Frame::Closed);
    };
    let message = message.map_err(|_| Error::Unavailable)?;
    match message {
        tungstenite::Message::Close(_) => Ok(Frame::Closed),
        tungstenite::Message::Binary(data) => {
            let Ok(message) = WebSocketMessage::decode(data) else {
                return Err(Error::Protocol);
            };
            match (message.r#type.map(Type::try_from), message.request) {
                (Some(Ok(Type::Request)), Some(request)) => {
                    Ok(Frame::Request(request.id, classify(request)))
                }
                // Keepalive responses and anything else carry no pairing data.
                _ => Ok(Frame::Ignored),
            }
        }
        _ => Ok(Frame::Ignored),
    }
}

impl ProvisioningSocket {
    /// Connect without credentials and wait for Signal's address frame.
    pub(crate) async fn open(url: &str, connector: Connector) -> Result<Self, Error> {
        time::timeout(OPEN_TIMEOUT, Self::open_inner(url, connector))
            .await
            .map_err(|_| Error::Unavailable)?
    }

    async fn open_inner(url: &str, connector: Connector) -> Result<Self, Error> {
        let uri = url.parse().map_err(|_| Error::Unavailable)?;
        let request = ClientRequestBuilder::new(uri)
            .with_header("X-Signal-Agent", "\"OWA\"")
            .with_header("User-Agent", super::websocket_connection::USER_AGENT);
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME_BYTES))
            .max_frame_size(Some(MAX_FRAME_BYTES));
        let (mut stream, _) = tokio_tungstenite::connect_async_tls_with_config(
            request,
            Some(config),
            false,
            Some(connector),
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        let opened = Instant::now();
        loop {
            match read(&mut stream).await? {
                Frame::Request(id, Request::Address(address)) => {
                    let address = address.ok_or(Error::Protocol)?;
                    stream
                        .send(response(id, 200))
                        .await
                        .map_err(|_| Error::Unavailable)?;
                    return Ok(Self {
                        stream,
                        address,
                        opened,
                    });
                }
                Frame::Request(id, _) => {
                    // Nothing may be delivered before an address exists.
                    let _ = stream.send(response(id, 400)).await;
                    return Err(Error::Protocol);
                }
                Frame::Ignored => (),
                Frame::Closed => return Err(Error::Unavailable),
            }
        }
    }

    /// The temporary address a phone sends its sealed request to.
    pub(crate) fn address(&self) -> &str {
        &self.address
    }

    /// Wait for one message, sending keepalives, until `deadline`.
    pub(crate) async fn next(&mut self, deadline: Instant) -> Result<Next, Error> {
        let mut ticks = time::interval_at(Instant::now() + KEEPALIVE, KEEPALIVE);
        loop {
            let frame = tokio::select! {
                frame = read(&mut self.stream) => frame?,
                _ = ticks.tick() => {
                    self.stream.send(keepalive()).await.map_err(|_| Error::Unavailable)?;
                    continue;
                }
                _ = time::sleep_until(deadline) => return Ok(Next::Expired),
            };
            match frame {
                Frame::Request(id, Request::Message(body)) => {
                    return Ok(Next::Message { id, body })
                }
                Frame::Request(id, Request::Oversize) => return Ok(Next::Oversize { id }),
                Frame::Request(id, Request::Address(_) | Request::Unknown) => {
                    self.stream
                        .send(response(id, 400))
                        .await
                        .map_err(|_| Error::Unavailable)?;
                }
                Frame::Ignored => (),
                Frame::Closed => return Ok(Next::Closed),
            }
        }
    }

    /// Acknowledge a delivered message, then close: an address carries one
    /// message, and Signal closes its side after the acknowledgement anyway.
    pub(crate) async fn finish(mut self, id: Option<u64>, status: u32) {
        let _ = time::timeout(Duration::from_secs(5), async {
            let _ = self.stream.send(response(id, status)).await;
            let _ = self.stream.close(None).await;
        })
        .await;
    }

    pub(crate) async fn close(mut self) {
        let _ = time::timeout(Duration::from_secs(5), self.stream.close(None)).await;
    }
}

pub(crate) enum Event<'a> {
    /// A new address replaced the previous one; the QR must be redrawn.
    Address(&'a str),
    /// A delivered request was rejected; the session remains open.
    Rejected(&'static str),
}

#[derive(Debug, PartialEq)]
pub(crate) enum Outcome {
    /// pairing/v1 accepted the request; this is its sealed response.
    Accepted(Value),
    /// The session ended without an accepted request.
    Failed(&'static str),
}

/// Codes after which this session can never accept a request. Both come from
/// this listener's own session row. `invalid_session` is not one: a request
/// naming another session gets it before any lookup, and anyone holding the
/// QR could send one. The listener's session watch ends the run when its own
/// session becomes unknown or unusable.
fn terminal(code: &str) -> bool {
    matches!(code, "session_expired" | "session_consumed")
}

/// Open addresses one after another until `submit` accepts a request, the
/// session ends, or `deadline` passes. `socket` is the already announced first
/// address; `emit` is told about every later address and every rejection.
pub(crate) async fn drive<S, F>(
    url: &str,
    connector: &Connector,
    socket: ProvisioningSocket,
    deadline: Instant,
    mut submit: S,
    mut emit: impl FnMut(Event<'_>),
) -> Outcome
where
    S: FnMut(Vec<u8>) -> F,
    F: Future<Output = Result<Value, &'static str>>,
{
    let mut socket = socket;
    let mut addresses = 1;
    loop {
        let opened = socket.opened;
        match socket.next(deadline).await {
            Ok(Next::Message { id, body }) => {
                // The request is durable (or rejected) before Signal sees an ACK.
                let result = submit(body).await;
                socket.finish(id, 200).await;
                match result {
                    Ok(response) => return Outcome::Accepted(response),
                    Err(code) if terminal(code) => return Outcome::Failed(code),
                    Err(code) => emit(Event::Rejected(code)),
                }
            }
            Ok(Next::Oversize { id }) => {
                socket.finish(id, 413).await;
                emit(Event::Rejected("input_too_large"));
            }
            Ok(Next::Expired) => {
                socket.close().await;
                return Outcome::Failed("session_expired");
            }
            Ok(Next::Closed) | Err(_) => (),
        }
        if addresses >= MAX_ADDRESSES {
            return Outcome::Failed("signal_unavailable");
        }
        // Do not spin when Signal (or something in between) closes at once.
        if opened.elapsed() < Duration::from_secs(5) {
            time::sleep(Duration::from_secs(1)).await;
        }
        socket = match reopen(url, connector, deadline).await {
            Ok(socket) => socket,
            Err(outcome) => return outcome,
        };
        addresses += 1;
        emit(Event::Address(socket.address()));
    }
}

async fn reopen(
    url: &str,
    connector: &Connector,
    deadline: Instant,
) -> Result<ProvisioningSocket, Outcome> {
    for attempt in 0..CONNECT_ATTEMPTS {
        if Instant::now() >= deadline {
            return Err(Outcome::Failed("session_expired"));
        }
        if attempt > 0 {
            time::sleep_until(deadline.min(Instant::now() + Duration::from_secs(1 << attempt)))
                .await;
        }
        let opened = tokio::select! {
            opened = ProvisioningSocket::open(url, connector.clone()) => opened,
            _ = time::sleep_until(deadline) => return Err(Outcome::Failed("session_expired")),
        };
        if let Ok(socket) = opened {
            return Ok(socket);
        }
    }
    Err(Outcome::Failed("signal_unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::{net::TcpListener, sync::mpsc};

    type Peer = WebSocketStream<TcpStream>;

    fn connector() -> Connector {
        // Plain ws:// test URLs never use it; production passes the pinned one.
        super::super::tls::build_tls_connector().unwrap()
    }

    fn request(verb: &str, path: &str, body: Option<Vec<u8>>, id: u64) -> tungstenite::Message {
        let message = WebSocketMessage {
            r#type: Some(Type::Request as i32),
            response: None,
            request: Some(WebSocketRequestMessage {
                verb: Some(verb.into()),
                path: Some(path.into()),
                body,
                headers: vec!["X-Signal-Timestamp:1".into()],
                id: Some(id),
            }),
        };
        tungstenite::Message::binary(message.encode_to_vec())
    }

    fn address_frame(address: &str, id: u64) -> tungstenite::Message {
        let body = ProvisioningAddress {
            address: Some(address.into()),
        }
        .encode_to_vec();
        request("PUT", "/v1/address", Some(body), id)
    }

    async fn expect_response(peer: &mut Peer, id: u64, status: u32) {
        loop {
            let frame = time::timeout(Duration::from_secs(5), peer.next())
                .await
                .expect("client did not answer")
                .unwrap()
                .unwrap();
            if !frame.is_binary() {
                continue;
            }
            let message = WebSocketMessage::decode(frame.into_data()).unwrap();
            if message.r#type == Some(Type::Request as i32) {
                // A keepalive; the test peer does not need to answer it.
                continue;
            }
            let response = message.response.unwrap();
            assert_eq!(response.id, Some(id));
            assert_eq!(response.status, Some(status));
            return;
        }
    }

    /// Accepts one connection per script, in order, on a loopback listener.
    async fn fake_signal<F, Fut>(script: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: FnOnce(TcpListener) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = url_for(&format!(
            "ws://{}/v1/websocket/",
            listener.local_addr().unwrap()
        ));
        (url, tokio::spawn(script(listener)))
    }

    async fn accept(listener: &TcpListener) -> Peer {
        let (stream, _) = listener.accept().await.unwrap();
        let mut path = String::new();
        let peer = tokio_tungstenite::accept_hdr_async(
            stream,
            |request: &tungstenite::handshake::server::Request,
             response: tungstenite::handshake::server::Response| {
                path = request.uri().path().to_owned();
                assert!(request.headers().get("authorization").is_none());
                Ok(response)
            },
        )
        .await
        .unwrap();
        assert_eq!(path, "/v1/websocket/provisioning/");
        peer
    }

    #[test]
    fn addresses_must_be_short_url_safe_tokens() {
        for valid in [
            "AAAAAAAAAAAAAAAAAAAAAA==",
            "q-_9Zz0aB1cD2eF3gH4iJw==",
            "0c0b5c14-7d7a-4e8b-9d2f-4a1c5e3b2d10",
        ] {
            let body = ProvisioningAddress {
                address: Some(valid.into()),
            }
            .encode_to_vec();
            assert_eq!(parse_address(&body).as_deref(), Some(valid));
        }
        for invalid in [
            String::new(),
            "a/b".into(),
            "a b".into(),
            "a%2F".into(),
            "a\"}".into(),
            "é".into(),
            "a".repeat(MAX_ADDRESS_BYTES + 1),
        ] {
            let body = ProvisioningAddress {
                address: Some(invalid),
            }
            .encode_to_vec();
            assert_eq!(parse_address(&body), None);
        }
        assert_eq!(
            parse_address(&ProvisioningAddress::default().encode_to_vec()),
            None
        );
        assert_eq!(parse_address(b"\xff\xff"), None);
    }

    #[test]
    fn message_bodies_are_bounded_before_any_parsing() {
        let put = |body: Option<Vec<u8>>| WebSocketRequestMessage {
            verb: Some("PUT".into()),
            path: Some("/v1/message".into()),
            body,
            headers: Vec::new(),
            id: Some(1),
        };
        let limit = MAX_REQUEST_BYTES as usize;
        assert!(
            matches!(classify(put(Some(vec![b'x'; limit]))), Request::Message(body) if body.len() == limit)
        );
        assert!(matches!(
            classify(put(Some(vec![b'x'; limit + 1]))),
            Request::Oversize
        ));
        assert!(matches!(classify(put(None)), Request::Message(body) if body.is_empty()));
        let mut other = put(Some(b"{}".to_vec()));
        other.path = Some("/v1/messages".into());
        assert!(matches!(classify(other), Request::Unknown));
        let mut get = put(Some(b"{}".to_vec()));
        get.verb = Some("GET".into());
        assert!(matches!(classify(get), Request::Unknown));
    }

    #[test]
    fn provisioning_url_follows_the_configured_signal_endpoint() {
        assert_eq!(
            url_for("wss://chat.signal.org/v1/websocket/"),
            "wss://chat.signal.org/v1/websocket/provisioning/"
        );
        assert_eq!(
            url_for("wss://chat.staging.signal.org/v1/websocket/"),
            "wss://chat.staging.signal.org/v1/websocket/provisioning/"
        );
    }

    #[tokio::test]
    async fn delivers_exact_bytes_once_and_closes_after_the_ack() {
        let sealed = br#"{"pairing_version":1,"synthetic":"\u00e9 exact bytes"}"#.to_vec();
        let delivered = sealed.clone();
        let (url, server) = fake_signal(move |listener| async move {
            let mut peer = accept(&listener).await;
            peer.send(address_frame("q-_9Zz0aB1cD2eF3gH4iJw==", 7))
                .await
                .unwrap();
            expect_response(&mut peer, 7, 200).await;
            peer.send(request("PUT", "/v1/unknown", None, 8))
                .await
                .unwrap();
            expect_response(&mut peer, 8, 400).await;
            peer.send(request("PUT", "/v1/message", Some(delivered), 9))
                .await
                .unwrap();
            expect_response(&mut peer, 9, 200).await;
            // The client closes the socket after acknowledging.
            let rest = time::timeout(Duration::from_secs(5), async {
                while let Some(Ok(frame)) = peer.next().await {
                    if frame.is_close() {
                        return true;
                    }
                }
                true
            })
            .await;
            assert_eq!(rest, Ok(true));
        })
        .await;
        let socket = ProvisioningSocket::open(&url, connector()).await.unwrap();
        assert_eq!(socket.address(), "q-_9Zz0aB1cD2eF3gH4iJw==");
        let received = Arc::new(Mutex::new(Vec::new()));
        let seen = received.clone();
        let outcome = drive(
            &url,
            &connector(),
            socket,
            Instant::now() + Duration::from_secs(10),
            move |body| {
                seen.lock().unwrap().push(body);
                async { Ok(serde_json::json!({"accepted": true})) }
            },
            |_| panic!("no event expected"),
        )
        .await;
        assert_eq!(
            outcome,
            Outcome::Accepted(serde_json::json!({"accepted": true}))
        );
        assert_eq!(*received.lock().unwrap(), vec![sealed]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn timeout_close_and_rejections_rotate_to_a_new_address() {
        let (url, server) = fake_signal(|listener| async move {
            // Signal's own provisioning timeout closes the first socket.
            let mut first = accept(&listener).await;
            first.send(address_frame("first-address", 1)).await.unwrap();
            expect_response(&mut first, 1, 200).await;
            first.close(None).await.unwrap();
            // Oversize bodies are rejected without reaching pairing.
            let mut second = accept(&listener).await;
            second
                .send(address_frame("second-address", 2))
                .await
                .unwrap();
            expect_response(&mut second, 2, 200).await;
            let oversize = vec![b'{'; MAX_REQUEST_BYTES as usize + 1];
            second
                .send(request("PUT", "/v1/message", Some(oversize), 3))
                .await
                .unwrap();
            expect_response(&mut second, 3, 413).await;
            // A request pairing rejects leaves the session open.
            let mut third = accept(&listener).await;
            third.send(address_frame("third-address", 4)).await.unwrap();
            expect_response(&mut third, 4, 200).await;
            third
                .send(request("PUT", "/v1/message", Some(b"forged".to_vec()), 5))
                .await
                .unwrap();
            expect_response(&mut third, 5, 200).await;
            // A request for another session is rejected; this one stays open.
            let mut fourth = accept(&listener).await;
            fourth
                .send(address_frame("fourth-address", 6))
                .await
                .unwrap();
            expect_response(&mut fourth, 6, 200).await;
            fourth
                .send(request(
                    "PUT",
                    "/v1/message",
                    Some(b"other-session".to_vec()),
                    7,
                ))
                .await
                .unwrap();
            expect_response(&mut fourth, 7, 200).await;
            // A terminal rejection ends the session.
            let mut fifth = accept(&listener).await;
            fifth.send(address_frame("fifth-address", 8)).await.unwrap();
            expect_response(&mut fifth, 8, 200).await;
            fifth
                .send(request("PUT", "/v1/message", Some(b"late".to_vec()), 9))
                .await
                .unwrap();
            expect_response(&mut fifth, 9, 200).await;
        })
        .await;
        let socket = ProvisioningSocket::open(&url, connector()).await.unwrap();
        let mut events = Vec::new();
        let submitted = Arc::new(Mutex::new(Vec::new()));
        let seen = submitted.clone();
        let outcome = drive(
            &url,
            &connector(),
            socket,
            Instant::now() + Duration::from_secs(30),
            move |body| {
                seen.lock().unwrap().push(body.clone());
                async move {
                    Err(match body.as_slice() {
                        b"forged" => "invalid_envelope",
                        b"other-session" => "invalid_session",
                        _ => "session_consumed",
                    })
                }
            },
            |event| {
                events.push(match event {
                    Event::Address(address) => format!("address:{address}"),
                    Event::Rejected(code) => format!("rejected:{code}"),
                })
            },
        )
        .await;
        assert_eq!(outcome, Outcome::Failed("session_consumed"));
        assert_eq!(
            events,
            [
                "address:second-address",
                "rejected:input_too_large",
                "address:third-address",
                "rejected:invalid_envelope",
                "address:fourth-address",
                "rejected:invalid_session",
                "address:fifth-address",
            ]
        );
        assert_eq!(
            *submitted.lock().unwrap(),
            vec![
                b"forged".to_vec(),
                b"other-session".to_vec(),
                b"late".to_vec()
            ]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn deadline_closes_the_socket_without_submitting() {
        let (closed_tx, mut closed_rx) = mpsc::channel(1);
        let (url, server) = fake_signal(move |listener| async move {
            let mut peer = accept(&listener).await;
            peer.send(address_frame("expiring-address", 1))
                .await
                .unwrap();
            expect_response(&mut peer, 1, 200).await;
            while let Some(Ok(frame)) = peer.next().await {
                if frame.is_close() {
                    break;
                }
            }
            closed_tx.send(()).await.unwrap();
        })
        .await;
        let socket = ProvisioningSocket::open(&url, connector()).await.unwrap();
        let outcome = drive(
            &url,
            &connector(),
            socket,
            Instant::now() + Duration::from_millis(300),
            |_| async { panic!("nothing may be submitted") },
            |_| panic!("no event expected"),
        )
        .await;
        assert_eq!(outcome, Outcome::Failed("session_expired"));
        time::timeout(Duration::from_secs(5), closed_rx.recv())
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_or_missing_address_fails_to_open() {
        let (url, server) = fake_signal(|listener| async move {
            let mut peer = accept(&listener).await;
            peer.send(address_frame("bad/address", 1)).await.unwrap();
            let mut peer = accept(&listener).await;
            peer.send(request("PUT", "/v1/message", Some(b"{}".to_vec()), 2))
                .await
                .unwrap();
            expect_response(&mut peer, 2, 400).await;
            let peer = accept(&listener).await;
            drop(peer);
        })
        .await;
        for expected in [Error::Protocol, Error::Protocol, Error::Unavailable] {
            assert_eq!(
                ProvisioningSocket::open(&url, connector()).await.err(),
                Some(expected)
            );
        }
        server.await.unwrap();
        // Nothing listens on the closed port any more.
        assert_eq!(
            ProvisioningSocket::open(&url, connector()).await.err(),
            Some(Error::Unavailable)
        );
    }

    #[tokio::test]
    async fn answers_keepalive_responses_and_keeps_waiting() {
        let (url, server) = fake_signal(|listener| async move {
            let mut peer = accept(&listener).await;
            peer.send(address_frame("keepalive-address", 1))
                .await
                .unwrap();
            expect_response(&mut peer, 1, 200).await;
            // An unsolicited response (as to a keepalive) is ignored.
            let message = WebSocketMessage {
                r#type: Some(Type::Response as i32),
                request: None,
                response: Some(WebSocketResponseMessage {
                    id: Some(1),
                    status: Some(200),
                    message: Some("OK".into()),
                    headers: Vec::new(),
                    body: None,
                }),
            };
            peer.send(tungstenite::Message::binary(message.encode_to_vec()))
                .await
                .unwrap();
            peer.send(tungstenite::Message::Ping(vec![1].into()))
                .await
                .unwrap();
            peer.send(request("PUT", "/v1/message", Some(b"{}".to_vec()), 2))
                .await
                .unwrap();
            expect_response(&mut peer, 2, 200).await;
        })
        .await;
        let mut socket = ProvisioningSocket::open(&url, connector()).await.unwrap();
        let next = socket
            .next(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(
            next,
            Next::Message {
                id: Some(2),
                body: b"{}".to_vec()
            }
        );
        socket.finish(Some(2), 200).await;
        server.await.unwrap();
    }
}
