use async_trait::async_trait;
use eyre::{eyre, Result};
use futures_channel::mpsc;
use prost::Message;
use std::{
    fmt::{Display, Formatter},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{sync::mpsc as websocket_mpsc, time};
use tokio_tungstenite::tungstenite;

use super::{
    proto_signalservice::Envelope,
    proto_websocketresources::{
        web_socket_message::Type, WebSocketMessage, WebSocketRequestMessage,
        WebSocketResponseMessage,
    },
};
use super::{
    tls,
    websocket_connection::{self, WebSocketConnection},
};
use crate::{
    config, control,
    db::Connection,
    enrollment, pairing, pairing_transport, push,
    push_store::{PushStore, StoreError},
    remote_erase,
    utils::post_allowed,
};

const PUSH_TIMEOUT: Duration = Duration::from_secs(1);
const DELIVERY_CHECK_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(Debug)]
pub struct Channels {
    ws_tx: Option<websocket_mpsc::Sender<tungstenite::Message>>,
    // Retain one sender: cloning futures senders per notification can keep
    // acquiring reserved slots and defeat a nominally bounded metrics queue.
    pub on_message_tx: Option<Mutex<mpsc::Sender<u32>>>,
    pub on_push_tx: Option<Mutex<mpsc::Sender<u32>>>,
    pub on_reconnection_tx: Option<Mutex<mpsc::Sender<u32>>>,
}

impl Channels {
    fn none() -> Self {
        Self {
            ws_tx: None,
            on_message_tx: None,
            on_push_tx: None,
            on_reconnection_tx: None,
        }
    }
}

fn metric_tick(sender: &Option<Mutex<mpsc::Sender<u32>>>) {
    if let Some(sender) = sender {
        if let Ok(mut sender) = sender.try_lock() {
            let _ = sender.try_send(1);
        }
    }
}

#[derive(Debug)]
pub enum Error {
    /// Signal itself rejected the linked-device credentials. Provider outcomes
    /// can never construct this error and never authorize unlinking a device.
    RegistrationRemoved,
}
impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}
impl std::error::Error for Error {}

// No Debug: this object holds a linked-device credential and endpoint token.
pub struct SignalWebSocket {
    original: Connection,
    // A control update keeps Signal credentials but changes the endpoint used
    // by this socket's exact-tuple guard before the next message is processed.
    current_endpoint: Mutex<String>,
    // Captured before connecting and never refreshed from an incoming message.
    // Private imports replace it; control updates only replace the endpoint.
    private_generation: Option<String>,
    encrypted_mode: bool,
    creds: String,
    push_endpoint: url::Url,
    pub channels: Channels,
    push_instant: Arc<Mutex<Instant>>,
    last_keepalive: Arc<Mutex<Instant>>,
}

#[async_trait(?Send)]
impl WebSocketConnection for SignalWebSocket {
    fn get_url(&self) -> &str {
        config::get_ws_endpoint()
    }
    fn get_creds(&self) -> &str {
        &self.creds
    }
    fn get_websocket_tx(&self) -> &Option<websocket_mpsc::Sender<tungstenite::Message>> {
        &self.channels.ws_tx
    }
    fn set_websocket_tx(&mut self, tx: Option<websocket_mpsc::Sender<tungstenite::Message>>) {
        self.channels.ws_tx = tx;
    }
    fn get_last_keepalive(&self) -> Arc<Mutex<Instant>> {
        self.last_keepalive.clone()
    }

    async fn on_message(&self, message: WebSocketMessage) -> Result<()> {
        if let Some(type_int) = message.r#type {
            match Type::try_from(type_int) {
                Ok(Type::Response) => self.on_response(message.response)?,
                Ok(Type::Request) => self.on_request(message.request).await?,
                _ => (),
            }
        }
        Ok(())
    }
}

impl SignalWebSocket {
    pub fn new(
        uuid: &str,
        device_id: u32,
        password: &str,
        raw_endpoint: &str,
        encrypted_mode: bool,
        private_generation: Option<String>,
    ) -> Result<Self> {
        if encrypted_mode != private_generation.is_some() {
            return Err(eyre!("invalid_connection_generation"));
        }
        let push_endpoint = url::Url::parse(raw_endpoint).map_err(|_| eyre!("invalid_endpoint"))?;
        let now = Instant::now();
        Ok(Self {
            // Retain the exact original text; URL normalization must not alter
            // the tuple used by guards against callbacks from obsolete sockets.
            original: Connection::new(
                uuid.to_owned(),
                device_id,
                password.to_owned(),
                raw_endpoint.to_owned(),
            ),
            current_endpoint: Mutex::new(raw_endpoint.to_owned()),
            private_generation,
            encrypted_mode,
            creds: format!("{uuid}.{device_id}:{password}"),
            push_endpoint,
            channels: Channels::none(),
            push_instant: Arc::new(Mutex::new(now.checked_sub(PUSH_TIMEOUT).unwrap_or(now))),
            last_keepalive: Arc::new(Mutex::new(now)),
        })
    }

    pub async fn connection_loop(&mut self) -> Result<()> {
        let mut count: u64 = 0;
        loop {
            let start = Instant::now();
            *self
                .last_keepalive
                .lock()
                .map_err(|_| eyre!("state_unavailable"))? = start;
            if let Err(error) = self
                .connect(tls::build_tls_connector().map_err(|_| eyre!("signal_tls_unavailable"))?)
                .await
            {
                if let Some(tungstenite::Error::Http(response)) =
                    error.downcast_ref::<tungstenite::Error>()
                {
                    if response.status() == 403 {
                        return Err(eyre!(Error::RegistrationRemoved));
                    }
                    log::debug!("signal_http_error");
                } else if let Some(websocket_connection::Error::ConnectedElseWhere) =
                    error.downcast_ref::<websocket_connection::Error>()
                {
                    self.push_delivery_check().await?;
                } else {
                    log::debug!("signal_connection_error");
                }
            }
            if start.elapsed() > Duration::from_secs(60) {
                count = 0;
            }
            metric_tick(&self.channels.on_reconnection_tx);
            count = (count + 1).min(30);
            time::sleep(Duration::from_secs(count * 10)).await;
        }
    }

    fn on_response(&self, response: Option<WebSocketResponseMessage>) -> Result<()> {
        if response.is_some() {
            *self
                .last_keepalive
                .lock()
                .map_err(|_| eyre!("state_unavailable"))? = Instant::now();
        }
        Ok(())
    }

    async fn on_request(&self, request: Option<WebSocketRequestMessage>) -> Result<()> {
        if let Some(request) = request {
            if let Some(envelope) = self.request_to_envelope(request).await? {
                metric_tick(&self.channels.on_message_tx);
                if self.waiting_timeout_reached()? && envelope.urgent() {
                    self.send_push().await?;
                }
            }
        }
        Ok(())
    }

    async fn request_to_envelope(
        &self,
        request: WebSocketRequestMessage,
    ) -> Result<Option<Envelope>> {
        if !self.is_signal_service_envelope(&request) {
            return Ok(None);
        }
        let envelope = match request.body.as_deref() {
            None => Some(Envelope {
                urgent: Some(false),
                ..Envelope::default()
            }),
            Some(body) => Envelope::decode(body).ok(),
        };
        let content = envelope
            .as_ref()
            .and_then(|envelope| envelope.content.as_deref());
        let is_pairing = content.is_some_and(pairing_transport::is_frame);
        let is_remote_offer = content.is_some_and(control::is_remote_offer);
        let is_control =
            is_pairing || is_remote_offer || content.is_some_and(control::is_candidate);
        if is_pairing {
            // Like control frames, recognized pairing frames never wake the
            // phone, and an accepted enrollment is durable before the ACK.
            self.apply_pairing(envelope.as_ref().expect("recognized_pairing_envelope"))
                .await?;
        } else if is_remote_offer {
            self.apply_remote_offer(content.expect("recognized_offer_content"))?;
        } else if is_control {
            // Source, type and urgent are untrusted. Recognize the marker even
            // for malformed/forged frames, so they never become urgent wakes.
            self.apply_control(
                envelope
                    .as_ref()
                    .and_then(|envelope| envelope.content.as_deref())
                    .expect("recognized_control_content"),
            )
            .await?;
        }
        // An accepted control transaction (including its confirmation) must be
        // durable before this ACK can enter the websocket writer's queue.
        self.send_response(self.create_websocket_response(&request))
            .await?;
        Ok(if is_control { None } else { envelope })
    }

    pub(crate) fn current_connection(&self) -> Result<Connection> {
        Ok(Connection::new(
            self.original.uuid.clone(),
            self.original.device_id,
            self.original.password.clone(),
            self.current_endpoint
                .lock()
                .map_err(|_| eyre!("state_unavailable"))?
                .clone(),
        ))
    }

    async fn apply_control(&self, bytes: &[u8]) -> Result<()> {
        if !self.encrypted_mode || !config::is_uuid_valid(&self.original.uuid) {
            return Ok(());
        }
        let co = self.current_connection()?;
        let Some(generation) = self.private_generation.as_deref() else {
            return Ok(());
        };
        if bytes.get(17) == Some(&4) {
            let Some(receiver) = control::receiver_id(bytes) else {
                return Ok(());
            };
            return self
                .apply_receiver_control(&co, generation, &receiver, bytes)
                .await;
        }
        let context = PushStore::open(config::get_db())
            .and_then(|store| store.control_context_for_connection(&co, generation))
            .map_err(|_| eyre!("control_state_unavailable"))?;
        let Some(context) = context else {
            return Ok(());
        };
        let Some(update) = control::decrypt(bytes, &co.uuid, co.device_id, &context.control_key)
        else {
            return Ok(());
        };
        let mut subscription = context.subscription;
        subscription.endpoint = update.subscription.endpoint;
        subscription.p256dh = update.subscription.p256dh;
        subscription.auth = update.subscription.auth;
        subscription.subscription_epoch = update.subscription_epoch;
        if subscription.validate().is_err()
            || !config::is_endpoint_valid(&subscription.endpoint).await
        {
            return Ok(());
        }
        let confirmation = push::new_event(&subscription, "status", Some("subscription_updated"))
            .map_err(|_| eyre!("control_state_unavailable"))?;
        let result = PushStore::open(config::get_db()).and_then(|mut store| {
            store.apply_endpoint_update(
                &co,
                generation,
                &context.control_key,
                &subscription,
                &update.digest,
                &confirmation,
                confirmation.issued_at,
            )
        });
        match result {
            Ok(_) => {
                *self
                    .current_endpoint
                    .lock()
                    .map_err(|_| eyre!("state_unavailable"))? = subscription.endpoint;
                Ok(())
            }
            // A transient storage/capacity failure must not acknowledge and
            // lose an otherwise valid update. The whole transaction rolled back.
            Err(
                StoreError::StateUnavailable | StoreError::QueueFull | StoreError::CapacityExceeded,
            ) => Err(eyre!("control_state_unavailable")),
            // Replays, obsolete sockets and rejected policy/schema changes
            // cannot mutate state or wake the phone; discard them with an ACK.
            Err(_) => Ok(()),
        }
    }

    /// A sealed `add_receiver` request sent by a device of this account to
    /// this bridge. Only sessions bound to this account and bridge generation
    /// are eligible; `pair_bridge` requests are refused before any lookup.
    async fn apply_pairing(&self, envelope: &Envelope) -> Result<()> {
        let Some(generation) = self.private_generation.as_deref() else {
            return Ok(());
        };
        if !self.encrypted_mode || !config::is_uuid_valid(&self.original.uuid) {
            return Ok(());
        }
        let request = match pairing_transport::bridge_request(
            envelope.source_service_id_binary.as_deref(),
            envelope.content.as_deref().unwrap_or_default(),
            &self.original.uuid,
        ) {
            Ok(request) => request,
            Err(code) => {
                log::debug!("pairing_frame_rejected {code}");
                return Ok(());
            }
        };
        let channel = pairing::Channel::SignalBridge {
            account: &self.original.uuid,
            generation,
        };
        match pairing::submit_via(request, channel).await {
            Ok(_) => {
                log::info!("pairing_frame_accepted");
                Ok(())
            }
            // Leave the frame unacknowledged so Signal redelivers it; the
            // session's deadline bounds how long a retry can still succeed.
            Err(enrollment::Error(code @ ("state_unavailable" | "queue_full"))) => {
                log::warn!("pairing_frame_deferred {code}");
                Err(eyre!("pairing_state_unavailable"))
            }
            Err(enrollment::Error(code)) => {
                log::warn!("pairing_frame_rejected {code}");
                Ok(())
            }
        }
    }

    async fn apply_receiver_control(
        &self,
        co: &Connection,
        generation: &str,
        receiver: &str,
        bytes: &[u8],
    ) -> Result<()> {
        let context = PushStore::open(config::get_db())
            .and_then(|store| store.receiver_control(co, generation, receiver))
            .map_err(|_| eyre!("control_state_unavailable"))?;
        let Some(context) = context else {
            return Ok(());
        };
        let Some(update) = control::decrypt_for_receiver(
            bytes,
            &co.uuid,
            co.device_id,
            Some(receiver),
            &context.key,
        ) else {
            return Ok(());
        };
        // Check the full subscription grammar before any destination lookup.
        let mut candidate = context.subscription.clone();
        candidate.endpoint.clone_from(&update.subscription.endpoint);
        candidate.p256dh.clone_from(&update.subscription.p256dh);
        candidate.auth.clone_from(&update.subscription.auth);
        candidate.subscription_epoch = update.subscription_epoch;
        if candidate.validate().is_err() || !config::is_endpoint_valid(&candidate.endpoint).await {
            return Ok(());
        }
        match PushStore::open(config::get_db()).and_then(|mut store| {
            store.apply_receiver_control(
                co,
                generation,
                receiver,
                &context.key,
                &update,
                push::now(),
            )
        }) {
            Err(
                StoreError::StateUnavailable | StoreError::QueueFull | StoreError::CapacityExceeded,
            ) => Err(eyre!("control_state_unavailable")),
            _ => Ok(()),
        }
    }

    /// Stores a phone's remote lock/erase offer. Signal is only the first
    /// carrier: the resulting pairing does not depend on this connection.
    fn apply_remote_offer(&self, bytes: &[u8]) -> Result<()> {
        if !self.encrypted_mode || !config::is_uuid_valid(&self.original.uuid) {
            return Ok(());
        }
        let (Some(generation), Some(receiver)) = (
            self.private_generation.as_deref(),
            control::remote_offer_receiver(bytes),
        ) else {
            return Ok(());
        };
        let co = self.current_connection()?;
        let context = PushStore::open(config::get_db())
            .and_then(|store| store.receiver_control(&co, generation, &receiver))
            .map_err(|_| eyre!("control_state_unavailable"))?;
        let Some(offer) = context.and_then(|context| {
            control::decrypt_remote_offer(bytes, &co.uuid, co.device_id, &receiver, &context.key)
        }) else {
            return Ok(());
        };
        match remote_erase::receive_offer(
            std::path::Path::new(config::get_db()),
            &offer,
            Some(&co.uuid),
            push::now(),
        ) {
            // Leave it unacknowledged so that Signal delivers it again.
            Err("state_unavailable") => Err(eyre!("control_state_unavailable")),
            Err(code) => {
                log::warn!("remote_offer_rejected {code}");
                Ok(())
            }
            Ok(_) => Ok(()),
        }
    }

    fn is_signal_service_envelope(&self, request: &WebSocketRequestMessage) -> bool {
        request.verb.as_deref() == Some("PUT") && request.path.as_deref() == Some("/api/v1/message")
    }

    fn create_websocket_response(
        &self,
        request: &WebSocketRequestMessage,
    ) -> WebSocketResponseMessage {
        let (status, message) = if self.is_signal_service_envelope(request) {
            (200, "OK")
        } else {
            (400, "Unknown")
        };
        WebSocketResponseMessage {
            id: request.id,
            status: Some(status),
            message: Some(message.into()),
            headers: Vec::new(),
            body: None,
        }
    }

    async fn send_push(&self) -> Result<()> {
        *self
            .push_instant
            .lock()
            .map_err(|_| eyre!("state_unavailable"))? = Instant::now();
        let attempted = if self.encrypted_mode {
            let generation = self
                .private_generation
                .as_deref()
                .ok_or_else(|| eyre!("state_unavailable"))?;
            let queued =
                push::enqueue_for_connection(&self.current_connection()?, generation, "wake", None);
            // Independently authorized by the stored Molly route and socket generation.
            // A failed encrypted delivery can never select a plaintext destination.
            let molly = push::wake_molly(&self.original.uuid, generation)
                .await
                .unwrap_or(false);
            queued.map_err(|_| eyre!("push_enqueue_failed"))? || molly
        } else {
            // Keep the legacy authorization and bounded provider request in
            // one SQLite writer transaction, shared with encrypted imports.
            push::with_legacy_dispatch(&self.original, || {
                post_allowed::post_legacy_wake(self.push_endpoint.clone())
            })
            .await
            .map_err(|_| eyre!("state_unavailable"))?
            .is_some()
        };
        if attempted {
            metric_tick(&self.channels.on_push_tx);
        }
        Ok(())
    }

    async fn push_delivery_check(&self) -> Result<()> {
        if !self.encrypted_mode {
            return Ok(());
        }
        {
            let mut instant = self
                .push_instant
                .lock()
                .map_err(|_| eyre!("state_unavailable"))?;
            if instant.elapsed() < DELIVERY_CHECK_TIMEOUT {
                return Ok(());
            }
            *instant = Instant::now();
        }
        let _ = push::enqueue_for_connection(
            &self.current_connection()?,
            self.private_generation
                .as_deref()
                .ok_or_else(|| eyre!("state_unavailable"))?,
            "status",
            Some("connection_conflict"),
        )
        .map_err(|_| eyre!("push_enqueue_failed"))?;
        Ok(())
    }

    fn waiting_timeout_reached(&self) -> Result<bool> {
        Ok(self
            .push_instant
            .lock()
            .map_err(|_| eyre!("state_unavailable"))?
            .elapsed()
            > PUSH_TIMEOUT)
    }
}

#[cfg(all(test, unix))]
#[path = "control_tests.rs"]
mod control_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{FutureExt, StreamExt};

    #[tokio::test]
    async fn closed_writer_propagates_from_envelope_acknowledgement() {
        let mut connection = SignalWebSocket::new(
            "11111111-1111-4111-8111-111111111111",
            2,
            "synthetic-password-only",
            "https://push.example.test/synthetic",
            true,
            Some("synthetic-generation".into()),
        )
        .unwrap();
        let (sender, receiver) = websocket_mpsc::channel(64);
        connection.set_websocket_tx(Some(sender));
        drop(receiver);
        let result = connection
            .request_to_envelope(WebSocketRequestMessage {
                verb: Some("PUT".into()),
                path: Some("/api/v1/message".into()),
                body: None,
                headers: Vec::new(),
                id: Some(42),
            })
            .await;
        assert_eq!(result.unwrap_err().to_string(), "WriterClosed");
    }

    #[test]
    fn immutable_mode_and_exact_raw_endpoint_are_preserved() {
        let raw = "https://EXAMPLE.test:443";
        let connection = SignalWebSocket::new(
            "synthetic-id",
            2,
            "synthetic-password",
            raw,
            true,
            Some("synthetic-generation".into()),
        )
        .unwrap();
        assert_eq!(connection.original.endpoint, raw);
        assert_ne!(connection.push_endpoint.as_str(), raw);
        assert!(connection.encrypted_mode);
        assert_eq!(
            connection.private_generation.as_deref(),
            Some("synthetic-generation")
        );
        assert!(
            SignalWebSocket::new("synthetic-id", 2, "synthetic-password", raw, true, None).is_err()
        );
    }

    #[tokio::test]
    async fn repeated_metrics_do_not_gain_new_reserved_sender_slots() {
        // futures buffer31 plus its one retained sender slot = exactly32.
        let (sender, mut receiver) = mpsc::channel(31);
        let sender = Some(Mutex::new(sender));
        for _ in 0..10_000 {
            metric_tick(&sender);
        }
        let mut received = 0;
        while let Some(Some(value)) = receiver.next().now_or_never() {
            assert_eq!(value, 1);
            received += 1;
        }
        assert_eq!(received, 32);
        metric_tick(&sender);
        assert_eq!(receiver.next().now_or_never(), Some(Some(1)));
    }
}
