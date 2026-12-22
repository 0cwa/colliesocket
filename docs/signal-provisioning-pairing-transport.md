# Signal-Native Pairing Transport Spec

**Status:** the CollieSocket side is implemented ([#47](https://github.com/0cwa/colliesocket/pull/47)). The authoritative host interface (exact command, events, exit codes, QR shapes and bridge-frame sending rules) is [signal-pairing-transport-interface.md](signal-pairing-transport-interface.md); where this spec differs from it, the interface doc wins.

## Goal

Replace the brittle local-LAN HTTP pairing listener (`http://<lan-ip>:<ephemeral>/pairing/v1/submit`) with **outbound-only Signal channels** so 1-scan QR pairing works:

- Behind strict host firewalls (e.g., secureblue / FedoraWorkstation) and NAT
- Over cellular, guest Wi-Fi, or different networks (no "trusted network" requirement)
- Without requiring a user-hosted tunnel or Collie-operated rendezvous server
- With **every** UnifiedPush distributor (ntfy, Sunup, Cheogram, Collie Fetch, etc.)

The cryptographic [pairing/v1](../contracts/pairing/v1/README.md) contract (`Offer`, X25519 + HKDF-SHA256 + AES-256-GCM transcript, and sealed request) stays **unchanged**. Only the outer delivery transport changes.

---

## Architecture Overview

| Intent | Device Role | Transport Channel | Direction | Inbound Ports |
|---|---|---|---|---|
| `pair_bridge` (v3) | Primary phone | Signal provisioning WebSocket (`wss://chat.signal.org/v1/websocket/provisioning/` + `PUT /v1/provisioning/{uuid}`) | Outbound from both sides | None |
| `add_receiver` (v4) | Linked Android device | Direct Signal message to `(selfAci, bridgeDeviceId)` over existing CollieSocket Signal WebSocket | Outbound from both sides | None |
| Either (fallback) | Any | Offline Share / Paste sealed request (already implemented) | Manual copy/share | None |

---

## 1. Primary Phone Pairing (`pair_bridge`) via Signal Provisioning WebSocket

### Sequence

1. **CollieSocket / Pack opens an outbound provisioning WebSocket:**
   - Connects to `wss://chat.signal.org/v1/websocket/provisioning/` using CollieSocket's pinned Signal root CA (`src/ws/tls.rs`).
   - Signal's server sends a `ProvisioningAddress` frame containing a temporary address. It is an opaque base64url token, not a UUID, and Signal closes the socket after 90 s, so the listener reconnects and Pack redraws the QR with the new address.
   - CollieSocket creates a normal `pairing/v1` offer (`intent = "pair_bridge"`, `ttl` 300 s by default, at most 600 s).
2. **QR payload (`collie_pairing_transport: 2`):**
   ```json
   {
     "collie_pairing_transport": 2,
     "signal_provisioning_uuid": "<uuid-from-signal>",
     "offer": { "...exact pairing/v1 Offer..." }
   }
   ```
   - No `submit_url` is needed (optional `submit_url` may still be omitted; if a Pack HTTPS tunnel is active, `submit_url` can optionally be included, used only as a fallback after a Signal failure).
3. **Phone scans, consents, and seals:**
   - Collie IM validates `offer` with the unchanged `PairingV1.parseOffer` parser.
   - After explicit user approval, Collie IM registers the selected UnifiedPush distributor with `offer.vapid_public_key`, provisions the push-only linked device (`device_id` + `password`), and seals the v3 enrollment with `PairingV1.seal(...)`.
   - Collie IM **never** sends Signal identity private keys, profile keys, or backup keys.
4. **Phone delivers the sealed request via `PUT /v1/provisioning/{uuid}`:**
   - Uses Signal's authenticated WebSocket (`WebSocketRequestMessage.put("/v1/provisioning/${uuid.urlEncode()}", ProvisioningMessage(base64(sealed.json)))`, matching `ProvisioningApi.kt`).
   - Signal's server forwards the opaque base64 `body` over the open provisioning WebSocket to CollieSocket and returns `204`/`200` to the phone.
   - If Signal returns `404` (socket closed/expired) or `429`/network error, Collie IM falls back immediately to the existing **Share pairing request** dialog.
5. **CollieSocket imports and confirms:**
   - CollieSocket receives the raw request bytes (Signal base64-decodes `body`) as one `PUT /v1/message` on the provisioning WebSocket, enforces the 11,264-byte `PairingV1` request limit, and feeds the exact JSON bytes into `pairing::submit`.
   - CollieSocket closes the provisioning WebSocket immediately after consuming the session (or on expiry/cancel).
   - On success, CollieSocket connects to Signal as the new bridge device and sends an **encrypted v3 confirmation push** through the phone's UnifiedPush distributor, completing pairing on the phone.
   - On error (e.g., `invalid_endpoint` from `allowed_endpoints`), Pack displays the structured `pairing/v1` error code immediately on screen.

---

## 2. Linked Android Device Pairing (`add_receiver`) via Existing Signal Bridge

Linked devices may be rejected by Signal's `/v1/provisioning/{uuid}` endpoint (which is intended for primary-device linking). Because a bridge device (`bridgeDeviceId >= 2`) is **already** connected to Signal for `add_receiver`:

1. **QR payload (`collie_pairing_transport: 3`, superseding transport 2 for `add_receiver`):**
   ```json
   {
     "collie_pairing_transport": 3,
     "bridge_device_id": 2,
     "signal_bridge_submit": true,
     "account_tag": "<22-char base64url HMAC-SHA256 tag>",
     "offer": { "...exact pairing/v1 Offer with intent=add_receiver..." }
   }
   ```
2. **Phone verifies `account_tag`, seals, and sends directly to the bridge over Signal:**
   - Linked device validates `offer` (`intent == "add_receiver"`) and, for transport 3, checks `account_tag` against its own Signal account ACI in constant time before sending any Signal message (so an account mismatch fails locally even when two accounts share the same `bridge_device_id`).
   - Linked device obtains its UnifiedPush endpoint and seals the v4 receiver enrollment with `PairingV1.seal(...)`.
   - Linked device sends an opaque Signal message addressed to `(selfAci, bridgeDeviceId)` with a distinct framing prefix (`COLLIESOCKET-PAIR\0\x01` + UTF-8 `sealed.json`, max 11,283 bytes)—using the same delivery path as `ControlFrameV4`.
3. **CollieSocket receives, verifies, and confirms:**
   - CollieSocket's existing Signal WebSocket handler recognizes the `COLLIESOCKET-PAIR\0\x01` prefix, verifies the sender is the same account (`selfAci`), enforces the session lookup + `PairingV1` X25519/AES-GCM decryption, and commits the v4 receiver enrollment.
   - CollieSocket sends an **encrypted v4 confirmation push** to the linked device's UnifiedPush endpoint.

---

## 3. Security Properties & Invariants

- **End-to-end confidentiality & authenticity:** Signal's provisioning server and Signal's message relay only see `PairingV1` ciphertext encrypted under the QR's single-use ephemeral X25519 key (`server_public_key`) with full transcript AAD (`T`). Signal cannot read `endpoint`, `p256dh`, `auth`, `control_key`, or `password`.
- **Zero Signal key leakage:** Unlike Signal Desktop linking, Collie IM never places `aciIdentityKeyPrivate`, `pniIdentityKeyPrivate`, `profileKey`, or `masterKey` into the provisioning message.
- **Session binding & single-use:** `session_id`, `expires_at`, and single-use consumption remain enforced atomically under CollieSocket's SQLite writer lock (`pairing::submit`).
- **Asynchronous confirmation:** Because `/v1/provisioning/{uuid}` is one-way, the phone does not receive a synchronous HTTP receipt; route promotion completes only upon receiving the matching encrypted v3/v4 confirmation push (which `PairingV1Coordinator` already requires).
- **Resilience:** Offline **Share / Paste pairing request** stays supported for air-gapped or headless deployments and as an automatic fallback if Signal's provisioning socket is unreachable.

---

## 4. Implementation Plan by Repository

The command, events, exit codes, QR payloads and bridge frame that Pack and Collie IM build against are pinned in [the host interface](signal-pairing-transport-interface.md).

1. **`colliesocket`:**
   - Add an outbound provisioning WebSocket client (`src/ws/provisioning.rs`) reusing `src/ws/tls.rs` (pinned Signal root CA) that obtains a provisioning `uuid`, waits for one bounded payload (`<= 11,264` bytes) until `expires_at` or cancel, and passes it to `pairing::submit`.
   - Add `COLLIESOCKET-PAIR\0\x01` dispatch in `src/ws/signalwebsocket.rs` for `add_receiver` sealed requests from `selfAci`.
   - Expose a CLI/control subcommand (e.g., `colliesocket pairing listen-signal`) or supervisor hook so Collie Pack can drive the session lifecycle without embedding Signal WebSocket logic in Pack.
2. **`collie-pack`:**
   - Use Signal-native transport by default in `create_pairing_transport` instead of binding `local_lan_ip():0`.
   - Remove the temporary local HTTP listener (or gate it behind an explicit CLI `--listen` flag for LAN/offline testing).
   - Keep the "Paste pairing request" fallback visible for air-gapped/headless use.
3. **`collieim-android`:**
   - Extend `PairingTransport.parse` to accept `collie_pairing_transport: 2` (`signal_provisioning_uuid` for `pair_bridge`, `signal_bridge_submit: true` for `add_receiver`).
   - Add `PairingSignalTransport` calling `PUT /v1/provisioning/{uuid}` (primary) or sending `COLLIESOCKET-PAIR\0\x01` to `(selfAci, bridgeDeviceId)` (linked device).
   - Transition straight to `PairingUi.AwaitingPush` upon `200`/`204` / Signal send ack, falling back to `PairingUi.Offline` (Share pairing request) on send failure.
