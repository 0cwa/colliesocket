# CollieSocket

CollieSocket is a downstream fork of [MollySocket](https://github.com/mollyim/mollysocket) for Signal notifications on Collie IM. It also supports Molly as the primary device with opt-in linked Collie receivers. It preserves upstream history, attribution, the `mollysocket` executable and `MOLLY_` configuration compatibility.

## Run, build and test

For self-hosting, use [Collie Pack](https://github.com/0cwa/collie-pack), which runs CollieSocket as an independent sidecar. For direct operation, see the [server operator guide](docs/encrypted-push-server-v1.md) for private enrollment, migration and rollback and the [v2 operator guide](docs/encrypted-push-v2.md) for endpoint updates and recovery. Encrypted enrollments use protected private imports or local pairing, loopback readiness and no plaintext fallback. Legacy wake mode is disabled by default.

The source pins Rust 1.90.0 in `rust-toolchain.toml`. Build and test locally with:

```sh
cargo build --locked --release
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets --no-deps -- -D clippy::correctness -D clippy::suspicious
```

The [image guide](docs/IMAGE.md) explains how to build and smoke-test a local candidate using [Containerfile.colliesocket](Containerfile.colliesocket). Prebuilt `0cwa` GHCR images are not published yet. The root [docker-compose.yml](docker-compose.yml) uses the upstream MollySocket image; it is not the CollieSocket stack.

## Pair from a terminal

Collie Pack is not needed to pair a phone. Add `--qr` and CollieSocket prints the code and the text to copy on standard error, while standard output stays the same JSON:

```sh
mollysocket -c CONFIG pairing listen-signal --host-label "Home bridge" --qr
mollysocket -c CONFIG pairing listen-signal --host-label "Home bridge" --qr \
  --intent add_receiver --account-id ACI
```

`enrollment status` shows the account ID. Without Signal, use `pairing create --qr` and then `pairing submit --stdin`. In a container, run these through `exec` with a terminal (leave out `-T`), so that the width can be read and Ctrl-C cancels. See [what `--qr` draws](docs/signal-pairing-transport-interface.md#showing-the-code-in-a-terminal).

## Offer a backup to a connected phone

If [Collie Barkup](https://github.com/0cwa/collie-barkup) runs too, a phone that is already connected can get its backup code without a second scan. It needs a version of Collie that supports this, and Barkup must run with `BARKUP_PHONE_PORT=18083` as in [its README](https://github.com/0cwa/collie-barkup#private-phone-pairing):

```sh
docker exec barkup /collie-barkup pair create --phone |
  docker exec -i colliesocket mollysocket -c CONFIG backup offer --account-id ACI --stdin
```

The phone asks for the `confirmation_code` that the command prints, and connects only when it matches. If this machine is less trusted than the backup server, scan Barkup's QR code instead.

With several phones, add `--receiver-id`; the error lists the choices. The offer is sent once and never stored. `provider_accepted` does not show that the phone received it. If nothing appears, unlock Collie and run the command again. See [the contract](contracts/backup-offer/v1/README.md).

## Contracts and validation

Versioned interfaces and fixtures cover encrypted push [v1](contracts/encrypted-push/v1/README.md), [v2](contracts/encrypted-push/v2/README.md), [v3](contracts/encrypted-push/v3/README.md) and [v4](contracts/encrypted-push/v4/README.md), [pairing v1](contracts/pairing/v1/README.md), [Molly primary v1](contracts/molly-primary/v1/README.md), remote lock and erase [v1](contracts/remote-control/v1/README.md) and [v2](contracts/remote-control/v2/README.md), and [backup offer v1](contracts/backup-offer/v1/README.md). Consumers pin the applicable contract at an exact commit. Database migration does not upgrade an enrollment's negotiated protocol version.

Encrypted push v1–v4 and Signal-native pairing have implementation and test coverage. CI checks locked Rust builds, synthetic Signal delivery and local image builds with isolated packaging smoke tests. These checks do not establish live phone delivery or end-to-end acceptance; Molly primary and linked receiver operation also require live acceptance. Provider acceptance does not prove device delivery. Consult each contract for its scope and limitations.

Keyed v2 and v3 enrollments let a compatible phone update its endpoint and push encryption keys through Signal without a public enrollment port. Password, control-key and account changes still require private import.

## Repository boundaries

CollieSocket owns the Signal-facing sender, encryption, enrollment, outbox, versioned contracts, server tests and build recipe. Companion applications and deployment integration belong to [Collie Pack](https://github.com/0cwa/collie-pack). The library's [`run_cli()`](src/lib.rs) entry point remains CLI-only; it is not a restartable API for embedding in a GUI. Historical handoff and evidence records remain under `handoff/`, `evidence/` and `provenance/`.

## Collie projects

- [Collie IM Android](https://github.com/0cwa/collieim-android) ([collie.im](https://collie.im), [F-Droid repository](https://repo.collie.im/))
- [Collie Desktop](https://github.com/0cwa/Collie-Desktop)
- [Collie Pack](https://github.com/0cwa/collie-pack)
- [Collie Whistle](https://github.com/0cwa/collie-whistle)
- [Collie Barkup](https://github.com/0cwa/collie-barkup)
- [Collie Howl](https://github.com/0cwa/collie-howl)
- [Collieglot](https://github.com/0cwa/Collieglot)
- [SpeechDog](https://github.com/0cwa/SpeechDog)
- [Collie release engineering](https://github.com/0cwa/collie-release-engineering)

## Community and contributing

Join [Matrix](https://matrix.to/#/#collieim:worldethicaldataforum.org) or ask questions in [Discussions](https://github.com/0cwa/collieim-android/discussions). Report issues and contribute pull requests on [GitHub](https://github.com/0cwa/colliesocket/issues); run the test, formatting and clippy commands above locally. Report security vulnerabilities through [private advisories](https://github.com/0cwa/colliesocket/security/advisories/new).

CollieSocket is a CLI and daemon and has no Weblate project. Help translate Collie IM Android on [Hosted Weblate](https://hosted.weblate.org/engage/collie-im/):

[![Translation status](https://hosted.weblate.org/widget/collie-im/svg-badge.svg)](https://hosted.weblate.org/engage/collie-im/?utm_source=widget)

Support the project on [Liberapay](https://liberapay.com/Collie/) or [GitHub Sponsors](https://github.com/sponsors/0cwa). CollieSocket is licensed under [AGPL-3.0-or-later](LICENSE.txt).

## Upstream MollySocket documentation

MollySocket allows getting signal notifications via [UnifiedPush](https://unifiedpush.org/). It works like a linked device, which doesn't have an encryption key, connected to the Signal server. Everytime it receives an encrypted event, it notifies your mobile via UnifiedPush.

## Overview

```mermaid
---
title: Message flow
---
graph TD
    
    MS[fa:fa-tablets MollySocket]
    S[fa:fa-comment Signal Server]
    P[fa:fa-server Push server]
    subgraph "fa:fa-mobile Android"
        D[fa:fa-tower-broadcast Distributor App]
        MA[fa:fa-tablets Molly Android]
    end
    MS -- #8203;1. Persistent connection --> S
    MS -- #8203;2. 'Notifications present' --> P
    P -- #8203;3. 'Notifications present for Molly' --> D
    D -- #8203;4. 'Check Signal servers' --> MA
    MA -- #8203;5. 'Got messages?' --> S
    S -- #8203;6. Messages --> MA
```

## Setup

1. See the [CollieSocket install guide](INSTALL.md) and [container image guide](docs/IMAGE.md) for supported installation options.
2. A [distributor app](https://unifiedpush.org/users/distributors/) (easiest is [ntfy](https://f-droid.org/en/packages/io.heckel.ntfy/))
3. The homepage is for discovery and status; it does not enroll encrypted receivers. Use a [protected private import](docs/encrypted-push-server-v1.md) or [local pairing](contracts/pairing/v1/README.md). Never submit enrollment credentials through the homepage, a public endpoint, reverse proxy, or TLS-terminating edge.

You can optionally install your own push server like ntfy or NextPush.
For beginners, you can use a free service like ntfy.sh (do consider donating if you have the means).

## Web Server

MollySocket's web server provides discovery and status. Configure TLS with a reverse proxy for browser access; this does not make it an encrypted enrollment endpoint. Molly can only connect to the server over HTTPS.

Encrypted enrollment uses [protected private import](docs/encrypted-push-server-v1.md) or [local pairing](contracts/pairing/v1/README.md). Legacy Air Gapped setup is separate compatibility behavior and requires an explicitly configured, time-limited `legacy_wake_until` and valid VAPID key before generating its QR code. The `qr-code url` command and HTTP registration flow are disabled.

## Configuration

The configuration file uses the [TOML format](https://toml.io/). Below is an overview of configuration options. You can configure each parameter using either the conf file, the environment variable or the cli option (if available).

| Parameter (conf. file) | Environment variable       | Cli Option  | Description                                       | Default              | Examples                                                |
|------------------------|----------------------------|-------------|---------------------------------------------------|----------------------|---------------------------------------------------------|
|                        | RUST_LOG                \* | -v/-vv/-vvv | Verbosity                                         | error                | RUST_LOG=info, RUST_LOG=debug                           |
|                        | MOLLY_CONF                 | -c \*       | Path to the configuration file, optional          |                      | /etc/mollysocket.conf                                   |
| host                   | MOLLY_HOST              \* |             | Listening address of the web server               | 127.0.0.1            | 0.0.0.0                                                 |
| port                   | MOLLY_PORT              \* |             | Listening port of the web server                  | 8020                 | 8080                                                    |
| webserver              | MOLLY_WEBSERVER         \* |             | Wether to start the web server                    | true                 | false                                                   |
| allowed_endpoints      | MOLLY_ALLOWED_ENDPOINTS \* |             | List of UnifiedPush servers                       | `["*"]`              | `["*"]`,`["https://yourdomain.tld","https://ntfy.sh"]`  |
| required_endpoint_queries | MOLLY_REQUIRED_ENDPOINT_QUERIES \* |             | Required query pairs per endpoint origin           | `[]`                 | `["https://push.example/?up=1"]`                     |
| allowed_uuids          | MOLLY_ALLOWED_UUIDS     \* |             | UUIDs of signal accounts that may use this server | `["*"]`              | `["*"]`, `["abcdef-12345-tuxyz-67890"]`                 |
| db                     | MOLLY_DB                \* |             | Path to the DB                                    | `db.sqlite`          | `"/data/ms.sqlite"`                                     |
| vapid_privkey          | MOLLY_VAPID_PRIVKEY     \* |             | VAPID key, see [VAPID key](#vapid-key)            | None                 | "DSqYuWchrB6yIMYJtidvqANeRQic4uWy34afzZRsZnI"           |
| vapid_key_file         | MOLLY_VAPID_KEY_FILE    \* |             | File with VAPID key, see [VAPID key](#vapid-key)  | None                 | "/etc/ms_vapid_key"                                     |

\* Takes the precedence

### VAPID key

VAPID key is used to authorize mollysocket server to send requests to your push server, if it supports it.

To generate a new key, you can run this command `mollysocket vapid gen`. Or using docker, `docker compose run mollysocket vapid gen`.

This value can be passed to mollysocket via a file, location given with `vapid_key_file` parameter, or directly in the `vapid_privkey` parameter. _The key file takes the precedence_.

#### One key per server, and a new key with a new database

The phone recognizes a server by its VAPID public key, not by its URL. A known key means "same server": the phone keeps its linked device and enrollment, even at a new address. A new key means "different server": the phone removes the old linked device and sets up a fresh one.

So keep these rules:

- **Give every server its own key.** Never copy a key to a second server, including a standby or fallback server. Two servers with one key look like one server to the phone.
- **Generate a new key whenever you start with an empty database**, for example after deleting `db` or reinstalling without restoring it. With the old key, the phone believes this server still holds its registration, and its enrollment export fails with `same_epoch_conflict`.
- **Keep the key only together with its database.** Moving both to a new host, or changing the hostname, needs no new key.

After changing the key, scan the server's new link or QR code on the phone. The phone then replaces its linked device on its own.

#### With docker-compose

The easiest way to pass the VAPID key when using docker compose is to pass it with the `MOLLY_VAPID_PRIVKEY` environment variable. See [docker-compose.yml](docker-compose.yml).

#### With a systemd service

If you use a [systemd service](mollysocket.service) for MollySocket, installation steps are listed in <./INSTALL.md>

Alternatively, you can store the VAPID key in cleartext in the systemd unit file:

```ini
[Service]
Environment=MOLLY_VAPID_PRIVKEY=DSqYuWchrB6yIMYJtidvqANeRQic4uWy34afzZRsZnI
```

### `allowed_endpoints`

These are the UnifiedPush endpoints that MollySocket may use to push notifications with. 

⚠️ **If you self-host your push server, add your push server to the `allowed_endpoints`.** ⚠️

That's because, for security reasons, endpoints on your local network must be allowed explicitly. You just have to set the scheme (https), the domain and the port if required. For instance `allowed_endpoints=['https://push.mydomain.tld']`

### `required_endpoint_queries`

This optional setting adds query requirements to an endpoint origin; it does not allow a destination by itself. Each entry uses the origin followed by required query pairs, for example `required_endpoint_queries=['https://push.example/?up=1']`. Use only a scheme, host, optional port, root path, and query; malformed rules fail configuration loading. The origin must still pass the `allowed_endpoints` policy. When a rule matches an endpoint, each required query name must appear exactly once with the configured value; additional query pairs are allowed. Multiple rules for one origin are cumulative. The empty default preserves existing behavior. Rules are checked for enrollment, authenticated endpoint updates, and outgoing requests.

For a non-successful HTTP response, the server logs the provider status code only. It does not log the endpoint URL, query, or response body.

### `allowed_uuids`

You can allow registration for all accounts by setting `allowed_uuids` to `['*']`. Else set your account ids in the array: `['account_id1','account_id2']`.

The account IDs are showing in the Molly application under Settings > Notifications > UnifiedPush.
You need to activate UnifiedPush first before your account ID is shown.

## Troubleshoot

* **Where is the MollySocket QR code?**

The legacy air-gapped QR requires a valid VAPID key and explicitly enabled, unexpired `legacy_wake_until` (no more than 24 hours ahead). It is not encrypted receiver enrollment; `qr-code url` is disabled.

The homepage behind a reverse proxy is for discovery/status; it does not enroll encrypted receivers. Use [protected private import](docs/encrypted-push-server-v1.md) or [local pairing](contracts/pairing/v1/README.md).

For compatibility with older clients, an operator may optionally generate the legacy air-gapped QR locally with `mollysocket qr-code airgapped`. This requires a valid VAPID key and an explicitly configured, unexpired `legacy_wake_until` deadline (at most 24 hours ahead). The command prints a QR in its terminal; the homepage and systemd journal do not provide one. This mode is separate from encrypted receiver enrollment.

* **How to backup VAPID key?**

MollySocket is designed for self-hoster, and the idea is to renew the VAPID key if you have to reinstall MollySocket somewhere else. Back up the key only together with the database; a restored key with an empty database confuses the phone (see [One key per server](#one-key-per-server-and-a-new-key-with-a-new-database)). If you are asking for this, you are probably trying to use systemd-creds, else you'd have the VAPID private key in plain text.

If you haven't generated the VAPID key yet, just pipe the command to a temporary file: `mollysocket vapid gen | tee key.tmp | systemd-creds encrypt --name=ms_vapid -p - -`, key.tmp will contain the key, you can store it in a safe and remove the file.

If you have already generated the key, and want to back up this key, you can retrieve it this way: First, copy the content of `SetCredentialEncrypted` to a file `ms_vapid`. Then use systemd-creds to decrypt it. You can then store it in a safe.

```console
# cat cipher.cred
k6iUCUh0RJCQyvL8k8q1UyAAAAABAAAADAAAABAAAAC1lFmbWAqWZ8dCCQkAAAAAgAAAA
AAAAAALACMA0AAAACAAAAAAfgAg9uNpGmj8LL2nHE0ixcycvM3XkpOCaf+9rwGscwmqRJ
cAEO24kB08FMtd/hfkZBX8PqoHd/yPTzRxJQBoBsvo9VqolKdy9Wkvih0HQnQ6NkTKEdP
HQ08+x8sv5sr+Mkv4ubp3YT1Jvv7CIPCbNhFtag1n5y9J7bTOKt2SQwBOAAgACwAAABIA
ID8H3RbsT7rIBH02CIgm/Gv1ukSXO3DMHmVQkDG0wEciABAAII6LvrmL60uEZcp5qnEkx
SuhUjsDoXrJs0rfSWX4QAx5PwfdFuxPusgE==
# systemd-creds decrypt ms_vapid
DSqYuWchrB6yIMYJtidvqANeRQic4uWy34afzZRsZnI
```

* **On MollySocket webpage, I see a alert saying the origin or the Pathname isn't correct**

You are using MollySocket behind a reverse proxy and the URL received by MollySocket doesn't match the one you are using in your web browser.

Forward the `Host` header for browser discovery/status. The server does not consume `X-Original-URL`; this proxy is not an encrypted enrollment endpoint. `allowed_endpoints` entries must be origins (scheme, host, optional port), with no path or query. For instance, the Nginx config looks like this:

```nginx
    # change to /molly/ if you don't expose it on the root of your domain
    location / {
        proxy_pass http://127.0.0.1:8020/;
        proxy_set_header            Host $host;
    }

```

* **On the Android app, the status states _Invalid response from server_**

The MollySocket server can't be reached on that URL or doesn't respond correctly. Check that the discovery URL is reachable, then reconfigure MollySocket in Molly settings. Encrypted enrollment uses [protected private import](docs/encrypted-push-server-v1.md) or [local pairing](contracts/pairing/v1/README.md); the homepage does not show an enrollment QR.

* **On the Android app, the status states _The account ID is refused by the server_**

You have restricted the allowed account ID who can use your MollySocket server.

Add your account ID[1] to _allowed_uuids_ to allow your account, or add a wildcard `["*"]` to allow all the accounts to use your server. See [Configuration](#configuration) to configure your server correctly.

[1] Your account ID can be copied on the Android app, under the UnifiedPush settings

* **On the Android app, the status states _The endpoint is forbidden by the server_**

You have restricted the allowed UnifiedPush endpoints, or you are using a self-hosted server you haven't whitelisted.

Add your server to the _allowed_endpoints_: `["https://push.mydomain.tld"]`. _This is NOT your MollySocket URL_ but the one from your push provider. See [Configuration](#configuration) to configure your server correctly.

* **On the Android app, the status is _Waiting for confirmation from the MollySocket server_**

The server has not delivered a test notification to the phone. A successful provider response means only that the provider accepted the message.

There might be 3 reasons for that:
- The receiver has not completed encrypted enrollment. Follow [protected private import](docs/encrypted-push-server-v1.md) or [local pairing](contracts/pairing/v1/README.md).

- For an already enrolled encrypted receiver, `connection ping` queues an encrypted test. For a legacy account, the same command sends only a generic wake and is available only while legacy wake mode is enabled. See the [operator guide](docs/encrypted-push-server-v1.md) for current enrollment and operation instructions.
```console
$ # Replace the UUID with your account Id
$ # If you use docker-compose:
$ docker compose run mollysocket connection ping c8d44128-5c99-4810-a7d3-71c079891c27
$ # Else, if you use the binary:
$ mollysocket connection ping c8d44128-5c99-4810-a7d3-71c079891c27
```
- You have a problem with your UnifiedPush setup. You can get further troubleshooting information on this page: <https://unifiedpush.org/users/troubleshooting/>.

* **I don't receive notifications**.

Check that the account ID is allowed and the push provider origin is present in `allowed_endpoints`. Legacy Air Gapped mode is optional compatibility behavior and does not enroll encrypted receivers.

* **The status is _OK_ but I still don't get notifications**

**If you are using MollySocket with a webserver,** go to Molly Settings > Notifications > UnifiedPush and click "Test configuration". If it doesn't work, you should try to reconfigure MollySocket, by clicking on "MollySocket server" in Molly settings.

To check connectivity for an encrypted account, run (legacy account examples require explicitly enabled legacy wake mode and send only a generic wake):

```console
$ # Replace the UUID with your account Id
$ # If you use docker-compose:
$ docker compose run mollysocket mollysocket connection ping c8d44128-5c99-4810-a7d3-71c079891c27
$ # Else, if you use the binary:
$ mollysocket connection ping c8d44128-5c99-4810-a7d3-71c079891c27
```

If you receive a test notification (image bellow), then you should check that Molly and your [distributor](https://unifiedpush.org/users/distributors/) have unrestricted battery usage. You should check if you have additional configuration for your device regarding battery management: <https://dontkillmyapp.com/>.

<img src="https://github.com/mollyim/mollysocket/assets/31284753/b8def045-d80a-4165-a7a6-2aa721044c2e" width="400rem">

If you don't receive a test notification, then your MollySocket server can't reach your push server or your phone don't have network access.

You can get further troubleshooting information on this page: <https://unifiedpush.org/users/troubleshooting/>.

## About security

**Relative to Signal security**

**MollySocket never has any encryption key**

MollySocket receives the credentials for a linked device and does not receive any encryption key. Which means:
* Someone with access to MollySocket database can't change the identity key, to impersonate users. See [setKeys](https://github.com/signalapp/Signal-Server/blob/v8.67.0/service/src/main/java/org/whispersystems/textsecuregcm/controllers/KeysController.java#L111).
* Someone with access to MollySocket database may be able to use the credentials of linked devices to spam the Signal server and hit the rate limits. I haven't checked if this would temporarily block the account or just the linked device. (Availability risk)
* Someone with access to MollySocket database may be able to change some account field in a destructive way. For instance changing the account Name to something random. The cleartext will be random since these field are encrypted and require encryption keys to be properly encrypted.

## Development

### Build proto

Note: This is a WIP section, but it gives an overview of the process

1. Copy [SignalService.proto](https://github.com/signalapp/Signal-Android/blob/main/lib/libsignal-service/src/main/protowire/SignalService.proto) and [WebSocketResources.proto](https://github.com/signalapp/Signal-Android/blob/main/lib/libsignal-service/src/main/protowire/WebSocketResources.proto) to proto/
2. Copy src/build_proto.rs to src/main.rs and run `cargo run`

## License
AGPLv3: see [LICENSE.txt](./LICENSE.txt).

## Disclaimer
This project is NOT sponsored by or affiliated to Signal Messenger or Signal Foundation.

The software is produced independently of Signal and carries no guarantee about quality, security or anything else. Use at your own risk.

