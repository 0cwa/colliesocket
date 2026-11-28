# CollieSocket

CollieSocket is a downstream of [MollySocket](https://github.com/mollyim/mollysocket).
It preserves upstream history, attribution, the `mollysocket` executable and
`MOLLY_` configuration compatibility.

Use the [server operator guide](docs/encrypted-push-server-v1.md) for private
enrollment, migration and rollback, and the [image guide](docs/IMAGE.md) for the
pinned build and CI interface. Encrypted enrollments use protected private
imports, loopback readiness and no plaintext fallback. Legacy wake mode is
disabled by default. The upstream setup instructions below do not configure
private encrypted enrollment.

The versioned interfaces and synthetic fixtures are maintained under
[contracts/encrypted-push](contracts/encrypted-push): [v1](contracts/encrypted-push/v1/README.md),
[v2](contracts/encrypted-push/v2/README.md) and [v3](contracts/encrypted-push/v3/README.md).
Consumers pin the applicable contract at an exact commit. Database migration
does not upgrade an enrollment's negotiated protocol version.

## Endpoint updates over Signal

Keyed v2 and v3 enrollments let a compatible phone update its endpoint and
push encryption keys through Signal without a public enrollment port. Use the
[v2 operator guide](docs/encrypted-push-v2.md) for confirmation and recovery, and
the [v3 contract](contracts/encrypted-push/v3/README.md) for ordered private imports
and their acknowledgment. Password, control-key and account changes still
require private import.

## Repository boundaries

CollieSocket owns the Signal-facing sender, encryption, enrollment, outbox,
versioned contracts, server tests and build recipe. Companion applications and
deployment integration belong to [Collie Pack](https://github.com/0cwa/collie-pack).
The library's [`run_cli()`](src/lib.rs) entry point remains CLI-only; it is not a
restartable API for embedding in a GUI. Historical handoff and evidence records
remain under `handoff/`, `evidence/` and `provenance/`.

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

1. You can install MollySocket via:
    1. Docker/Podman: `docker pull ghcr.io/mollyim/mollysocket:latest`
    2. Crates.io: `cargo install mollysocket` (see [INSTALL.md](INSTALL.md) for the setup) 
    3. Direct download: <https://github.com/mollyim/mollysocket/releases> (see [INSTALL.md](INSTALL.md) for the setup)
2. A [distributor app](https://unifiedpush.org/users/distributors/) (easiest is [ntfy](https://f-droid.org/en/packages/io.heckel.ntfy/))
3. The homepage is for discovery and status; it does not enroll encrypted receivers. Use a protected private import or local pairing as described in the [server operator guide](docs/encrypted-push-server-v1.md). Never submit enrollment credentials through the homepage, a public endpoint, reverse proxy, or TLS-terminating edge.

You can optionally install your own push server like ntfy or NextPush.
For beginners, you can use a free service like ntfy.sh (do consider donating if you have the means).

## Web Server

MollySocket's web server provides discovery and status. Configure TLS with a reverse proxy for browser access; this does not make it an encrypted enrollment endpoint. Molly can only connect to the server over HTTPS.

Encrypted enrollment uses protected private import or local pairing; see the [server operator guide](docs/encrypted-push-server-v1.md). Legacy Air Gapped setup is separate compatibility behavior and requires an explicitly configured, time-limited `legacy_wake_until` and valid VAPID key before generating its QR code. The `qrcode url` command and HTTP registration flow are disabled.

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

The legacy air-gapped QR requires a valid VAPID key and explicitly enabled, unexpired `legacy_wake_until` (no more than 24 hours ahead). It is not encrypted receiver enrollment; `qrcode url` is disabled.

The homepage behind a reverse proxy is for discovery/status; it does not enroll encrypted receivers. Use protected private import or local pairing as described in the [server operator guide](docs/encrypted-push-server-v1.md).

For legacy air-gapped mode, use the following only after configuring the required VAPID key and time-limited `legacy_wake_until`:
- If you can use port-forwarding through SSH to your server, then run the following command: `ssh -L 8020:localhost:8020 your_server`, then open http://localhost:8020 on your machine. You can ignore alerts if there are any. Then click on _airgapped mode_.

- If you can't use port-forwarding, change `webserver` to `false` in your config file, or via the environment variable `MOLLY_WEBSERVER=false` and restart your service:

```console
# systemctl restart mollysocket
# journalctl -u mollysocket
# # This should show a QR code
```

Scanning a QR code displayed on a dark theme currently doesn't work, so turn on your light theme before scanning.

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

Pass the original Host and URL using the `Host` and `X-Original-URL` headers. This proxy is for discovery/status, not encrypted enrollment. `allowed_endpoints` entries must be origins (scheme, host, optional port), with no path or query. For instance, the Nginx config looks like this:

```nginx
    # change to /molly/ if you don't expose it on the root of your domain
    location / {
        proxy_pass http://127.0.0.1:8020/;
        proxy_set_header            Host $host;
        proxy_set_header X-Original-URL $uri;
    }

```

* **On the Android app, the status states _Invalid response from server_**

The MollySocket server can't be reached on that URL or doesn't respond correctly. Does opening the URL in your mobile browser works ? You should see a QR code. Else, try to reconfigure MollySocket, by clicking on "MollySocket server" in Molly settings.

* **On the Android app, the status states _The account ID is refused by the server_**

You have restricted the allowed account ID who can use your MollySocket server.

Add your account ID[1] to _allowed_uuids_ to allow your account, or add a wildcard `["*"]` to allow all the accounts to use your server. See [Configuration](#configuration) to configure your server correctly.

[1] Your account ID can be copied on the Android app, under the UnifiedPush settings

* **On the Android app, the status states _The endpoint is forbidden by the server_**

You have restricted the allowed UnifiedPush endpoints, or you are using a self-hosted server you haven't whitelisted.

Add your server to the _allowed_endpoints_: `["https://push.mydomain.tld"]`. _This is NOT your MollySocket URL_ but the one from your push provider. See [Configuration](#configuration) to configure your server correctly.

* **On the Android app, the status is _Waiting for confirmation from the MollySocket server_**

It means you are using MollySocket in air-gapped mode and you don't have receive a test notification from the server.

There might be 3 reasons for that:
- You don't have yet registered your connection on a MollySocket server.
    - It is better to use MollySocket configured with a web interface, see [Web Server](#web-server) for more information.
    - If you can't have a web interface, you can use it in air gapped mode. The MollySocket server should be constantly running. You can use the docker-compose or follow the [Install doc](INSTALL.md).
    - Then, if you stick with air gapped mode, you will need to add your account to the MollySocket registration. You can copy the parameter on the Android settings view. Then run:

```console
$ # If you use docker-compose:
$ docker compose run mollysocket <paste the parameters here>
$ # Else, if you use the binary:
$ mollysocket <paste the parameters here>
```

- It is possible you don't use a recent enough version of MollySocket and it hasn't send a request during the registration. You can run :
```console
$ # Replace the UUID with your account Id
$ # If you use docker-compose:
$ docker compose run mollysocket connection ping c8d44128-5c99-4810-a7d3-71c079891c27
$ # Else, if you use the binary:
$ mollysocket connection ping c8d44128-5c99-4810-a7d3-71c079891c27
```
- You have a problem with your UnifiedPush setup. You can get further troubleshooting information on this page: <https://unifiedpush.org/users/troubleshooting/>.

* **I use the Air-gapped mode and I don't receive notifications**.

If you use air-gapped mode, then Molly (android) can't test the setup and it assumes you have correctly setup everything. You should double check that the account ID is accepted by your mollysocket server and the endpoint is allowed by your mollysocket server (check the output logs).

* **The status is _OK_ but I still don't get notifications**

**If you are using MollySocket with a webserver,** go to Molly Settings > Notifications > UnifiedPush and click "Test configuration". If it doesn't work, you should try to reconfigure MollySocket, by clicking on "MollySocket server" in Molly settings.

**If you are using in air-gapped mode,** run this command:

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

