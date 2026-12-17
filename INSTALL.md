# Install CollieSocket

Use this guide to install CollieSocket as a systemd service. For a container build, see the [CollieSocket image guide](docs/IMAGE.md). The repository's [Compose example](docker-compose.yml) runs upstream MollySocket, not CollieSocket.

## Install the binary with a dedicated user

CollieSocket is downstream of [MollySocket](https://github.com/mollyim/mollysocket). It keeps the `mollysocket` executable and `MOLLY_` configuration interface.

#### Create a dedicated account

The service will run with a dedicated account, so create it:

```console
# useradd mollysocket -M
```

#### Install the binary

Build CollieSocket from this repository. The upstream MollySocket releases and `cargo install mollysocket` install MollySocket, not CollieSocket. This repository does not currently publish releases. For a locally built container candidate, see [docs/IMAGE.md](docs/IMAGE.md).

Install [Rust and Cargo](https://www.rust-lang.org/tools/install) and the system build dependencies, including a C compiler, pkg-config and OpenSSL development headers (for example, `build-essential pkg-config libssl-dev` on Debian). The repository pins Rust 1.90.0 in `rust-toolchain.toml`.

```console
$ git clone https://github.com/0cwa/colliesocket.git
$ cd colliesocket
$ cargo build --release --locked
# install -m 0755 target/release/mollysocket /usr/local/bin/mollysocket
# ln -s /usr/local/bin/mollysocket /usr/local/bin/ms
```

The `ms` alias is required by the service units below. Run the commands marked `#` as root. The systemd units, service account, configuration paths and `MOLLY_` settings keep their existing `mollysocket` names.

For an optional `colliesocket` command on a system where that name is unused, add a second alias. The existing commands and services continue to work:

```console
# ln -s /usr/local/bin/mollysocket /usr/local/bin/colliesocket
```

## Install systemd services

From the same checkout, install the two service units and reload systemd:

```console
# install -m 0644 mollysocket.service mollysocket-vapid.service /etc/systemd/system/
# systemctl daemon-reload
```

### Configure the database path

For a fresh systemd install, the bundled units use `/var/lib/mollysocket/ms.db`. The main service creates the state directory owned by `mollysocket` with mode `0700`. The setup unit writes the absolute database path only when there is no existing `conf.toml`.

If reusing a config or starting the binary manually, check the effective database path before starting. Set an absolute `db` path at the top level of `conf.toml`; a `MOLLY_DB` environment setting takes precedence.

Without either setting, the database is `mollysocket.db` in the directory named by `STATE_DIRECTORY`. systemd sets that variable for the bundled server unit, so the service uses `/var/lib/mollysocket/mollysocket.db`. Where the variable is unset, as in a normal shell, the path is `./mollysocket.db`. Set an absolute `db` path so that commands you run yourself open the same database as the service.

A `db` or `MOLLY_DB` value is used as written. A relative one starts at the process's working directory, which is `/` for the bundled server unit, not at the directory holding `conf.toml`. Starting the binary yourself from `/etc/mollysocket` with a relative path fails with `unsafe_file`.

If a unit override sets `WorkingDirectory=` and neither `db` nor `MOLLY_DB` is set, the service has been using `mollysocket.db` in that directory. Before upgrading, set `db` to that file's absolute path, or the service starts with a new, empty database.

CollieSocket requires the database's immediate parent to be owned by the account running the server and have mode `0700`. An existing database and any `-wal`, `-shm` or `-journal` sidecars must be regular files with one hard link, the same owner, and mode `0600`. Keep `/etc/mollysocket` for configuration; do not make it the database directory. To clear `unsafe_file`, fix the database path rather than the mode of `/etc/mollysocket`; systemd logs a warning if that mode is not `0755`.

For a **fresh manual install only**, create the dedicated state directory before starting the binary:

```console
# install -d -o mollysocket -g mollysocket -m 0700 /var/lib/mollysocket
```

```toml
db = "/var/lib/mollysocket/ms.db"
```

For an existing deployment, locate the current database before changing the path. Stop the server before moving its state, back up the database including any SQLite sidecars and preserve the existing VAPID identity. Do not point the service at a new empty database to clear the error.

### Start the service

You should be able to see that service now `systemctl status mollysocket`.

You can enable it `systemctl enable --now mollysocket`, the service is now active (`systemctl status mollysocket`), and will be started on system boot.

## App configuration

*If you host your own Push server*, then explicitly add it to the allowed endpoints. In `/etc/mollysocket/conf.toml`, edit `allowed_endpoints = ['*', 'https://push.mydomain.tld']` (remove `'*'` if you will use your push server only). Then restart the service `systemctl restart mollysocket`.


## (Option A) Proxy server

Proxy browser discovery and status requests from `/` to `http://127.0.0.1:8020/` (8020 is the value defined in the systemd unit file for `$ROCKET_PORT`, and can be changed). The proxy is not an encrypted enrollment endpoint.

You also need to forward the `Host` header.

Forward the `Host` header for browser discovery/status, including when proxying from a subpath. This server does not consume `X-Original-URL`, and the proxy is not an encrypted enrollment endpoint. `allowed_endpoints` entries are provider origins (scheme, host, optional port), never paths or queries; configure endpoint query requirements separately.

For Nginx, it looks like:

```
    location / {
        proxy_pass http://127.0.0.1:8020/;
        proxy_set_header            Host $host;
    }
```

## Enroll a receiver

Encrypted receiver enrollment uses a [protected private import](docs/encrypted-push-server-v1.md) or [local pairing](contracts/pairing/v1/README.md). Do not submit enrollment credentials through the homepage or reverse proxy.

## (Optional) Legacy Air Gapped compatibility

Legacy Air Gapped mode is compatibility behavior, not encrypted enrollment. If an older client requires it, generate its QR locally with `mollysocket qr-code airgapped`. The command runs under the configured service environment and prints the QR in its terminal; it is not available from the browser homepage or systemd journal. Configure a valid VAPID key and an explicitly configured, unexpired `legacy_wake_until` deadline (no more than 24 hours ahead) first. The `qr-code url` command and HTTP registration route are disabled.

Do not use legacy `connection add` for encrypted enrollment. Use [protected private import](docs/encrypted-push-server-v1.md) or [local pairing](contracts/pairing/v1/README.md). A successful provider response means the provider accepted the message, not that a device received it.

## (Optional) More restrictive configuration

Once you have registered a receiver, restrict `allowed_uuids` to its account and `allowed_endpoints` to its provider origin, such as `https://push.mydomain.tld`. Do not include the endpoint path or query in an origin allowlist entry.

## Backup the VAPID privkey

If you wish to backup your VAPID privkey, you can run the following:

```console
# systemd-creds decrypt /etc/mollysocket/vapid.key
```
