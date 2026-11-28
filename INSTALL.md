# Installation

This file shows how to install and configure mollysocket **on your system using a systemd service**.

**This should be relevant if you use docker**

## Install the binary with a dedicated user

First of all, you need to install mollysocket on your system.

#### Create a dedicated account

The service will run with a dedicated account, so create it and switch to that user:

```console
# useradd mollysocket -M
```

#### Install the binary

You have 2 solutions to install the binary.

1. Use an already compiled binary: <https://github.com/mollyim/mollysocket/releases/>. Download it to `/usr/local/bin/` and link the executable: `ln -s /usr/local/bin/{REPLACE_WITH_DOWNLOADED_MS} /usr/local/bin/ms`

2. Use cargo. This method allows you to use cargo to maintain mollysocket up to date. First of all, you need to [install cargo](https://doc.rust-lang.org/cargo/getting-started/installation.html) (you need at least version 1.59). Then, install mollysocket using cargo: `cargo install mollysocket`. *You probably need to install some system packages, like libssl-dev libsqlite3-dev*. Then copy the compile binary to your system: `cp ~/.cargo/bin/mollysocket /usr/local/bin/ms`.

## Install systemd services

Download the 2 systemd unit files [mollysocket.service](https://github.com/mollyim/mollysocket/raw/main/mollysocket.service) and [mollysocket-vapid.service](https://github.com/mollyim/mollysocket/raw/main/mollysocket-vapid.service) and place them in the right direction `/etc/systemd/system/`.

### Start the service

You should be able to see that service now `systemctl status mollysocket`.

You can enable it `systemctl enable --now mollysocket`, the service is now active (`systemctl status mollysocket`), and will be started on system boot.

## App configuration

*If you host your own Push server*, then explicitly add it to the allowed endpoints. In `/etc/mollysocket/conf.toml`, edit `allowed_endpoints = ['*', 'https://push.mydomain.tld']` (remove `'*'` if you will use your push server only). Then restart the service `systemctl restart mollysocket`.


## (Option A) Proxy server

Proxy browser discovery and status requests from `/` to `http://127.0.0.1:8020/` (8020 is the value defined in the systemd unit file for `$ROCKET_PORT`, and can be changed). The proxy is not an encrypted enrollment endpoint.

You also need to forward the `Host` header.

Forward the original `Host` and `X-Original-URL` headers, including when proxying from a subpath. `allowed_endpoints` entries are provider origins (scheme, host, optional port), never paths or queries; configure endpoint query requirements separately.

For Nginx, it looks like:

```
    location / {
        proxy_pass http://127.0.0.1:8020/;
        proxy_set_header            Host $host;
        proxy_set_header X-Original-URL $uri;
    }
```

## (Option B) Air gapped mode

Legacy Air Gapped mode is not encrypted enrollment. It requires a valid VAPID key and an explicitly configured, unexpired `legacy_wake_until` deadline (no more than 24 hours ahead). The `qrcode url` command and HTTP registration route are disabled. For encrypted receivers, use protected private import or local pairing in the [server operator guide](docs/encrypted-push-server-v1.md).

To find the legacy MollySocket QR code:

- If you can use port-forwarding through SSH to your server, then run the following command: `ssh -L 8020:localhost:8020 your_server`, then open http://localhost:8020 on your machine. You can ignore alerts if there are any. Then click on _airgapped mode_.

- If you can't use port-forwarding, change `webserver` to `false` in your config file (_/etc/mollysocket/conf.toml_) and restart your service:

```console
# systemctl restart mollysocket
# journalctl -u mollysocket
# # This should show a QR code
```

After scanning the QR code, you will have a command to copy to run on your server. You must run this command as user `mollysocket` with `MOLLY_CONF=/etc/mollysocket/conf.toml`.

Do not use legacy `connection add` for encrypted enrollment. Use the protected import or local pairing procedure in the [server operator guide](docs/encrypted-push-server-v1.md). A successful provider response means the provider accepted the message, not that a device received it.

## (Optional) More restrictive configuration

Once you have registered a receiver, restrict `allowed_uuids` to its account and `allowed_endpoints` to its provider origin, such as `https://push.mydomain.tld`. Do not include the endpoint path or query in an origin allowlist entry.

## Backup the VAPID privkey

If you wish to backup your VAPID privkey, you can run the following:

```console
# systemd-creds decrypt /etc/mollysocket/vapid.key
```
