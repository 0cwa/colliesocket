# Deploying CollieSocket with Docker Compose or Podman Quadlet

These deployment files run the CollieSocket OCI image (`Containerfile.colliesocket` /
`ghcr.io/0cwa/colliesocket:<tag>`) as non-root UID/GID `10001:10001` with a
read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`,
`webserver = false`, and private loopback readiness (`colliesocket ready`).

First-run VAPID key and `config.toml` creation are handled automatically by a
one-shot `colliesocket-init` container running `colliesocket init`, which:
- preserves the image's `10001:10001` `0700` volume permissions without manual `chown`,
- generates `0600` `/etc/colliesocket/vapid.key` and `config.toml` without printing secrets,
- is idempotent and never overwrites an existing VAPID key, config file, or database,
- hands off `/etc/colliesocket` mounted **read-only** to the long-running `colliesocket` service (using `/etc/colliesocket` rather than `/run/secrets/colliesocket` so rootless Podman `--read-only` does not shadow the mountpoint).

## Docker Compose

Set `COLLIESOCKET_IMAGE` to a published release tag (or a locally loaded image from
`tools/image/build.sh`):

```console
$ export COLLIESOCKET_IMAGE=ghcr.io/0cwa/colliesocket:<tag>
$ docker compose -f deploy/compose.yml up -d
$ docker compose -f deploy/compose.yml ps
```

Check operational readiness and inspect connections:

```console
$ docker compose -f deploy/compose.yml exec colliesocket colliesocket ready
$ docker compose -f deploy/compose.yml exec colliesocket colliesocket connection list
```

## Rootless Podman Quadlet (systemd user units)

Copy the Quadlet files into `~/.config/containers/systemd/`, set the desired
`Image=` tag in both `.container` files, then reload and start the service:

```console
$ mkdir -p ~/.config/containers/systemd
$ install -m 0644 deploy/quadlet/*.volume deploy/quadlet/*.container ~/.config/containers/systemd/
$ systemctl --user daemon-reload
$ systemctl --user start colliesocket.service
$ systemctl --user status colliesocket.service
```

To keep the user service running after logout, enable lingering once:

```console
$ loginctl enable-linger "$USER"
```

## Optional reverse proxy (discovery/status only)

By default `webserver = false` and no host ports are exposed. If you want
browser discovery/status behind HTTPS:

1. In the `colliesocket` container environment (Compose override or Quadlet
   `Environment=` lines), set `COLLIESOCKET_WEBSERVER=true` and
   `COLLIESOCKET_HOST=0.0.0.0` (the image sets `MOLLY_WEBSERVER=false` and
   `MOLLY_HOST=127.0.0.1` as environment defaults, which override `config.toml`,
   and host port forwarding cannot reach a container's own `127.0.0.1`).
2. Publish the port on host loopback only: `127.0.0.1:8020:8020` (Compose
   `ports:` or Quadlet `PublishPort=127.0.0.1:8020:8020`).
3. Front `127.0.0.1:8020` with [Caddy](reverse-proxy/Caddyfile.example) or
   [Nginx](reverse-proxy/nginx.conf.example).

Never submit encrypted enrollment credentials through a reverse proxy; use
private import or local pairing instead.
