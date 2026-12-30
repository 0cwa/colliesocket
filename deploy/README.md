# Deploying CollieSocket with Docker Compose or Podman Quadlet

These deployment files run the CollieSocket OCI image (`Containerfile.colliesocket` /
`ghcr.io/0cwa/colliesocket:v1.7.1-collie.1`) as non-root UID/GID `10001:10001` with a
read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`,
`webserver = false`, and private loopback readiness (`colliesocket ready`).

First-run VAPID key and `config.toml` creation are handled automatically by a
one-shot `colliesocket-init` container running `colliesocket init`, which:
- preserves the image's `10001:10001` `0700` volume permissions without manual `chown`,
- generates `0600` `/etc/colliesocket/vapid.key` and `config.toml` without printing secrets,
- is idempotent and never overwrites an existing VAPID key, config file, or database,
- hands off `/etc/colliesocket` mounted **read-only** to the long-running `colliesocket` service (using `/etc/colliesocket` rather than `/run/secrets/colliesocket` so rootless Podman `--read-only` does not shadow the mountpoint).

## Docker Compose

The example uses the [Linux amd64 and arm64 release](https://github.com/0cwa/colliesocket/releases/tag/v1.7.1-collie.1).
Keep `COLLIESOCKET_IMAGE` exported for every Compose command. You can also use a
locally loaded image from `tools/image/build.sh`.

**Existing installations.** Keep the original Compose project name for each service,
including during upgrades. Changing the name selects a different network and
can start CollieSocket with empty config and state volumes.

**New installs alongside [Collie Whistle](https://github.com/0cwa/collie-whistle/blob/main/deploy/README.md).**
Both guides use `deploy/compose.yml`, so Compose defaults to project `deploy`
and network `deploy_default` for both. After setting each guide’s environment
variables, validate each configuration from its repository root.

- CollieSocket → `docker compose -p colliesocket -f deploy/compose.yml config -q`
- Whistle → `docker compose -p collie-whistle -f deploy/compose.yml config -q`

Use the same `-p` option for every command in each guide, including `up`, `ps`,
`exec` and `stop`. If one service already exists, choose an unused name only
for the new service. The examples below show the single-service defaults.

```console
$ export COLLIESOCKET_IMAGE=ghcr.io/0cwa/colliesocket:v1.7.1-collie.1
$ docker compose -f deploy/compose.yml up -d
$ docker compose -f deploy/compose.yml ps
```

Check operational readiness and inspect connections:

```console
$ docker compose -f deploy/compose.yml exec colliesocket colliesocket ready
$ docker compose -f deploy/compose.yml exec colliesocket colliesocket connection list
```

To stop, run `docker compose -f deploy/compose.yml stop`. Before upgrading,
make a complete owner-only backup of both volumes while stopped. Follow the
[migration and rollback guidance](../contracts/encrypted-push/v1/runtime.md),
then export the new image and repeat `up -d` and the readiness check.

## Rootless Podman Quadlet (systemd user units)

Both Quadlets use the same release as the Compose example. To use a different
image, change `Image=` in both installed `.container` files before reloading.

```console
$ mkdir -p ~/.config/containers/systemd
$ install -m 0644 deploy/quadlet/*.volume deploy/quadlet/*.container ~/.config/containers/systemd/
$ systemctl --user daemon-reload
$ systemctl --user start colliesocket.service
$ systemctl --user status colliesocket.service
```

To stop both units before an upgrade, run
`systemctl --user stop colliesocket.service colliesocket-init.service`.
Make a complete owner-only backup of both volumes while stopped. Follow the
[migration and rollback guidance](../contracts/encrypted-push/v1/runtime.md),
then update both image references and repeat the reload, start and status commands.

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
