# Molly primary with encrypted linked receivers

This optional local import lets stock Molly create one Signal bridge for its
own generic wakes and for Collie receivers. The provider can read Molly's
fixed `{"urgent":true}` wake. Collie receivers still use encrypted push v4.
The pairing and encrypted event wire formats are unchanged. No registration
port or public tunnel to CollieSocket is needed.

## Setup

Register Molly as the Signal primary and link the Collie phone to that account.
Give each app its own UnifiedPush endpoint. Keep a stable VAPID key and run all
commands as the service account with the same configuration and protected
database directory. Set these values in that configuration, replacing the
example account and provider with the exact account ID and provider origin.

```toml
molly_primary = true
webserver = false
legacy_wake_until = 0
allowed_uuids = ["11111111-1111-4111-8111-111111111111"]
allowed_endpoints = ["https://push.example.org"]
```

Wildcards, empty lists and simultaneous temporary legacy mode are rejected.
Use canonical HTTPS origins without a trailing slash. Local test providers may
use HTTP on 127.0.0.1. Existing endpoint query requirements still apply.

1. Run `mollysocket qr-code molly-primary` privately. Scan the air-gapped
   link in Molly. Keep the resulting server parameters private. They contain
   the Signal bridge password and the push destination.
2. Pass Molly's single `connection add` line verbatim to
   `mollysocket connection import-molly` through a private pipe or redirected
   protected file. Never execute the line or put it in command arguments,
   shell history or logs. Interactive terminal input is rejected.
3. Check `mollysocket enrollment status` for the `molly_primary` entry.
   The import attempts a generic wake. Provider acceptance does not prove
   delivery to the phone.
4. Use the existing [receiver pairing flow](../../encrypted-push/v4/README.md)
   with `add_receiver` for the linked phone. The receiver uses its own keys.
   A receiver cannot register or rotate onto the same parsed URL as Molly.

## Replacement and removal

An import cannot overwrite an existing account. For a changed Molly endpoint
or new Signal credentials, supply the fresh line to
`mollysocket connection import-molly --replace`. This works only on an
existing Molly primary. **Every replacement requires pairing the Collie
receivers again**, even for identical input. Replacement cancels outstanding
offers and removes old receiver keys, receipts and pending wakes. A rejected
Signal login requires new credentials. Use the existing receiver revoke
command to disconnect just one Collie receiver.

Turning off `molly_primary` and restarting stops generic wakes. Encrypted
receivers can continue using the bridge. To erase the bridge and all its
receivers locally, use `mollysocket connection remove ACCOUNT`. Unlink the
Signal device separately from the primary phone.

## Migration

Stop older workers before upgrading. SQLite schema 8 preserves schema 7
encrypted bridge identities and queues. Earlier binaries reject schema 8.
No temporary legacy account or encrypted primary is automatically converted.
Switching account types requires explicit local removal and fresh enrollment.
The existing temporary legacy mode keeps its 24-hour limit.
