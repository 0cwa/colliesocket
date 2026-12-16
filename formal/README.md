# Formal Verification (TLA+)

This directory holds a bounded TLA+ state-machine specification of the CollieSocket encrypted push registration, epoch rotation, wakeup delivery, and revocation protocol (`EncryptedPushV3.tla`).

## State Machine

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Registered: Register(epoch = 1, active = true)
    Registered --> Registered: RotateEpoch(epoch + 1, active = true)
    Registered --> Registered: DeliverWake(active && epoch == current)
    Registered --> Revoked: Revoke(active = false)
    Revoked --> Registered: Register(epoch + 1, active = true)
```

## Checked Invariants

- **`TypeOK`**: State variables stay within their declared domains.
- **`NoDeliveryAfterRevoke`**: Once a device subscription is revoked, no wakeup delivery is accepted until a fresh registration at a strictly higher epoch succeeds.
- **`DeliveredEpochMatchesCurrent`**: Every accepted wakeup delivery matches the active subscription epoch (no stale-epoch replay after rotation or re-registration).
- **`EpochMonotonic`**: Subscription epochs strictly increase across rotations and re-registrations.

## Running TLC Locally

```bash
java -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC \
  -workers auto -config formal/EncryptedPushV3.cfg formal/EncryptedPushV3.tla
```

Verified with TLC: `210,181` states generated, `24,025` distinct states, `0` errors.
