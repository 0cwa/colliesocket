# Encrypted push v5: design draft

This document is a design draft, not an implemented or interoperable wire
contract. V1–v4 remain unchanged. V5 requires a separate protocol and
migration procedure before deployment; a v4 enrollment is not a v5 lease.

## Goals and limits

A device uses one UnifiedPush endpoint for its accounts. Each account has an
independently generated opaque routing handle and wake encryption key. A wake
is a fixed 128-byte encrypted frame, including an encrypted wake kind such as
`call_wake`; the receiver tries only unlocked account keys. A locked or
shredded account silently drops the wake without contacting the server.
Frames must not contain account identifiers in plaintext. Provider acceptance
is not device delivery.

The server needs account credentials to maintain each live Signal bridge and
can correlate accounts routed through a common endpoint while those leases
are active. A common endpoint, network timing, traffic volume, IP addresses,
and the distributor can also correlate traffic. Opaque handles alone do not
provide unlinkability or hide the number of active bridges from the server.
No account lease, per-account routing record, queue, or revocation history may
be persisted for v5; restart drops leases. Operators must consider logs, crash
dumps, swap and backups separately. A device must reestablish leases after a
restart. Existing v1–v4 persistence remains as specified by those versions.

## Required protocol decisions before implementation

The frame cipher, nonce and tag layout, associated data, padding, replay
handling and key rotation must be specified with test vectors. Lease creation
and renewal need authenticated client and bridge identities, bounded expiry,
resource limits, destination validation and safe concurrent replacement. The
meaning and durable storage of `min_valid_epoch` must be specified without
creating a persistent per-account history or allowing rollback after restart.
The migration must define how old routes are retired without interrupting
clients and must not silently downgrade encrypted enrollments. All outbound
requests retain the existing destination and redirect protections.

## Optional blinded unlock evaluation

An optional service may evaluate RFC 9497 base-mode OPRF using
`ristretto255-SHA512`. The client blinds its input; the server receives a
blinded group element, not a plaintext PIN. This does not protect a PIN sent
unblinded by a faulty or malicious client. The server must validate encoded
points and use a reviewed interoperable RFC 9497 implementation and vectors.

A usable rate limit requires authenticated, unguessable handles, a durable
atomic per-handle attempt budget, exponential backoff, epoch revocation,
restart and rollback protection, and bounded resource use. Concurrent requests
must not bypass the budget. The protocol must define enrollment, recovery,
key custody and rotation, client authentication, denial-of-service tradeoffs,
and behavior during outages. Response size alone does not hide status if HTTP
codes, timing, connection behavior or retry intervals differ. Define and test
what constant-shape means for valid, invalid and throttled requests before
exposing an endpoint. Short PIN security depends on the entire client and
server design, including the absence of an offline verifier; this draft makes
no such guarantee.
