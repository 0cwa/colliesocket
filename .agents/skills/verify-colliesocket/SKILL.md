---
name: verify-colliesocket
description: Run local verification checks for 0cwa/colliesocket (contract conformance v1-v3 + pairing v1, pinned Rust 1.90.0 fmt/clippy/tests, synthetic CLI, fake Signal delivery, and release isolation).
---

# Verify `colliesocket`

## Prerequisites
- Pinned Rust `1.90.0` toolchain with `rustfmt` and `clippy` (`rustup toolchain install 1.90.0 --profile minimal --component rustfmt --component clippy`).
- Python 3.12+ with `contracts/pairing/v1/tools/requirements.txt` and `crates/colliesocket-push/tools/requirements.txt`.
- OpenSSL 3 development headers (`libssl-dev` / `openssl-devel`) for the server crate.

## Fast inner loop (push crate + contracts)
```sh
python3 contracts/encrypted-push/v1/tools/conformance.py
python3 contracts/encrypted-push/v2/tools/conformance.py
python3 contracts/encrypted-push/v3/tools/conformance.py
python3 contracts/pairing/v1/tools/conformance.py
cargo +1.90.0 fmt --manifest-path crates/colliesocket-push/Cargo.toml -- --check
cargo +1.90.0 clippy --locked --manifest-path crates/colliesocket-push/Cargo.toml --all-targets --no-deps -- -D warnings
sh crates/colliesocket-push/tools/conformance.sh
python3 crates/colliesocket-push/tools/check_fixtures.py contracts/encrypted-push/v1/fixtures/crypto
```

## Full server, fake Signal, and release-isolation verification (matches `test.yml`)
```sh
cargo +1.90.0 fmt --all -- --check
python3 tools/image/check-pins.py
cargo +1.90.0 test --locked
cargo +1.90.0 clippy --locked --all-targets --no-deps -- -D clippy::correctness -D clippy::suspicious
cargo +1.90.0 build --locked
python3 tests/check_signal_overrides_absent.py --binary target/debug/mollysocket
python3 tests/server_cli.py --binary target/debug/mollysocket
cargo +1.90.0 test --locked --features test-signal
cargo +1.90.0 build --locked --features test-signal
python3 tests/signal_e2e.py --binary target/debug/mollysocket
CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true cargo +1.90.0 build --locked --release --all-features
python3 tests/check_signal_overrides_absent.py --binary target/release/mollysocket
```

## Repro-first and incident-to-check discipline
- Write a failing unit test, contract vector, or regression seed before fixing a bug; preserve `post_allowed.rs` SSRF/redirect checks and zero plaintext fallback.
- Any test run that collects 0 tests is a failure.
- Keep `handoff/`, `evidence/`, and `provenance/` unchanged; put new verification records in the PR description.
- Update this skill in the same PR when commands or contract versions change.
