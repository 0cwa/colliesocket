# Soft-fork architecture

CollieSocket is a downstream fork of [MollySocket](https://github.com/mollyim/mollysocket). Keep CollieSocket additions isolated so future MollySocket releases merge cleanly with minimal conflict resolution. A short hook at a stable boundary is easier to review and merge than a rewrite of an upstream file.

## Ownership boundary

The fork baseline is pinned in `tooling/ci/fork_grader.toml` (under `[upstreams.mollysocket]`) to MollySocket commit `f1e10c97d4644df4d326b9d7dedb160b297d41ca` (the merge-base with `mollyim/mollysocket`). Once recorded `Upstream: mollyim/mollysocket <ref>` merge commits exist on `main`, the grader reads those recorded upstream parents directly instead of the pin.

The grader scripts in `tooling/ci/` (`fork_grader_config.py`, `check_upstream_hotspots.py`, `rebase_baselines.py`, `fork_footprint.py`, `rebase_grade.py`, `backtest_rebase_grade.py`, and `verify_vendored.py`) are vendored verbatim from `0cwa/collie-release-engineering` (`tools/fork-grader`) and pinned by commit and SHA-256 in `[vendor]` / `[vendor.files]` inside `tooling/ci/fork_grader.toml`. CI runs `python3 tooling/ci/verify_vendored.py` on every change to verify those hashes match.

| Owner | Paths |
| --- | --- |
| CollieSocket-owned | `contracts/`, `crates/`, `evidence/`, `formal/`, `fuzz/`, `handoff/`, `provenance/`, `tools/image/`, `tooling/`, `docs/`, `.github/`, and any file under `src/` or `tests/` absent from the upstream baseline tree |
| Upstream-owned | Files present in the active MollySocket baseline tree (for example `src/main.rs`, `src/config.rs`, `src/db.rs`, `src/server.rs`, `src/server/*`, `src/cli.rs`, `src/cli/*`, `src/ws.rs`, `src/ws/*`, `src/utils/*`, `Cargo.toml`) |
| Generated (excluded from handwritten edit budgets) | `Cargo.lock`, `crates/*/Cargo.lock`, `fuzz/Cargo.lock`, `src/ws/proto_*.rs` |

Prefer `colliesocket` and `COLLIESOCKET_` in user-facing setup while keeping `mollysocket` binary naming, `MOLLY_` environment configuration, and upstream attribution intact as compatibility aliases. Put new CollieSocket modules in new files under `crates/` or `src/` and call them through narrow hooks in existing upstream files.

## Advisory rebase burden grade (`shadow-v1`)

Every pull request receives an advisory comment from `.github/workflows/fork-footprint.yml` and `.github/workflows/fork-footprint-comment.yml` (sticky marker `<!-- colliesocket-fork-footprint -->`). The producer workflow runs read-only without executing PR code; the separate commenter workflow validates the run metadata against the live PR before posting.

Grades estimate only the **additional** merge work a PR adds relative to the merge base of its target branch, from `S` (none measured) to `F`. Strict ceilings mean a serious signal cannot be averaged away:

| Grade | Ceiling trigger |
| --- | --- |
| `S` | No non-restoring upstream edits, no CollieSocket-owned runtime changes, no generated files changed |
| `A+` | CollieSocket-owned runtime changes, generated file updates, or a single tiny upstream insertion (1 file, 1 hunk, <= 3 lines, 0 replacements/deletions) |
| `A` | More than a single tiny insertion, within 3 upstream files / 4 hunks / 12 lines / 3 replacements |
| `B` | Busy or previously conflicted path (6+ MollySocket commits in 180 days or prior merge conflict), or up to 6 files / 10 hunks / 40 lines / 12 replacements |
| `C` | Multiple prior conflicts, exact upstream copy to a new path, or up to 15 files / 30 hunks / 120 lines / 50 replacements |
| `D` | Binary/mode-only/unmeasured edit, deleted/relocated upstream file, or up to 40 files / 400 lines / 200 replacements |
| `F` | More than 40 upstream source files, 400 changed lines, or 200 replaced/deleted lines |

Files moved exactly back to upstream (or strictly removing earlier fork edits) are credited as restorations and do not add burden.

Before three recorded MollySocket upgrade merges exist on `main`, the grader still emits real `S`–`F` grades against the verified reachable fork base `f1e10c97d4644df4d326b9d7dedb160b297d41ca`, marked `Confidence: low` with honest notes naming the pinned fork base and recorded upgrade count. Shallow clones or repositories without a reachable baseline degrade to `?` with instructions to unshallow.

`tooling/ci/rebase_outcomes.json` is optional. Until real upstream merges accumulate, it is absent and track-record lines are omitted silently. When present and matching the current rubric on recorded-merge history (`evidence_status == "full"`), track-record lines summarize measured outcomes from prior upgrades.

Run locally with:

```sh
python3 tooling/ci/verify_vendored.py
python3 tooling/ci/rebase_grade.py --base origin/main --head HEAD
python3 tooling/ci/fork_footprint.py pr-report --base origin/main --head HEAD
```

## Busy upstream file budgets

`tooling/ci/check_upstream_hotspots.py` keeps edits to frequently changed MollySocket Rust (`.rs`) files small:

| Tier | Separate edits (zero-context hunks) | Replaced lines |
| --- | ---: | ---: |
| Files that conflicted in the latest recorded MollySocket merge or changed in 6+ MollySocket commits in the preceding 180 days | 3 | 9 |
| Other upstream `.rs` files | 6 | 9 |

Until the first recorded `Upstream: mollyim/mollysocket <ref>` merge commit lands on `main`, the hotspot budget check falls back to the pinned fork base (`f1e10c97d4644df4d326b9d7dedb160b297d41ca`, labeled `fork-base`) once verified reachable; repositories with neither a recorded merge nor a reachable fork base skip cleanly.

When a file exceeds budget, compare alternatives in the PR description using distinct fields of at least 20 characters each:

```
Hotspot: src/server.rs
Choice: <what you implemented and why it wins overall>
Alternative: <a viable alternative, what it improves and what it costs>
Compatibility: <how both options affect upstream behavior and future merges>
Evidence: <a test, measurement or specific code constraint supporting the tradeoff>
```

## Recording upstream MollySocket merges

Merge MollySocket releases as two-parent merge commits with the `Upstream:` trailer and, when conflicts occurred, a `Conflicts at merge time:` list:

```text
Merge MollySocket v1.7.2

Conflicts at merge time:
- src/server.rs (both modified)

Upstream: mollyim/mollysocket v1.7.2
```

When a PR contains a recorded `Upstream: mollyim/mollysocket <ref>` merge commit, the grader treats it as an upgrade PR rather than grading it like a feature PR and prints the runnable inspection command:

```sh
python3 tooling/ci/backtest_rebase_grade.py --integrations --history <base>..<head>
```

## Backtesting grades against real upgrades

`tooling/ci/backtest_rebase_grade.py` replays accepted PRs against the next recorded MollySocket upgrade using `git merge-tree` without changing refs or executing candidate code:

```sh
python3 tooling/ci/backtest_rebase_grade.py --integrations --history origin/main
python3 tooling/ci/backtest_rebase_grade.py --history origin/main --per-window 500 --windows 10 --magnitude > replay.jsonl
python3 tooling/ci/backtest_rebase_grade.py --history origin/main --outcomes-from replay.jsonl > tooling/ci/rebase_outcomes.json
```

Replay exits nonzero if no samples or merges are found or if any replay fails. A clean textual replay does not prove semantic correctness.
