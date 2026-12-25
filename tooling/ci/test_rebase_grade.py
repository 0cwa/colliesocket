"""Unit tests for CollieSocket's shadow-v1 rebase burden grader and backtest."""

from dataclasses import replace
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import backtest_rebase_grade as backtest
import check_upstream_hotspots as hot
import fork_footprint as fp
import fork_grader_config as fg_config
import rebase_baselines as baselines
import rebase_grade as grade
import verify_vendored


CFG = fg_config.load_config()


def config_with(
    *,
    pins=None,
    fork_bases=None,
):
    upstream = CFG.upstreams["mollysocket"]
    if pins is not None:
        upstream = replace(
            upstream,
            pins=tuple(fg_config.UpstreamPin(ref=ref, commit=commit) for ref, commit in pins),
        )
    if fork_bases is not None:
        upstream = replace(upstream, fork_bases=frozenset(fork_bases))
    return replace(CFG, upstreams={**CFG.upstreams, "mollysocket": upstream})


def row(**changes):
    return {
        **dict(
            path="src/server.rs",
            restored=False,
            generated=False,
            localization=False,
            hunks=1,
            lines=2,
            replaced=0,
            deleted=0,
            churn=0,
            prior_conflicts=0,
            opaque=False,
            copied=False,
            deleted_file=False,
            restoration=None,
            text_delta=None,
        ),
        **changes,
    }


class GradeCeilings(unittest.TestCase):
    def test_strict_ceiling_not_average(self):
        self.assertEqual(grade.grade_rows([])["grade"], "S")
        self.assertEqual(grade.grade_rows([row()])["grade"], "A+")
        self.assertEqual(grade.grade_rows([row(lines=4)])["grade"], "A")
        self.assertEqual(grade.grade_rows([row(churn=6)])["grade"], "B")
        self.assertEqual(grade.grade_rows([row(prior_conflicts=2)])["grade"], "C")
        self.assertEqual(grade.grade_rows([row(opaque=True)])["grade"], "D")
        self.assertEqual(grade.grade_rows([row(lines=600)])["grade"], "F")
        self.assertEqual(grade.grade_rows([row(lines=600)] + [row(restored=True)] * 100)["grade"], "F")

    def test_breadth_generated_and_owned_runtime(self):
        self.assertEqual(grade.grade_rows([row()] * 10)["grade"], "C")
        self.assertEqual(grade.grade_rows([row(generated=True)], generated=1)["grade"], "A+")
        self.assertEqual(grade.grade_rows([], owned_runtime=1)["grade"], "A+")
        self.assertEqual(grade.grade_rows([row(copied=True)])["grade"], "C")
        self.assertEqual(grade.grade_rows([row(deleted_file=True)])["grade"], "D")
        self.assertIsNone(CFG.paths.localization_re)
        self.assertFalse(CFG.is_localization("app/src/main/res/values-sv/strings.xml"))

    def test_vendored_hashes(self):
        config_path = Path(__file__).with_name("fork_grader.toml")
        self.assertEqual(verify_vendored.CANONICAL_FILES, fg_config.CANONICAL_VENDORED_FILES)
        self.assertEqual(verify_vendored.verify(config_path), [])

    def test_restoration_is_not_new_debt(self):
        self.assertEqual(grade.grade_rows([row(restored=True, lines=1000, prior_conflicts=4)])["grade"], "S")
        self.assertEqual(grade.grade_rows([row(restored=True), row(prior_conflicts=2)])["grade"], "C")

    def test_marker_parser_rejects_malformed_and_opaque(self):
        valid = b"<<<<<<< a\nfoo\n=======\nbar\n>>>>>>> b\n"
        self.assertEqual(sum(backtest.parse_conflict_regions(valid).values()), 1)
        self.assertIsNone(backtest.parse_conflict_regions(b"<<<<<<< a\nno sep\n>>>>>>> b\n"))
        self.assertIsNone(backtest.parse_conflict_regions(b"\x00binary"))


class GitFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.addCleanup(patch.stopall)
        patch.object(fp, "REPO", self.repo).start()
        patch.object(hot, "REPO_DIR", self.repo).start()
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.write("src/server.rs", "fn a() {}\nfn b() {}\nfn c() {}\n")
        self.write("src/config.rs", "pub const X: usize = 1;\n")
        self.write("Cargo.toml", "[package]\nname = \"mollysocket\"\n")
        self.write("Cargo.lock", "version = 3\n")
        self.write("src/ws/proto_signalservice.rs", "pub struct Env;\n")
        self.write(".github/workflows/test.yml", "name: test\n")
        self.fork_base = self.commit("upstream base")
        patch.object(
            fg_config,
            "load_config",
            return_value=config_with(pins=(("fork-base", self.fork_base),), fork_bases=(self.fork_base,)),
        ).start()

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def write(self, path, content):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def commit(self, message, allow_empty=False):
        self.git("add", "-A")
        args = ["commit", "-m", message] + (["--allow-empty"] if allow_empty else [])
        self.git(*args)
        return self.git("rev-parse", "HEAD")

    def branch(self, name, ref):
        self.git("checkout", "-B", name, ref)

    def record_upstream_merge(self, upstream_ref, tag, conflict_paths=()):
        self.branch("main", "main")
        self.git("merge", "--no-ff", "--no-commit", upstream_ref)
        self.git("add", "-A")
        msg = f"Merge MollySocket {tag}\n"
        if conflict_paths:
            msg += "\nConflicts at merge time:\n" + "".join(f"- {p} (both modified)\n" for p in conflict_paths)
        msg += f"\nUpstream: mollyim/mollysocket {tag}\n"
        self.git("commit", "-m", msg)
        return self.git("rev-parse", "HEAD")

    def test_zero_merges_pinned_fork_base_emits_real_grade_low_confidence(self):
        # Docs/contract-only PR -> S
        self.branch("docs-pr", self.fork_base)
        self.write("docs/note.md", "hello\n")
        self.write(".github/workflows/test.yml", "name: test\n# updated\n")
        docs_head = self.commit("docs + workflow")
        r_docs = grade.analyze(fp, self.fork_base, docs_head)
        self.assertEqual(r_docs["grade"], "S")
        self.assertEqual(r_docs["evidence_status"], "fork_base")
        self.assertEqual(r_docs["confidence"], "low")
        self.assertEqual(r_docs["baseline_evidence"]["mollysocket"]["source"], "fork_base")
        self.assertTrue(any("verified exact fork base" in n for n in r_docs["confidence_notes"]))
        self.assertIn("0 recorded MollySocket upgrades, 3 needed", r_docs["confidence_notes"])
        rendered = "\n".join(grade.render(r_docs, fp.inline_code))
        self.assertIn("## Rebase burden: S (advisory)", rendered)
        self.assertNotIn("~A or worse", rendered)

        # New CollieSocket-owned modules under src/ and crates/ -> A+ (owned_runtime=2)
        self.branch("owned-pr", self.fork_base)
        self.write("src/backup_offer.rs", "pub fn offer() {}\n")
        self.write("crates/colliesocket-extra/src/lib.rs", "pub fn extra() {}\n")
        self.write("crates/colliesocket-extra/tests/integration.rs", "fn test_extra() {}\n")
        self.write("tests/server_cli.py", "# test\n")
        owned_head = self.commit("add owned runtime")
        r_owned = grade.analyze(fp, self.fork_base, owned_head)
        self.assertEqual(r_owned["grade"], "A+")
        # Both src/backup_offer.rs and crates/colliesocket-extra/src/lib.rs are non-test, non-excluded runtime files
        self.assertEqual(r_owned["owned_runtime"], 2)
        self.assertEqual(r_owned["paths"], 0)

        # Generated lockfile/proto edit -> A+ (generated=2, owned_runtime=0, paths=0)
        self.branch("gen-pr", self.fork_base)
        self.write("Cargo.lock", "version = 4\n")
        self.write("src/ws/proto_signalservice.rs", "pub struct Env2;\n")
        gen_head = self.commit("bump generated")
        r_gen = grade.analyze(fp, self.fork_base, gen_head)
        self.assertEqual(r_gen["grade"], "A+")
        self.assertEqual(r_gen["generated"], 2)
        self.assertEqual(r_gen["owned_runtime"], 0)

        # Upstream edit -> A
        self.branch("up-pr", self.fork_base)
        self.write("src/server.rs", "fn a() { return; }\nfn b() {}\nfn c() {}\n")
        up_head = self.commit("edit upstream")
        r_up = grade.analyze(fp, self.fork_base, up_head)
        self.assertEqual(r_up["grade"], "A")
        self.assertEqual(r_up["lineages"]["mollysocket"]["grade"], "A")
        self.assertEqual(r_up["paths"], 1)

    def test_unverified_reachable_release_pin_degrades_to_question_mark(self):
        self.branch("unverified-pr", self.fork_base)
        self.write("src/server.rs", "fn a() { return; }\nfn b() {}\nfn c() {}\n")
        head = self.commit("edit upstream")
        with patch.object(
            fg_config,
            "load_config",
            return_value=config_with(pins=(("fork-base", self.fork_base),), fork_bases=()),
        ):
            report = grade.analyze(fp, self.fork_base, head)
            clean = grade.analyze(fp, self.fork_base, self.fork_base)
        self.assertEqual(report["grade"], "?")
        self.assertEqual(report["observed_grade"], "A")
        self.assertEqual(report["estimated_grade"], "A")
        self.assertEqual(report["evidence_status"], "recovered")
        self.assertEqual(report["confidence"], "low")
        self.assertEqual(report["baseline_evidence"]["mollysocket"]["source"], "reachable_release")
        self.assertIn("MollySocket release fork-base is a reachable snapshot, not an exact recorded integration",
                      report["confidence_notes"])
        self.assertEqual((clean["grade"], clean["observed_grade"], clean["estimated_grade"], clean["evidence_status"]),
                         ("?", "S", "A", "recovered"))
        rendered = "\n".join(grade.render(report, fp.inline_code))
        self.assertIn("## Rebase burden: ~A or worse (estimate, advisory)", rendered)

    def test_cargo_lock_is_generated_lockfile(self):
        self.assertTrue(CFG.paths.is_lockfile("Cargo.lock"))
        self.assertTrue(CFG.paths.is_lockfile("crates/x/Cargo.lock"))
        self.assertTrue(CFG.is_generated("Cargo.lock"))
        self.assertTrue(CFG.is_generated("crates/x/Cargo.lock"))
        self.assertFalse(CFG.is_generated("src/server.rs"))
        self.assertIsNone(grade.path_advice([row(path="src/server.rs")]))

    def test_missing_baseline_degrades_to_unavailable(self):
        self.branch("orphan", self.fork_base)
        with patch.object(fg_config, "load_config", return_value=config_with(pins=(), fork_bases=())):
            report = grade.analyze(fp, self.fork_base, self.fork_base)
        self.assertEqual(report["grade"], "?")
        self.assertEqual(report["evidence_status"], "unavailable")

    def test_recovered_release_must_be_reachable_and_unambiguous(self):
        self.branch("other", self.fork_base)
        self.write("src/x.rs", "1\n")
        c1 = self.commit("c1")
        self.branch("other2", self.fork_base)
        self.write("src/y.rs", "2\n")
        c2 = self.commit("c2")
        self.git("checkout", "-B", "joined", c1)
        self.git("merge", "--no-ff", c2, "-m", "join")
        joined = self.git("rev-parse", "HEAD")

        # Ambiguous incomparable pins
        self.assertIsNone(
            baselines.recover(
                fp, joined, "mollysocket", {"mollysocket": (("a", c1), ("b", c2))},
                fork_bases=(), repository="mollyim/mollysocket",
            )
        )
        # Future pin is not reachable from fork_base
        self.assertIsNone(
            baselines.recover(
                fp, self.fork_base, "mollysocket", {"mollysocket": (("a", c1),)},
                fork_bases=(), repository="mollyim/mollysocket",
            )
        )
        # Unique maximal reachable pin wins
        rec = baselines.recover(
            fp, c1, "mollysocket", {"mollysocket": (("base", self.fork_base), ("a", c1))},
            fork_bases=(self.fork_base,), repository="mollyim/mollysocket",
        )
        self.assertEqual(rec["upstream_parent"], c1)
        self.assertEqual(rec["source"], "reachable_release")
        rec_base = baselines.recover(
            fp, self.fork_base, "mollysocket", {"mollysocket": (("base", self.fork_base),)},
            fork_bases=(self.fork_base,), repository="mollyim/mollysocket",
        )
        self.assertEqual(rec_base["source"], "fork_base")

    def test_shallow_history_says_how_to_recover(self):
        with patch.object(hot, "git", return_value="true\n"):
            report = grade.analyze(fp, self.fork_base, self.fork_base)
        self.assertEqual(report["grade"], "?")
        self.assertIn("--unshallow", report["reason"])

    def test_recorded_merge_restoration_and_confidence_progression(self):
        self.branch("upstream", self.fork_base)
        self.write("src/config.rs", "pub const X: usize = 2;\n")
        u1 = self.commit("u1")
        self.branch("main", self.fork_base)
        m1 = self.record_upstream_merge(u1, "v1.7.2", conflict_paths=("src/server.rs",))

        self.branch("fork-edit", m1)
        self.write("src/server.rs", "fn a() { x(); }\nfn b() {}\nfn c() { y(); }\n")
        forked = self.commit("fork edit")

        # Partial restore removes one fork hunk
        self.branch("restore-part", forked)
        self.write("src/server.rs", "fn a() { x(); }\nfn b() {}\nfn c() {}\n")
        partial = self.commit("restore one hunk")
        r_part = grade.analyze(fp, forked, partial)
        self.assertEqual(r_part["grade"], "S")
        self.assertEqual(r_part["evidence_status"], "full")
        self.assertEqual(r_part["restored"], 1)

        # Shorter rewrite is NOT credited as restoration
        self.branch("rewrite", forked)
        self.write("src/server.rs", "fn a() { z(); }\nfn b() {}\nfn c() {}\n")
        rewrite = self.commit("rewrite")
        r_rew = grade.analyze(fp, forked, rewrite)
        self.assertNotEqual(r_rew["grade"], "S")
        self.assertEqual(r_rew["restored"], 0)

        # 3 recorded merges -> moderate confidence
        u_prev, m_prev = u1, m1
        for i in range(2, 4):
            self.branch("upstream", u_prev)
            self.write(f"src/u{i}.rs", f"pub fn u{i}() {{}}\n")
            u_prev = self.commit(f"u{i}")
            self.branch("main", m_prev)
            m_prev = self.record_upstream_merge(u_prev, f"v1.7.{i + 1}")
        r_mod = grade.analyze(fp, m_prev, m_prev)
        self.assertEqual(r_mod["confidence"], "moderate")
        self.assertEqual(r_mod["confidence_notes"], [])

    def test_track_record_optional_absent_and_corrupt(self):
        report = {
            "grade": "A",
            "evidence_status": "full",
            "rubric": grade.RUBRIC,
            "lineages": {"mollysocket": {"grade": "A"}},
        }
        with patch.object(grade, "OUTCOMES_PATH", self.repo / "missing.json"), \
                redirect_stderr(io.StringIO()) as err:
            self.assertEqual(grade.track_record(report), [])
            self.assertEqual(err.getvalue(), "")

        corrupt = self.repo / "corrupt.json"
        corrupt.write_text("{not json")
        with patch.object(grade, "OUTCOMES_PATH", corrupt), redirect_stderr(io.StringIO()):
            self.assertEqual(grade.track_record(report), [])

        valid = self.repo / "outcomes.json"
        valid.write_text(json.dumps({
            "rubric": grade.RUBRIC,
            "lineages": {"mollysocket": {"upgrades": 2, "grades": {"A": {"measured": 12, "more_work": 3}}}},
        }))
        with patch.object(grade, "OUTCOMES_PATH", valid):
            lines = grade.track_record(report)
            self.assertEqual(len(lines), 1)
            self.assertIn("MollySocket track record: 3 of 12 earlier PRs graded A", lines[0])
            self.assertEqual(len(grade.track_record({**report, "evidence_status": "fork_base"})), 1)
            self.assertEqual(grade.track_record({**report, "evidence_status": "recovered"}), [])

    def test_upgrade_pr_prints_runnable_integrations_command(self):
        self.branch("upstream", self.fork_base)
        self.write("src/server.rs", "fn a() { upstream(); }\nfn b() {}\nfn c() {}\n")
        u1 = self.commit("upstream change")
        self.branch("main", self.fork_base)
        m1 = self.record_upstream_merge(u1, "v1.7.2")

        report = grade.analyze(fp, self.fork_base, m1)
        self.assertEqual(report["grade"], "?")
        expected = f"python3 tooling/ci/backtest_rebase_grade.py --integrations --history {self.fork_base[:12]}..{m1[:12]}"
        self.assertIn(expected, report["reason"])

        out = io.StringIO()
        with redirect_stdout(out):
            rc = backtest.main(["--integrations", "--history", f"{self.fork_base[:12]}..{m1[:12]}"])
        self.assertEqual(rc, 0)
        parsed = json.loads(out.getvalue().strip())
        self.assertEqual(parsed["merge"]["commit"], m1)
        self.assertEqual(parsed["auto_conflicts"], [])

        with self.assertRaises(SystemExit) as ctx:
            backtest.main(["--integrations", "--history", "a..b..c"])
        self.assertEqual(ctx.exception.code, 2)

    def test_hotspots_skip_without_merge_and_enforce_with_merge(self):
        self.branch("upstream", self.fork_base)
        self.write("src/server.rs", "\n".join(f"fn base_{i}() {{}}" for i in range(12)) + "\n")
        u0 = self.commit("u0")
        self.branch("pr", self.fork_base)
        self.write("src/server.rs", "\n".join(f"fn f{i}() {{ if true {{}} }}" for i in range(12)) + "\n")
        pr_head = self.commit("big edit")

        # No recorded merge and unreachable fork base -> skip cleanly
        buf_skip = io.StringIO()
        with patch.object(fg_config, "load_config", return_value=config_with(pins=(), fork_bases=("0" * 40,))):
            self.assertTrue(hot.check(self.fork_base, pr_head, "", 180, 6, 3, out=buf_skip))
        self.assertIn("SKIP: no verified MollySocket baseline found", buf_skip.getvalue())

        # No recorded merge with reachable fork base -> evaluate against fork-base
        buf = io.StringIO()
        self.assertTrue(hot.check(self.fork_base, pr_head, "", 180, 6, 3, out=buf))
        self.assertIn("before fork-base", buf.getvalue())
        self.assertIn("src/server.rs:", buf.getvalue())

        # Over-budget edit against fork-base (12 replaced > 9) fails even without recorded merges
        self.branch("pr-u0", u0)
        self.write("src/server.rs", "\n".join(f"fn h{i}() {{ if true {{}} }}" for i in range(12)) + "\n")
        pr_u0 = self.commit("big edit on u0")
        buf_u0 = io.StringIO()
        with patch.object(fg_config, "load_config", return_value=config_with(pins=(("fork-base", u0),), fork_bases=(u0,))):
            self.assertFalse(hot.check(u0, pr_u0, "", 180, 6, 3, out=buf_u0))
        self.assertIn("before fork-base", buf_u0.getvalue())
        self.assertIn("FAIL: Busy upstream files", buf_u0.getvalue())

        self.branch("upstream", u0)
        self.write("src/config.rs", "pub const X: usize = 9;\n")
        u1 = self.commit("u1")
        self.branch("main", self.fork_base)
        m1 = self.record_upstream_merge(u1, "v1.7.2", conflict_paths=("src/server.rs",))
        self.branch("pr2", m1)
        self.write("src/server.rs", "\n".join(f"fn g{i}() {{ match x {{ _ => () }} }}" for i in range(12)) + "\n")
        pr2 = self.commit("big edit after merge")

        buf2 = io.StringIO()
        self.assertFalse(hot.check(m1, pr2, "", 180, 6, 3, out=buf2))
        self.assertIn("FAIL: Busy upstream files", buf2.getvalue())

        reasons = (
            "Hotspot: src/server.rs\n"
            "Choice: Update the server dispatch directly because all handlers share this function.\n"
            "Alternative: Wrap the dispatch in a separate module which duplicates request routing.\n"
            "Compatibility: Preserves upstream routes and makes conflicts explicit on upgrade.\n"
            "Evidence: Verified with integration tests across all twelve route handlers.\n"
        )
        buf3 = io.StringIO()
        self.assertTrue(hot.check(m1, pr2, reasons, 180, 6, 3, out=buf3))
        self.assertIn("PASS: Busy upstream files", buf3.getvalue())

    def test_backtest_fails_without_samples(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(backtest.main(["--history", self.fork_base]), 1)

    def test_replay_and_magnitude_and_outcome_table(self):
        self.branch("upstream", self.fork_base)
        self.write("src/server.rs", "fn a() { up(); }\nfn b() {}\nfn c() {}\n")
        u1 = self.commit("u1")
        self.branch("pr", self.fork_base)
        self.write("src/server.rs", "fn a() { fork(); }\nfn b() {}\nfn c() {}\n")
        pr_head = self.commit("pr")
        before_tree, before = backtest.replay(self.fork_base, u1)
        after_tree, after = backtest.replay(pr_head, u1)
        self.assertEqual(before, set())
        self.assertEqual(after, {"src/server.rs"})
        mag = backtest.conflict_magnitude(before_tree, after_tree, before, after)
        self.assertEqual(mag["totals"]["new_paths"], 1)
        recovered_row = {
            "pr": 1, "lineage": "mollysocket", "upgrade": u1, "grade": "A",
            "evidence_status": "recovered", "lineage_grade": "A", "magnitude": mag,
            "added": ["src/server.rs"], "shared_regions_changed": [], "shared_regions_unknown": [],
        }
        full_row = {
            "pr": 2, "lineage": "mollysocket", "upgrade": u1, "grade": "A",
            "evidence_status": "full", "lineage_grade": "A", "magnitude": mag,
            "added": ["src/server.rs"], "shared_regions_changed": [], "shared_regions_unknown": [],
        }
        fork_base_row = {
            "pr": 3, "lineage": "mollysocket", "upgrade": u1, "grade": "A",
            "evidence_status": "fork_base", "lineage_grade": "A", "magnitude": mag,
            "added": ["src/server.rs"], "shared_regions_changed": [], "shared_regions_unknown": [],
        }
        table = backtest.outcome_table([recovered_row, full_row, fork_base_row], self.fork_base)
        self.assertEqual(table["lineages"]["mollysocket"]["grades"]["A"]["measured"], 2)
        self.assertEqual(table["lineages"]["mollysocket"]["grades"]["A"]["more_work"], 2)
        summary = backtest.summarize([recovered_row, full_row, fork_base_row])
        self.assertEqual(summary["ungraded"], 1)
        self.assertEqual(summary["by_lineage_grade"]["?"]["pairs"], 1)
        self.assertEqual(summary["by_lineage_grade"]["A"]["pairs"], 2)


if __name__ == "__main__":
    unittest.main()
