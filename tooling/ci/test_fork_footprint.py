"""Focused tests for CollieSocket's fork footprint CLI and workflows."""

import base64
import contextlib
from dataclasses import replace
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError


SCRIPT = Path(__file__).with_name("fork_footprint.py")
spec = importlib.util.spec_from_file_location("fork_footprint", SCRIPT)
fp = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = fp
spec.loader.exec_module(fp)

import check_upstream_hotspots as hot
import fork_grader_config as fg_config
import rebase_baselines as baselines


CFG = fg_config.load_config()


def config_with_fork_base(oid):
    upstream = replace(
        CFG.upstreams["mollysocket"],
        pins=(fg_config.UpstreamPin(ref="fork-base", commit=oid),),
        fork_bases=frozenset({oid}),
    )
    return replace(CFG, upstreams={**CFG.upstreams, "mollysocket": upstream})


class ForkFootprintTests(unittest.TestCase):
    class Response(io.BytesIO):
        def __init__(self, payload, headers=None):
            super().__init__(json.dumps(payload).encode())
            self.headers = headers or {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    def github_env(self):
        return patch.dict("os.environ", {"GITHUB_TOKEN": "test", "GITHUB_REPOSITORY": "0cwa/colliesocket",
                                         "PR_NUMBER": "7"})

    def test_ownership_and_rust_runtime_rules(self):
        for prefix_path in (
            "contracts/encrypted-push/v1/event.schema.json",
            "crates/colliesocket-recovery/src/v2.rs",
            "evidence/library-boundary-v1/results.json",
            "formal/EncryptedPushV3.tla",
            "fuzz/Cargo.toml",
            "handoff/pr-draft-v3.md",
            "provenance/encrypted-push/contract-v1-reconstructed.json",
            "tools/image/build.sh",
            "tooling/ci/fork_footprint.py",
            "docs/SOFT-FORK-ARCHITECTURE.md",
            ".github/workflows/test.yml",
        ):
            with self.subTest(path=prefix_path):
                self.assertTrue(fp.is_fork_owned(prefix_path))
                self.assertFalse(fp.is_upstream_owned(prefix_path, {prefix_path}))

        upstream = {"src/main.rs", "src/server.rs", "Cargo.toml", "Cargo.lock", "tests/legacy.py"}
        self.assertTrue(fp.is_upstream_owned("src/main.rs", upstream))
        self.assertTrue(fp.is_upstream_owned("Cargo.toml", upstream))
        self.assertFalse(fp.is_upstream_owned("src/backup_offer.rs", upstream))
        self.assertFalse(fp.is_upstream_owned("tests/server_cli.py", upstream))

        self.assertTrue(fp.runtime_path("src/backup_offer.rs"))
        self.assertTrue(fp.runtime_path("crates/colliesocket-recovery/src/v2.rs"))
        self.assertTrue(fp.runtime_path("Cargo.toml"))
        self.assertTrue(fp.runtime_path("build.rs"))
        self.assertTrue(fp.runtime_path("proto/SignalService.proto"))
        self.assertTrue(fp.runtime_path("schema/init.sql"))
        self.assertFalse(fp.runtime_path("Cargo.lock"))
        self.assertFalse(fp.runtime_path("docs/SOFT-FORK-ARCHITECTURE.md"))
        self.assertFalse(fp.runtime_path("contracts/backup-offer/v1/offer.schema.json"))
        self.assertFalse(fp.runtime_path("tests/server_cli.py"))
        self.assertFalse(fp.is_string_path("res/values-de/strings.xml"))

    def test_generated_paths_match_lockfiles_and_protos(self):
        for path in (
            "Cargo.lock",
            "crates/colliesocket-push/Cargo.lock",
            "fuzz/Cargo.lock",
            "src/ws/proto_signalservice.rs",
            "src/ws/proto_websocketresources.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(CFG.is_generated(path))
        for path in ("Cargo.toml", "src/server.rs", "src/ws/signalwebsocket.rs"):
            with self.subTest(path=path):
                self.assertFalse(CFG.is_generated(path))

    def test_sticky_comment_checks_live_shas_and_updates_only_own_bot_comment(self):
        pr = {"head": {"sha": "head-full-sha"}, "base": {"sha": "base-full-sha"}}
        comments = [
            {"id": 1, "body": f"{CFG.comment_marker} old", "user": {"type": "Bot", "login": "other[bot]"}},
            {"id": 2, "body": f"{CFG.comment_marker} old", "user": {"type": "Bot", "login": "github-actions[bot]"}},
        ]
        requests = []

        def open_request(req, timeout):
            requests.append(req)
            if req.get_method() == "GET" and "/pulls/" in req.full_url:
                return self.Response(pr)
            if req.get_method() == "GET":
                return self.Response(comments)
            return self.Response({"id": 2})

        with self.github_env(), patch.object(fp, "urlopen", side_effect=open_request):
            result = fp.sticky_comment("full report", "base-full-sha", "head-full-sha")
        self.assertEqual(result["id"], 2)
        self.assertEqual([req.get_method() for req in requests], ["GET", "GET", "GET", "PATCH"])
        self.assertTrue(requests[-1].full_url.endswith("/issues/comments/2"))

    def test_sticky_comment_rechecks_revisions_immediately_before_write(self):
        current = {"head": {"sha": "head-full-sha"}, "base": {"sha": "base-full-sha"}}
        pull_reads = 0
        requests = []

        def open_request(req, timeout):
            nonlocal pull_reads
            requests.append(req)
            if "/pulls/" in req.full_url:
                pull_reads += 1
                if pull_reads == 2:
                    current["head"]["sha"] = "new-head"
                return self.Response(current)
            return self.Response([])

        with self.github_env(), patch.object(fp, "urlopen", side_effect=open_request):
            self.assertIsNone(fp.sticky_comment("report", "base-full-sha", "head-full-sha"))
        self.assertEqual([req.get_method() for req in requests], ["GET", "GET", "GET"])

    def test_sticky_comment_rejects_repo_and_pr_number_url_injection(self):
        for env, message in (({"GITHUB_REPOSITORY": "owner/repo?x=1"}, "owner/repository"),
                             ({"GITHUB_REPOSITORY": "owner/repo", "PR_NUMBER": "7/comments"}, "positive decimal")):
            values = {"GITHUB_TOKEN": "test", "GITHUB_REPOSITORY": "owner/repo", "PR_NUMBER": "7", **env}
            with patch.dict("os.environ", values):
                with self.assertRaisesRegex(ValueError, message):
                    fp.sticky_comment("body", "base", "head")

    def test_sticky_comment_rejects_pagination_outside_github_api_origin(self):
        pr = {"head": {"sha": "h"}, "base": {"sha": "b"}}

        def open_request(req, timeout):
            if "/pulls/" in req.full_url:
                return self.Response(pr)
            return self.Response([], headers={"Link": '<https://attacker.invalid/next>; rel="next"'})

        with self.github_env(), patch.object(fp, "urlopen", side_effect=open_request):
            with self.assertRaisesRegex(ValueError, "left api.github.com"):
                fp.sticky_comment("report", "b", "h")

    def test_redirect_rejects_destinations_outside_github_api_origin(self):
        req = fp.Request("https://api.github.com/path", headers={"Authorization": "Bearer test"})
        handler = fp.GitHubApiRedirectHandler()
        for destination in ("https://attacker.invalid/collect", "http://api.github.com/path",
                            "https://api.github.com:8443/path", "https://user@api.github.com/path"):
            with self.subTest(destination=destination):
                self.assertIsNone(handler.redirect_request(req, None, 302, "Found", {}, destination))

    def test_redirect_keeps_credentials_for_same_origin(self):
        req = fp.Request("https://api.github.com/path", headers={"Authorization": "Bearer test"})
        redirected = fp.GitHubApiRedirectHandler().redirect_request(
            req, None, 302, "Found", {}, "https://api.github.com/next")
        self.assertEqual(redirected.headers.get("Authorization"), "Bearer test")

    def test_comment_is_bounded_and_paths_render_as_single_safe_code_spans(self):
        rendered = fp.inline_code("`\n<img src=x>" + "x" * 400)
        self.assertNotIn("\n", rendered)
        self.assertIn("<img src=x>", rendered)
        self.assertEqual(fp.inline_code("`path`"), "`` `path` ``")
        self.assertEqual(fp.inline_code("path`"), "`` path` ``")
        content = fp.bounded_comment("line\n" * 100_000)
        self.assertTrue(content.startswith(CFG.comment_marker))
        self.assertLessEqual(len(content.encode("utf-8")), fp.MAX_COMMENT_BYTES)
        self.assertIn("shortened to fit", content)

    def test_bounded_comment_keeps_flagged_rows_before_details(self):
        base, head = "a" * 40, "b" * 40
        huge = "\n".join(f"- `src/file_{i}.rs` — " + "x" * 120 for i in range(1000))
        body = (
            "## Rebase burden: B (advisory)\n\n"
            "| File | Edits / limit |\n| --- | ---: |\n| `src/server.rs` | **4 / 3** |\n"
            "\n<details><summary>Measurements, history and method</summary>\n\n"
            f"Base: `{base}` · Head: `{head}`\n\n{huge}\n\n</details>\n"
            "\n### Only for files still over budget\n\n```\nHotspot: path/to/file\n```\n"
        )
        bounded = fp.bounded_comment(body)
        self.assertLessEqual(len(bounded.encode("utf-8")), fp.MAX_COMMENT_BYTES)
        self.assertIn("| `src/server.rs` | **4 / 3** |", bounded)
        self.assertIn(f"Base: `{base}` · Head: `{head}`", bounded)
        self.assertIn("Hotspot: path/to/file", bounded)

    def test_workflows_keep_security_invariants(self):
        root = SCRIPT.parent.parent.parent
        producer = (root / ".github/workflows/fork-footprint.yml").read_text()
        consumer = (root / ".github/workflows/fork-footprint-comment.yml").read_text()
        tests_wf = (root / ".github/workflows/test.yml").read_text()
        self.assertIn("name: Fork footprint (advisory)", producer)
        self.assertIn("  pull_request:", producer)
        self.assertNotIn("pull_request_target", producer + consumer)
        self.assertIn("permissions:\n  contents: read", producer)
        self.assertIn("persist-credentials: false", producer)
        self.assertIn("persist-credentials: false", consumer)
        self.assertIn("fetch-depth: 1", consumer)
        self.assertIn("queue: max", consumer)
        self.assertIn("github.run_attempt != '1'", producer)
        self.assertIn("github.event.changes.base == null", producer)
        self.assertIn("python3 tooling/ci/verify_vendored.py", tests_wf)
        self.assertIn("python3 -m unittest discover -s tooling/ci -p 'test_*.py' -v", tests_wf)
        for wf in (producer, consumer):
            for line in wf.splitlines():
                if "uses:" in line:
                    self.assertRegex(line, r"@[0-9a-f]{40}\b")

    def test_conflict_paths_preserve_spaces_and_remove_status_suffix(self):
        section = "- src/my file.rs (both modified)\n* docs/a b.md (deleted by them)\nignored\n"
        self.assertEqual(fp.conflict_paths(section), {"src/my file.rs", "docs/a b.md"})

    def test_added_patch_lines_keep_content_starting_with_double_plus(self):
        patch = "diff --git a/a.rs b/a.rs\n+++ b/a.rs\n@@ -1 +1,2 @@\n+line\n+++counter\n"
        self.assertEqual(fp.added_patch_lines(patch), ["line", "++counter"])

    def test_json_parts_bound_ascii_expanded_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            pointer, parts = fp.write_json_parts(out, "items", [{"text": "界" * 200}], 300)
            self.assertEqual(json.loads((out / pointer).read_text())["parts"], parts)
            for name in parts:
                raw = (out / name).read_bytes()
                self.assertLessEqual(len(raw), 300)
                self.assertTrue(json.loads(raw.decode("utf-8")))

    def test_post_report_validates_identity_marker_head_and_bound(self):
        base, head = "a" * 40, "b" * 40
        good = f"{CFG.comment_marker}\nBase: `{base}` · Head: `{head}`\nok\n"
        encoded = base64.b64encode(good.encode("utf-8")).decode("ascii")
        env = {
            "EXPECTED_REPOSITORY": "0cwa/colliesocket",
            "EXPECTED_PR_NUMBER": "9",
            "EXPECTED_BASE_SHA": base,
            "EXPECTED_HEAD_SHA": head,
        }
        with patch.dict("os.environ", env), patch.object(fp, "sticky_comment", return_value={"id": 1}) as mock_post:
            self.assertEqual(fp.post_report("0cwa/colliesocket", "9", base, head, encoded)["id"], 1)
            mock_post.assert_called_once_with(good, base, head, config=CFG)
        for bad in (
            base64.b64encode(f"Base: `{base}` · Head: `{head}`\n".encode()).decode(),
            base64.b64encode(f"{CFG.comment_marker}\nBase: `{base}` · Head: `{'c'*40}`\n".encode()).decode(),
            "not-valid-base64!!!",
        ):
            with patch.dict("os.environ", env):
                with self.assertRaises(ValueError):
                    fp.post_report("0cwa/colliesocket", "9", base, head, bad)

    def test_validate_workflow_run_checks_base_sha_before_fetch(self):
        base, other_base, head, merge = "a" * 40, "d" * 40, "b" * 40, "c" * 40
        event = {"workflow_run": {"id": 42, "event": "pull_request", "head_branch": "feat",
                                  "head_sha": head, "head_repository": {"full_name": "fork/colliesocket"}}}
        meta = {"run_id": 42, "pr_number": 5, "run_head_sha": head,
                "base_sha": base, "head_sha": head, "merge_sha": merge}
        live_pr = [{"number": 5, "head": {"sha": head, "repo": {"full_name": "fork/colliesocket"}},
                    "base": {"sha": other_base, "repo": {"full_name": "0cwa/colliesocket"}}}]
        with patch.object(fp, "urlopen", return_value=self.Response(live_pr)), \
                patch.object(fp.subprocess, "run") as mock_run:
            self.assertIsNone(fp.validate_workflow_run(event, meta, "0cwa/colliesocket", "tok"))
            mock_run.assert_not_called()

    def test_validate_workflow_run_handles_deleted_fork_repo_none(self):
        base, head, merge = "a" * 40, "b" * 40, "c" * 40
        event = {"workflow_run": {"id": 42, "event": "pull_request", "head_branch": "feat",
                                  "head_sha": head, "head_repository": {"full_name": "fork/colliesocket"}}}
        meta = {"run_id": 42, "pr_number": 5, "run_head_sha": head,
                "base_sha": base, "head_sha": head, "merge_sha": merge}
        deleted_pr = {"number": 5, "head": {"sha": head, "repo": None},
                      "base": {"sha": base, "repo": {"full_name": "0cwa/colliesocket"}}}
        with patch.object(fp, "urlopen", return_value=self.Response([deleted_pr])), \
                patch.object(fp.subprocess, "run") as mock_run:
            self.assertIsNone(fp.validate_workflow_run(event, meta, "0cwa/colliesocket", "tok"))
            mock_run.assert_not_called()

        matching_pr = {"number": 5, "head": {"sha": head, "repo": {"full_name": "fork/colliesocket"}},
                       "base": {"sha": base, "repo": {"full_name": "0cwa/colliesocket"}}}
        responses = [self.Response([matching_pr]), self.Response(deleted_pr)]
        with patch.object(fp, "urlopen", side_effect=lambda req, timeout: responses.pop(0)), \
                patch.object(fp, "git", return_value=b"false\n"), \
                patch.object(fp.subprocess, "run"), \
                patch.object(fp.subprocess, "check_output", side_effect=[merge + "\n", f"{base} {head}\n"]):
            self.assertIsNone(fp.validate_workflow_run(event, meta, "0cwa/colliesocket", "tok"))

    def test_validate_workflow_run_unshallows_when_shallow_and_validates(self):
        base, head, merge = "a" * 40, "b" * 40, "c" * 40
        event = {"workflow_run": {"id": 42, "event": "pull_request", "head_branch": "feat",
                                  "head_sha": head, "head_repository": {"full_name": "fork/colliesocket"}}}
        meta = {"run_id": 42, "pr_number": 5, "run_head_sha": head,
                "base_sha": base, "head_sha": head, "merge_sha": merge}
        pr = {"number": 5, "state": "open", "head": {"sha": head, "repo": {"full_name": "fork/colliesocket"}},
              "base": {"sha": base, "repo": {"full_name": "0cwa/colliesocket"}}}

        def open_url(req, timeout):
            return self.Response([pr] if "/pulls?" in req.full_url else pr)

        def git_side_effect(*args):
            if args == ("rev-parse", "--is-shallow-repository"):
                return b"true\n"
            raise AssertionError(f"unexpected git call: {args}")

        def check_out(cmd, **kwargs):
            if "FETCH_HEAD" in cmd:
                return merge + "\n"
            return f"{base} {head}\n"

        with patch.object(fp, "urlopen", side_effect=open_url), \
                patch.object(fp, "git", side_effect=git_side_effect), \
                patch.object(fp.subprocess, "run") as mock_run, \
                patch.object(fp.subprocess, "check_output", side_effect=check_out):
            res = fp.validate_workflow_run(event, meta, "0cwa/colliesocket", "tok")
        self.assertEqual(res, {"pr_number": 5, "base_sha": base, "head_sha": head})
        fetch_cmd = mock_run.call_args[0][0]
        self.assertIn("--unshallow", fetch_cmd)
        self.assertIn("refs/pull/5/merge", fetch_cmd)

    def test_validate_run_writes_full_summary_and_bounded_output(self):
        base, head = "a" * 40, "b" * 40
        full_md = f"## Rebase burden: S (advisory)\n\nBase: `{base}` · Head: `{head}`\n"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            event_p, meta_p, out_p, sum_p = t / "event.json", t / "meta.json", t / "out", t / "summary.md"
            event_p.write_text("{}")
            meta_p.write_text("{}")
            env = {"GITHUB_REPOSITORY": "0cwa/colliesocket", "GITHUB_TOKEN": "tok",
                   "GITHUB_OUTPUT": str(out_p), "GITHUB_STEP_SUMMARY": str(sum_p)}
            with patch.dict("os.environ", env), \
                    patch.object(fp, "validate_workflow_run", return_value={"pr_number": 3, "base_sha": base, "head_sha": head}), \
                    patch.object(fp, "entanglement", return_value={"base": base, "head": head}), \
                    patch.object(fp, "pr_markdown", return_value=full_md), \
                    patch.object(fp, "live_pr_revisions_match", return_value=True):
                rc = fp.main(["validate-run", "--event", str(event_p), "--meta", str(meta_p)])
            self.assertEqual(rc, 0)
            self.assertEqual(sum_p.read_text(), full_md)
            output = out_p.read_text()
            self.assertIn("should_comment=true", output)
            self.assertIn("report_b64=", output)
            b64 = [l.split("=", 1)[1] for l in output.splitlines() if l.startswith("report_b64=")][0]
            decoded = base64.b64decode(b64).decode("utf-8")
            self.assertTrue(decoded.startswith(CFG.comment_marker))
            self.assertIn(f"Base: `{base}`", decoded)

    def test_pr_report_writes_full_summary_before_graceful_403(self):
        base, head = "a" * 40, "b" * 40
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            err = HTTPError("https://api.github.com/...", 403, "Forbidden", {}, None)
            self.addCleanup(err.close)
            with patch.dict("os.environ", {"GITHUB_STEP_SUMMARY": str(summary)}), \
                    patch.object(fp, "entanglement", return_value={"base": base, "head": head}), \
                    patch.object(fp, "pr_markdown", return_value="## report\n"), \
                    patch.object(fp, "sticky_comment", side_effect=err), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = fp.main(["pr-report", "--base", base, "--head", head, "--post-comment"])
            self.assertEqual(rc, 0)
            self.assertEqual(summary.read_text(), "## report\n")

    def test_provenance_and_domains(self):
        head = {"src/a.rs": "111", "src/b.rs": "222", "src/c.rs": "333", "docs/x.md": "444"}
        upstream = {"mollysocket": {"src/a.rs": "111", "src/b.rs": "999", "src/c.rs": "888", "docs/x.md": "444"}}
        seams = {"src/c.rs": {"333"}}
        self.assertEqual(fp.provenance("src/a.rs", head, upstream, seams), "mollysocket-inherited")
        self.assertEqual(fp.provenance("src/b.rs", head, upstream, seams), "colliesocket-modified")
        self.assertEqual(fp.provenance("src/c.rs", head, upstream, seams), "upgrade-seam")
        self.assertEqual(fp.provenance("src/new.rs", head, upstream, seams), "colliesocket-original")
        self.assertEqual(fp.provenance("docs/x.md", head, upstream, seams), "mollysocket-inherited")
        self.assertTrue(fp.is_fork_owned("docs/x.md"))
        self.assertFalse(fp.is_upstream_owned("docs/x.md", upstream["mollysocket"]))
        self.assertEqual(fp.domain("src/push.rs")[0], "D1")
        self.assertEqual(fp.domain("src/ws/provisioning.rs")[0], "D2")
        self.assertEqual(fp.domain("src/remote_erase.rs")[0], "D3")
        self.assertEqual(fp.domain("src/server.rs")[0], "D4")
        self.assertEqual(fp.domain("Cargo.toml")[0], "D5")
        self.assertEqual(fp.domain("README.md")[0], "D6")

    def test_numstat_hunks_and_target_policy_match_on_real_git_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            with patch.object(fp, "REPO", repo), patch.object(hot, "REPO_DIR", repo):
                def git(*args):
                    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()

                git("init", "-b", "main")
                git("config", "user.name", "Fixture")
                git("config", "user.email", "fixture@example.invalid")
                (repo / "src").mkdir()
                (repo / "src/server.rs").write_text("fn a() {}\nfn b() {}\n")
                git("add", ".")
                git("commit", "-m", "base")
                base = git("rev-parse", "HEAD")
                (repo / "src/server.rs").write_text("fn a() { if true {} }\nfn b() {}\n")
                git("commit", "-am", "edit")
                head = git("rev-parse", "HEAD")

                numstat = fp.diff_numstat(base, head, attr_source=base)
                self.assertEqual(numstat["src/server.rs"], (1, 1))
                total, counts, spans = fp.diff_hunk_metadata(base, head, ["src/server.rs"], attr_source=base)
                self.assertEqual(total, 1)
                self.assertEqual(counts["src/server.rs"], 1)
                self.assertEqual(spans["src/server.rs"][0]["old_start"], 1)
                edit = hot.file_edit(base, base, head, "src/server.rs")
                self.assertEqual((edit.hunks, edit.replaced, edit.decisions), (1, 1, 1))
                self.assertFalse(fp.target_policy_matches(base))

                with patch.object(fg_config, "load_config", return_value=config_with_fork_base(base)):
                    report = fp.entanglement(base, head, history_ref=base)
                    md = fp.pr_markdown(report)
                self.assertIn(f"Base: `{base}` · Head: `{head}`", md)
                self.assertIn("## Rebase burden: A (advisory)", md)
                self.assertIn("Confidence: low", md)
                self.assertIn("0 recorded MollySocket upgrades, 3 needed", md)
                self.assertIn("Advisory only — target branch uses a different upstream check", md)

                with patch.object(fp, "target_policy_matches", return_value=True):
                    with patch.object(fg_config, "load_config", return_value=config_with_fork_base("0" * 40)):
                        md_skip = fp.pr_markdown(report)
                    with patch.object(fg_config, "load_config", return_value=config_with_fork_base(base)):
                        md_fallback = fp.pr_markdown(report)
                self.assertIn("Upstream review skipped — no MollySocket baseline found", md_skip)
                self.assertIn("## Within upstream edit limits", md_fallback)
                self.assertIn(f"`fork-base@{base[:12]}`", md_fallback)


if __name__ == "__main__":
    unittest.main()
