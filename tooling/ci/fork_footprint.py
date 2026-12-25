#!/usr/bin/env python3
"""Build a ref-dynamic dossier of CollieSocket's fork provenance and entanglement."""

import argparse
import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


UPSTREAMS = {
    "mollyim/mollysocket": "mollysocket",
}
# Commit in mollyim/mollysocket that CollieSocket originally forked from.
UPSTREAM_FORK_BASE = "f1e10c97d4644df4d326b9d7dedb160b297d41ca"
PROVENANCE_CLASSES = ("colliesocket-original", "colliesocket-modified", "upgrade-seam", "mollysocket-inherited")
REPO = Path(__file__).resolve().parents[2]
MAX_PART_BYTES = 180_000
MAX_COMMENT_BYTES = 60_000
COMMENT_MARKER = "<!-- colliesocket-fork-footprint -->"
USER_AGENT = "colliesocket-fork-footprint"

FORK_OWNED_PREFIXES = (
    "contracts/",
    "crates/",
    "evidence/",
    "formal/",
    "fuzz/",
    "handoff/",
    "provenance/",
    "tools/image/",
    "tooling/",
    "docs/",
    ".github/",
)

DOMAIN_HINTS = (
    ("D1", "Encrypted push, enrollment, and WebPush", ("push", "enrollment", "vapid", "rfc8291", "outbox")),
    ("D2", "Pairing, provisioning, and Signal WebSocket", ("pairing", "provisioning", "qrcode", "compact_offer", "signalwebsocket", "ws/")),
    ("D3", "Remote control, recovery, and erase", ("control", "recovery", "remote", "erase", "backup_offer")),
    ("D4", "HTTP server, CLI, database, and config", ("server", "cli", "db.rs", "config", "ready", "metrics", "post_allowed")),
    ("D5", "Build, Cargo, protobuf, TLS, and packaging", ("cargo", "build_", "proto", "tls", "containerfile", "kubernetes", "service", "windows-private-files")),
    ("D6", "MollySocket merge seams and shared files", ("",)),
)


def git(*args):
    return subprocess.run(["git", *map(str, args)], cwd=REPO, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def resolve(ref):
    return git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


def parents(commit):
    return git("show", "-s", "--format=%P", commit).decode().split()


def is_ancestor(ancestor, descendant):
    """Return True if ancestor is a valid commit and an ancestor of descendant."""
    check = subprocess.run(
        ["git", "cat-file", "-e", f"{ancestor}^{{commit}}"],
        cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if check.returncode != 0:
        return False
    res = subprocess.run(
        ["git", "merge-base", "--is-ancestor", ancestor, descendant],
        cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return res.returncode == 0


def upstream_merges(head):
    # Upgrades commonly arrive inside a PR merge. Walk every reachable merge,
    # not just the first-parent release branch.
    raw = git("log", "--merges", "--date-order", "--format=%H%x00%P%x00%B%x00", head).decode(errors="replace").split("\0")
    found = []
    for oid, parent_text, message in zip(raw[0::3], raw[1::3], raw[2::3]):
        oid, parent_text, message = oid.strip(), parent_text.strip(), message.strip()
        ps = parent_text.split()
        if len(ps) != 2:
            continue
        repo = next((r for r in UPSTREAMS if re.search(rf"^Upstream: {re.escape(r)} ", message, re.M)), None)
        if repo:
            m = re.search(rf"^Upstream: {re.escape(repo)} (.+)$", message, re.M)
            found.append({"commit": oid, "parent": ps[0], "upstream_parent": ps[1], "repository": repo,
                          "kind": UPSTREAMS[repo], "ref": m.group(1).strip() if m else ""})
    return found


def baseline_upstreams(head, merges=None):
    """Return the latest upstream baseline commit(s), falling back to the fork base."""
    discovered = merges if merges is not None else upstream_merges(head)
    refs = latest_upstreams(discovered)
    if refs:
        return refs
    if is_ancestor(UPSTREAM_FORK_BASE, head):
        return {"mollysocket": UPSTREAM_FORK_BASE}
    return {}


def is_fork_owned(path):
    """Return True for paths owned and maintained by CollieSocket."""
    return path.startswith(FORK_OWNED_PREFIXES)


def is_upstream_owned(path, upstream_tree_paths=None):
    """Return True for files inherited from MollySocket (present in the upstream tree)."""
    if is_fork_owned(path):
        return False
    return upstream_tree_paths is not None and path in upstream_tree_paths


def paths_between(a, b):
    raw = git("diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z", "--no-renames", a, b, "--")
    return sorted({path.decode("utf-8", errors="surrogateescape") for path in raw.split(b"\0") if path})


def conflict_paths(section):
    """Parse conflict-list entries, preserving spaces and removing status suffixes."""
    result = set()
    statuses = ("both added", "both modified", "both deleted", "both renamed",
                "added by us", "added by them", "deleted by us", "deleted by them",
                "modified by us", "modified by them")
    for line in section.split("\n"):
        if line.startswith(("- ", "* ")):
            path = line[2:]
        else:
            continue
        for status in statuses:
            suffix = f" ({status})"
            if path.endswith(suffix):
                path = path[:-len(suffix)]
                break
        if path:
            result.add(path)
    return result


def diff_text(a, b, paths=None, attr_source=None):
    if paths == []:
        return ""
    args = ([f"--attr-source={attr_source}"] if attr_source else [])
    args.extend(["--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--unified=3", a, b, "--"])
    if paths is not None:
        args.extend(paths)
    return git(*args).decode(errors="replace")


def diff_numstat(a, b, attr_source=None):
    """Return per-path added/deleted counts from Git's NUL-delimited output."""
    args = ([f"--attr-source={attr_source}"] if attr_source else [])
    raw = git(*args, "--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
              "--numstat", "-z", a, b, "--")
    result = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        added, deleted, path = record.split(b"\t", 2)
        if added == b"-" or deleted == b"-":
            counts = (0, 0)
        else:
            counts = (int(added), int(deleted))
        result[path.decode("utf-8", errors="surrogateescape")] = counts
    return result


def diff_hunk_metadata(a, b, paths, attr_source=None):
    """Attribute hunks to exact tree paths, excluding descendants of replaced files."""
    counts, spans = Counter(), {}
    for path in paths:
        path_bytes = os.fsencode(path)
        args = ([f"--attr-source={attr_source}"] if attr_source else [])
        args.extend(["-c", "core.quotePath=true", "--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv",
                     "--no-renames", "--default-prefix", "--unified=3", a, b, "--", path])
        patch = subprocess.run(
            ["git", *args], cwd=REPO, check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        raw_header = b"diff --git a/" + path_bytes + b" b/" + path_bytes
        quoted_old = _git_quote_path(b"a/" + path_bytes)
        quoted_new = _git_quote_path(b"b/" + path_bytes)
        quoted_header = b"diff --git " + quoted_old + b" " + quoted_new
        section_path = None
        for line in patch.split(b"\n"):
            if line.startswith(b"diff --git "):
                section_path = path if line in (raw_header, quoted_header) else None
            elif section_path == path and line.startswith(b"@@"):
                counts[path] += 1
                match = re.match(rb"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
                if match:
                    spans.setdefault(path, []).append({"old_start": int(match[1]), "old_count": int(match[2] or 1),
                                                       "new_start": int(match[3]), "new_count": int(match[4] or 1)})
    return sum(counts.values()), counts, spans


def _git_quote_path(path):
    """Return Git's core.quotePath=true C-style spelling for a path."""
    escapes = {7: b"\\a", 8: b"\\b", 9: b"\\t", 10: b"\\n", 11: b"\\v", 12: b"\\f", 13: b"\\r",
               34: b'\\"', 92: b"\\\\"}
    if not any(byte < 32 or byte >= 127 or byte in (34, 92) for byte in path):
        return path
    quoted = bytearray(b'"')
    for byte in path:
        if byte in escapes:
            quoted.extend(escapes[byte])
        elif byte < 32 or byte >= 127:
            quoted.extend(f"\\{byte:03o}".encode("ascii"))
        else:
            quoted.append(byte)
    quoted.append(34)
    return bytes(quoted)


def display_text(value):
    """Make arbitrary Git path bytes safe for UTF-8 JSON and Markdown output."""
    return "".join(f"\\x{ord(char) - 0xdc00:02x}" if 0xdc80 <= ord(char) <= 0xdcff else
                   "\\\\" if char == "\\" else char for char in str(value))


def json_safe(value):
    """Replace surrogateescaped path bytes before writing user-facing JSON."""
    if isinstance(value, str):
        return display_text(value)
    if isinstance(value, list):
        return [json_safe(item) for item in value]
    if isinstance(value, tuple):
        return [json_safe(item) for item in value]
    if isinstance(value, dict):
        return {json_safe(key): json_safe(item) for key, item in value.items()}
    return value


def domain(path):
    low = path.lower()
    for key, title, words in DOMAIN_HINTS[:-1]:
        if any(word.lower() in low for word in words):
            return key, title
    return DOMAIN_HINTS[-1][0:2]


def runtime_path(path):
    if path.startswith(("docs/", "tooling/", ".github/", "contracts/", "evidence/", "formal/", "fuzz/", "handoff/", "provenance/")):
        return False
    name = path.rsplit("/", 1)[-1]
    return name in ("Cargo.toml", "build.rs") or path.endswith((".rs", ".proto", ".sql"))


def tree_blobs(commit):
    output = git("ls-tree", "-r", "-z", "--full-tree", commit)
    result = {}
    for record in output.split(b"\0"):
        if not record:
            continue
        metadata, path = record.split(b"\t", 1)
        fields = metadata.split()
        if len(fields) == 3 and fields[1] == b"blob":
            result[path.decode("utf-8", errors="surrogateescape")] = fields[2].decode("ascii")
    return result


def provenance(path, head_tree, upstream_trees, seam_paths=None):
    """Classify a head file against the actual upstream snapshot and merge evidence."""
    current = head_tree.get(path)
    present = {kind: tree.get(path) for kind, tree in upstream_trees.items()}
    present = {kind: blob for kind, blob in present.items() if blob is not None}
    if not present or is_fork_owned(path):
        return "colliesocket-original"
    if current is not None and current in (seam_paths or {}).get(path, set()):
        return "upgrade-seam"
    if "mollysocket" in present and current == present["mollysocket"]:
        return "mollysocket-inherited"
    return "colliesocket-modified"


def ref_text(head, path):
    """Read a tracked file from the requested commit, never the checkout."""
    try:
        return git("show", f"{head}:{path}").decode("utf-8", errors="replace")
    except subprocess.CalledProcessError:
        return None


def latest_upstreams(merges):
    result = {}
    for merge in merges:
        result.setdefault(merge["kind"], merge["upstream_parent"])
    return result


def chunks(text, limit):
    result, part, size = [], [], 0
    for line in text.splitlines(keepends=True):
        n = len(line.encode("utf-8"))
        if n > limit:
            if part:
                result.append("".join(part)); part, size = [], 0
            fragment, fragment_size = [], 0
            for char in line:
                char_size = len(char.encode("utf-8"))
                if fragment and fragment_size + char_size > limit:
                    result.append("".join(fragment)); fragment, fragment_size = [], 0
                fragment.append(char); fragment_size += char_size
            if fragment:
                result.append("".join(fragment))
            continue
        if part and size + n > limit:
            result.append("".join(part)); part, size = [], 0
        part.append(line); size += n
    if part or not result:
        result.append("".join(part))
    return result


def write_text_parts(out, stem, text, limit):
    """Write text in bounded parts and return their names."""
    parts = chunks(text, limit)
    names = []
    for i, part in enumerate(parts, 1):
        name = f"{stem}-{i:03}.md" if len(parts) > 1 else f"{stem}.md"
        (out / name).write_text(part)
        names.append(name)
    return names


def write_json_parts(out, stem, rows, limit):
    """Write complete JSON rows in bounded arrays and a compact pointer file."""
    encoded = json.dumps(json_safe(rows), ensure_ascii=True, indent=2) + "\n"
    if len(encoded.encode("utf-8")) <= limit:
        name = f"{stem}.json"
        (out / name).write_text(encoded)
        return name, [name]
    parts, current = [], []
    for row in rows:
        candidate = current + [row]
        rendered = json.dumps(json_safe(candidate), ensure_ascii=True, indent=2) + "\n"
        if current and len(rendered.encode("utf-8")) > limit:
            parts.append(current)
            current = [row]
        else:
            current = candidate
    if current:
        parts.append(current)
    names = []
    for i, part in enumerate(parts, 1):
        name = f"{stem}-{i:03}.json"
        rendered = json.dumps(json_safe(part), ensure_ascii=True, indent=2) + "\n"
        if len(rendered.encode("ascii")) > limit:
            compact = json.dumps(json_safe(part), ensure_ascii=True, separators=(",", ":")) + "\n"
            if len(compact.encode("ascii")) <= limit:
                rendered = compact
            elif len(part) == 1:
                compact_rows = [_fit_json_record(part[0], max(1, limit - 3))]
                rendered = json.dumps(json_safe(compact_rows), ensure_ascii=True, separators=(",", ":")) + "\n"
            else:
                compact_rows = [_fit_json_record(row, max(1, limit - 3)) for row in part]
                rendered = json.dumps(json_safe(compact_rows), ensure_ascii=True, separators=(",", ":")) + "\n"
        if len(rendered.encode("utf-8")) > limit:
            raise ValueError(f"JSON record in {stem} cannot fit the {limit}-byte part limit")
        (out / name).write_text(rendered)
        names.append(name)
    pointer = f"{stem}.json"
    (out / pointer).write_text(json.dumps({"count": len(rows), "parts": names}, separators=(",", ":")) + "\n")
    return pointer, names


def _fit_json_record(row, budget):
    """Shorten string values as needed to fit one valid record in a JSON part."""
    result = json_safe(row)
    current_size = len(json.dumps([result], ensure_ascii=True, separators=(",", ":")).encode("ascii")) + 1
    while current_size > budget:
        candidates = []

        def collect(value, path):
            if isinstance(value, dict):
                for child_key, child in value.items():
                    collect(child, path + [child_key])
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    collect(child, path + [index])
            elif isinstance(value, str) and len(value) > 0:
                marker = "…"
                reduced = value[: max(0, len(value) // 2)] + marker
                if reduced != value:
                    reduction = (len(json.dumps(value, ensure_ascii=True)) -
                                 len(json.dumps(reduced, ensure_ascii=True)))
                    if reduction > 0:
                        candidates.append((reduction, path, reduced))

        collect(result, [])
        if not candidates:
            raise ValueError("JSON record cannot be shortened enough to fit the byte limit")
        reduction, path, reduced = max(candidates, key=lambda item: item[0])
        previous_size = current_size
        if path:
            parent = result
            for item in path[:-1]:
                parent = parent[item]
            parent[path[-1]] = reduced
        else:
            result = reduced
        current_size -= reduction
        if current_size >= previous_size:
            raise ValueError("JSON record cannot be shortened enough to fit the byte limit")
    return result


def dossiers(head_ref, out, since_ref=None, max_kb=150):
    head = resolve(head_ref)
    discovered_merges = upstream_merges(head)
    since = resolve(since_ref) if since_ref else None
    if since:
        incremental = set(git("rev-list", f"{since}..{head}").decode().splitlines())
        merges = [m for m in discovered_merges if m["commit"] in incremental]
    else:
        merges = discovered_merges
    max_bytes = max(1, int(max_kb * 1024))
    out.mkdir(parents=True, exist_ok=True)
    for path in out.iterdir():
        if path.is_file() and (re.fullmatch(r"d[1-6]\.md", path.name) or
                re.fullmatch(r"d[1-6](-.*)?\.diff", path.name) or
                re.fullmatch(r"d[1-6](?:-files(?:-\d+)?|-\d+)\.json", path.name) or
                re.fullmatch(r"d[1-6](?:-\d+)\.md", path.name) or
                re.fullmatch(r"files-\d+\.jsonl", path.name) or
                re.fullmatch(r"security-leads(?:-\d+)?\.json", path.name) or
                re.fullmatch(r"index(?:-\d+)?\.json", path.name) or
                path.name in {"INDEX.md", "index.json", "security-leads.json", "manifest-and-build-delta.md"}):
            path.unlink()
    domains = {key: {"id": key, "title": title, "files": [], "diff_parts": []} for key, title, _ in DOMAIN_HINTS}
    manifest = []
    excluded_noise = 0
    upstream_refs = baseline_upstreams(head, discovered_merges)
    upstream_trees = {kind: tree_blobs(ref) for kind, ref in upstream_refs.items()}
    head_tree = tree_blobs(head)
    if since:
        candidate_paths = set(paths_between(since, head))
    else:
        candidate_paths = set()
        for ref in upstream_refs.values():
            candidate_paths.update(paths_between(ref, head))
        for kind, ref in upstream_refs.items():
            merge = next((m for m in discovered_merges if m["kind"] == kind), None)
            if merge:
                candidate_paths.update(paths_between(merge["parent"], merge["commit"]))
    seam_paths = {}
    for merge in discovered_merges:
        message = git("show", "-s", "--format=%B", merge["commit"]).decode(errors="replace")
        section = re.search(r"Conflicts at merge time:\s*(.*?)(?:\n\n|\Z)", message, re.S)
        if section:
            merge_tree = tree_blobs(merge["commit"])
            for conflict_path in conflict_paths(section.group(1)):
                if merge_tree.get(conflict_path) is not None:
                    seam_paths.setdefault(conflict_path, set()).add(merge_tree[conflict_path])
    for path in sorted(candidate_paths):
        if not runtime_path(path):
            excluded_noise += 1
            continue
        classification = provenance(path, head_tree, upstream_trees, seam_paths)
        if classification == "mollysocket-inherited":
            continue
        key, _ = domain(path)
        if classification == "upgrade-seam":
            key = "D6"
        context = ",".join(f"{kind}:{ref}" for kind, ref in upstream_refs.items())
        record = {"path": path, "merge": "", "upstream": context, "parent": "", "comparison": "head-vs-upstream",
                  "provenance": classification}
        domains[key]["files"].append(record)
        manifest.append(record)
        for kind, ref in upstream_refs.items():
            if upstream_trees[kind].get(path) is None:
                continue
            text = diff_text(ref, head, [path])
            if not text:
                merge = next((m for m in discovered_merges if m["kind"] == kind and
                              path in paths_between(m["parent"], m["commit"])), None)
                if merge:
                    text = diff_text(merge["parent"], head, [path])
            if not text:
                continue
            pieces = chunks(text, max_bytes)
            for i, part in enumerate(pieces, 1):
                name = f"{key.lower()}-{kind}-{hashlib.sha1(path.encode('utf-8', errors='surrogateescape')).hexdigest()[:10]}-{i:03}.diff"
                (out / name).write_text(part)
                domains[key]["diff_parts"].append(name)
    for key, entry in domains.items():
        files_pointer, files_parts = write_json_parts(out, f"{key.lower()}-files", entry["files"], max_bytes)
        body = [f"# {key}: {entry['title']}", "", f"Runtime files: {len(entry['files'])} (list: `{files_pointer}`).", ""]
        if entry["diff_parts"]:
            body += [f"Diff parts ({len(entry['diff_parts'])}):"] + [f"- `{name}`" for name in entry["diff_parts"]]
        else:
            body.append("No runtime diff parts for this domain.")
        entry["md_parts"] = write_text_parts(out, key.lower(), "\n".join(body) + "\n", max_bytes)
        if len(entry["md_parts"]) > 1:
            overview = [f"# {key}: {entry['title']}", "", f"Runtime files: {len(entry['files'])} (list: `{files_pointer}`).", "",
                        "Parts:"] + [f"- [{name}]({name})" for name in entry["md_parts"]]
            (out / f"{key.lower()}.md").write_text("\n".join(overview) + "\n")
        entry["file_count"] = len(entry["files"])
        entry["files_pointer"] = files_pointer
        entry["files_parts"] = files_parts
        entry["diff_part_count"] = len(entry["diff_parts"])
        entry.pop("files", None)
        entry.pop("diff_parts", None)
    (out / "manifest-and-build-delta.md").write_text(manifest_delta(head, merges))
    leads = security_leads(head, merges)
    security_pointer, security_parts = write_json_parts(out, "security-leads", leads, max_bytes)
    provenance_counts = Counter(item["provenance"] for item in manifest)
    index = {"head": head, "since": since, "upstream_merges": merges, "upstream_baselines": upstream_refs,
             "domains": domains, "security_leads": len(leads), "security_leads_pointer": security_pointer,
             "security_leads_parts": security_parts, "excluded_non_runtime": excluded_noise,
             "provenance_counts": dict(provenance_counts), "bounded_part_bytes": max_bytes}
    index_text = json.dumps(json_safe(index), indent=2, ensure_ascii=True) + "\n"
    if len(index_text.encode("utf-8")) <= max_bytes:
        (out / "index.json").write_text(index_text)
    else:
        compact = {key: value for key, value in index.items() if key not in ("domains", "upstream_merges")}
        part_base = {**compact, "domains": {}, "upstream_merges": []}
        groups = []
        current = {"domains": {}, "upstream_merges": []}
        entries = [("domains", key, value) for key, value in domains.items()]
        entries += [("upstream_merges", str(i), merge) for i, merge in enumerate(merges)]
        for section, key, value in entries:
            candidate = {**current, section: {**current[section], key: value} if section == "domains" else current[section] + [value]}
            if (current["domains"] or current["upstream_merges"]) and len((json.dumps({**part_base, **candidate}, separators=(",", ":"), ensure_ascii=True) + "\n").encode()) > max_bytes:
                groups.append(current)
                current = {"domains": {}, "upstream_merges": []}
                candidate = {**current, section: {key: value} if section == "domains" else [value]}
            current = candidate
        if current["domains"] or current["upstream_merges"]:
            groups.append(current)
        names = []
        for i, group in enumerate(groups, 1):
            name = f"index-{i:03}.json"
            (out / name).write_text(json.dumps({**part_base, **group}, separators=(",", ":"), ensure_ascii=True) + "\n")
            names.append(name)
        (out / "index.json").write_text(json.dumps({**compact, "parts": names}, separators=(",", ":")) + "\n")
    md = ["# Fork security review dossiers", "", f"Head: `{head}`", f"Since: `{since or 'all history'}`", "", "| Domain | Runtime files | Diff parts |", "|---|---:|---:|"]
    for key, entry in domains.items():
        md.append(f"| [{key}: {entry['title']}]({key.lower()}.md) | {entry['file_count']} | {entry['diff_part_count']} |")
    md += ["", f"See [manifest and build delta](manifest-and-build-delta.md) and [security leads]({security_pointer})."]
    (out / "INDEX.md").write_text("\n".join(md) + "\n")
    return index


def manifest_delta(head, merges):
    changed_by_merge = {m["commit"]: paths_between(m["parent"], m["commit"]) for m in merges}
    paths = sorted({p for changed in changed_by_merge.values() for p in changed
                    if p.endswith(("Cargo.toml", "Cargo.lock", "build.rs", ".proto"))})
    rows = ["# Manifest and build delta", "", f"Head: `{head}`", "", "| Path | Upstream merge |", "|---|---|"]
    rows += [f"| {inline_code(p)} | `{m['commit'][:12]}` |" for m in merges for p in paths if p in changed_by_merge[m["commit"]]]
    return "\n".join(rows + (["", "No manifest or build files changed in discovered upgrades."] if not paths else ["", f"{len(paths)} distinct manifest/build paths."])) + "\n"


SECURITY_RE = re.compile(r"(trust|credential|secret|token|certificate|crypto|encrypt|decrypt|permission|tls|rustls|sql|auth|pin|redirect|post_allowed|unsafe)", re.I)


def security_leads(head, merges):
    result = []
    for merge in merges:
        additions = diff_numstat(merge["parent"], merge["commit"])
        for path in paths_between(merge["parent"], merge["commit"]):
            if not (path.endswith((".rs", ".proto", ".sql")) or path.endswith("Cargo.toml")):
                continue
            if additions.get(path, (0, 0))[0] == 0:
                continue
            patch = diff_text(merge["parent"], merge["commit"], [path])
            matches = [(line.strip()[:180], SECURITY_RE.search(line).group(0).lower())
                       for line in added_patch_lines(patch) if SECURITY_RE.search(line)]
            for evidence, rule in matches[:30]:
                result.append({"kind": "upstream-added-code-match", "path": path, "merge": merge["commit"],
                               "upstream": merge["repository"], "rule": rule, "evidence": evidence,
                               "truncated": len(matches) > 30})
    return result


def added_patch_lines(patch):
    """Return additions without treating unified-diff file headers as content."""
    result, in_hunk = [], False
    for line in patch.split("\n"):
        if line.startswith("diff --git "):
            in_hunk = False
        elif line.startswith("@@"):
            in_hunk = True
        elif in_hunk and line.startswith("+"):
            result.append(line[1:])
    return result


def entanglement(base_ref, head_ref, history_ref=None):
    head = resolve(head_ref)
    history = resolve(history_ref) if history_ref else head
    merges = upstream_merges(history)
    if base_ref:
        base = resolve(base_ref)
    elif merges:
        base = resolve(merges[0]["upstream_parent"])
    elif is_ancestor(UPSTREAM_FORK_BASE, history):
        base = UPSTREAM_FORK_BASE
    else:
        base = git("rev-list", "--max-parents=0", head).decode().splitlines()[-1]
    upgrade_rows, hunk_scatter = [], []
    for merge in merges:
        first = paths_between(merge["parent"], merge["commit"])
        second = paths_between(merge["upstream_parent"], merge["commit"])
        overlap = sorted(set(first) & set(second))
        numstat = diff_numstat(merge["upstream_parent"], merge["commit"], attr_source=history if history_ref else None)
        hunks, path_hunks, spans = diff_hunk_metadata(merge["upstream_parent"], merge["commit"], second,
                                                      attr_source=history if history_ref else None)
        added_lines = sum(numstat.get(path, (0, 0))[0] for path in second)
        row = {"commit": merge["commit"], "kind": merge["kind"], "ref": merge["ref"], "first_parent_files": len(first),
               "upstream_files": len(second), "shared_files": len(overlap), "hunks": hunks, "added_lines": added_lines,
               "hunk_scatter": dict(path_hunks.most_common()), "hunk_spans": spans, "shared_paths": overlap, "upstream_paths": second}
        upgrade_rows.append(row)
        hunk_scatter.append({"commit": merge["commit"], "files": len(second), "hunks": hunks, "spans": spans})
    delta_base = git("merge-base", base, head).decode().strip()
    changed = paths_between(delta_base, head)
    code_added = strings_added = 0
    for path, (added, _deleted) in diff_numstat(delta_base, head, attr_source=history if history_ref else None).items():
        if is_string_path(path):
            strings_added += added
        else:
            code_added += added
    conflicts = Counter()
    for merge in merges:
        message = git("show", "-s", "--format=%B", merge["commit"]).decode(errors="replace")
        section = re.search(r"Conflicts at merge time:\s*(.*?)(?:\n\n|\Z)", message, re.S)
        paths = conflict_paths(section.group(1)) if section else set()
        if not paths:
            continue
        conflicts.update(paths)
        followups = git("rev-list", "--first-parent", f"{merge['commit']}..{history}").decode().splitlines()
        for commit in followups:
            message = git("show", "-s", "--format=%s%n%b", commit).decode(errors="replace")
            if not re.search(r"(fix|resolve|conflict)", message, re.I):
                continue
            conflicts.update(set(paths_between(f"{commit}^", commit)) & paths)
    return {"base": base, "delta_base": delta_base, "head": head,
            "upgrade_conflict_recurrence": [{"path": p, "count": n} for p, n in conflicts.most_common()],
            "upgrade_hunk_scatter": hunk_scatter, "upgrade_merges": upgrade_rows,
            "feature_collisions": [],
            "drift_intersection": [],
            "added_code_to_localized_string_ratio": {"code": code_added, "localized_strings": strings_added,
                                                     "ratio": round(code_added / strings_added, 3) if strings_added else None}}


def is_string_path(_path):
    return False


def markdown(report):
    ratio = report["added_code_to_localized_string_ratio"]
    ratios = f"{ratio['code']} code / {ratio['localized_strings']} localized string lines" + (f" (ratio {ratio['ratio']})" if ratio["ratio"] is not None else " (no localized string lines)")
    lines = ["## Fork entanglement", "", f"Base: `{report['base']}`", f"Head: `{report['head']}`", "",
             f"Added-line mix: {ratios}.", "", "### Upgrade hunk scatter", "", "| Upgrade | Changed files | Hunks | Shared parent paths |", "|---|---:|---:|---:|"]
    for row in report["upgrade_hunk_scatter"]:
        lines.append(f"| `{row['commit'][:12]}` | {row['files']} | {row['hunks']} | {next((m['shared_files'] for m in report['upgrade_merges'] if m['commit']==row['commit']), 0)} |")
    lines += ["", "### Repeated integration paths", ""]
    repeated = [r for r in report["upgrade_conflict_recurrence"] if r["count"] > 1]
    lines += [f"- {inline_code(r['path'])} ({r['count']} recorded conflicts or follow-up fixes)" for r in repeated[:30]] or ["- None found."]
    return "\n".join(lines) + "\n"


def pr_markdown(report):
    base, head = report["base"], report["head"]
    refs = baseline_upstreams(base)
    trees = {kind: set(tree_blobs(ref)) for kind, ref in refs.items()}
    upstream_paths = set().union(*trees.values()) if trees else set()
    delta_base = report.get("delta_base") or base
    touched = sorted(p for p in paths_between(delta_base, head) if is_upstream_owned(p, upstream_paths))
    import check_upstream_hotspots as busy
    busy.REPO_DIR = REPO
    edits = {path: busy.file_edit(base, delta_base, head, path) for path in touched}
    totals = busy.Edit(*(sum(column) for column in zip(*edits.values()))) if edits else busy.Edit(0, 0, 0, 0, 0)
    repeated = {r["path"] for r in report["upgrade_conflict_recurrence"] if r["count"] > 1}
    hotspots = sorted(repeated & set(touched))
    domains = Counter(domain(p)[0] for p in touched if runtime_path(p))
    reference = [f"Base: {inline_code(base)} · Head: {inline_code(head)}", "",
                 f"- Upstream files touched: **{len(touched)}**. Estimated changes: **{totals.summary()}**.",
                 f"- Historical repeat-conflict hotspots hit: **{len(hotspots)}**.",
                 "- Affected security domains: " + (", ".join(f"{k} ({v})" for k, v in sorted(domains.items())) or "none identified") + "."]
    if hotspots:
        reference.append("- Repeated hotspots: " + ", ".join(inline_code(p) for p in hotspots[:12]) + ".")
    divergence = {}
    if "mollysocket" in refs and not busy.range_has_upstream_merge(base, head):
        for path in touched:
            if path in trees["mollysocket"]:
                divergence[path] = tuple(busy.file_edit(base, refs["mollysocket"], rev, path)
                                         for rev in (delta_base, head))
    import rebase_grade
    lines = rebase_grade.report_lines(sys.modules[__name__], base, head) + busy_upstream_lines(base, head, edits, divergence, reference)
    return "\n".join(lines).rstrip() + "\n"


def divergence_summary(pairs):
    """Count a replaced line once, with the same baseline on both sides."""
    def counts(edits):
        return (sum(e.hunks for e in edits), sum(e.replaced for e in edits),
                sum(e.inserted for e in edits), sum(e.deleted for e in edits))
    before, after = (counts(side) for side in zip(*pairs))
    return ", ".join(f"{label} {a} → {b}" for label, a, b in
                     zip(("hunks", "replaced", "inserted", "deleted"), before, after))


def target_policy_matches(base):
    """Compare the trusted publisher with the target checker without executing target code."""
    checker = Path(__file__).with_name("check_upstream_hotspots.py")
    return ref_text(base, "tooling/ci/" + checker.name) == checker.read_text(encoding="utf-8")


def busy_upstream_lines(base, head, edits, divergence=None, reference=()):
    """Lead with code review tasks. Only a required check sees the live PR description."""
    import check_upstream_hotspots as busy
    busy.REPO_DIR = REPO
    divergence = divergence or {}
    rows = []
    release = None
    try:
        if busy.range_has_upstream_merge(base, head):
            decision = "Upstream merge is exempt from edit limits"
        else:
            release, rows = busy.busy_file_edits(base, head, edits=edits)
            decision = "Within upstream edit limits" if rows else "No files subject to upstream edit limits"
            if release is None:
                decision = "Upstream review skipped — no MollySocket release found"
    except (OSError, subprocess.CalledProcessError):
        decision = "Upstream review unavailable — check the Actions log"

    over = sorted((row for row in rows if row.over_budget()),
                  key=lambda r: (-r.edit.replaced, -r.edit.decisions, -r.edit.hunks, r.path))
    if over:
        decision = (f"Implementation review required — {len(over)} of {len(rows)} checked files over budget"
                    if len(rows) > 1 else "Implementation review required — 1 file over budget")
    matches = target_policy_matches(base)
    if not matches:
        decision = "Advisory only — target branch uses a different upstream check"
    lines = [f"## {decision}", ""]
    if not matches:
        lines += ["These measurements use the publisher’s policy. Follow the target branch’s upstream check "
                  "for the actual limits, rerun instructions and accepted PR description format.", ""]
    if over:
        lines += [busy.REVIEW_INSTRUCTION, "",
                  "| File | Edits / limit | Replaced lines / limit | Edits vs MollySocket before → after | Investigate |",
                  "| --- | ---: | ---: | ---: | --- |"]
        used = set()
        for row in over:
            pair = divergence.get(row.path)
            delta = f"{pair[0].hunks} → {pair[1].hunks}" if pair else "—"
            tasks = list(row.investigations(existing=bool(pair and pair[0].hunks)))
            used.update(tasks)
            path = inline_code(row.path).replace("|", r"\|")
            hunks = f"{row.edit.hunks} / {row.limit}"
            replaced = f"{row.edit.replaced} / {busy.MAX_REPLACED}"
            if row.edit.hunks > row.limit:
                hunks = f"**{hunks}**"
            if row.edit.replaced > busy.MAX_REPLACED:
                replaced = f"**{replaced}**"
            lines.append(f"| {path} | {hunks} | {replaced} | {delta} | {', '.join(tasks)} |")
        lines += ["", "### Investigate", ""]
        lines += [f"- **{task}** — {prompt}" for task, prompt in busy.INVESTIGATIONS.items() if task in used]
        if matches:
            lines += ["", "### Verify the revision", "",
                      "Run the affected tests, commit the revision, then compare the new edit counts with the table.", "",
                      "```sh", f"python3 tooling/ci/check_upstream_hotspots.py --base {base} --head HEAD", "```", "",
                      "The local check reads comparisons from `COLLIE_PR_BODY` if set.", ""]

    lines += ["<details><summary>Measurements, history and method</summary>", "", *reference, ""]
    if release:
        lines += [f"Files that conflicted in {inline_code(release)} or changed in {busy.DEFAULT_MIN_COMMITS}+ MollySocket "
                  f"commits in the preceding {busy.DEFAULT_DAYS} days allow {busy.DEFAULT_MAX_HUNKS} edits. "
                  f"Other upstream Rust files allow {busy.SOURCE_MAX_HUNKS}. Both allow {busy.MAX_REPLACED} replaced lines.", ""]
    lines += ["Each edit is a zero-context Git hunk. Replacements pair removed and added lines within it. "
              "Decision lines flag possible Rust branches and loops. Only PR edits count toward limits.", ""]
    if divergence:
        lines += ["**Cumulative difference from MollySocket** across touched MollySocket files "
                  f"(merge base → head): {divergence_summary(divergence.values())}.", ""]
    details = {row.path: row for row in rows}
    changes = {**edits, **{row.path: row.edit for row in rows}}
    for path in sorted(changes, key=lambda p: (-changes[p].replaced, -changes[p].decisions, -changes[p].hunks, p)):
        summary = details[path].summary() if path in details else changes[path].summary()
        lines.append(f"- {inline_code(path)} — {summary}")
        if path in divergence:
            lines.append(f"  - Against MollySocket: {divergence_summary([divergence[path]])}")
    lines += ["", "</details>"]
    if over and matches:
        lines += ["", "### Only for files still over budget", "",
                  "After evaluating the alternatives, add one block per remaining file to the PR description. "
                  f"Use distinct answers of at least {busy.MIN_FIELD_CHARS} characters each.", "", "```",
                  "Hotspot: path/to/file", *[f"{label}: <{prompt}>" for label, prompt in busy.COMPARISON.items()], "```"]
    return lines


def inline_code(value, limit=240):
    """Render untrusted text as one bounded Markdown code span."""
    text = "".join(" " if ord(char) < 32 or ord(char) == 127 else char for char in display_text(value))
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    delimiter = "`" * (max((len(match.group(0)) for match in re.finditer(r"`+", text)), default=0) + 1)
    padding = " " if text.startswith(("`", " ")) or text.endswith(("`", " ")) else ""
    return f"{delimiter}{padding}{text}{padding}{delimiter}"


def bounded_comment(body):
    """Keep a comment below GitHub's body limit, including its sticky marker."""
    marker = f"{COMMENT_MARKER}\n"
    suffix = "\n_Report shortened to fit the GitHub comment size limit._\n"
    if body.startswith(marker):
        body = body[len(marker):]
    if len((marker + body).encode("utf-8")) <= MAX_COMMENT_BYTES:
        return marker + body
    start, details, rest = body.partition("\n<details><summary>Measurements, history and method</summary>\n")
    if details:
        measurements, end, template = rest.partition("\n</details>")
        revision = measurements.strip().split("\n", 1)[0]
        notice = "See the Actions summary for the full report when available."
        body = start + details + "\n" + revision + "\n\n" + notice + "\n" + end + template
        if len((marker + body).encode("utf-8")) <= MAX_COMMENT_BYTES:
            return marker + body
        table, heading, tail = body.partition("\n### Investigate\n")
        if heading:
            body = table
            suffix = "\n\n" + notice + "\n" + heading + tail
    available = MAX_COMMENT_BYTES - len((marker + suffix).encode("utf-8"))
    kept, size = [], 0
    for line in body.splitlines(keepends=True):
        encoded_size = len(line.encode("utf-8"))
        if size + encoded_size > available:
            break
        kept.append(line)
        size += encoded_size
    return marker + "".join(kept).rstrip() + suffix


class GitHubApiRedirectHandler(HTTPRedirectHandler):
    """Allow API redirects only while they remain on the GitHub API origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if (parsed.scheme.lower() != "https" or parsed.hostname is None or
                parsed.hostname.lower() != "api.github.com" or parsed.port is not None or
                parsed.username is not None or parsed.password is not None):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def urlopen(req, timeout=20):
    """Open a GitHub API URL without following redirects off the API origin."""
    return build_opener(GitHubApiRedirectHandler()).open(req, timeout=timeout)


def validate_workflow_run(event, meta, repository, token):
    """Resolve a workflow_run to exactly one live PR using trusted event fields."""
    run = event.get("workflow_run", event)
    head_repo = (run.get("head_repository") or {}).get("full_name")
    head_branch, run_head = run.get("head_branch"), run.get("head_sha")
    if (run.get("event") != "pull_request" or not isinstance(head_repo, str) or
            not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", head_repo) or
            not isinstance(head_branch, str) or not head_branch or
            not isinstance(run_head, str) or not re.fullmatch(r"[0-9a-f]{40,64}", run_head) or
            not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repository)):
        return None
    owner = head_repo.split("/", 1)[0]
    query = urlencode({"state": "open", "per_page": 100, "head": f"{owner}:{head_branch}"})
    url = f"https://api.github.com/repos/{repository}/pulls?{query}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": USER_AGENT}
    with urlopen(Request(url, headers=headers), timeout=20) as response:
        prs = json.load(response)
    matches = [pr for pr in prs if pr.get("head", {}).get("sha") == run_head and
               (pr.get("head", {}).get("repo") or {}).get("full_name") == head_repo and
               pr.get("base", {}).get("repo", {}).get("full_name") == repository]
    if len(matches) != 1:
        return None
    pr = matches[0]
    number = pr.get("number")
    if (not isinstance(number, int) or number < 1 or meta.get("pr_number") != number or
            meta.get("run_id") != run.get("id") or meta.get("run_head_sha") != run_head or
            meta.get("head_sha") != run_head):
        return None
    for key in ("base_sha", "head_sha", "merge_sha"):
        if not isinstance(meta.get(key), str) or not re.fullmatch(r"[0-9a-f]{40,64}", meta[key]):
            return None
    if pr.get("base", {}).get("sha") != meta["base_sha"]:
        return None
    # The workflow starts with a shallow trusted checkout. Fetch history only
    # after the run maps to a current head and the metadata names the live base.
    history = ["--unshallow"] if git("rev-parse", "--is-shallow-repository").strip() == b"true" else []
    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                    "fetch", "--no-tags", "--no-recurse-submodules", *history,
                    "origin", f"refs/pull/{number}/merge"],
                   cwd=REPO, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    merge_sha = subprocess.check_output(["git", "rev-parse", "FETCH_HEAD"], cwd=REPO, text=True).strip()
    merge_parents = subprocess.check_output(["git", "show", "-s", "--format=%P", merge_sha], cwd=REPO, text=True).split()
    if merge_sha != meta["merge_sha"] or merge_parents != [meta["base_sha"], meta["head_sha"]]:
        return None
    pr_url = f"https://api.github.com/repos/{repository}/pulls/{number}"
    with urlopen(Request(pr_url, headers=headers), timeout=20) as response:
        live_pr = json.load(response)
    if (live_pr.get("number") != number or (live_pr.get("head", {}).get("repo") or {}).get("full_name") != head_repo or
            live_pr.get("base", {}).get("repo", {}).get("full_name") != repository or
            live_pr.get("base", {}).get("sha") != meta["base_sha"] or
            live_pr.get("head", {}).get("sha") != meta["head_sha"]):
        return None
    return {"pr_number": number, "base_sha": meta["base_sha"], "head_sha": meta["head_sha"]}


def live_pr_revisions_match(repository, number, base, head, token):
    """Check that a PR still has the revisions used to generate its report."""
    url = f"https://api.github.com/repos/{repository}/pulls/{number}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": USER_AGENT}
    with urlopen(Request(url, headers=headers), timeout=20) as response:
        pr = json.load(response)
    return pr.get("base", {}).get("sha") == base and pr.get("head", {}).get("sha") == head


def sticky_comment(body, expected_base, expected_head):
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    repo = os.environ.get("GITHUB_REPOSITORY")
    number = os.environ.get("PR_NUMBER") or os.environ.get("GITHUB_PR_NUMBER")
    if not (token and repo and number):
        raise ValueError("posting requires GITHUB_TOKEN, GITHUB_REPOSITORY and PR_NUMBER")
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError("GITHUB_REPOSITORY must be an owner/repository name")
    if not re.fullmatch(r"[1-9][0-9]*", number):
        raise ValueError("PR_NUMBER must be a positive decimal number")
    content = bounded_comment(body)
    api = f"https://api.github.com/repos/{repo}"
    base = f"{api}/issues/{number}/comments"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": USER_AGENT}
    pr_url = f"{api}/pulls/{number}"

    def revisions_match():
        with urlopen(Request(pr_url, headers=headers), timeout=20) as response:
            current = json.load(response)
        return ((not expected_head or current.get("head", {}).get("sha") == expected_head) and
                (not expected_base or current.get("base", {}).get("sha") == expected_base))

    if not revisions_match():
        print("Comment skipped: the pull request head or base moved after this report was generated.", file=sys.stderr)
        return None
    comments, page = [], base + "?per_page=100"
    while page:
        parsed = urlsplit(page)
        if parsed.scheme != "https" or parsed.netloc != "api.github.com":
            raise ValueError("GitHub comment pagination URL left api.github.com")
        req = Request(page, headers=headers)
        with urlopen(req, timeout=20) as response:
            comments.extend(json.load(response))
            link = response.headers.get("Link", "")
        next_link = re.search(r'<([^>]+)>;\s*rel="next"', link)
        page = next_link.group(1) if next_link else ""
    existing = next((c for c in comments if COMMENT_MARKER in c.get("body", "") and
                     c.get("user", {}).get("type") == "Bot" and
                     c.get("user", {}).get("login") == "github-actions[bot]"), None)
    url = f"https://api.github.com/repos/{repo}/issues/comments/{existing['id']}" if existing else base
    if not revisions_match():
        print("Comment skipped: the pull request head or base moved before the comment write.", file=sys.stderr)
        return None
    req = Request(url, data=json.dumps({"body": content}).encode(), headers={**headers, "Content-Type": "application/json"}, method="PATCH" if existing else "POST")
    with urlopen(req, timeout=20) as response:
        return json.load(response)


def post_report(repository, number, base, head, report_b64):
    """Validate a bounded trusted report before posting it to its live PR."""
    actual_repository = os.environ.get("EXPECTED_REPOSITORY", os.environ.get("GITHUB_REPOSITORY", ""))
    actual_number = os.environ.get("EXPECTED_PR_NUMBER", os.environ.get("PR_NUMBER", ""))
    actual_base = os.environ.get("EXPECTED_BASE_SHA", base)
    actual_head = os.environ.get("EXPECTED_HEAD_SHA", head)
    if (not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repository) or
            repository != actual_repository or not re.fullmatch(r"[1-9][0-9]*", number) or number != actual_number):
        raise ValueError("report repository, pull request number, or head SHA is invalid")
    if (not re.fullmatch(r"[0-9a-f]{40,64}", base) or base != actual_base or
            not re.fullmatch(r"[0-9a-f]{40,64}", head) or head != actual_head):
        raise ValueError("report base or head SHA is invalid")
    if not isinstance(report_b64, str) or len(report_b64) > (MAX_COMMENT_BYTES * 4 // 3 + 8):
        raise ValueError("encoded report exceeds the comment size limit")
    try:
        raw = base64.b64decode(report_b64, validate=True)
        report = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("report is not valid base64-encoded UTF-8") from exc
    if len(raw) > MAX_COMMENT_BYTES or not report.startswith(COMMENT_MARKER):
        raise ValueError("report is oversized or missing its marker")
    if f"Base: `{base}`" not in report or f"Head: `{head}`" not in report:
        raise ValueError("report base or head SHA does not match the validated pull request")
    os.environ["GITHUB_REPOSITORY"] = repository
    os.environ["PR_NUMBER"] = number
    return sticky_comment(report, base, head)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("dossiers", help="write bounded upstream provenance dossiers")
    p.add_argument("--head", default="HEAD"); p.add_argument("--since"); p.add_argument("--max-kb", type=int, default=150); p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("entanglement", help="summarize fork integration entanglement")
    p.add_argument("--base", help="base revision (defaults to the latest discovered upstream baseline)"); p.add_argument("--head", default="HEAD"); p.add_argument("--markdown", action="store_true"); p.add_argument("--json", action="store_true")
    p = sub.add_parser("pr-report", help="write a PR report and optionally post a sticky comment")
    p.add_argument("--base", required=True); p.add_argument("--head", required=True); p.add_argument("--post-comment", action="store_true")
    p.add_argument("--markdown", action="store_true"); p.add_argument("--json", action="store_true")
    p = sub.add_parser("post-report", help="validate and post a bounded report from the trusted validation job")
    p.add_argument("--repository", required=True); p.add_argument("--pr", required=True)
    p.add_argument("--base", required=True); p.add_argument("--head", required=True)
    p = sub.add_parser("validate-run", help="validate a workflow_run artifact against its live pull request")
    p.add_argument("--event", type=Path, required=True); p.add_argument("--meta", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "post-report":
            post_report(args.repository, args.pr, args.base, args.head, os.environ.get("REPORT_B64", ""))
        elif args.command == "validate-run":
            with args.event.open(encoding="utf-8") as f:
                event = json.load(f)
            with args.meta.open(encoding="utf-8") as f:
                meta = json.load(f)
            result = validate_workflow_run(event, meta, os.environ.get("GITHUB_REPOSITORY", ""),
                                           os.environ.get("GITHUB_TOKEN", ""))
            if result is None:
                with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
                    f.write("should_comment=false\n")
                print("Comment skipped: workflow run did not map to one current validated pull request.")
            else:
                full_report = pr_markdown(entanglement(result["base_sha"], result["head_sha"],
                                                       history_ref=result["base_sha"]))
                report = bounded_comment(full_report)
                raw_report = report.encode("utf-8")
                if len(raw_report) > MAX_COMMENT_BYTES or not report.startswith(COMMENT_MARKER):
                    raise ValueError("generated report is oversized or missing its marker")
                repository = os.environ.get("GITHUB_REPOSITORY", "")
                if not live_pr_revisions_match(repository, result["pr_number"], result["base_sha"],
                                               result["head_sha"], os.environ.get("GITHUB_TOKEN", "")):
                    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
                        f.write("should_comment=false\n")
                    print("Comment skipped: the pull request head or base moved while the report was generated.")
                    return 0
                with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
                    f.write("should_comment=true\n")
                    f.write(f"repository={repository}\n")
                    for key, value in result.items():
                        f.write(f"{key}={value}\n")
                    f.write(f"report_b64={base64.b64encode(raw_report).decode('ascii')}\n")
                summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
                if summary_path:
                    with open(summary_path, "a", encoding="utf-8") as summary:
                        summary.write(full_report)
        elif args.command == "dossiers":
            if args.max_kb < 1:
                raise ValueError("--max-kb must be positive")
            report = dossiers(args.head, args.out, args.since, args.max_kb)
            print(json.dumps({"head": report["head"], "out": str(args.out), "domains": len(report["domains"]), "leads": report["security_leads"]}, ensure_ascii=True))
        elif args.command == "entanglement":
            report = entanglement(args.base, args.head)
            print(markdown(report) if args.markdown else json.dumps(json_safe(report), indent=2, ensure_ascii=True))
        else:
            report = entanglement(args.base, args.head, history_ref=args.base)
            body = pr_markdown(report)
            summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_path:
                with open(summary_path, "a", encoding="utf-8") as f:
                    f.write(body)
            if args.post_comment:
                try:
                    posted = sticky_comment(body, report["base"], report["head"])
                    if posted is None:
                        print("Comment skipped because the pull request revision changed.", file=sys.stderr)
                except HTTPError as exc:
                    if exc.code != 403:
                        raise
                    print(f"Comment unavailable; full report is in GITHUB_STEP_SUMMARY: {exc}", file=sys.stderr)
            print(json.dumps(json_safe(report), indent=2, ensure_ascii=True) if args.json else body, end="" if args.json or body.endswith("\n") else "\n")
        return 0
    except (subprocess.CalledProcessError, OSError, ValueError) as exc:
        print(f"fork_footprint: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
