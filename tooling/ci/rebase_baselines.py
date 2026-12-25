"""Reviewed historical upstream release pins; no network access during grading.

These are canonical upstream commit identities. Reachability proves an ancestor,
not necessarily an exact imported source snapshot, so missing recorded
integration provenance remains marked low confidence. Never treat a tag from the
PR checkout or a newer non-ancestor as historical evidence.
"""
import subprocess

# Canonical MollySocket fork-base commit, checked against colliesocket history.
# Once recorded `Upstream: mollyim/mollysocket <ref>` merge commits exist,
# their recorded upstream parents are used instead and pins are not consulted.
PINS = {
    "mollysocket": (
        ("fork-base", "f1e10c97d4644df4d326b9d7dedb160b297d41ca"),
    ),
}
# Verified exact fork bases with zero intervening upstream imports before the
# first recorded integration merge.
FORK_BASES = {
    "mollysocket": frozenset({"f1e10c97d4644df4d326b9d7dedb160b297d41ca"}),
}
REPOSITORY = {"mollysocket": "mollyim/mollysocket"}
DISPLAY_NAMES = {"mollysocket": "MollySocket"}


def display_name(kind):
    return DISPLAY_NAMES.get(kind, kind.capitalize())


def is_ancestor(fp, left, right):
    try:
        fp.git("merge-base", "--is-ancestor", left, right)
        return True
    except subprocess.CalledProcessError as e:
        if e.returncode == 1:
            return False
        # A reviewed pin may legitimately not exist in another repository.
        # Distinguish missing objects from an ordinary non-ancestor.
        try:
            fp.git("cat-file", "-e", left + "^{commit}")
        except subprocess.CalledProcessError:
            return False
        raise


def recover(fp, origin, kind, pins=None):
    """Select the uniquely maximal reachable release; incomparable pins are ambiguous."""
    candidates = [(tag, oid) for tag, oid in (PINS if pins is None else pins).get(kind, ())
                  if is_ancestor(fp, oid, origin)]
    maxima = [(tag, oid) for tag, oid in candidates
              if not any(other != oid and is_ancestor(fp, oid, other) for _, other in candidates)]
    if not maxima or len({oid for _, oid in maxima}) != 1:
        return None
    tag, oid = maxima[-1]
    source = "fork_base" if oid in FORK_BASES.get(kind, ()) else "reachable_release"
    return {"kind": kind, "repository": REPOSITORY[kind], "ref": tag, "upstream_parent": oid,
            "source": source}
