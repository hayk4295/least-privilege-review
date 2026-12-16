"""Compare offline, explicit role grants with an approved access baseline."""

import argparse
from collections import deque
import json
from pathlib import Path
import re
import sys


NAME = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")


def no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def fields(value, expected, where):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise ValueError(f"{where}: expected fields {', '.join(expected)}")


def name(value, where):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError(f"{where}: invalid name {value!r}")
    return value


def unique_list(value, parser, where):
    if not isinstance(value, list):
        raise ValueError(f"{where}: expected list")
    items = [parser(item, where) for item in value]
    if len(items) != len(set(items)):
        raise ValueError(f"{where}: duplicate entry")
    return tuple(sorted(items))


def permission(value, where):
    if not isinstance(value, str) or value.count(":") != 1:
        raise ValueError(f"{where}: expected exact resource:action")
    resource, action = value.split(":")
    return f"{name(resource, where)}:{name(action, where)}"


def checked_snapshot(data):
    fields(data, ("roles", "principals"), "snapshot")
    if not isinstance(data["roles"], dict) or not isinstance(data["principals"], dict):
        raise ValueError("roles and principals must be objects keyed by name")
    roles = {}
    for role, entry in sorted(data["roles"].items()):
        name(role, "role")
        where = f"role {role}"
        fields(entry, ("grants", "inherits"), where)
        roles[role] = (
            unique_list(entry["grants"], permission, f"{where} grants"),
            unique_list(entry["inherits"], name, f"{where} inherits"),
        )
    children = {role: [] for role in roles}
    pending = {}
    for role, (_, parents) in roles.items():
        pending[role] = len(parents)
        for parent in parents:
            if parent not in roles:
                raise ValueError(f"role {role}: unknown inherited role {parent}")
            children[parent].append(role)
    ready = deque(role for role in roles if not pending[role])
    while ready:
        for child in children[ready.popleft()]:
            pending[child] -= 1
            if pending[child] == 0:
                ready.append(child)
    if any(pending.values()):
        unresolved = ", ".join(role for role in roles if pending[role])
        raise ValueError(f"role inheritance cycle; cannot resolve: {unresolved}")
    principals = {}
    for principal, entry in sorted(data["principals"].items()):
        name(principal, "principal")
        where = f"principal {principal}"
        fields(entry, ("roles", "direct", "approved"), where)
        assigned = unique_list(entry["roles"], name, f"{where} roles")
        for role in assigned:
            if role not in roles:
                raise ValueError(f"{where}: unknown assigned role {role}")
        direct = unique_list(entry["direct"], permission, f"{where} direct grants")
        approved = entry["approved"]
        if approved is not None:
            approved = unique_list(approved, permission, f"{where} approval")
        principals[principal] = assigned, direct, approved
    return roles, principals


def paths_from(root, roles):
    # BFS keeps one shortest path per granting role for this assignment.
    paths = {root: (root,)}
    queue = deque([root])
    while queue:
        role = queue.popleft()
        for parent in roles[role][1]:
            if parent not in paths:
                paths[parent] = (*paths[role], parent)
                queue.append(parent)
    return paths


def compare(roles, principals):
    reports = []
    sources_by_root = {}
    for principal, (assigned, direct, approved) in principals.items():
        effective = {perm: [{"kind": "direct", "path": []}] for perm in direct}
        for root in assigned:
            if root not in sources_by_root:
                sources_by_root[root] = paths_from(root, roles)
            for granting_role, path in sources_by_root[root].items():
                for perm in roles[granting_role][0]:
                    effective.setdefault(perm, []).append({"kind": "role", "path": path})
        permissions = set(effective)
        baseline = set(approved or ())
        reports.append({
            "principal": principal,
            "baseline_status": "missing" if approved is None else "present",
            "effective": [
                {"permission": perm, "sources": effective[perm]} for perm in sorted(effective)
            ],
            "outside_baseline": None if approved is None else sorted(permissions - baseline),
            "missing_approved": None if approved is None else sorted(baseline - permissions),
        })
    counts = {
        "principals": len(reports),
        "principals_without_baseline": sum(item["baseline_status"] == "missing" for item in reports),
        "outside_baseline": sum(len(item["outside_baseline"] or ()) for item in reports),
        "missing_approved": sum(len(item["missing_approved"] or ()) for item in reports),
    }
    return {"counts": counts, "principals": reports}


def display(report):
    counts = report["counts"]
    lines = [
        f'{counts["principals"]} principals | {counts["outside_baseline"]} outside baseline'
        f' | {counts["missing_approved"]} missing approved'
        f' | {counts["principals_without_baseline"]} missing baseline'
    ]
    for item in report["principals"]:
        lines.append(f'\n{item["principal"]}:')
        outside = item["outside_baseline"]
        if outside is None:
            lines.append("  No approval baseline; effective access is unclassified.")
        for access in item["effective"]:
            perm = access["permission"]
            status = "UNCLASSIFIED" if outside is None else "OUTSIDE" if perm in outside else "APPROVED"
            sources = "; ".join("direct" if not s["path"] else " > ".join(s["path"])
                                for s in access["sources"])
            lines.append(f"  {status} {perm} [{sources}]")
        for perm in item["missing_approved"] or ():
            lines.append(f"  MISSING {perm}")
        if not item["effective"] and not item["missing_approved"] and outside is not None:
            lines.append("  No effective or approved access.")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path, help="Local JSON file")
    parser.add_argument("--json", action="store_true", help="Print structured JSON")
    args = parser.parse_args()
    try:
        data = json.loads(args.snapshot.read_text(encoding="utf-8"), object_pairs_hook=no_duplicate_keys)
        result = compare(*checked_snapshot(data))
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2) if args.json else display(result))
    return 1 if any(value for key, value in result["counts"].items() if key != "principals") else 0


if __name__ == "__main__":
    sys.exit(main())
