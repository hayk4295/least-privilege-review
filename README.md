# Least-Privilege Review

Compare a local access inventory with a documented approval baseline. The report shows which actions a principal can perform under the supplied allow-only role model and where each grant came from. It can help a reviewer find overlapping grant paths before requesting a narrowly scoped access change.

## Run

Requires Python 3.9 or later. No dependencies, accounts, credentials, network, or environment setup.

```sh
python review.py access.example.json
python review.py access.example.json --json
python -m unittest -v
```

The example exits **1** intentionally: two principal/permission pairs are outside their baselines, one approved pair is absent, and one principal has no approval baseline. Exit **0** means no such findings in the input; **2** means invalid or unreadable input. The report is read-only and doesn't imply that something should be automatically removed or granted.

## Inventory format

- The JSON object has a `roles` map and a `principals` map. Each role has exact `grants` and a list of role names it `inherits`.
- Each principal has assigned `roles`, `direct` grants, and an `approved` list. An empty list means no access is approved; `null` means the baseline was not captured. In the latter case the tool shows effective access but does not guess how to classify it.
- Permission labels use exact `resource:action` pairs such as `metrics:read`; no wildcard syntax. Each label component starts with a lowercase letter and can contain up to 64 lowercase letters, digits, dots, underscores, or hyphens.
- A grant appears once per principal/permission in the effective set. Sources show any direct grant plus one shortest path from each assigned role to each role that grants the permission. When paths tie, traversal order is alphabetical. This keeps diamond-shaped role graphs from generating pages of redundant paths. Unknown roles, inheritance cycles, duplicate entries, and duplicate JSON keys are rejected.

**Scope:** This models only explicit allows in the supplied snapshot. It does not model provider-specific denies, session conditions, dynamic groups, resource hierarchies, or time-limited policies. Approval baselines must be reviewed by the appropriate owner; a missing approved permission is not permission to grant it. Fixtures are fictional, and this tool never contacts or modifies an access system.

## Practice

Make a copy of the fixture. Amira has `billing:export` from both her direct grants and `legacy-admin`. Remove only the direct grant and rerun: billing remains effective through `legacy-admin`. Now replace her assigned `legacy-admin` role with `operator` (leave `observer`). Rerun and verify that billing disappears while both approved permissions remain. Explain why removing a single grant path was insufficient.
