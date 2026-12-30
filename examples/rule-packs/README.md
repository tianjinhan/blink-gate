# Composable rule packs (`-packs-dir`)

These `.yaml` files are **fragments**, not full policies: only their `rules:` list
is appended to a base policy (such as `../packs-base.yaml`). Filenames are loaded
in sorted order, so name them `10-...`, `20-...` to control rule priority.

Try locally (policy stays in `shadow` mode, nothing is blocked):

```sh
blink check -validate -policy examples/packs-base.yaml -packs-dir examples/rule-packs

# Simulate one request against the merged policy:
blink check -policy examples/packs-base.yaml -packs-dir examples/rule-packs \
  -ip 203.0.113.10 -ua "GPTBot/1.2" -path /blog
```

Rules to keep in mind:

- Base policy rules run **before** pack rules. First match wins, so put narrow
  exceptions in the base policy or an earlier pack (`10-...` before `20-...`).
- Only `rules` are merged. `default`, `mode` and `enforce_ratio` always come from
  the base policy file.
- Two rules with the same `name` are allowed only if their definitions are
  identical; a conflicting definition fails to load (and fails `blink check`).
- By contrast, the files in `../packs/` (`no-agents.yaml`, `no-training.yaml`,
  `search-only.yaml`) are **complete alternative policies**, meant to be used
  one at a time with `-policy`. Pointing `-packs-dir` at that directory unions
  all three rule sets into one policy instead of choosing between them — use
  the fragments in this directory (`examples/rule-packs/`) for `-packs-dir`.

All three fragments above load cleanly with `-packs-dir` and pass `-validate`.
