# alertlint

Lint Prometheus alerting rules before they page someone at 3am.

An alerting rule fails in four ways, and each one wakes the wrong person or nobody:
it fires on a single scrape (no `for`), it fires with no severity so routing cannot
decide who to wake, it groups by something unbounded like `user_id` so one incident
becomes thousands of series, or it cannot be acted on because nothing says what to do.

## Run

Node 20+, no dependencies:

```sh
node bin/alertlint.js check rules.json
node bin/alertlint.js check rules.json --json --fail-on-high
node bin/alertlint.js rules
```

Accepts `{"groups": [{"name": "...", "rules": [...]}]}` (the file shape) or a single
rule object. The JSON shape is what the Prometheus `/api/v1/rules` endpoint returns
once serialized, and what `promtool` can emit with conversion.

## Rules

| id | severity | fires when |
|---|---|---|
| L001 | medium | no `for` clause |
| L002 | medium | `labels.severity` missing or not critical/warning/info/page/ticket |
| L003 | high | expression groups by `user_id`, `request_id`, `trace_id`, `email`, etc. |
| L004 | medium | no `annotations.summary` |
| L005 | low | no `annotations.runbook_url` |
| L006 | high | two alerts share a name |
| L007 | high | rule has no `expr` |
| L008 | low | `for` is explicitly zero (`0s`, `0m`) |

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/alertlint.js check examples/clean.json
alertlint alertlint/report/v1 rules=1
score=100 high=0 medium=0 low=0 pass=true
no findings

$ node bin/alertlint.js check examples/sloppy.json
score=71 high=1 medium=3 low=2 pass=false
MEDIUM L001 Flapping — no for-clause
MEDIUM L002 Flapping (none) — no severity
HIGH   L003 PerUserSpike (user_id) — high-cardinality grouping
MEDIUM L004 Flapping — no summary
LOW    L005 Flapping, PerUserSpike — no runbook
LOW    L008 PerUserSpike (0s) — for is explicitly zero
```

## Tests

```sh
npm test
```

15 tests cover shape validation, each rule's firing and non-firing case, severities
accepted case-insensitively, and a sloppy file that trips six findings at once.

## Limits

- Reads JSON only, not YAML rule files — convert first.
- Does not evaluate PromQL: an expression that is syntactically present but semantically
  wrong (wrong metric name, impossible threshold) passes every rule here.
- High-cardinality detection is a fixed word list; a custom ID label you invented is
  invisible until added.
- No check that `runbook_url` resolves, that severity routing exists, or that the alert
  is actually wired to a receiver.
- A clean report means the rules are well-formed, not that they will catch an incident.

## License

MIT
