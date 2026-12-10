#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { auditRules, formatReport, ruleSummary } from "../src/index.js";

function usage() {
  console.log(`alertlint - lint Prometheus alerting rules

usage:
  alertlint check <rules.json> [--json] [--fail-on-high]
  alertlint rules

Accepts {"groups": [{"name": "...", "rules": [...]}]} or a single rule object.
Produce input with: promtool-style JSON, or the Prometheus /api/v1/rules export.
`);
}

const stripBom = (t) => (typeof t === "string" && t.charCodeAt(0) === 0xfeff ? t.slice(1) : t);

const [, , command, ...rest] = process.argv;

if (command === "rules") {
  for (const r of ruleSummary()) console.log(`${r.id} ${r.severity.padEnd(6)} ${r.title}`);
  process.exit(0);
}

if (command !== "check" || rest.length === 0) {
  usage();
  process.exit(2);
}

const flags = new Set();
const positional = [];
for (const a of rest) {
  if (a.startsWith("--")) flags.add(a);
  else positional.push(a);
}

const target = positional[0];
if (!target) {
  usage();
  process.exit(2);
}

let doc;
try {
  doc = JSON.parse(stripBom(readFileSync(target, "utf8")));
} catch (err) {
  console.error(`alertlint: cannot read ${target}: ${err.message}`);
  process.exit(2);
}

let report;
try {
  report = { ...auditRules(doc), file: target };
} catch (err) {
  console.error(`alertlint: ${err.message}`);
  process.exit(2);
}

if (flags.has("--json")) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(formatReport(report));
}

process.exit(flags.has("--fail-on-high") && !report.pass ? 1 : 0);
