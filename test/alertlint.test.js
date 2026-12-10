import test from "node:test";
import assert from "node:assert/strict";
import { parseRules, auditRules, countBySeverity, scoreOf, formatReport, ruleSummary } from "../src/index.js";

const ids = (doc) => auditRules(doc).findings.map((f) => f.rule).sort();
const hit = (doc, id) => ids(doc).includes(id);
const msg = (doc, id) => auditRules(doc).findings.find((f) => f.rule === id)?.message ?? "";

const clean = () => ({
  groups: [
    {
      name: "service",
      rules: [
        {
          alert: "HighErrorRate",
          expr: 'sum by (service) (rate(http_requests_failed_total[5m])) > 0.05',
          for: "5m",
          labels: { severity: "critical" },
          annotations: { summary: "High error rate on {{ $labels.service }}", runbook_url: "https://runbooks.example/HighErrorRate" },
        },
        {
          alert: "QueueDepthGrowing",
          expr: 'avg by (queue) (queue_depth) > 1000',
          for: "10m",
          labels: { severity: "warning" },
          annotations: { summary: "Queue {{ $labels.queue }} depth growing", runbook_url: "https://runbooks.example/Queue" },
        },
      ],
    },
  ],
});

test("clean rules produce no findings", () => {
  const report = auditRules(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.rules, 2);
  assert.equal(report.pass, true);
});

test("parseRules validates shape and flattens groups", () => {
  assert.throws(() => parseRules(null), /expected/);
  assert.throws(() => parseRules({ groups: [] }), /no rule groups/);
  assert.throws(() => parseRules({ groups: [{ name: "g" }] }), /no rules array/);
  assert.throws(() => parseRules({ groups: [{ name: "g", rules: [null] }] }), /not an object/);
  assert.throws(() => parseRules({ groups: [{ name: "g", rules: [{ expr: "up" }] }] }), /no alert name/);
  const single = parseRules({ alert: "Up", expr: "up == 0", labels: {}, annotations: {} });
  assert.equal(single.length, 1);
  assert.equal(single[0].alert, "Up");
});

test("L001 flags alerts with no for clause", () => {
  const doc = clean();
  delete doc.groups[0].rules[0].for;
  assert.ok(hit(doc, "L001"));
  assert.match(msg(doc, "L001"), /HighErrorRate/);
});

test("L002 flags missing or unknown severity", () => {
  const doc = clean();
  delete doc.groups[0].rules[0].labels.severity;
  assert.ok(hit(doc, "L002"));
  const unknown = clean();
  unknown.groups[0].rules[0].labels.severity = "urgent";
  assert.ok(hit(unknown, "L002"));
});

test("L002 accepts all known severities case-insensitively", () => {
  for (const sev of ["critical", "WARNING", "Info", "page", "ticket"]) {
    const doc = clean();
    doc.groups[0].rules[0].labels.severity = sev;
    doc.groups[0].rules[1].labels.severity = sev;
    assert.ok(!hit(doc, "L002"), sev);
  }
});

test("L003 flags high-cardinality grouping", () => {
  const doc = clean();
  doc.groups[0].rules[0].expr = 'sum by (user_id) (rate(errors[5m])) > 1';
  assert.ok(hit(doc, "L003"));
  assert.match(msg(doc, "L003"), /user_id/);
  assert.ok(!hit(clean(), "L003"));
});

test("L004 flags missing summary", () => {
  const doc = clean();
  delete doc.groups[0].rules[1].annotations.summary;
  assert.ok(hit(doc, "L004"));
});

test("L005 flags missing runbook", () => {
  const doc = clean();
  delete doc.groups[0].rules[0].annotations.runbook_url;
  assert.ok(hit(doc, "L005"));
});

test("L006 flags duplicate alert names", () => {
  const doc = clean();
  doc.groups[0].rules[1].alert = "HighErrorRate";
  assert.ok(hit(doc, "L006"));
  assert.match(msg(doc, "L006"), /HighErrorRate/);
});

test("L007 flags rules with no expression", () => {
  const doc = clean();
  doc.groups[0].rules[0].expr = "  ";
  assert.ok(hit(doc, "L007"));
});

test("L008 flags explicit zero for", () => {
  const doc = clean();
  doc.groups[0].rules[0].for = "0s";
  assert.ok(hit(doc, "L008"));
  const doc2 = clean();
  doc2.groups[0].rules[0].for = "0m";
  assert.ok(hit(doc2, "L008"));
  assert.ok(!hit(clean(), "L008"));
});

test("sloppy file trips several rules", () => {
  const doc = {
    groups: [
      {
        name: "mixed",
        rules: [
          { alert: "Flapping", expr: "up == 0", labels: {}, annotations: {} },
          { alert: "Flapping", expr: "", labels: { severity: "critical" }, annotations: { summary: "x", runbook_url: "https://x" } },
          { alert: "PerUser", expr: "sum by (email) (logins) > 5", for: "0s", labels: { severity: "warning" }, annotations: { summary: "s" } },
        ],
      },
    ],
  };
  const report = auditRules(doc);
  assert.ok(report.findings.some((f) => f.rule === "L001"));
  assert.ok(report.findings.some((f) => f.rule === "L006"));
  assert.ok(report.findings.some((f) => f.rule === "L007"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.equal(scoreOf([{ severity: "medium" }, { severity: "low" }]), 93);
  assert.deepEqual(countBySeverity([{ severity: "high" }, { severity: "low" }]), { high: 1, medium: 0, low: 1 });
});

test("formatReport names rule and fix", () => {
  const text = formatReport(auditRules(clean()));
  assert.match(text, /rules=2/);
  const bad = { groups: [{ name: "g", rules: [{ alert: "X", expr: "", labels: {}, annotations: {} }] }] };
  const t2 = formatReport(auditRules(bad));
  assert.match(t2, /L007/);
  assert.match(t2, /fix:/);
});

test("ruleSummary lists eight rules", () => {
  assert.deepEqual(ruleSummary().map((r) => r.id), ["L001", "L002", "L003", "L004", "L005", "L006", "L007", "L008"]);
});
