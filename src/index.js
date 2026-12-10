// Lint Prometheus alerting rules before they page someone at 3am.
//
// An alerting rule fails in four ways: it fires on a single scrape and pages for a blip
// (no `for`), it fires with no severity so routing cannot decide who to wake (no label),
// it groups by something unbounded so the page says "37 series" (user_id in the
// expression), or it cannot be acted on because nothing says what to do (no summary or
// runbook).
//
// It reads the rule document as JSON — the shape the Prometheus API returns and that
// `promtool` can emit. It does not evaluate PromQL, so it cannot tell you whether an
// expression is correct, only whether it is present and what it groups by.

const HIGH_CARDINALITY = /\b(user_id|userId|request_id|requestId|trace_id|traceId|session_id|sessionId|email|uid|uuid|ip_address)\b/;
const SEVERITIES = new Set(["critical", "warning", "info", "page", "ticket"]);

const asGroups = (doc) => {
  if (Array.isArray(doc)) return doc;
  if (doc && typeof doc === "object" && Array.isArray(doc.groups)) return doc.groups;
  if (doc && typeof doc === "object" && typeof doc.alert === "string") return [{ name: "(single)", rules: [doc] }];
  throw new TypeError("expected { groups: [...] } with a rules array, or a single rule");
};

/** Validate the document shape and flatten every rule with its group name. */
export function parseRules(doc) {
  const groups = asGroups(doc);
  if (groups.length === 0) throw new TypeError("no rule groups found");

  const rules = [];
  groups.forEach((group, gi) => {
    if (!group || typeof group !== "object") throw new TypeError(`group ${gi + 1} is not an object`);
    const name = typeof group.name === "string" ? group.name : `(group ${gi + 1})`;
    if (!Array.isArray(group.rules)) throw new TypeError(`group "${name}" has no rules array`);
    group.rules.forEach((rule, ri) => {
      if (!rule || typeof rule !== "object") throw new TypeError(`group "${name}" rule ${ri + 1} is not an object`);
      if (typeof rule.alert !== "string" || rule.alert.trim() === "") throw new TypeError(`group "${name}" rule ${ri + 1} has no alert name`);
      rules.push({
        group: name,
        alert: rule.alert.trim(),
        expr: typeof rule.expr === "string" ? rule.expr : null,
        for: rule.for ?? null,
        labels: rule.labels && typeof rule.labels === "object" ? rule.labels : {},
        annotations: rule.annotations && typeof rule.annotations === "object" ? rule.annotations : {},
      });
    });
  });

  return rules;
}

const WEIGHT = { high: 10, medium: 5, low: 2 };

export const RULES = [
  {
    id: "L001",
    severity: "medium",
    title: "Alert has no for-clause",
    test(ctx) {
      const bare = ctx.rules.filter((r) => r.for === null || r.for === undefined);
      return bare.length ? bare.map((r) => r.alert).slice(0, 6).join(", ") : null;
    },
    fix: "Add `for: 5m` (or whatever the signal justifies); without it a single scrape pages someone for a blip.",
  },
  {
    id: "L002",
    severity: "medium",
    title: "Alert has no severity label",
    test(ctx) {
      const bad = ctx.rules.filter((r) => !SEVERITIES.has(String(r.labels.severity ?? "").toLowerCase()));
      return bad.length ? bad.map((r) => `${r.alert} (${r.labels.severity ?? "none"})`).slice(0, 6).join(", ") : null;
    },
    fix: "Set severity to one of critical, warning, info, page or ticket; routing cannot decide who to wake without it.",
  },
  {
    id: "L003",
    severity: "high",
    title: "Expression groups by a high-cardinality label",
    test(ctx) {
      const hits = [];
      for (const r of ctx.rules) {
        if (!r.expr) continue;
        const m = r.expr.match(HIGH_CARDINALITY);
        if (m) hits.push(`${r.alert} (${m[0]})`);
      }
      return hits.length ? hits.slice(0, 5).join(", ") : null;
    },
    fix: "Aggregate before alerting (`sum by (service)`); a per-user expression turns one incident into thousands of series.",
  },
  {
    id: "L004",
    severity: "medium",
    title: "Alert has no summary annotation",
    test(ctx) {
      const bad = ctx.rules.filter((r) => typeof r.annotations.summary !== "string" || r.annotations.summary.trim() === "");
      return bad.length ? bad.map((r) => r.alert).slice(0, 6).join(", ") : null;
    },
    fix: "Write a summary that names the symptom and the scope; the alert name alone does not tell a responder what is broken.",
  },
  {
    id: "L005",
    severity: "low",
    title: "Alert has no runbook",
    test(ctx) {
      const bad = ctx.rules.filter((r) => typeof r.annotations.runbook_url !== "string" || r.annotations.runbook_url.trim() === "");
      return bad.length ? bad.slice(0, 8).map((r) => r.alert).join(", ") : null;
    },
    fix: "Link a runbook; an alert without one is a page that starts with the responder searching the repo.",
  },
  {
    id: "L006",
    severity: "high",
    title: "Two alerts share a name",
    test(ctx) {
      const seen = new Map();
      for (const r of ctx.rules) seen.set(r.alert, (seen.get(r.alert) ?? 0) + 1);
      const dupes = [...seen.entries()].filter(([, n]) => n > 1).map(([a]) => a);
      return dupes.length ? dupes.join(", ") : null;
    },
    fix: "Rename one; two rules with one name make the alert history ambiguous and silencing affects both.",
  },
  {
    id: "L007",
    severity: "high",
    title: "Rule has no expression",
    test(ctx) {
      const bad = ctx.rules.filter((r) => !r.expr || r.expr.trim() === "");
      return bad.length ? bad.map((r) => r.alert).join(", ") : null;
    },
    fix: "A rule without an expression is loaded but never evaluates; delete it or write the query.",
  },
  {
    id: "L008",
    severity: "low",
    title: "for-clause is explicitly zero",
    test(ctx) {
      const zero = ctx.rules.filter((r) => r.for !== null && r.for !== undefined && /^0(s|m|h)?$/.test(String(r.for).trim()));
      return zero.length ? zero.map((r) => `${r.alert} (${r.for})`).join(", ") : null;
    },
    fix: "Set a real duration or omit the field; `for: 0s` is a deliberate choice to page on the first scrape, which is rarely what was meant.",
  },
];

export function auditRules(doc) {
  const rules = parseRules(doc);
  const ctx = { rules };
  const findings = [];

  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }

  return {
    schema: "alertlint/report/v1",
    rules: rules.length,
    alerts: rules.map((r) => r.alert),
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `alertlint ${report.schema} rules=${report.rules}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  what: ${f.message}`);
    lines.push(`  fix:  ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
