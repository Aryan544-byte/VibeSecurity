import type { Finding, ScanResult } from "./types";

export const requirements = [
  { key: "name", label: "Visitors can see published names", kind: "Function" },
  { key: "owner", label: "Owners can see their own email", kind: "Function" },
  { key: "visitor", label: "Visitors cannot see private email", kind: "Privacy" },
  { key: "other", label: "Other members cannot see private email", kind: "Privacy" },
] as const;

export type Policy = { publishName: boolean; email: "everyone" | "members" | "owner" | "nobody" };
export const original: Policy = { publishName: true, email: "everyone" };
export const correction: Policy = { publishName: true, email: "owner" };

// Tiny application fixture. Only these synthetic roles and values are evaluated.
function profile(viewer: string | null, policy: Policy) {
  const row = { id: "alex", name: "Alex", email: "alex@example.invalid" };
  const allowed = policy.email === "everyone" ||
    (policy.email === "members" && viewer !== null) ||
    (policy.email === "owner" && viewer === row.id);
  return { ...(policy.publishName && { name: row.name }), ...(allowed && { email: row.email }) };
}

export function checkPolicy(policy: Policy) {
  const visitor = profile(null, policy);
  return {
    name: visitor.name === "Alex",
    owner: profile("alex", policy).email === "alex@example.invalid",
    visitor: !("email" in visitor),
    other: !("email" in profile("sam", policy)),
  };
}

export function comparePolicy(policy: Policy, selected: string[]) {
  const before = checkPolicy(original);
  const after = checkPolicy(policy);
  const rows = requirements.map(({ key, label, kind }) => ({
    key, label, kind, before: before[key],
    after: selected.includes(key) ? after[key] : null,
    outcome: !selected.includes(key) ? "Not rechecked" :
      after[key] ? before[key] ? "Passed" : "Resolved" : before[key] ? "New" : "Still failing",
  }));
  const decision = rows.some(r => r.after === false) ? "Block release" :
    rows.some(r => r.after === null) ? "Review required" : "Checks passed";
  return { rows, decision };
}

export function limitations(scan: ScanResult) {
  const gaps: string[] = [];
  if (!scan.url && !scan.deep_analysis) gaps.push("Code analysis scope unknown");
  if (scan.status !== "complete") gaps.push("Scan incomplete");
  if (scan.scan_mode === "passive") gaps.push("Active checks skipped");
  if (scan.exploited_list_available === false) gaps.push("Exploitation list unavailable");
  if (scan.truncated || scan.files_skipped || scan.files_scanned === 0) gaps.push("Repository coverage incomplete");
  if (scan.deep_analysis && scan.deep_analysis !== "ok") gaps.push("Deeper analysis unavailable or incomplete");
  if (scan.dependency_check && scan.dependency_check !== "ok") gaps.push("Dependency coverage incomplete");
  if (scan.ai_review && scan.ai_review !== "ok") gaps.push("Optional AI review incomplete");
  if (scan.code_model && ["failed", "unavailable"].includes(scan.code_model)) gaps.push("Experimental model unavailable");
  return gaps;
}

export function verdict(scan: ScanResult) {
  if (scan.findings.some(f => ["critical", "high"].includes(f.severity))) return "Block release";
  if (limitations(scan).length || scan.findings.some(f => f.severity !== "info")) return "Review required";
  return "Selected checks passed";
}

export function compareScans(before: ScanResult, after: ScanResult) {
  const comparable = !limitations(before).length && !limitations(after).length &&
    before.scan_mode === after.scan_mode && before.url === after.url &&
    before.deep_analysis === after.deep_analysis && before.ai_review === after.ai_review &&
    before.code_model === after.code_model && before.dependency_check === after.dependency_check;
  const remaining = [...after.findings];
  const rows = before.findings.map(f => {
    const match = remaining.findIndex(r => r.id === f.id && r.category === f.category);
    if (match >= 0) remaining.splice(match, 1);
    return { title: f.title, outcome: match >= 0 ? "Still detected" :
      comparable ? "No longer detected" : "Not rechecked" };
  });
  return rows.concat(remaining.map(f => ({ title: f.title, outcome: "New" })));
}

// Never copy untrusted code, evidence, model output, identifiers or URLs into an AI prompt.
export function repairRequest(finding: Pick<Finding, "category" | "title">) {
  const subject = (finding.category + " " + finding.title).toLowerCase();
  const goal = /secret|credential|api key/.test(subject) ?
    "Keep private credentials server-side. Identify credentials requiring rotation without displaying their values." :
    /auth|access|rls|database|permission/.test(subject) ?
    "Enforce intended permissions on the server. Preserve public content and verify visitor, owner and other-user behavior." :
    /rate|quota|abuse|financial/.test(subject) ?
    "Verify existing quotas, bound costs and preserve legitimate requests." :
    /dependency|package/.test(subject) ?
    "Review the dependency advisory, choose a supported version and verify compatibility." :
    /injection|xss|validation|input/.test(subject) ?
    "Validate untrusted input and use safe APIs for the affected operation." :
    "Check whether the reported behavior violates the intended security requirement.";
  return [goal, "Affected feature and expected behavior: [add non-sensitive context].",
    "Propose the smallest change and explain any assumptions. Preserve normal functionality.",
    "Include a regression test and a passing functional test. Show actual test results and any skipped checks."].join("\n");
}

export function receipt(scan: ScanResult) {
  return {
    scan: scan.scan_id, listedTree: scan.tree_sha ?? null, decision: verdict(scan),
    scope: scan.scan_mode ?? (scan.files_scanned !== undefined ? "repository" : "code"),
    files: scan.files_scanned, skipped: scan.files_skipped, dependencies: scan.dependencies_checked,
    engines: { deeper: scan.deep_analysis, dependencies: scan.dependency_check, ai: scan.ai_review, model: scan.code_model },
    limitations: limitations(scan),
    counts: { critical: scan.total_critical, high: scan.total_high, medium: scan.total_medium, low: scan.total_low },
    seconds: scan.scan_duration_seconds,
  };
}

export function downloadReceipt(data: object, name: string) {
  const file = new Blob([JSON.stringify({ generated: new Date().toISOString(), ...data }, null, 2)], {type: "application/json"});
  const url = URL.createObjectURL(file);
  const link = document.createElement("a");
  link.href = url;
  link.download = name + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
