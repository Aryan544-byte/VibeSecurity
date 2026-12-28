// Interpret test outcomes only. Never execute reports, render failure messages or retain XML.
export type Outcome = "pass" | "fail" | "skipped";
export type TestRun = Map<string, Outcome>;

export function readTests(xml: string): TestRun {
  if (xml.length > 5_000_000 || /<!DOCTYPE|<!ENTITY/i.test(xml)) throw new Error("Use plain JUnit XML up to 5 MB without a DTD.");
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  const tests = new Map<string, Outcome>();
  if (!["testsuite", "testsuites"].includes(doc.documentElement.nodeName) || doc.querySelector("parsererror")) {
    throw new Error("Choose a valid JUnit report.");
  }
  for (const item of Array.from(doc.querySelectorAll("testcase"))) {
    const name = item.getAttribute("name")?.trim();
    if (!name) throw new Error("A test has no name.");
    const key = [item.getAttribute("classname"), name].filter(Boolean).join(" / ");
    if (tests.has(key)) throw new Error("Ambiguous duplicate test. Use distinct class and test names.");
    const states = ["status", "result"].map(attr => (item.getAttribute(attr) || "").trim().toLowerCase());
    tests.set(key, item.querySelector("failure, error") || states.some(s => ["failed", "failure", "error"].includes(s))
      ? "fail" : item.querySelector("skipped") || states.some(s => !["", "run", "completed", "pass", "passed", "success"].includes(s))
      ? "skipped" : "pass");
  }
  if (!tests.size) throw new Error("This file contains no test cases.");
  return tests;
}

export interface Requirement {
  label: string;
  security: string;
  functional: string;
}

export function evaluateRequirement(req: Requirement, before: TestRun, after: TestRun) {
  if (!req.label.trim() || !req.security || !req.functional || req.security === req.functional) return "Not rechecked";
  const current = [after.get(req.security), after.get(req.functional)];
  const earlier = [before.get(req.security), before.get(req.functional)];
  if (current.includes("fail")) {
    if (earlier.every(x => x === "pass")) return "New";
    return earlier.includes("fail") ? "Still failing" : "Failing";
  }
  if (current.some(x => x !== "pass") || earlier.some(x => !x || x === "skipped")) return "Not rechecked";
  if (earlier[0] === "fail") return "Resolved";
  return earlier[1] === "fail" ? "Function restored" : "Passed";
}
