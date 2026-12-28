import { useState } from "react";
import { readTests, evaluateRequirement, type Requirement, type TestRun } from "@/lib/regression";
import { downloadReceipt } from "@/lib/release";

const field = "w-full min-w-0 rounded-lg border border-white/20 bg-black/30 p-3 text-sm";
const blank = {label: "", security: "", functional: ""};
const empty: TestRun = new Map();

function ReportInput({ label, update }: { label: string; update: (run: TestRun) => void }) {
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  async function load(file?: File) {
    update(empty);
    setMessage("");
    if (!file) return;
    setBusy(true);
    try {
      if (file.size > 5_000_000) throw new Error("File too large. Maximum 5 MB.");
      const run = readTests(await file.text());
      update(run);
      setMessage(run.size + " tests loaded");
    } catch (e) { setMessage(e instanceof Error ? e.message : "Cannot open file."); }
    finally { setBusy(false); }
  }
  return <label className="grid min-w-0 gap-2">{label}
    <input type="file" className={field} disabled={busy} accept=".xml" onChange={e => load(e.target.files?.[0])}/>
    <span role="status" className="text-xs text-slate-300">{message}</span>
  </label>;
}

export function Requirements() {
  const [before, setBefore] = useState<TestRun>(empty);
  const [after, setAfter] = useState<TestRun>(empty);
  const [items, setItems] = useState<Requirement[]>([blank]);
  const [revision, setRevision] = useState("");
  const results = items.map(item => ({...item, outcome: evaluateRequirement(item, before, after)}));
  const blocked = results.some(row => ["Failing", "Still failing", "New"].includes(row.outcome));
  const review = results.some(row => row.outcome === "Not rechecked");
  const decision = blocked ? "Block release" : review ? "Review required" : "Selected tests passed";
  function edit(index: number, change: Partial<Requirement>) {
    setItems(items.map((item, i) => i === index ? {...item, ...change} : item));
  }
  return <section className="rounded-2xl border border-white/10 bg-[#101720] p-5 text-sm text-slate-200 space-y-5">
    <h2 className="font-semibold text-xl">Check your own requirements</h2>
    <p>Run your application tests before and after a repair. Choose the JUnit XML files here, then pair each security check with a test that protects normal behavior. Only the selected tests count.</p>
    <p className="text-xs text-emerald-300">Browser only · No report upload · File contents stay out of the download</p>
    <div className="grid gap-4 sm:grid-cols-2">
      <ReportInput label="Before repair" update={setBefore}/>
      <ReportInput label="After repair" update={setAfter}/>
    </div>
    {before.size > 0 && after.size > 0 && <>
      <label className="block space-y-2"><span>Release or commit (optional)</span>
        <input className={field} value={revision} maxLength={80} onChange={e => setRevision(e.target.value)}/>
      </label>
      {results.map((req, i) => <fieldset key={i} className="min-w-0 space-y-3 border-t border-white/10 pt-4">
        <legend className="pr-2 font-semibold">Requirement {i+1} · {req.outcome}</legend>
        <input aria-label={"Requirement " + (i+1)} className={field} value={req.label} maxLength={180}
          placeholder="Only owners can see private email" onChange={e => edit(i, {label: e.target.value})}/>
        {(["security", "functional"] as const).map(key => <label key={key} className="block space-y-1">
          <span>{key === "security" ? "Security" : "Functional"} test</span>
          <select className={field} value={req[key]} onChange={e => edit(i, {[key]: e.target.value})}>
            <option value="">Select test</option>
            {[...before.keys()].map(name => <option className="bg-slate-900" key={name} value={name}>{name}</option>)}
          </select>
          {req[key] && <span className="block text-xs">Before {before.get(req[key]) ?? "missing"} · After {after.get(req[key]) ?? "missing"}</span>}
        </label>)}
        {req.security && req.security === req.functional && <p>Choose two distinct tests.</p>}
        {items.length > 1 && <button className="underline" onClick={() => setItems(items.filter((_, n) => n !== i))}>Remove requirement</button>}
      </fieldset>)}
      <button className="text-emerald-300 underline" onClick={() => setItems([...items, blank])}>Add requirement</button>
      <div className="flex flex-wrap justify-between items-center gap-3">
        <strong role="status">{decision}</strong>
        <button className="rounded-lg bg-emerald-400 px-4 py-2 font-semibold text-slate-950" onClick={() =>
          downloadReceipt({release: revision, decision, scope: "Selected tests from user-supplied reports",
            results: results.map(({label, outcome}) => ({label, outcome}))}, "requirements")
        }>Export results</button>
      </div>
      <p className="text-xs">Export includes your release label, requirements and outcomes. Do not include sensitive data. The app cannot verify the origin or completeness of selected test results.</p>
    </>}
  </section>;
}
