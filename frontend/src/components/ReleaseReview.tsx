import { useState } from "react";
import { CheckCircle2, Clipboard, Download, RefreshCw, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import type { Finding, ScanResult } from "@/lib/types";
import {
  comparePolicy, compareScans, correction, downloadReceipt, limitations, original,
  receipt, repairRequest, requirements, verdict, type Policy,
} from "@/lib/release";

const card = "rounded-2xl border border-white/10 bg-[#101720] p-5 text-sm text-slate-200 space-y-4";
const secondary = "inline-flex items-center justify-center gap-2 rounded-lg border border-white/20 px-3 py-2 text-xs font-semibold hover:bg-white/10";
const primary = "inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-400 px-4 py-2.5 font-semibold text-slate-950 hover:bg-emerald-300";
const field = "w-full rounded-lg border border-white/20 bg-[#070c12] p-3 text-sm leading-relaxed text-white";

export function RepairRequest({ finding }: { finding: Pick<Finding, "title" | "category"> }) {
  const [request, setRequest] = useState(() => repairRequest(finding));
  return <details className="rounded-xl border border-white/10 bg-black/20 p-3 text-sm">
    <summary className="cursor-pointer font-semibold text-emerald-300">Prepare AI repair request</summary>
    <p className="my-3 text-xs text-slate-400">Only a general recommendation is included. Add the relevant feature, omit secrets and review before sharing.</p>
    <textarea className={field} aria-label="Editable repair request" rows={6}
      value={request} onChange={event => setRequest(event.target.value)} />
    <button type="button" className={secondary} disabled={!request.trim()} onClick={async () => {
      try {
        await navigator.clipboard.writeText(request);
        toast.success("Repair request copied");
      } catch { toast.error("Select the text and copy it manually."); }
    }}><Clipboard size={14}/> Copy repair request</button>
  </details>;
}

export function PolicyLab() {
  const all = requirements.map(r => r.key);
  const [selected, setSelected] = useState<string[]>(all);
  const [policy, setPolicy] = useState<Policy>(original);
  const [checked, setChecked] = useState(false);
  const result = comparePolicy(policy, checked ? selected : []);
  const update = (value: Policy) => { setPolicy(value); setChecked(false); };
  const success = result.decision === "Checks passed";
  return <section className={card} aria-label="Profile verification">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h2 className="text-xl font-semibold text-white">Who can read Alex’s profile?</h2>
      <span className="rounded-full bg-sky-400/10 px-3 py-1 text-xs font-semibold text-sky-300">Synthetic data · In this browser</span>
    </div>
    <p className="text-slate-300">The original app shows a public name and a private email to everyone. Change the policy, then run the same functional and privacy tests again.</p>
    <div className="grid gap-5 md:grid-cols-[1fr_1.6fr]">
      <div className="space-y-4">
        <label className="flex items-center gap-2"><input type="checkbox" checked={policy.publishName}
          onChange={e => update({ ...policy, publishName: e.target.checked })}/> Publish display name</label>
        <label className="block space-y-2"><span>Who sees email?</span>
          <select className={field} value={policy.email} onChange={e => update({ ...policy, email: e.target.value as Policy["email"] })}>
            <option value="everyone">Everyone</option><option value="members">Signed-in members</option>
            <option value="owner">Profile owner only</option><option value="nobody">Nobody</option>
          </select>
        </label>
        <button className={secondary} onClick={() => update(correction)}>Apply suggested policy</button>
        <p className="text-xs text-slate-400">A visitor should see the published name. Only Alex should see the email. Hiding everything breaks the app.</p>
      </div>
      <div>
        <div className="grid grid-cols-[1fr_54px_94px] gap-2 pb-2 text-xs text-slate-400"><span>Requirements to retest</span><span>Before</span><span>After</span></div>
        {result.rows.map(row => <div key={row.key} className="grid grid-cols-[1fr_54px_94px] items-center gap-2 border-t border-white/10 py-3 text-xs">
          <label className="flex items-start gap-2 leading-5"><input type="checkbox" className="mt-1" checked={selected.includes(row.key)}
            onChange={e => { setChecked(false); setSelected(e.target.checked ? [...selected, row.key] : selected.filter(x => x !== row.key)); }}/>
            {row.label}</label>
          <span className={row.before ? "text-emerald-300" : "text-rose-300"}>{row.before ? "Pass" : "Fail"}</span>
          <span className={row.after === null ? "text-slate-400" : row.after ? "text-emerald-300" : "text-rose-300"}>{checked ? row.outcome : "Pending"}</span>
        </div>)}
      </div>
    </div>
    <div className="flex flex-wrap items-center gap-3">
      <button className={primary} onClick={() => setChecked(true)}><RefreshCw size={15}/> Run verification</button>
      <button className={secondary} onClick={() => { update(original); setSelected(all); }}>Reset</button>
      {checked && <button className={secondary} onClick={() => downloadReceipt({
        scope: "Synthetic profile fixture only", original, policy, ...result,
      }, "profile-verification")}><Download size={15}/> Download test results</button>}
    </div>
    <div role="status" className={"rounded-xl p-3 font-semibold " + (!checked ? "bg-white/5" : success ? "bg-emerald-400/10 text-emerald-300" : "bg-amber-400/10 text-amber-200")}>
      {checked ? result.decision + " · " + result.rows.filter(r => r.after).length + "/4 profile checks passed" : "Original policy · 2/4 checks passed"}
      <p className="mt-1 text-xs font-normal">This exercise verifies the bundled profile policy only. The separate sample audit below remains unchanged.</p>
    </div>
    <RepairRequest finding={{category: "Access", title: "Profile permissions"}}/>
  </section>;
}

export function ReleaseReview({ scan, before, onRetest }: {
  scan: ScanResult; before?: ScanResult; onRetest?: (code: string) => Promise<void>;
}) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const decision = verdict(scan);
  const gaps = limitations(scan);
  const diff = before ? compareScans(before, scan) : [];
  const badge = decision === "Block release" ? "text-rose-300" :
    decision === "Review required" ? "text-amber-200" : "text-emerald-300";
  return <section className={card}>
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h3 className={"flex items-center gap-2 font-semibold " + badge}><ShieldCheck size={18}/> {decision}</h3>
      <button className={secondary} onClick={() => downloadReceipt({
        current: receipt(scan), previous: before && receipt(before),
        comparison: diff.map(row => row.outcome),
      }, "release-review")}><Download size={14}/> Download release summary</button>
    </div>
    <p className="text-xs leading-5 text-slate-300">
      {scan.scan_mode ? scan.scan_mode + " website assessment" : scan.files_scanned !== undefined ?
        scan.files_scanned + " repository files" : "Submitted snippet only"}
      {scan.deep_analysis && " · Deeper analysis " + scan.deep_analysis}
      {scan.dependency_check && " · Dependencies " + scan.dependency_check}
      {scan.ai_review && " · AI review " + scan.ai_review}
      {scan.tree_sha && " · Tree " + scan.tree_sha.slice(0, 10)}
    </p>
    {gaps.length > 0 && <p className="text-xs text-amber-200">{gaps.join(" · ")}</p>}
    {before && <div className="space-y-2">
      <h4 className="font-semibold">Compare scans</h4>
      <p className="text-xs text-slate-300">Before {before.findings.length} findings · After {scan.findings.length} findings</p>
      {diff.map((row, index) => <div key={index} className="flex justify-between gap-2 border-t border-white/10 pt-2 text-xs">
        <span className="break-words min-w-0">{row.title}</span><strong className="shrink-0">{row.outcome}</strong>
      </div>)}
      <p className="text-xs text-slate-400">Matched by rule ID and category. A missing warning still needs a functional and security regression test.</p>
    </div>}
    {onRetest && <details>
      <summary className="cursor-pointer font-semibold text-emerald-300">Recheck corrected code</summary>
      <p className="my-2 text-xs text-slate-400">Submit the same snippet after your changes. Uses the current scan settings above. The comparison stays in this tab.</p>
      <textarea rows={5} aria-label="Corrected code" className={field} value={code} onChange={e => setCode(e.target.value)}/>
      <button className={secondary} disabled={!code.trim() || busy} onClick={async () => {
        setBusy(true);
        try { await onRetest(code); } finally { setBusy(false); }
      }}><CheckCircle2 size={14}/>{busy ? "Checking…" : "Run and compare"}</button>
    </details>}
  </section>;
}
