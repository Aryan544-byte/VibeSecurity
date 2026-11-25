import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { checkOwnership, getOwnershipChallenge, type OwnershipChallenge } from "@/lib/api";

// Shown after a passive scan: how to prove the site is yours.
export function OwnershipPanel({ url }: { url: string }) {
  const [challenge, setChallenge] = useState<OwnershipChallenge | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setMessage("");
    try {
      await action();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Verification failed");
    } finally {
      setBusy(false);
    }
  };

  const start = () => run(async () => setChallenge(await getOwnershipChallenge(url)));
  const check = () =>
    run(async () => {
      const { verified } = await checkOwnership(url);
      setMessage(verified
        ? "Verified. Scan this site again to run the active tests."
        : "The token was not found on the site yet.");
    });

  const button = "rounded-full border border-primary/40 bg-primary/10 px-4 py-1.5 text-xs font-semibold text-primary hover:bg-primary/20 disabled:opacity-50 cursor-pointer";

  return (
    <div className="rounded-[18px] border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-neutral-200 space-y-3">
      <div className="flex items-start gap-2">
        <ShieldCheck className="w-4 h-4 text-amber-400 shrink-0" />
        <p>
          <strong>Passive scan only.</strong> Rate limit, database, storage and probing tests run only on a site you
          have proven is yours.
        </p>
      </div>

      {!challenge ? (
        <button type="button" className={button} disabled={busy} onClick={start}>
          Verify this site
        </button>
      ) : (
        <div className="space-y-2">
          <p>
            Do <strong>one</strong> of these on <code>{challenge.host}</code>:
          </p>
          <p>1. Create the file <code>{challenge.file_path}</code> containing:</p>
          <pre className="overflow-x-auto rounded-lg bg-black/60 p-2">{challenge.file_content}</pre>
          <p>2. Or add this inside the <code>&lt;head&gt;</code> of your home page:</p>
          <pre className="overflow-x-auto rounded-lg bg-black/60 p-2">{challenge.meta_tag}</pre>
          {challenge.dns_name && (
            <>
              <p>
                3. Or add a DNS <strong>TXT</strong> record named <code>{challenge.dns_name}</code> with this value
                (DNS changes can take a while to appear):
              </p>
              <pre className="overflow-x-auto rounded-lg bg-black/60 p-2">{challenge.file_content}</pre>
            </>
          )}
          <button type="button" className={button} disabled={busy} onClick={check}>
            Check now
          </button>
        </div>
      )}

      {message && <p role="status">{message}</p>}
    </div>
  );
}
