import { useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";
import { cn } from "@/lib/utils";

interface CodeBlockProps {
  code: string;
  language?: string;
  className?: string;
  blurred?: boolean;
}

export function CodeBlock({ code, language = "ts", className, blurred }: CodeBlockProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const t = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(t);
  }, [copied]);

  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
    } catch {
      // ignore
    }
  };

  return (
    <div className={cn("group relative overflow-hidden rounded-lg border border-border bg-background-secondary", className)}>
      <div className="flex items-center justify-between border-b border-border bg-background/40 px-3 py-1.5">
        <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">{language}</span>
        <button
          onClick={onCopy}
          disabled={blurred}
          className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground disabled:opacity-50"
        >
          {copied ? <Check className="h-3.5 w-3.5 text-severity-safe" /> : <Copy className="h-3.5 w-3.5" />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre
        className={cn(
          "scrollbar-thin max-h-96 overflow-auto p-4 text-xs leading-relaxed text-foreground/90",
          blurred && "select-none blur-sm",
        )}
      >
        <code className="font-mono">{code}</code>
      </pre>
    </div>
  );
}
