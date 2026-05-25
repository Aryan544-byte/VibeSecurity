import { useAuth } from "@/context/AuthContext";
import { cn } from "@/lib/utils";

interface AdBannerProps {
  className?: string;
}

export function AdBanner({ className }: AdBannerProps) {
  const { isPro } = useAuth();

  // Hide ads for Pro and Enterprise users
  if (isPro) return null;

  return (
    <div
      className={cn(
        "my-6 flex flex-col items-center justify-center rounded-xl border border-dashed border-border bg-card/40 p-4 text-center",
        className
      )}
    >
      <div className="flex h-24 w-full max-w-2xl items-center justify-center bg-background-secondary/50 text-sm text-muted-foreground">
        <div className="flex flex-col items-center">
          <span className="mb-1 text-[10px] font-bold uppercase tracking-widest text-muted-foreground/60">
            Advertisement
          </span>
          <p>Google Ads Placeholder</p>
        </div>
      </div>
    </div>
  );
}
