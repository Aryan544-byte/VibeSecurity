import { useEffect, useRef } from "react";
import { useAuth } from "@/context/AuthContext";
import { cn } from "@/lib/utils";

// Tell TypeScript about the Google Ads global variable
declare global {
  interface Window {
    adsbygoogle: any[];
  }
}

interface AdBannerProps {
  className?: string;
  adSlot?: string;
}

export function AdBanner({ className, adSlot = "YOUR_AD_SLOT_ID" }: AdBannerProps) {
  const { isPro } = useAuth();
  const adRef = useRef<HTMLModElement>(null);
  const adLoaded = useRef(false);

  // Hide ads for Pro and Enterprise users
  if (isPro) return null;

  useEffect(() => {
    // Only push the ad once per component mount
    if (adRef.current && !adLoaded.current) {
      try {
        (window.adsbygoogle = window.adsbygoogle || []).push({});
        adLoaded.current = true;
      } catch (err) {
        console.error("AdSense error:", err);
      }
    }
  }, []);

  return (
    <div
      className={cn(
        "my-6 flex flex-col items-center justify-center rounded-xl overflow-hidden",
        className
      )}
    >
      <div className="flex w-full items-center justify-center bg-background-secondary/10 text-sm text-muted-foreground min-h-[100px]">
        {/* The actual Google AdSense container */}
        <ins
          ref={adRef}
          className="adsbygoogle"
          style={{ display: "block", width: "100%" }}
          data-ad-client={import.meta.env.VITE_ADSENSE_PUB_ID || "ca-pub-XXXXXXXXXXXXXXXX"}
          data-ad-slot={adSlot}
          data-ad-format="auto"
          data-full-width-responsive="true"
        />
      </div>
    </div>
  );
}
