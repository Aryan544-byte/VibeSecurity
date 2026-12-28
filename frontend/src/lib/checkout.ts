import { z } from "zod";

const selection = z.discriminatedUnion("plan", [
  z.object({ plan: z.literal("pro"), period: z.enum(["monthly", "1week"]) }),
  z.object({ plan: z.literal("enterprise"), period: z.literal("monthly") }),
]);

export function checkoutSelection(plan: string | null, period: string | null) {
  const parsed = selection.safeParse({ plan, period: period ?? "monthly" });
  return parsed.success ? parsed.data : null;
}

export function checkoutFromQuery(params: URLSearchParams) {
  if (params.getAll("plan").length > 1 || params.getAll("period").length > 1) return null;
  return checkoutSelection(params.get("plan") ?? "pro", params.get("period"));
}

export function checkoutDestination(value: unknown) {
  const url = new URL(z.url().parse(value));
  if (url.protocol !== "https:" || url.username || url.password || url.port ||
      !(url.hostname === "lemonsqueezy.com" || url.hostname.endsWith(".lemonsqueezy.com"))) {
    throw new Error("Unexpected checkout destination");
  }
  return url.href;
}
