import { expect, it } from "vitest";
import { checkoutDestination, checkoutFromQuery, checkoutSelection } from "@/lib/checkout";

it("accepts only supported purchase combinations and rejects duplicate parameters", () => {
  expect(checkoutSelection("enterprise", "1week")).toBeNull();
  expect(checkoutSelection("pro", "1week")).toEqual({plan: "pro", period: "1week"});
  expect(checkoutSelection("constructor", "monthly")).toBeNull();
  expect(checkoutFromQuery(new URLSearchParams("plan=pro&plan=enterprise"))).toBeNull();
  expect(checkoutFromQuery(new URLSearchParams("period=yearly"))).toBeNull();
});

it("accepts only HTTPS provider checkout links", () => {
  const valid = "https://shop.lemonsqueezy.com/checkout/123";
  expect(checkoutDestination(valid)).toBe(valid);
  for (const url of ["http://shop.lemonsqueezy.com/", "https://shop.lemonsqueezy.com.example.org/",
    "https://user@shop.lemonsqueezy.com/", "data:text/plain,example", undefined]) {
    expect(() => checkoutDestination(url)).toThrow();
  }
});
