import { render } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeAll, afterAll, expect, it, vi } from "vitest";

beforeAll(() => {
  vi.stubEnv("VITE_SUPABASE_URL", "");
  vi.stubEnv("VITE_SUPABASE_ANON_KEY", "");
});

afterAll(() => vi.unstubAllEnvs());

it("supports guest requests without a Supabase project", async () => {
  const { supabase } = await import("../lib/supabase");
  const { getAuthHeader } = await import("../lib/api");
  expect(supabase).toBeNull();
  expect(await getAuthHeader()).toEqual({ "Content-Type": "application/json" });
});

it("leaves the OAuth callback when sign-in is unavailable", async () => {
  const { default: AuthCallback } = await import("../pages/AuthCallback");
  const view = render(
    <MemoryRouter initialEntries={["/auth/callback"]}>
      <Routes>
        <Route path="/auth/callback" element={<AuthCallback />} />
        <Route path="/login" element={<div>Sign in</div>} />
      </Routes>
    </MemoryRouter>
  );
  expect(await view.findByText("Sign in")).toBeTruthy();
});
