import { beforeEach, describe, expect, it, vi } from "vitest";

const handlers: { auth?: (event: string, session: unknown) => void; broadcast?: (m: unknown) => void } = {};
const channel = vi.fn((_topic: string, _options: unknown) => {
  const api = {
    on: (_type: string, _filter: unknown, callback: (m: unknown) => void) => {
      handlers.broadcast = callback;
      return api;
    },
    subscribe: (callback: (status: string) => void) => {
      callback("SUBSCRIBED");
      return api;
    },
  };
  return api;
});
const removeChannel = vi.fn();

vi.mock("@/lib/supabase", () => ({ supabase: {} }));
vi.mock("../lib/supabase", () => ({
  supabase: {
    channel,
    removeChannel,
    auth: {
      onAuthStateChange: (callback: (event: string, session: unknown) => void) => {
        handlers.auth = callback;
        return { data: { subscription: { unsubscribe: () => {} } } };
      },
    },
  },
}));

const tick = () => new Promise((resolve) => setTimeout(resolve, 5));

describe("incident channel", () => {
  beforeEach(() => channel.mockClear());

  it("joins one private channel for the signed-in user and shares it", async () => {
    const { subscribeToIncidents } = await import("../lib/incidents");
    const first = vi.fn();
    const second = vi.fn();
    const status = vi.fn();
    const stopFirst = subscribeToIncidents(first, status);
    subscribeToIncidents(second);

    handlers.auth!("INITIAL_SESSION", null);
    await tick();
    expect(channel).not.toHaveBeenCalled();

    handlers.auth!("SIGNED_IN", { user: { id: "u1" } });
    await tick();
    expect(channel).toHaveBeenCalledTimes(1);
    expect(channel).toHaveBeenCalledWith("incidents:u1", { config: { private: true } });
    expect(status).toHaveBeenLastCalledWith(true);

    handlers.broadcast!({ payload: { id: "INC-1" } });
    expect(first).toHaveBeenCalledWith({ id: "INC-1" });
    expect(second).toHaveBeenCalledWith({ id: "INC-1" });

    stopFirst();
    handlers.broadcast!({ payload: { id: "INC-2" } });
    expect(first).toHaveBeenCalledTimes(1);

    handlers.auth!("SIGNED_OUT", null);
    await tick();
    expect(removeChannel).toHaveBeenCalled();
  });
});
