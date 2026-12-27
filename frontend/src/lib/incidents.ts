import { supabase } from "./supabase";

export interface Incident {
  id: string;
  type: "safe" | "malicious";
  threat: string;
  repo: string;
  branch: string;
  committer: string;
  time: string;
  cwe?: string;
}

type Listener = (incident: Incident) => void;
type StatusListener = (connected: boolean) => void;

const listeners = new Set<Listener>();
const statusListeners = new Set<StatusListener>();
let channel: ReturnType<typeof supabase.channel> | null = null;
let channelUser: string | null = null;
let connected = false;

function setConnected(value: boolean) {
  connected = value;
  statusListeners.forEach((notify) => notify(value));
}

// One private, receive-only channel per signed-in user. Only the backend can
// publish to it (see supabase_migrations), so browsers cannot fake alerts.
function join(userId: string | null) {
  if (userId === channelUser) return;
  if (channel) supabase.removeChannel(channel);
  channel = null;
  channelUser = userId;
  setConnected(false);
  if (!userId) return;

  channel = supabase
    .channel(`incidents:${userId}`, { config: { private: true } })
    .on("broadcast", { event: "live_incident" }, ({ payload }) => {
      const incident = payload as Incident;
      if (incident?.id) listeners.forEach((notify) => notify(incident));
    })
    .subscribe((status) => setConnected(status === "SUBSCRIBED"));
}

let watchingAuth = false;

function watchAuth() {
  if (!supabase || watchingAuth) return;
  watchingAuth = true;
  // Fires immediately with the current session, then on every change.
  // Deferred because Supabase calls must not run inside this callback.
  supabase.auth.onAuthStateChange((_event, session) => {
    setTimeout(() => join(session?.user.id ?? null), 0);
  });
}

export function subscribeToIncidents(listener: Listener, onStatus?: StatusListener): () => void {
  listeners.add(listener);
  if (onStatus) {
    statusListeners.add(onStatus);
    onStatus(connected);
  }
  watchAuth();
  return () => {
    listeners.delete(listener);
    if (onStatus) statusListeners.delete(onStatus);
  };
}
