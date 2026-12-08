import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { tokenStore } from "../services/api";

// Live updates over the backend's WebSocket (/api/v1/ws/events). If the socket drops, pages
// fall back to polling every 10 seconds and the header shows a "polling" badge (design).
export type LiveEvent = { type: string; execution_id?: string; [key: string]: unknown };
type LiveValue = { mode: "live" | "polling"; lastEvent: LiveEvent | null; version: number };

const LiveContext = createContext<LiveValue>({ mode: "polling", lastEvent: null, version: 0 });
const POLL_MS = 10000;

export function LiveEventsProvider({ enabled, children }: { enabled: boolean; children: ReactNode }) {
  const [state, setState] = useState<LiveValue>({ mode: "polling", lastEvent: null, version: 0 });
  const retry = useRef(0);

  useEffect(() => {
    if (!enabled) return;
    let socket: WebSocket | null = null;
    let closed = false;
    let reconnect: number | undefined;
    const poller = window.setInterval(() => {
      setState((s) => (s.mode === "polling" ? { ...s, version: s.version + 1 } : s));
    }, POLL_MS);

    const connect = () => {
      const scheme = window.location.protocol === "https:" ? "wss" : "ws";
      socket = new WebSocket(`${scheme}://${window.location.host}/api/v1/ws/events`);
      socket.onopen = () => socket?.send(JSON.stringify({ token: tokenStore.get() }));
      socket.onmessage = (message) => {
        const event = JSON.parse(String(message.data)) as LiveEvent;
        if (event.type === "subscribed") retry.current = 0;
        if (event.type === "heartbeat") return;
        setState((s) => ({ mode: "live", lastEvent: event, version: event.type === "subscribed" ? s.version : s.version + 1 }));
      };
      socket.onclose = () => {
        setState((s) => ({ ...s, mode: "polling" }));
        if (!closed) {
          retry.current = Math.min(retry.current + 1, 6);
          reconnect = window.setTimeout(connect, 1000 * 2 ** retry.current);
        }
      };
    };
    connect();
    return () => {
      closed = true;
      window.clearInterval(poller);
      window.clearTimeout(reconnect);
      socket?.close();
    };
  }, [enabled]);

  return <LiveContext.Provider value={state}>{children}</LiveContext.Provider>;
}

/** Changes whenever new data may exist (a live event, or the 10-second poll). Use it as an effect dependency. */
export function useLiveVersion(): number {
  return useContext(LiveContext).version;
}

export function useLive(): LiveValue {
  return useContext(LiveContext);
}
