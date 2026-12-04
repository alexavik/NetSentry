import { useEffect, useRef, useState } from "react";
import type { SecurityAlert, TrafficSample } from "../types/api";

interface LiveStreamCallbacks {
  onSample?: (sample: TrafficSample) => void;
  onAlert?: (alert: SecurityAlert) => void;
  onDiscovery?: (event: Record<string, unknown>) => void;
}

export function useLiveStream(callbacks: LiveStreamCallbacks) {
  const [connected, setConnected] = useState(false);
  const cbRef = useRef(callbacks);
  cbRef.current = callbacks;

  useEffect(() => {
    let active = true;
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;

    const connect = () => {
      if (!active) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${protocol}//${window.location.host}/ws/live`;
      try {
        ws = new WebSocket(url);
      } catch {
        setConnected(false);
        return;
      }

      ws.onopen = () => {
        if (active) setConnected(true);
      };
      ws.onclose = () => {
        if (active) {
          setConnected(false);
          retryTimer = window.setTimeout(connect, 4000);
        }
      };
      ws.onerror = () => {
        ws?.close();
      };
      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === "sample" && msg.data) {
            cbRef.current.onSample?.(msg.data as TrafficSample);
          } else if (msg.type === "alert" && msg.data) {
            cbRef.current.onAlert?.(msg.data as SecurityAlert);
          } else if (msg.type === "discovery" && msg.data) {
            cbRef.current.onDiscovery?.(msg.data as Record<string, unknown>);
          }
        } catch {
          // ignore malformed messages
        }
      };
    };

    connect();
    return () => {
      active = false;
      if (retryTimer) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, []);

  return { connected };
}
