import { API_BASE_URL, getStoredToken } from "./api";

export interface SSEHandlers {
  onEvent: (eventName: string, data: unknown) => void;
  onStatusChange: (connected: boolean) => void;
  onUnauthorized?: () => void;
}

/**
 * Fetch-based SSE client sending Authorization via Bearer header
 * so JWT access tokens are never placed in URLs.
 */
export function connectSSE(handlers: SSEHandlers): () => void {
  let stopped = false;
  let retryDelayMs = 1000;
  let activeController: AbortController | null = null;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;

  const parseFrame = (rawFrame: string) => {
    const lines = rawFrame.split(/\r?\n/);
    let eventName = "message";
    const dataLines: string[] = [];

    for (const line of lines) {
      if (!line || line.startsWith(":")) continue;
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trim());
      }
    }

    if (dataLines.length === 0) return;
    const rawData = dataLines.join("\n");
    try {
      handlers.onEvent(eventName, JSON.parse(rawData));
    } catch {
      handlers.onEvent(eventName, rawData);
    }
  };

  const startStream = async () => {
    if (stopped) return;
    const token = getStoredToken();
    if (!token) {
      handlers.onStatusChange(false);
      return;
    }

    activeController = new AbortController();
    try {
      const response = await fetch(`${API_BASE_URL}/stream`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "text/event-stream",
        },
        signal: activeController.signal,
      });

      if (response.status === 401) {
        handlers.onStatusChange(false);
        handlers.onUnauthorized?.();
        return;
      }

      if (!response.ok || !response.body) {
        throw new Error(`SSE HTTP ${response.status}`);
      }

      handlers.onStatusChange(true);
      retryDelayMs = 1000;

      const reader = response.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";

      while (!stopped) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const parts = buffer.split(/\r?\n\r?\n/);
        buffer = parts.pop() ?? "";
        for (const frame of parts) {
          parseFrame(frame);
        }
      }
    } catch {
      if (stopped) return;
    }

    handlers.onStatusChange(false);
    if (!stopped) {
      const wait = retryDelayMs;
      retryDelayMs = Math.min(retryDelayMs * 2, 15000);
      retryTimer = setTimeout(startStream, wait);
    }
  };

  void startStream();

  return () => {
    stopped = true;
    if (retryTimer) clearTimeout(retryTimer);
    if (activeController) activeController.abort();
    handlers.onStatusChange(false);
  };
}
