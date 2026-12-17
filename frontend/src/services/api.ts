import axios, { AxiosError } from "axios";
import type {
  ActionStatusResponse,
  AttackType,
  BlockedIP,
  ChatMessageIn,
  ChatResponse,
  Incident,
  IncidentDetail,
  IncidentExplanation,
  MLStatus,
  ReportOut,
  SecurityEvent,
  SimulatorStatus,
  StatsResponse,
  TokenResponse,
  User,
} from "../types/api";

const TOKEN_KEY = "securaai_token";
const USER_KEY = "securaai_user";

export const API_BASE_URL = (import.meta.env.VITE_API_URL || "").replace(/\/+$/, "");

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function getStoredUser(): User | null {
  const raw = localStorage.getItem(USER_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as User;
  } catch {
    return null;
  }
}

export function storeSession(token: string, user: User): void {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearSession(): void {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 15000,
  headers: {
    "Content-Type": "application/json",
  },
});

apiClient.interceptors.request.use((config) => {
  const token = getStoredToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error: AxiosError<{ detail?: string }>) => {
    if (error.response?.status === 401 && unauthorizedHandler) {
      unauthorizedHandler();
    }
    return Promise.reject(error);
  }
);

export function extractErrorMessage(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const detail = (err.response?.data as { detail?: string } | undefined)?.detail;
    if (detail) return detail;
    if (err.code === "ECONNABORTED") return "Request timed out. The server may be waking up.";
    if (!err.response) {
      return API_BASE_URL
        ? "Unable to reach the SecuraAI backend service."
        : "VITE_API_URL is not configured.";
    }
    return `Server error (${err.response.status})`;
  }
  if (err instanceof Error) return err.message;
  return "An unexpected error occurred.";
}

export const authApi = {
  async login(username: string, password: string): Promise<TokenResponse> {
    const { data } = await apiClient.post<TokenResponse>("/auth/login", {
      username,
      password,
    });
    return data;
  },
  async me(): Promise<User> {
    const { data } = await apiClient.get<User>("/auth/me");
    return data;
  },
};

export const statsApi = {
  async getStats(period: "1h" | "6h" | "24h" | "7d" = "24h"): Promise<StatsResponse> {
    const { data } = await apiClient.get<StatsResponse>("/stats", {
      params: { period },
    });
    return data;
  },
};

export const eventsApi = {
  async listEvents(params?: {
    limit?: number;
    offset?: number;
    source_ip?: string;
    event_type?: string;
    label?: string;
  }): Promise<SecurityEvent[]> {
    const { data } = await apiClient.get<SecurityEvent[]>("/events", { params });
    return data;
  },
};

export const incidentsApi = {
  async listIncidents(params?: {
    status?: string;
    severity?: string;
    attack_type?: string;
    source_ip?: string;
    limit?: number;
  }): Promise<Incident[]> {
    const { data } = await apiClient.get<Incident[]>("/incidents", { params });
    return data;
  },
  async getIncident(id: number): Promise<IncidentDetail> {
    const { data } = await apiClient.get<IncidentDetail>(`/incidents/${id}`);
    return data;
  },
  async blockIncident(id: number, reason?: string): Promise<ActionStatusResponse> {
    const { data } = await apiClient.post<ActionStatusResponse>(
      `/incidents/${id}/block`,
      reason ? { reason } : {}
    );
    return data;
  },
  async resolveIncident(id: number): Promise<ActionStatusResponse> {
    const { data } = await apiClient.post<ActionStatusResponse>(
      `/incidents/${id}/resolve`
    );
    return data;
  },
  async explainIncident(id: number, forceRefresh = false): Promise<IncidentExplanation> {
    const { data } = await apiClient.post<IncidentExplanation>(
      `/incidents/${id}/explain`,
      null,
      { params: { force_refresh: forceRefresh } }
    );
    return data;
  },
  async listBlockedIps(): Promise<BlockedIP[]> {
    const { data } = await apiClient.get<BlockedIP[]>("/blocked-ips");
    return data;
  },
  async unblockIp(ip: string): Promise<ActionStatusResponse> {
    const { data } = await apiClient.delete<ActionStatusResponse>(
      `/blocked-ips/${encodeURIComponent(ip)}`
    );
    return data;
  },
};

export const simulatorApi = {
  async status(): Promise<SimulatorStatus> {
    const { data } = await apiClient.get<SimulatorStatus>("/simulator/status");
    return data;
  },
  async start(events_per_sec?: number): Promise<SimulatorStatus> {
    const { data } = await apiClient.post<SimulatorStatus>(
      "/simulator/start",
      events_per_sec ? { events_per_sec } : {}
    );
    return data;
  },
  async stop(): Promise<SimulatorStatus> {
    const { data } = await apiClient.post<SimulatorStatus>("/simulator/stop");
    return data;
  },
  async triggerAttack(type: AttackType): Promise<{
    attack_type: string;
    generated_count: number;
    event_ids: number[];
    synthetic: boolean;
  }> {
    const { data } = await apiClient.post(`/simulator/attack/${type}`);
    return data;
  },
};

export const mlApi = {
  async status(): Promise<MLStatus> {
    const { data } = await apiClient.get<MLStatus>("/ml/status");
    return data;
  },
  async retrain(): Promise<{ status: string; training_events: number }> {
    const { data } = await apiClient.post("/ml/retrain", {});
    return data;
  },
};

export const chatApi = {
  async sendMessage(
    message: string,
    history: ChatMessageIn[]
  ): Promise<ChatResponse> {
    const { data } = await apiClient.post<ChatResponse>("/chat", {
      message,
      history,
    });
    return data;
  },
  async confirmBlock(
    confirmation_token: string,
    confirm: boolean
  ): Promise<{ status: string; message: string; ip?: string }> {
    const { data } = await apiClient.post("/chat/confirm-block", {
      confirmation_token,
      confirm,
    });
    return data;
  },
};

export const reportsApi = {
  async getDaily(): Promise<ReportOut> {
    const { data } = await apiClient.get<ReportOut>("/report/daily");
    return data;
  },
  async generate(): Promise<ReportOut> {
    const { data } = await apiClient.post<ReportOut>("/report/generate");
    return data;
  },
};
