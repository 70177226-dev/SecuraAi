import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { AppRoutes } from "../App";
import { EditorialMarkdown } from "../components/EditorialMarkdown";
import { FloatingChatbot } from "../components/FloatingChatbot";
import { AuthProvider } from "../context/AuthContext";
import { StreamProvider } from "../context/StreamContext";
import {
  authApi,
  chatApi,
  eventsApi,
  incidentsApi,
  statsApi,
} from "../services/api";

// Mock SSE connection so tests do not open real network streams
vi.mock("../services/sse", () => ({
  connectSSE: vi.fn(() => () => {}),
}));

// Mock Leaflet map in jsdom where layout/canvas dimensions are 0
vi.mock("../components/GeoAttackMap", () => ({
  GeoAttackMap: ({ markers }: { markers: unknown[] }) => (
    <div data-testid="geo-map">Map Pins: {markers.length}</div>
  ),
}));

describe("SecuraAI Frontend Critical Flows", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  it("renders editorial login form and validates empty submission", async () => {
    render(
      <AuthProvider>
        <StreamProvider>
          <MemoryRouter initialEntries={["/login"]}>
            <AppRoutes />
          </MemoryRouter>
        </StreamProvider>
      </AuthProvider>
    );

    expect(screen.getByText(/Operator Sign In/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Enter SOC Console/i }));
    expect(
      screen.getByText(/Please enter both username and password/i)
    ).toBeInTheDocument();
  });

  it("logs in admin and renders live KPI cards from API", async () => {
    vi.spyOn(authApi, "login").mockResolvedValue({
      access_token: "fake-jwt-token",
      token_type: "bearer",
      user: {
        id: 1,
        username: "admin",
        role: "admin",
        created_at: new Date().toISOString(),
      },
    });
    vi.spyOn(statsApi, "getStats").mockResolvedValue({
      events_per_minute: 12,
      total_events_24h: 120,
      total_attacks_24h: 18,
      open_incidents: 2,
      critical_open_incidents: 1,
      high_open_incidents: 1,
      blocked_ips_count: 1,
      threat_level: "Critical",
      attack_breakdown: [{ attack_type: "brute_force", count: 18 }],
      events_timeline: [{ time: "12:00", events: 20, attacks: 5 }],
      top_attackers: [],
      geo_incidents: [],
    });
    vi.spyOn(eventsApi, "listEvents").mockResolvedValue([]);
    vi.spyOn(incidentsApi, "listIncidents").mockResolvedValue([]);
    vi.spyOn(incidentsApi, "listBlockedIps").mockResolvedValue([]);

    render(
      <AuthProvider>
        <StreamProvider>
          <MemoryRouter initialEntries={["/login"]}>
            <AppRoutes />
          </MemoryRouter>
        </StreamProvider>
      </AuthProvider>
    );

    fireEvent.change(screen.getByLabelText(/Username/i), {
      target: { value: "admin" },
    });
    fireEvent.change(screen.getByLabelText(/Password/i), {
      target: { value: "Secret123!" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Enter SOC Console/i }));

    await waitFor(() => {
      expect(screen.getByText(/Command Overview/i)).toBeInTheDocument();
    });
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("120 total (24h)")).toBeInTheDocument();
  });

  it("requires explicit confirmation in FloatingChatbot before blocking an IP", async () => {
    localStorage.setItem("securaai_token", "fake-jwt-token");
    localStorage.setItem(
      "securaai_user",
      JSON.stringify({
        id: 1,
        username: "admin",
        role: "admin",
        created_at: new Date().toISOString(),
      })
    );

    vi.spyOn(chatApi, "sendMessage").mockResolvedValue({
      reply: "Confirmation required before blocking 203.0.113.10.",
      used_llm: false,
      tools_called: ["top_attackers", "request_block_ip"],
      pending_action: {
        action: "block_ip",
        ip: "203.0.113.10",
        reason: "Brute force",
        confirmation_token: "confirm-tok-123456",
        requires_admin: true,
      },
    });
    const confirmSpy = vi.spyOn(chatApi, "confirmBlock").mockResolvedValue({
      status: "blocked",
      message: "Simulated block applied to 203.0.113.10.",
      ip: "203.0.113.10",
    });

    render(
      <AuthProvider>
        <FloatingChatbot />
      </AuthProvider>
    );

    fireEvent.click(screen.getByRole("button", { name: /SOC AI Assistant/i }));
    fireEvent.click(
      screen.getByRole("button", { name: /Request to block the top attacker/i })
    );

    await waitFor(() => {
      expect(screen.getByText(/Confirm Simulated IP Block/i)).toBeInTheDocument();
    });
    expect(confirmSpy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: /Confirm Block/i }));
    await waitFor(() => {
      expect(confirmSpy).toHaveBeenCalledWith("confirm-tok-123456", true);
    });
    expect(
      screen.getByText(/Simulated block applied to 203.0.113.10/i)
    ).toBeInTheDocument();
  });

  it("formats Markdown SOC reports without raw # or ** symbols", () => {
    render(
      <EditorialMarkdown
        content={
          "# Daily Security Report\n\n**Date**: December 17, 2026\n\n## Executive Summary\n- **Threat Level**: Critical (`203.0.113.10`)"
        }
      />
    );

    expect(
      screen.getByRole("heading", { name: "Daily Security Report" })
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Executive Summary" })
    ).toBeInTheDocument();
    expect(screen.getByText("Date")).toBeInTheDocument();
    expect(screen.getByText("203.0.113.10")).toBeInTheDocument();
    expect(screen.queryByText(/# Daily Security Report/)).not.toBeInTheDocument();
  });
});
