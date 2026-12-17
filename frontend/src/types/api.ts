export interface User {
  id: number;
  username: string;
  role: "admin" | "analyst" | string;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  user: User;
}

export interface SecurityEvent {
  id: number;
  timestamp: string;
  source_ip: string;
  username: string | null;
  event_type: string;
  method: string | null;
  path: string | null;
  status_code: number | null;
  dest_port: number | null;
  user_agent: string | null;
  bytes: number | null;
  raw: string;
  label: string;
  blocked: boolean;
}

export interface Incident {
  id: number;
  created_at: string;
  updated_at: string;
  source_ip: string;
  attack_type: string;
  severity: "Low" | "Medium" | "High" | "Critical" | string;
  status: "open" | "mitigated" | "resolved" | string;
  event_count: number;
  first_seen: string;
  last_seen: string;
  ml_score: number | null;
  evidence: string | null;
  explanation_text: string | null;
  recommended_action: string | null;
  country: string | null;
  latitude: number | null;
  longitude: number | null;
  is_ip_blocked: boolean;
}

export interface IncidentDetail extends Incident {
  events: SecurityEvent[];
}

export interface IncidentExplanation {
  what_happened: string;
  severity_reason: string;
  recommended_actions: string[];
  simple_summary: string;
  urdu_summary: string;
}

export interface BlockedIP {
  id: number;
  ip: string;
  reason: string;
  blocked_at: string;
  blocked_by: string | null;
  incident_id: number | null;
}

export interface ActionStatusResponse {
  status: string;
  message: string;
  incident?: Incident | null;
  blocked_ip?: BlockedIP | null;
}

export interface AttackBreakdownItem {
  attack_type: string;
  count: number;
}

export interface TimelineBucket {
  time: string;
  events: number;
  attacks: number;
}

export interface TopAttacker {
  source_ip: string;
  attack_count: number;
  top_attack_type: string;
  country: string;
  last_seen: string;
  is_blocked: boolean;
}

export interface GeoIncidentMarker {
  id: number;
  source_ip: string;
  attack_type: string;
  severity: string;
  status: string;
  country: string | null;
  latitude: number;
  longitude: number;
  event_count: number;
}

export interface StatsResponse {
  events_per_minute: number;
  total_events_24h: number;
  total_attacks_24h: number;
  open_incidents: number;
  critical_open_incidents: number;
  high_open_incidents: number;
  blocked_ips_count: number;
  threat_level: string;
  attack_breakdown: AttackBreakdownItem[];
  events_timeline: TimelineBucket[];
  top_attackers: TopAttacker[];
  geo_incidents: GeoIncidentMarker[];
}

export interface SimulatorStatus {
  running: boolean;
  events_per_sec: number;
  seed: number | null;
  total_generated: number;
  active_attack_tasks: number;
  synthetic_notice: string;
}

export type AttackType =
  | "brute_force"
  | "sql_injection"
  | "port_scan"
  | "xss"
  | "path_traversal"
  | "ddos";

export interface ChatMessageIn {
  role: "user" | "assistant";
  content: string;
}

export interface PendingBlockAction {
  action: "block_ip";
  ip: string;
  reason: string;
  confirmation_token: string;
  requires_admin: boolean;
}

export interface ChatResponse {
  reply: string;
  used_llm: boolean;
  tools_called: string[];
  pending_action: PendingBlockAction | null;
}

export interface ReportOut {
  id: number;
  created_at: string;
  content: string;
  used_llm: boolean;
}

export interface MLStatus {
  model_ready: boolean;
  metadata: Record<string, unknown>;
}
