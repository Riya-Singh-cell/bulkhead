export type DashboardMetrics = {
  registered_agents: number;
  active_sessions: number;
  tool_calls: number;
  blocked_requests: number;
  pending_approvals: number;
  security_events: number;
};

export type ActivityItem = {
  id: number;
  type: string;
  title: string;
  timestamp: string;
};
