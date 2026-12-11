const API_BASE = "/api/v1";

export async function authenticatedFetch(path: string, token: string, options: RequestInit = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers,
      Authorization: `Bearer ${token}`,
    },
  });
  if (response.status === 401) {
    localStorage.removeItem("bulkhead_token");
    window.dispatchEvent(new Event("bulkhead:unauthorized"));
  }
  return response;
}

export async function login(email: string, password: string) {
  const response = await fetch(`${API_BASE}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (response.status === 401) throw new Error("Invalid email or password");
  if (!response.ok) throw new Error(`Login service error (${response.status})`);
  return response.json() as Promise<{ access_token: string }>;
}

export async function getDashboard(token: string) {
  const [metricsResponse, activityResponse] = await Promise.all([
    authenticatedFetch(`${API_BASE}/dashboard/metrics`, token),
    authenticatedFetch(`${API_BASE}/dashboard/activity`, token),
  ]);
  if (!metricsResponse.ok || !activityResponse.ok) throw new Error("Unable to load dashboard");
  return {
    metrics: await metricsResponse.json(),
    activity: await activityResponse.json(),
  };
}
