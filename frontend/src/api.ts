export type ProfileId = "baseline-weak" | "hardened";
export type ProfileSelection = ProfileId | "compare";
export type MfaMethod =
  | "oob_otp"
  | "totp"
  | "push"
  | "push_number_match"
;
export type ExperimentScenario =
  | "otp_phishing"
  | "mfa_fatigue"
  | "totp_bruteforce";
export type ExperimentOutcome =
  | "BYPASS_SUCCESS"
  | "BYPASS_DETECTED"
  | "BLOCKED"
  | "NOT_APPLICABLE"
  | "ERROR";

export interface ExperimentResult {
  run_id: string;
  target_email: string;
  scenario: ExperimentScenario;
  mechanism: MfaMethod;
  profile_id: ProfileId;
  status: string;
  outcome: ExperimentOutcome;
  bypass_succeeded: boolean;
  protected_endpoint_reached: boolean;
  time_to_compromise_ms: number | null;
  attacker_requests: number;
  user_interactions: number;
  alert_generated: boolean;
  details: Record<string, unknown>;
}

export interface PushRequest {
  id: string;
  transaction_id: string;
  username: string;
  email: string;
  number_matching: boolean;
  created_at: string;
  expires_at: string;
  profile_id: ProfileId;
  run_id: string | null;
}

export interface TargetUser {
  email: string;
  username: string;
}

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const response = await fetch(path, {
    credentials: "include",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers ?? {}),
    },
  });
  if (!response.ok) {
    let message = response.statusText;
    const rawBody = await response.text();
    try {
      const body = JSON.parse(rawBody) as { detail?: unknown };
      message =
        typeof body.detail === "string"
          ? body.detail
          : JSON.stringify(body.detail ?? body);
    } catch {
      message = rawBody;
    }
    throw new ApiError(response.status, message || "Request failed");
  }
  return (await response.json()) as T;
}

export function post<T>(path: string, body: unknown = {}): Promise<T> {
  return api<T>(path, {
    method: "POST",
    body: JSON.stringify(body),
  });
}
