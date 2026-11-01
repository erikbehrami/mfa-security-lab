import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  api,
  ExperimentResult,
  ExperimentScenario,
  MfaMethod,
  post,
  ProfileSelection,
  PushRequest,
  TargetUser,
} from "./api";

type Notice = { kind: "success" | "error" | "info"; text: string };

interface AttackTraceEvent {
  timestamp: string;
  stage: string;
  title: string;
  status: "success" | "waiting" | "blocked" | "failed";
  detail: string;
}

interface PhishingStatus {
  run_id: string;
  target_email: string;
  profile_id: string;
  mechanism: string;
  state: string;
  events: AttackTraceEvent[];
  outcome: string | null;
  bypass_succeeded: boolean;
  handoff_path: string | null;
}

const TARGET = "http://rp.localhost:8000";
const LAB = "http://lab.localhost:8001";
const PASSWORD = "LabPassword!2026";
const ACTIVE_PHISHING_RUN_KEY = "mfa-lab-active-phishing-run";

const methodLabels: Record<MfaMethod, string> = {
  oob_otp: "Email/SMS OTP (mock)",
  totp: "TOTP authenticator",
  push: "Push approval",
  push_number_match: "Push + number matching",
};

const scenarioLabels: Record<ExperimentScenario, string> = {
  otp_phishing: "Real-time OTP phishing / relay",
  mfa_fatigue: "MFA fatigue / push bombing",
  totp_bruteforce: "Weak 4-digit TOTP brute force",
};

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : "Veprimi dështoi.";
}

function NoticeBox({ notice }: { notice: Notice | null }) {
  if (!notice) return null;
  return (
    <div className={"notice " + notice.kind} role="status">
      {notice.text}
    </div>
  );
}

function Shell({
  eyebrow,
  title,
  subtitle,
  children,
}: {
  eyebrow: string;
  title: string;
  subtitle: string;
  children: React.ReactNode;
}) {
  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="/">
          <span className="brand-mark" aria-hidden="true">M</span>
          <span>MFA Security Lab</span>
        </a>
        <nav aria-label="Lab applications">
          <a href={TARGET}>Target app</a>
          <a href={LAB}>Security lab</a>
        </nav>
      </header>
      <main>
        <section className="hero">
          <div>
            <p className="eyebrow">{eyebrow}</p>
            <h1>{title}</h1>
            <p className="subtitle">{subtitle}</p>
          </div>
          <div className="local-badge">
            <span className="status-dot" />
            Local faculty testbed
          </div>
        </section>
        {children}
      </main>
      <footer>
        Synthetic .invalid accounts only · localhost target fixed in code · no real services
      </footer>
    </div>
  );
}

interface TargetSession {
  user: {
    id: string;
    username: string;
    email: string;
    role: string;
  };
  session: {
    id: string;
    assurance_level: string;
    profile_id: string;
    created_at: string;
    expires_at: string;
  };
}

const targetMethodLabels: Partial<Record<MfaMethod, string>> = {
  totp: "Aplikacion autentikues (TOTP)",
};

function PushInbox({ activeEmail, enabled }: { activeEmail: string; enabled: boolean }) {
  const [requests, setRequests] = useState<PushRequest[]>([]);
  const [numbers, setNumbers] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState("");
  const [notice, setNotice] = useState<Notice | null>(null);
  const visibleRequestIds = useRef<Set<string>>(new Set());

  const refresh = useCallback(async () => {
    if (!enabled || !activeEmail) {
      setRequests([]);
      return;
    }
    try {
      const incoming = await api<PushRequest[]>("/api/push/requests");
      const accountRequests = incoming.filter((request) => request.email === activeEmail);
      const hasNewRequest = accountRequests.some(
        (request) => !visibleRequestIds.current.has(request.id),
      );
      visibleRequestIds.current = new Set(accountRequests.map((request) => request.id));
      if (hasNewRequest) setNotice(null);
      setRequests(accountRequests);
    } catch {
      // The next poll retries; avoid obscuring the normal Target login.
    }
  }, [activeEmail, enabled]);

  useEffect(() => {
    if (!enabled) {
      setRequests([]);
      return undefined;
    }
    void refresh();
    const timer = window.setInterval(() => void refresh(), 1000);
    return () => window.clearInterval(timer);
  }, [enabled, refresh]);

  async function decide(request: PushRequest, action: "approve" | "deny") {
    setBusyId(request.id);
    setNotice(null);
    try {
      await post(`/api/push/${request.id}/${action}`, action === "approve"
        ? { number: request.number_matching ? numbers[request.id] ?? null : null }
        : {});
      setNotice({
        kind: action === "approve" ? "success" : "info",
        text: action === "approve"
          ? "Kërkesa u aprovua. Sulmuesi tani do të provojë sesionin."
          : "Kërkesa u refuzua.",
      });
      await refresh();
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    } finally {
      setBusyId("");
    }
  }

  async function rejectAll() {
    setBusyId("all");
    setNotice(null);
    try {
      for (const request of requests) {
        await post(`/api/push/${request.id}/deny`);
      }
      setNotice({ kind: "info", text: "Të gjitha kërkesat push u refuzuan." });
      await refresh();
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
      await refresh();
    } finally {
      setBusyId("");
    }
  }

  if (!enabled || (requests.length === 0 && !notice)) return null;

  return (
    <aside className="target-push-inbox" aria-live="polite">
      <div className="target-push-heading">
        <div>
          <span>Njoftime sigurie</span>
          <strong>{requests.length} kërkesa për hyrje</strong>
        </div>
        {requests.length > 1 && (
          <button onClick={() => void rejectAll()} disabled={Boolean(busyId)}>
            Refuzo të gjitha
          </button>
        )}
      </div>
      <NoticeBox notice={notice} />
      <div className="target-push-list">
        {requests.map((request) => {
          const matchNumber = numbers[request.id] ?? "";
          return (
            <article className="target-push-notification" key={request.id}>
              <div className="target-push-icon" aria-hidden="true">!</div>
              <div className="target-push-copy">
                <span>{request.profile_id === "hardened" ? "HARDENED" : "BASELINE"}</span>
                <strong>A po provon të hysh?</strong>
                <p>{request.email} · {new Date(request.created_at).toLocaleTimeString()}</p>
                {request.number_matching && (
                  <label>
                    Number matching aktiv: numri shfaqet vetëm në ekranin që nisi
                    hyrjen. Nëse nuk po hyn ti, refuzo kërkesën.
                    <input
                      inputMode="numeric"
                      maxLength={2}
                      placeholder="--"
                      value={matchNumber}
                      onChange={(event) => setNumbers((current) => ({
                        ...current,
                        [request.id]: event.target.value.replace(/\D/g, ""),
                      }))}
                    />
                  </label>
                )}
                <div className="target-push-actions">
                  <button
                    className="deny"
                    onClick={() => void decide(request, "deny")}
                    disabled={Boolean(busyId)}
                  >
                    Refuzo
                  </button>
                  <button
                    className="approve"
                    onClick={() => void decide(request, "approve")}
                    disabled={Boolean(busyId) || (request.number_matching && matchNumber.length !== 2)}
                  >
                    {busyId === request.id ? "Duke dërguar…" : "Aprovo"}
                  </button>
                </div>
              </div>
            </article>
          );
        })}
      </div>
    </aside>
  );
}

function TargetShell({
  children,
  pushEmail = "",
  pushEnabled = false,
}: {
  children: React.ReactNode;
  pushEmail?: string;
  pushEnabled?: boolean;
}) {
  return (
    <div className="target-shell">
      <header className="target-topbar">
        <a className="target-brand" href="/" aria-label="UniPortal">
          <span className="target-brand-mark" aria-hidden="true">U</span>
          <span>
            <strong>UniPortal</strong>
            <small>Shërbimet studentore</small>
          </span>
        </a>
        <div className="target-service-status">
          <span className="status-dot" />
          Sistemi online
        </div>
      </header>
      <PushInbox activeEmail={pushEmail} enabled={pushEnabled} />
      <main className="target-main">{children}</main>
      <footer className="target-footer">
        © 2026 UniPortal · Qasje e sigurt në shërbimet universitare
      </footer>
    </div>
  );
}

function TargetApp() {
  const [email, setEmail] = useState("victim@mfa-lab.invalid");
  const [password, setPassword] = useState(PASSWORD);
  const [method, setMethod] = useState<MfaMethod>("totp");
  const [methods, setMethods] = useState<MfaMethod[]>(["totp"]);
  const [transactionId, setTransactionId] = useState("");
  const [challengeId, setChallengeId] = useState("");
  const [number, setNumber] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [session, setSession] = useState<TargetSession | null>(null);
  const [sessionReady, setSessionReady] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);

  const refreshSession = useCallback(async () => {
    try {
      const data = await api<TargetSession>("/api/session/me");
      setSession(data);
      return data;
    } catch {
      setSession(null);
      return null;
    } finally {
      setSessionReady(true);
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  async function requestChallenge(transaction: string, selectedMethod: MfaMethod) {
    const data = await post<{
      challenge_id?: string;
      number?: string | null;
      next?: string;
    }>(`/api/auth/${transaction}/challenge`, { method: selectedMethod });
    setChallengeId(data.challenge_id ?? "started");
    setNumber(data.number ?? null);

    if (selectedMethod === "push") {
      setNotice({
        kind: "info",
        text: "Kontrollo pajisjen tënde të besuar dhe aprovo kërkesën për hyrje.",
      });
    } else {
      setNotice({
        kind: "info",
        text: "Shkruaj kodin 4-shifror nga aplikacioni yt autentikues.",
      });
    }
  }

  async function login(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      const data = await post<{ transaction_id: string; methods: MfaMethod[] }>(
        "/api/auth/password",
        { email, password },
      );
      setTransactionId(data.transaction_id);
      const available = data.methods.filter((item) => item in targetMethodLabels);
      setMethods(available);
      const preferred = available.includes("totp") ? "totp" : available[0];
      if (!preferred) throw new Error("Nuk ka metodë MFA të konfiguruar për këtë llogari.");
      setMethod(preferred);
      setChallengeId("");
      setCode("");
      await requestChallenge(data.transaction_id, preferred);
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    } finally {
      setBusy(false);
    }
  }

  async function startChallenge() {
    if (!transactionId) return;
    setBusy(true);
    setNotice(null);
    try {
      setChallengeId("");
      setCode("");
      await requestChallenge(transactionId, method);
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    } finally {
      setBusy(false);
    }
  }

  async function verifyCode(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    try {
      await post(`/api/auth/${transactionId}/verify`, { code });
      await refreshSession();
      setNotice({ kind: "success", text: "Mirë se erdhe! Identiteti yt u verifikua." });
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    } finally {
      setBusy(false);
    }
  }

  async function completePush() {
    setBusy(true);
    try {
      await post(`/api/auth/${transactionId}/complete`);
      await refreshSession();
      setNotice({ kind: "success", text: "Mirë se erdhe! Kërkesa u aprovua." });
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    try {
      await post("/api/auth/logout");
    } finally {
      setSession(null);
      setTransactionId("");
      setChallengeId("");
      setCode("");
      setNotice({ kind: "info", text: "Dole me sukses nga llogaria." });
    }
  }

  if (!sessionReady) {
    return (
      <TargetShell>
        <div className="portal-loading">
          <span className="portal-spinner" />
          Duke hapur UniPortal…
        </div>
      </TargetShell>
    );
  }

  if (session) {
    return (
      <TargetShell pushEmail={session.user.email} pushEnabled>
        <NoticeBox notice={notice} />
        <section className="portal-dashboard-header">
          <div>
            <p className="portal-kicker">Llogaria ime</p>
            <h1>Mirë se erdhe, {session.user.username}</h1>
            <p>Je kyçur në mënyrë të sigurt në shërbimet universitare.</p>
          </div>
          <button className="portal-logout" onClick={logout}>Dil nga llogaria</button>
        </section>

        <div className="portal-account-grid">
          <section className="portal-account-card portal-profile-card">
            <div className="portal-avatar" aria-hidden="true">
              {session.user.username.slice(0, 1).toUpperCase()}
            </div>
            <div>
              <span className="portal-card-label">Profili studentor</span>
              <h2>{session.user.username}</h2>
              <p>{session.user.email}</p>
            </div>
          </section>
          <section className="portal-account-card">
            <span className="portal-card-icon" aria-hidden="true">✓</span>
            <span className="portal-card-label">Siguria e llogarisë</span>
            <h2>Verifikimi me dy faktorë aktiv</h2>
            <p>Identiteti yt është verifikuar për këtë sesion.</p>
          </section>
          <section className="portal-account-card">
            <span className="portal-card-icon key" aria-hidden="true">⌁</span>
            <span className="portal-card-label">Sesioni aktual</span>
            <h2>Qasje e verifikuar me MFA</h2>
            <p>Ky sesion u krijua pasi identiteti u verifikua me kodin TOTP.</p>
          </section>
        </div>
      </TargetShell>
    );
  }

  return (
    <TargetShell>
      <div className="portal-auth-grid">
        <section className="portal-welcome">
          <p className="portal-kicker">Portali universitar</p>
          <h1>Gjithçka që të duhet, në një vend.</h1>
          <p className="portal-welcome-copy">
            Hyr në llogarinë tënde për të përdorur shërbimet studentore dhe për të
            menaxhuar profilin akademik.
          </p>
          <div className="portal-feature-list" aria-label="Shërbimet">
            <span><b>01</b> Profili akademik</span>
            <span><b>02</b> Shërbimet studentore</span>
            <span><b>03</b> Qasje e mbrojtur me MFA</span>
          </div>
        </section>

        <section className="portal-auth-card">
          <div className="portal-auth-heading">
            <span className="portal-lock" aria-hidden="true">{transactionId ? "✓" : "→"}</span>
            <div>
              <p className="portal-step">{transactionId ? "Hapi 2 nga 2" : "Hapi 1 nga 2"}</p>
              <h2>{transactionId ? "Verifiko identitetin" : "Hyr në llogari"}</h2>
              <p>
                {transactionId
                  ? "Përfundo verifikimin me metodën tënde të sigurisë."
                  : "Përdor email-in dhe fjalëkalimin tënd institucional."}
              </p>
            </div>
          </div>

          <NoticeBox notice={notice} />

          {!transactionId ? (
            <form onSubmit={login} className="portal-form">
              <label>
                Email institucional
                <input
                  type="email"
                  autoComplete="username"
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                />
              </label>
              <label>
                Fjalëkalimi
                <input
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                />
              </label>
              <button className="portal-primary-action" disabled={busy}>
                {busy ? "Duke verifikuar…" : "Vazhdo"}
              </button>
              <p className="portal-security-copy">
                Pas fjalëkalimit do të kërkohet verifikimi me dy faktorë.
              </p>
            </form>
          ) : (
            <div className="portal-form">
              <label>
                Metoda e verifikimit
                <select
                  value={method}
                  onChange={(event) => {
                    setMethod(event.target.value as MfaMethod);
                    setChallengeId("");
                    setNumber(null);
                    setCode("");
                    setNotice(null);
                  }}
                >
                  {methods.map((item) => (
                    <option key={item} value={item}>{targetMethodLabels[item] ?? item}</option>
                  ))}
                </select>
              </label>

              {!challengeId && (
                <button
                  className="portal-primary-action"
                  onClick={startChallenge}
                  disabled={busy}
                >
                  {busy ? "Duke vazhduar…" : "Përdor këtë metodë"}
                </button>
              )}

              {method === "totp" && challengeId && (
                <form onSubmit={verifyCode} className="portal-code-form">
                  <label>
                    Kodi i verifikimit
                    <input
                      className="portal-code-input"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={4}
                      value={code}
                      onChange={(event) => setCode(event.target.value.replace(/\D/g, ""))}
                      placeholder="0000"
                      autoFocus
                    />
                  </label>
                  <button
                    className="portal-primary-action"
                    disabled={busy || code.length !== 4}
                  >
                    {busy ? "Duke verifikuar…" : "Verifiko dhe hyr"}
                  </button>
                </form>
              )}

              {method === "push" && challengeId && (
                <div className="portal-push-state">
                  <span className="portal-phone-icon" aria-hidden="true">▣</span>
                  <h3>Kontrollo pajisjen tënde</h3>
                  <p>Aprovo njoftimin e hyrjes në pajisjen tënde të besuar.</p>
                  {number && (
                    <div className="portal-match-number">
                      <span>Kodi i krahasimit</span>
                      <strong>{number}</strong>
                    </div>
                  )}
                  <button
                    className="portal-primary-action"
                    onClick={completePush}
                    disabled={busy}
                  >
                    Kam aprovuar kërkesën
                  </button>
                </div>
              )}

              <button
                className="portal-back"
                onClick={() => {
                  setTransactionId("");
                  setChallengeId("");
                  setNotice(null);
                }}
              >
                ← Kthehu te hyrja
              </button>
            </div>
          )}
        </section>
      </div>
    </TargetShell>
  );
}


function PhishingVictimPage() {
  const runId = new URLSearchParams(window.location.search).get("run") ?? "";
  const [status, setStatus] = useState<PhishingStatus | null>(null);
  const [code, setCode] = useState("");
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);

  const refreshStatus = useCallback(async () => {
    if (!runId) return;
    try {
      setStatus(await api<PhishingStatus>(`/api/lab/phishing/${runId}/status`));
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    }
  }, [runId]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  async function submitFactor(event: FormEvent) {
    event.preventDefault();
    if (!runId) return;
    setBusy(true);
    setNotice(null);
    try {
      await post(`/api/lab/phishing/${runId}/complete`, { code });
      await refreshStatus();
      setNotice({
        kind: "success",
        text: "Verifikimi u përfundua. Mund ta mbyllësh këtë faqe.",
      });
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <TargetShell>
      <div className="portal-auth-grid phishing-victim-grid">
        <section className="portal-welcome">
          <p className="portal-kicker">Portali universitar</p>
          <h1>Konfirmo hyrjen tënde.</h1>
          <p className="portal-welcome-copy">
            Për të vazhduar në shërbimet studentore, përfundo verifikimin e identitetit.
          </p>
          <div className="portal-feature-list" aria-label="Security">
            <span><b>01</b> Llogaria u identifikua</span>
            <span><b>02</b> Kërkohet verifikimi MFA</span>
            <span><b>03</b> Vazhdo në portal</span>
          </div>
        </section>

        <section className="portal-auth-card">
          <div className="portal-auth-heading">
            <span className="portal-lock" aria-hidden="true">✓</span>
            <div>
              <p className="portal-step">Verifikim sigurie</p>
              <h2>Kodi nga authenticator-i</h2>
              <p>
                Shkruaj kodin aktual 4-shifror për {status?.target_email ?? "llogarinë tënde"}.
              </p>
            </div>
          </div>

          <NoticeBox notice={notice} />

          {!runId && (
            <div className="notice error">Lidhja e verifikimit nuk është e vlefshme.</div>
          )}

          {status?.state === "COMPLETED" ? (
            <div className="phishing-victim-complete">
              <span aria-hidden="true">✓</span>
              <h3>Verifikimi përfundoi</h3>
              <p>Kjo dritare mund të mbyllet.</p>
            </div>
          ) : (
            <form className="portal-code-form" onSubmit={submitFactor}>
              <label>
                Kodi i verifikimit
                <input
                  className="portal-code-input"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={4}
                  value={code}
                  onChange={(event) => setCode(event.target.value.replace(/\D/g, ""))}
                  placeholder="0000"
                  autoFocus
                />
              </label>
              <button
                className="portal-primary-action"
                disabled={busy || code.length !== 4 || !runId}
              >
                {busy ? "Duke verifikuar…" : "Verifiko dhe vazhdo"}
              </button>
            </form>
          )}
        </section>
      </div>
    </TargetShell>
  );
}


function SecurityLab() {
  const [targets, setTargets] = useState<TargetUser[]>([]);
  const [targetEmail, setTargetEmail] = useState("victim@mfa-lab.invalid");
  const [password, setPassword] = useState(PASSWORD);
  const [scenario, setScenario] = useState<ExperimentScenario>("otp_phishing");
  const [profile, setProfile] = useState<ProfileSelection>("baseline-weak");
  const [pendingRun, setPendingRun] = useState(() =>
    window.localStorage.getItem(ACTIVE_PHISHING_RUN_KEY) ?? "",
  );
  const [phishingStatus, setPhishingStatus] = useState<PhishingStatus | null>(null);
  const [results, setResults] = useState<ExperimentResult[]>([]);
  const [lastRunIds, setLastRunIds] = useState<string[]>([]);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [busy, setBusy] = useState(false);

  const refreshResults = useCallback(async () => {
    setResults(await api<ExperimentResult[]>("/api/lab/results"));
  }, []);

  const refreshPhishingStatus = useCallback(async (runId: string) => {
    const data = await api<PhishingStatus>(`/api/lab/phishing/${runId}/status`);
    setPhishingStatus(data);
  }, []);

  async function viewAttackReport(runId: string) {
    setNotice(null);
    try {
      const data = await api<PhishingStatus>("/api/lab/phishing/" + runId + "/status");
      window.localStorage.setItem(ACTIVE_PHISHING_RUN_KEY, runId);
      setPendingRun(runId);
      setPhishingStatus(data);
      setScenario("otp_phishing");
      setProfile(data.profile_id as ProfileSelection);
      window.setTimeout(() => {
        document.getElementById("attack-report")?.scrollIntoView({
          behavior: "smooth",
          block: "start",
        });
      }, 0);
    } catch (error) {
      setNotice({
        kind: "error",
        text: "Raporti live nuk është më në memorie. Ekzekuto përsëri TOTP relay. " + errorText(error),
      });
    }
  }

  async function clearResults() {
    if (!window.confirm("Fshihen vetëm matjet lokale të laboratorit. Të vazhdojmë?")) return;
    try {
      await api<{ deleted: number }>("/api/lab/results", { method: "DELETE" });
      await refreshResults();
      window.localStorage.removeItem(ACTIVE_PHISHING_RUN_KEY);
      setPendingRun("");
      setPhishingStatus(null);
      setLastRunIds([]);
      setNotice({ kind: "info", text: "Rezultatet lokale u pastruan." });
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    }
  }

  useEffect(() => {
    void api<TargetUser[]>("/api/lab/targets").then(setTargets);
    void refreshResults();
  }, [refreshResults]);

  useEffect(() => {
    if (
      (scenario === "otp_phishing" || scenario === "mfa_fatigue")
      && profile === "compare"
    ) {
      setProfile("baseline-weak");
    }
  }, [scenario, profile]);

  useEffect(() => {
    if (!pendingRun || phishingStatus?.state === "COMPLETED") return;
    const update = () => {
      void refreshPhishingStatus(pendingRun).catch((error: unknown) => {
        window.localStorage.removeItem(ACTIVE_PHISHING_RUN_KEY);
        setPendingRun("");
        setPhishingStatus(null);
        setNotice({ kind: "error", text: errorText(error) });
      });
    };
    update();
    const timer = window.setInterval(update, 1000);
    return () => window.clearInterval(timer);
  }, [pendingRun, phishingStatus?.state, refreshPhishingStatus]);

  useEffect(() => {
    if (phishingStatus?.state !== "COMPLETED") return;
    void refreshResults();
  }, [phishingStatus?.state, refreshResults]);

  const metrics = useMemo(() => ({
    total: results.length,
    bypasses: results.filter((item) => item.bypass_succeeded).length,
    blocked: results.filter((item) => item.outcome === "BLOCKED").length,
    alerts: results.filter((item) => item.alert_generated).length,
  }), [results]);

  const bruteForceReports = useMemo(
    () => lastRunIds
      .map((runId) => results.find((item) => item.run_id === runId))
      .filter((item): item is ExperimentResult => Boolean(item))
      .filter((item) => item.scenario === "totp_bruteforce"),
    [lastRunIds, results],
  );

  async function runAutomated() {
    setBusy(true);
    setNotice(scenario === "mfa_fatigue"
      ? {
          kind: "info",
          text: "Kërkesat push po dërgohen. Hape Target app dhe zgjidh Aprovo ose Refuzo brenda 60 sekondash.",
        }
      : null);
    try {
      const mechanism = scenario === "mfa_fatigue" ? "push" : "totp";
      const data = await post<{ count: number; run_ids: string[] }>("/api/lab/runs", {
        scenario,
        mechanism,
        profile_id: profile,
        target_email: targetEmail,
        known_password: password,
        seed: 2026,
      });
      setLastRunIds(data.run_ids);
      await refreshResults();
      setNotice({ kind: "success", text: data.count + " run(s) u ekzekutuan dhe u verifikuan ndaj protected endpoint." });
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    } finally {
      setBusy(false);
    }
  }

  async function startPhishing() {
    setBusy(true);
    setNotice(null);
    setPhishingStatus(null);
    try {
      const data = await post<{
        run_id: string;
        victim_path: string;
      }>("/api/lab/phishing/start", {
        target_email: targetEmail,
        known_password: password,
        profile_id: profile,
        mechanism: "totp",
      });
      window.localStorage.setItem(ACTIVE_PHISHING_RUN_KEY, data.run_id);
      setPendingRun(data.run_id);
      await refreshPhishingStatus(data.run_id);
      setNotice({
        kind: "info",
        text: "Sulmi u nis. Hape phishing link-un në një dritare tjetër si viktima; console do ta tregojë relay-in live.",
      });
    } catch (error) {
      setNotice({ kind: "error", text: errorText(error) });
    } finally {
      setBusy(false);
    }
  }

  const explanation = scenario === "otp_phishing"
    ? "TOTP: kodi kapet nga viktima dhe relay-ohet në kohë reale te Target-i lokal."
    : scenario === "mfa_fatigue"
      ? "Gjenerohen 10 kërkesa push për userin target dhe eksperimenti pret vendimin real në Target app. Baseline lejon aprovimin e thjeshtë; Hardened aktivizon rate limit dhe number matching."
      : "Kodi i dobët 4-shifror ka vetëm 10,000 kombinime. Baseline lejon enumerimin; Hardened ndalon pas 5 tentimeve dhe gjeneron alert.";

  return (
    <Shell
      eyebrow="Security Lab · port 8001"
      title="Attack console & evidence"
      subtitle="Tri case studies të lidhura me userin real sintetik në Target: phishing relay, MFA fatigue dhe TOTP brute force. Çdo bypass provohet me qasje në endpoint-in e mbrojtur."
    >
      <NoticeBox notice={notice} />
      <div className="metric-grid four">
        <div className="metric"><span>Total runs</span><strong>{metrics.total}</strong></div>
        <div className="metric risk-metric"><span>Bypasses</span><strong>{metrics.bypasses}</strong></div>
        <div className="metric"><span>Blocked</span><strong>{metrics.blocked}</strong></div>
        <div className="metric"><span>Alerts</span><strong>{metrics.alerts}</strong></div>
      </div>

      <section className="panel">
        <div className="panel-heading"><div><span className="step">RUN</span><h2>Controlled attack configuration</h2><p className="muted">Target-i është i hardcoded në localhost; lejohen vetëm llogari .invalid.</p></div><span className="mono-id">Seed 2026</span></div>
        <div className="experiment-form redesigned">
          <label>Target account
            <select value={targetEmail} onChange={(e) => setTargetEmail(e.target.value)}>
              {targets.map((target) => <option key={target.email} value={target.email}>{target.email}</option>)}
            </select>
          </label>
          <label>Known password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
          <label>Case study
            <select value={scenario} onChange={(e) => setScenario(e.target.value as ExperimentScenario)}>
              {Object.entries(scenarioLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
          <label>Security condition
            <select value={profile} onChange={(e) => setProfile(e.target.value as ProfileSelection)}>
              <option value="baseline-weak">Baseline weak</option>
              <option value="hardened">Hardened</option>
              {scenario === "totp_bruteforce" && <option value="compare">Compare both</option>}
            </select>
          </label>
          <button disabled={busy || (scenario === "otp_phishing" && Boolean(pendingRun))} onClick={() => void (scenario === "otp_phishing" ? startPhishing() : runAutomated())}>
            {scenario === "otp_phishing"
              ? "Start controlled relay"
              : scenario === "totp_bruteforce"
                ? (busy ? "Trying 0000–9999…" : "Start 4-digit brute force")
                : scenario === "mfa_fatigue"
                  ? (busy ? "Waiting for Target decision…" : "Start interactive push attack")
                  : "Run experiment"}
          </button>
        </div>
        <div className="research-note"><strong>Threat model</strong><span>{explanation}</span></div>
      </section>

      {pendingRun && (
        <section className="panel phish-panel attack-live-panel" id="attack-report">
          <div className="warning-banner">
            <strong>LIVE PHISHING SIMULATION</strong>
            <span>Vetëm kundër userit sintetik të zgjedhur në localhost.</span>
          </div>

          <div className="attack-console-heading">
            <div>
              <p className="eyebrow">Run {pendingRun.slice(0, 8)}</p>
              <h2>Live attack timeline</h2>
              <p className="muted">
                Console po monitoron kërkesat e sulmuesit, relay-in e faktorit dhe
                provën ndaj llogarisë së mbrojtur.
              </p>
            </div>
            <span className={"attack-state " + (phishingStatus?.state === "COMPLETED" ? "complete" : "live")}>
              <i />
              {phishingStatus?.state === "COMPLETED" ? "Completed" : "Attack live"}
            </span>
          </div>

          {phishingStatus?.state !== "COMPLETED" && (
            <div className="victim-link-card">
              <div>
                <span className="attack-label">Synthetic victim link</span>
                <code>{LAB}/phishing?run={pendingRun}</code>
                <p>Hape këtë link në një dritare tjetër. Kodi shkruhet nga viktima atje, jo në Attack Console.</p>
              </div>
              <a
                className="button-link attack-open-link"
                href={`${LAB}/phishing?run=${pendingRun}`}
                target="_blank"
                rel="noreferrer"
              >
                Open victim page ↗
              </a>
            </div>
          )}

          <div className="attack-timeline">
            {(phishingStatus?.events ?? []).map((event, index) => (
              <article className={"attack-event " + event.status} key={event.timestamp + event.stage}>
                <div className="attack-event-index">{String(index + 1).padStart(2, "0")}</div>
                <div className="attack-event-copy">
                  <div>
                    <strong>{event.title}</strong>
                    <span>{event.stage}</span>
                  </div>
                  <p>{event.detail}</p>
                </div>
                <time>{new Date(event.timestamp).toLocaleTimeString()}</time>
              </article>
            ))}
            {!phishingStatus && <div className="empty">Duke pritur eventet e sulmit…</div>}
          </div>

          {phishingStatus?.state === "COMPLETED" && (
            <div className={"attack-result-card " + (phishingStatus.bypass_succeeded ? "compromised" : "blocked")}>
              <div>
                <span className="attack-label">Final outcome</span>
                <strong>{phishingStatus.outcome}</strong>
                <p>
                  {phishingStatus.bypass_succeeded
                    ? "Target-i dha sesion sulmuesit dhe identiteti u provua në protected endpoint."
                    : "Nuk u krijua sesion i përdorshëm për sulmuesin."}
                </p>
              </div>
              <div className="attack-result-actions">
                {phishingStatus.handoff_path && (
                  <a
                    className="button-link compromised-link"
                    href={phishingStatus.handoff_path}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Open compromised account ↗
                  </a>
                )}
                {phishingStatus.handoff_path && (
                  <small className="handoff-note">Një përdorim · skadon pas 120 sekondash</small>
                )}
                <button
                  className="ghost"
                  onClick={() => {
                    window.localStorage.removeItem(ACTIVE_PHISHING_RUN_KEY);
                    setPendingRun("");
                    setPhishingStatus(null);
                    setNotice(null);
                  }}
                >
                  New attack
                </button>
              </div>
            </div>
          )}
        </section>
      )}


      {scenario === "totp_bruteforce" && bruteForceReports.length > 0 && (
        <section className="panel brute-force-panel">
          <div className="panel-heading">
            <div>
              <span className="step">4-DIGIT</span>
              <h2>Brute-force result</h2>
              <p className="muted">Enumerim i kontrolluar i hapësirës 0000–9999 vetëm kundër Target-it lokal.</p>
            </div>
          </div>
          <div className="brute-force-grid">
            {bruteForceReports.map((item) => (
              <article className={"brute-force-card " + (item.bypass_succeeded ? "compromised" : "blocked")} key={item.run_id}>
                <div className="brute-force-card-heading">
                  <span className={"chip " + (item.profile_id === "hardened" ? "safe" : "risk")}>{item.profile_id}</span>
                  <strong>{item.outcome}</strong>
                </div>
                <span className="attack-label">Accepted 4-digit code</span>
                <code>{typeof item.details.discovered_code === "string" ? item.details.discovered_code : "NOT FOUND"}</code>
                <dl>
                  <div><dt>Attempts</dt><dd>{String(item.details.attempts ?? 0)} / 10,000</dd></div>
                  <div><dt>Stopped by</dt><dd>{String(item.details.stop_reason ?? "unknown")}</dd></div>
                  <div><dt>Protected account</dt><dd>{item.protected_endpoint_reached ? "Reached" : "Blocked"}</dd></div>
                </dl>
                <p>{item.bypass_succeeded
                  ? "Kodi u gjet me enumerim dhe sesioni i sulmuesit arriti endpoint-in e mbrojtur."
                  : "Attempt-limit e ndaloi enumerimin para se të gjendej një kod i vlefshëm."}</p>
              </article>
            ))}
          </div>
        </section>
      )}

      <section className="panel results-panel">
        <div className="panel-heading"><div><h2>Measured results</h2><p className="muted">BYPASS vetëm nëse klienti i sulmuesit merr identitetin target nga protected endpoint.</p></div><div className="table-actions"><button className="ghost" onClick={() => void clearResults()}>Clear results</button><a className="button-link" href="/api/lab/export.csv">Export CSV</a></div></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Target</th><th>Case</th><th>Mechanism</th><th>Profile</th><th>Outcome</th><th>Protected</th><th>Time</th><th>Requests</th><th>Interactions</th><th>Alert</th><th>Action</th></tr></thead>
            <tbody>
              {results.length === 0 ? <tr><td colSpan={11} className="empty-cell">Ende nuk ka rezultate.</td></tr> : results.map((item) => (
                <tr key={item.run_id}>
                  <td>{item.target_email}</td><td>{scenarioLabels[item.scenario]}</td><td>{methodLabels[item.mechanism]}</td><td><span className={"chip " + (item.profile_id === "hardened" ? "safe" : "risk")}>{item.profile_id}</span></td>
                  <td><span className={"outcome " + (item.bypass_succeeded ? "failed" : "passed")}>{item.outcome}</span></td><td>{item.protected_endpoint_reached ? "Yes" : "No"}</td><td>{item.time_to_compromise_ms === null ? "—" : `${item.time_to_compromise_ms} ms`}</td><td>{item.attacker_requests}</td><td>{item.user_interactions}</td><td>{item.alert_generated ? "Yes" : "No"}</td>
                  <td>
                    {item.scenario === "otp_phishing" && item.mechanism === "totp"
                      ? <button className="ghost table-report-button" onClick={() => void viewAttackReport(item.run_id)}>View attack</button>
                      : item.scenario === "mfa_fatigue"
                        && item.bypass_succeeded
                        && typeof item.details.handoff_path === "string"
                        ? (
                            <a
                              className="button-link table-report-button"
                              href={String(item.details.handoff_path)}
                              target="_blank"
                              rel="noreferrer"
                            >
                              Open account ↗
                            </a>
                          )
                        : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </Shell>
  );
}

export function App() {
  const isSecurityLab = window.location.hostname.startsWith("lab.");
  const isPhishingPage = isSecurityLab && window.location.pathname === "/phishing";

  useEffect(() => {
    document.title = isPhishingPage
      ? "UniPortal · Verifikimi"
      : isSecurityLab
      ? "MFA Attack Lab"
      : "UniPortal · Shërbimet studentore";
  }, [isPhishingPage, isSecurityLab]);

  if (isPhishingPage) return <PhishingVictimPage />;
  return isSecurityLab ? <SecurityLab /> : <TargetApp />;
}
