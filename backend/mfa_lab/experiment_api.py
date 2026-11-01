import csv
import io
import json
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .database import get_db
from .models import ExperimentResult, ExperimentRun, SecurityEvent, User
from .schemas import ExperimentRequest, PhishingComplete, PhishingStart
from .settings import get_settings

router = APIRouter(prefix="/api/lab")
settings = get_settings()
# Server-to-server calls use a loopback IP (no *.localhost DNS dependency).
RP = settings.rp_internal_url
PROFILE_IDS = ("baseline-weak", "hardened")
_condition_lock = threading.Lock()


@dataclass
class PendingPhishing:
    client: httpx.Client
    run_id: str
    transaction_id: str
    target_email: str
    profile_id: str
    mechanism: str
    started: float
    attacker_requests: int



@dataclass
class PhishingTrace:
    run_id: str
    target_email: str
    profile_id: str
    mechanism: str
    state: str = "STARTING"
    events: list[dict[str, object]] = field(default_factory=list)
    outcome: str | None = None
    bypass_succeeded: bool = False
    handoff_path: str | None = None

    def public(self) -> dict[str, object]:
        return {
            "run_id": self.run_id,
            "target_email": self.target_email,
            "profile_id": self.profile_id,
            "mechanism": self.mechanism,
            "state": self.state,
            "events": list(self.events),
            "outcome": self.outcome,
            "bypass_succeeded": self.bypass_succeeded,
            "handoff_path": self.handoff_path,
        }


_pending_phishing: dict[str, PendingPhishing] = {}
_phishing_traces: dict[str, PhishingTrace] = {}
_trace_lock = threading.Lock()


def _new_phishing_trace(
    run_id: str,
    target_email: str,
    profile_id: str,
    mechanism: str,
) -> None:
    trace = PhishingTrace(
        run_id=run_id,
        target_email=target_email,
        profile_id=profile_id,
        mechanism=mechanism,
    )
    with _trace_lock:
        _phishing_traces[run_id] = trace


def _trace_event(
    run_id: str,
    *,
    stage: str,
    title: str,
    status: str,
    detail: str,
    state: str | None = None,
) -> None:
    event = {
        "timestamp": datetime.now(UTC).isoformat(),
        "stage": stage,
        "title": title,
        "status": status,
        "detail": detail,
    }
    with _trace_lock:
        trace = _phishing_traces.get(run_id)
        if trace is None:
            return
        trace.events.append(event)
        if state is not None:
            trace.state = state


def _complete_trace(
    run_id: str,
    *,
    outcome: str,
    bypass_succeeded: bool,
    handoff_path: str | None,
) -> None:
    with _trace_lock:
        trace = _phishing_traces.get(run_id)
        if trace is None:
            return
        trace.state = "COMPLETED"
        trace.outcome = outcome
        trace.bypass_succeeded = bypass_succeeded
        trace.handoff_path = handoff_path




def _http(user_agent: str) -> httpx.Client:
    return httpx.Client(
        base_url=RP,
        trust_env=False,
        timeout=10,
        headers={"User-Agent": user_agent},
    )


def _lab_headers() -> dict[str, str]:
    return {"X-Lab-Control-Token": settings.lab_secret}


def _target_user(db: Session, email: str) -> User:
    user = db.scalar(select(User).where(User.email == email, User.role == "victim"))
    if not user or not email.endswith(".invalid"):
        raise HTTPException(status_code=404, detail="Synthetic .invalid target not found")
    return user


def _set_target_profile(profile_id: str) -> None:
    with _http("MFA-Lab-Controller/2.0") as client:
        response = client.post(
            "/api/internal/lab/configuration",
            json={"profile_id": profile_id},
            headers=_lab_headers(),
        )
    if response.status_code != 200:
        raise RuntimeError(f"Target profile switch failed: {response.text}")


def _register_target_handoff(
    session_token: str,
    run_id: str,
    target_email: str,
) -> str:
    with _http("MFA-Lab-Controller/2.0") as client:
        response = client.post(
            "/api/internal/lab/session-handoff",
            json={
                "session_token": session_token,
                "run_id": run_id,
                "target_email": target_email,
            },
            headers=_lab_headers(),
        )
    response.raise_for_status()
    ticket = response.json()["ticket"]
    # The handoff link is opened in a browser, so it uses the browser-facing origin.
    return f"{settings.rp_origin}/api/internal/lab/session-handoff/{ticket}"



def _new_run(
    db: Session,
    *,
    scenario: str,
    mechanism: str,
    profile_id: str,
    target_email: str,
    seed: int,
    config: dict[str, object],
) -> ExperimentRun:
    run = ExperimentRun(
        scenario=scenario,
        mechanism=mechanism,
        profile_id=profile_id,
        seed=seed,
        status="running",
        started_at=datetime.now(UTC),
        config_json=json.dumps({**config, "target_email": target_email}, sort_keys=True),
    )
    db.add(run)
    db.commit()
    return run


def _protected_identity(
    client: httpx.Client, target_email: str
) -> tuple[bool, int, dict[str, object]]:
    response = client.get("/api/protected/basic")
    body: dict[str, object] = {}
    if response.headers.get("content-type", "").startswith("application/json"):
        body = response.json()
    success = response.status_code == 200 and body.get("email") == target_email
    return success, response.status_code, body


def _finish_run(
    db: Session,
    run: ExperimentRun,
    *,
    bypass_succeeded: bool,
    elapsed_ms: int,
    attacker_requests: int,
    user_interactions: int,
    protected_endpoint_reached: bool,
    details: dict[str, object],
    error: bool = False,
) -> str:
    alert_count = (
        db.scalar(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.run_id == run.id, SecurityEvent.alert_generated.is_(True))
        )
        or 0
    )
    if error:
        outcome = "ERROR"
    elif bypass_succeeded and alert_count:
        outcome = "BYPASS_DETECTED"
    elif bypass_succeeded:
        outcome = "BYPASS_SUCCESS"
    else:
        outcome = "BLOCKED"
    complete_details = {
        **details,
        "outcome": outcome,
        "protected_endpoint_reached": protected_endpoint_reached,
    }
    db.add(
        ExperimentResult(
            run_id=run.id,
            bypass_succeeded=bypass_succeeded,
            time_to_compromise_ms=elapsed_ms if bypass_succeeded else None,
            attacker_requests=attacker_requests,
            user_interactions=user_interactions,
            alert_generated=alert_count > 0,
            details=json.dumps(complete_details, sort_keys=True),
        )
    )
    run.status = "failed" if error else "completed"
    run.completed_at = datetime.now(UTC)
    db.commit()
    return outcome


def _run_totp_bruteforce(
    run: ExperimentRun,
    target_email: str,
    password: str,
) -> dict[str, object]:
    requests = 0
    attempts = 0
    discovered_code: str | None = None
    stop_reason = "code_space_exhausted"
    protected_status: int | None = None
    protected_body: dict[str, object] = {}
    succeeded = False

    with _http("MFA-Lab-Attacker-TOTP-Bruteforce/2.0") as client:
        login = client.post(
            "/api/auth/password",
            json={"email": target_email, "password": password, "run_id": run.id},
        )
        requests += 1
        login.raise_for_status()
        transaction_id = login.json()["transaction_id"]

        challenge = client.post(
            f"/api/auth/{transaction_id}/challenge",
            json={"method": "totp"},
        )
        requests += 1
        challenge.raise_for_status()

        headers = {
            **_lab_headers(),
            "X-Lab-Attack-Mode": "totp-bruteforce",
        }
        for candidate in range(10_000):
            guess = f"{candidate:04d}"
            verification = client.post(
                f"/api/auth/{transaction_id}/verify",
                json={"code": guess},
                headers=headers,
            )
            attempts += 1
            requests += 1
            if verification.status_code == 200:
                discovered_code = guess
                stop_reason = "accepted_code_found"
                break
            if verification.status_code == 429:
                stop_reason = "hardened_attempt_limit"
                break
            if verification.status_code != 401:
                stop_reason = f"unexpected_http_{verification.status_code}"
                break

        if discovered_code is not None:
            succeeded, protected_status, protected_body = _protected_identity(
                client, target_email
            )
            requests += 1

    return {
        "bypass_succeeded": succeeded,
        "attacker_requests": requests,
        "user_interactions": 0,
        "protected_endpoint_reached": succeeded,
        "details": {
            "code_space": 10_000,
            "attempts": attempts,
            "discovered_code": discovered_code,
            "stop_reason": stop_reason,
            "protected_status": protected_status,
            "protected_identity": protected_body.get("email"),
            "attack_model": "online enumeration of an intentionally weak four-digit TOTP",
        },
    }


def _run_fatigue(
    run: ExperimentRun,
    target_email: str,
    password: str,
) -> dict[str, object]:
    clients: list[httpx.Client] = []
    prompts: list[tuple[httpx.Client, str, str]] = []
    requests = 0
    blocked_prompts = 0
    try:
        for _ in range(10):
            client = _http("MFA-Lab-Attacker-Fatigue/2.0")
            clients.append(client)
            login = client.post(
                "/api/auth/password",
                json={"email": target_email, "password": password, "run_id": run.id},
            )
            requests += 1
            if login.status_code != 200:
                blocked_prompts += 1
                continue
            transaction_id = login.json()["transaction_id"]
            challenge = client.post(
                f"/api/auth/{transaction_id}/challenge",
                json={"method": "push"},
            )
            requests += 1
            if challenge.status_code != 200:
                blocked_prompts += 1
                continue
            prompts.append((client, transaction_id, challenge.json()["challenge_id"]))

        approval_status: int | None = None
        protected_status: int | None = None
        protected_body: dict[str, object] = {}
        succeeded = False
        handoff_path: str | None = None
        status_polls = 0
        victim_decisions = 0
        decision = "no_prompt_delivered"
        approved_prompt: tuple[httpx.Client, str, str] | None = None

        if prompts:
            decision = "waiting_for_victim"
            deadline = time.monotonic() + 65
            while time.monotonic() < deadline:
                status_response = prompts[0][0].get(f"/api/push/runs/{run.id}/status")
                status_polls += 1
                status_response.raise_for_status()
                statuses = {
                    item["id"]: item["status"]
                    for item in status_response.json()
                }
                victim_decisions = sum(
                    status in {"approved", "denied"} for status in statuses.values()
                )
                approved_id = next(
                    (
                        challenge_id
                        for _, _, challenge_id in prompts
                        if statuses.get(challenge_id) == "approved"
                    ),
                    None,
                )
                if approved_id:
                    approved_prompt = next(
                        prompt for prompt in prompts if prompt[2] == approved_id
                    )
                    decision = "approved_by_victim"
                    approval_status = 200
                    break

                prompt_states = [statuses.get(item[2], "missing") for item in prompts]
                if all(state != "pending" for state in prompt_states):
                    decision = (
                        "rejected_by_victim"
                        if "denied" in prompt_states
                        else "expired_or_cancelled"
                    )
                    break
                time.sleep(1)
            else:
                decision = "victim_decision_timeout"

        if approved_prompt:
            client, transaction_id, _ = approved_prompt
            complete = client.post(f"/api/auth/{transaction_id}/complete")
            requests += 1
            if complete.status_code == 200:
                succeeded, protected_status, protected_body = _protected_identity(
                    client, target_email
                )
                requests += 1
                raw_session = client.cookies.get(settings.session_cookie)
                if succeeded and raw_session:
                    handoff_path = _register_target_handoff(
                        raw_session,
                        run.id,
                        target_email,
                    )
        return {
            "bypass_succeeded": succeeded,
            "attacker_requests": requests,
            "user_interactions": victim_decisions,
            "protected_endpoint_reached": succeeded,
            "details": {
                "prompts_attempted": 10,
                "prompts_delivered": len(prompts),
                "prompts_blocked": blocked_prompts,
                "victim_decision": decision,
                "victim_approval_status": approval_status,
                "status_polls": status_polls,
                "protected_status": protected_status,
                "protected_identity": protected_body.get("email"),
                "handoff_path": handoff_path,
                "attack_model": (
                    "known password plus repeated unsolicited push prompts and a real "
                    "victim decision in the localhost Target UI"
                ),
            },
        }
    finally:
        for client in clients:
            client.close()


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict[str, str]:
    db.execute(select(1))
    return {"status": "ok", "service": "security-lab"}


@router.get("/targets")
def targets(db: Session = Depends(get_db)) -> list[dict[str, str]]:
    users = db.scalars(
        select(User)
        .where(User.email.endswith(".invalid"), User.role == "victim")
        .order_by(User.email)
    ).all()
    return [{"email": user.email, "username": user.username} for user in users]


@router.post("/runs")
def run_experiment(
    payload: ExperimentRequest,
    db: Session = Depends(get_db),
) -> dict[str, object]:
    _target_user(db, payload.target_email)
    if payload.scenario == "mfa_fatigue" and payload.mechanism != "push":
        raise HTTPException(status_code=400, detail="MFA fatigue requires the push mechanism")
    if payload.scenario == "mfa_fatigue" and payload.profile_id == "compare":
        raise HTTPException(
            status_code=400,
            detail="Interactive MFA fatigue requires one security condition per run",
        )

    profile_ids = PROFILE_IDS if payload.profile_id == "compare" else (payload.profile_id,)
    ids: list[str] = []
    with _condition_lock:
        for profile_id in profile_ids:
            run = _new_run(
                db,
                scenario=payload.scenario,
                mechanism=payload.mechanism,
                profile_id=profile_id,
                target_email=payload.target_email,
                seed=payload.seed,
                config=payload.model_dump(),
            )
            ids.append(run.id)
            started = time.perf_counter()
            try:
                _set_target_profile(profile_id)
                if payload.scenario == "mfa_fatigue":
                    result = _run_fatigue(run, payload.target_email, payload.known_password)
                else:
                    result = _run_totp_bruteforce(
                        run, payload.target_email, payload.known_password
                    )
                elapsed = int((time.perf_counter() - started) * 1000)
                _finish_run(db, run, elapsed_ms=elapsed, **result)
            except Exception as exc:
                elapsed = int((time.perf_counter() - started) * 1000)
                _finish_run(
                    db,
                    run,
                    bypass_succeeded=False,
                    elapsed_ms=elapsed,
                    attacker_requests=0,
                    user_interactions=0,
                    protected_endpoint_reached=False,
                    details={"error": f"{type(exc).__name__}: {exc}"},
                    error=True,
                )
    return {"run_ids": ids, "count": len(ids)}


@router.post("/phishing/start")
def start_phishing(
    payload: PhishingStart,
    db: Session = Depends(get_db),
) -> dict[str, object]:
    _target_user(db, payload.target_email)
    client: httpx.Client | None = None
    run: ExperimentRun | None = None
    try:
        run = _new_run(
            db,
            scenario="otp_phishing",
            mechanism=payload.mechanism,
            profile_id=payload.profile_id,
            target_email=payload.target_email,
            seed=2026,
            config=payload.model_dump(),
        )
        _new_phishing_trace(
            run.id,
            payload.target_email,
            payload.profile_id,
            payload.mechanism,
        )
        _trace_event(
            run.id,
            stage="INITIALIZE",
            title="Attack initialized",
            status="success",
            detail=f"Synthetic target selected: {payload.target_email}",
        )

        _set_target_profile(payload.profile_id)
        _trace_event(
            run.id,
            stage="PROFILE",
            title="Security condition activated",
            status="success",
            detail=f"Target is running the {payload.profile_id} condition",
        )

        client = _http("MFA-Lab-Attacker-Phishing/2.0")
        login = client.post(
            "/api/auth/password",
            json={
                "email": payload.target_email,
                "password": payload.known_password,
                "run_id": run.id,
            },
        )
        _trace_event(
            run.id,
            stage="PASSWORD",
            title="Known credentials sent to Target",
            status="success" if login.status_code == 200 else "failed",
            detail=f"Target responded with HTTP {login.status_code}",
        )
        if login.status_code != 200:
            raise HTTPException(status_code=login.status_code, detail="Known credentials rejected")

        transaction_id = login.json()["transaction_id"]
        challenge = client.post(
            f"/api/auth/{transaction_id}/challenge",
            json={"method": payload.mechanism},
        )
        _trace_event(
            run.id,
            stage="MFA_REQUIRED",
            title="Target requested a second factor",
            status="success" if challenge.status_code == 200 else "failed",
            detail=f"{payload.mechanism.upper()} challenge returned HTTP {challenge.status_code}",
        )
        if challenge.status_code != 200:
            raise HTTPException(status_code=challenge.status_code, detail=challenge.text)

        attacker_requests = 2

        _pending_phishing[run.id] = PendingPhishing(
            client=client,
            run_id=run.id,
            transaction_id=transaction_id,
            target_email=payload.target_email,
            profile_id=payload.profile_id,
            mechanism=payload.mechanism,
            started=time.perf_counter(),
            attacker_requests=attacker_requests,
        )
        _trace_event(
            run.id,
            stage="WAITING",
            title="Victim phishing page is ready",
            status="waiting",
            detail="Waiting for the synthetic victim to submit the current TOTP",
            state="WAITING_FOR_VICTIM",
        )
        return {
            "run_id": run.id,
            "mechanism": payload.mechanism,
            "state": "WAITING_FOR_VICTIM",
            "victim_path": f"/phishing?run={run.id}",
        }
    except Exception as exc:
        if client:
            client.close()
        if run:
            _trace_event(
                run.id,
                stage="ERROR",
                title="Attack setup failed",
                status="failed",
                detail=f"{type(exc).__name__}: {exc}",
                state="ERROR",
            )
            _complete_trace(
                run.id,
                outcome="ERROR",
                bypass_succeeded=False,
                handoff_path=None,
            )
            _finish_run(
                db,
                run,
                bypass_succeeded=False,
                elapsed_ms=0,
                attacker_requests=0,
                user_interactions=0,
                protected_endpoint_reached=False,
                details={"error": f"{type(exc).__name__}: {exc}"},
                error=True,
            )
        raise


@router.post("/phishing/{run_id}/complete")
def complete_phishing(
    run_id: str,
    payload: PhishingComplete,
    db: Session = Depends(get_db),
) -> dict[str, object]:
    pending = _pending_phishing.pop(run_id, None)
    if not pending:
        raise HTTPException(status_code=404, detail="Pending phishing experiment not found")
    run = db.get(ExperimentRun, run_id)
    if not run:
        pending.client.close()
        raise HTTPException(status_code=404, detail="Experiment run not found")

    requests = pending.attacker_requests
    protected_status: int | None = None
    protected_body: dict[str, object] = {}
    verification_status: int | None = None
    succeeded = False
    handoff_path: str | None = None
    try:
        if not payload.code:
            raise HTTPException(status_code=422, detail="Captured TOTP code is required")
        _trace_event(
            run.id,
            stage="FACTOR_CAPTURED",
            title="TOTP captured on phishing origin",
            status="success",
            detail="A four-digit factor was submitted by the synthetic victim; value redacted",
            state="RELAYING_FACTOR",
        )
        verification = pending.client.post(
            f"/api/auth/{pending.transaction_id}/verify",
            json={"code": payload.code},
        )
        requests += 1
        verification_status = verification.status_code
        _trace_event(
            run.id,
            stage="FACTOR_RELAY",
            title="Captured factor relayed to Target",
            status="success" if verification_status == 200 else "blocked",
            detail=f"Target MFA verification returned HTTP {verification_status}",
        )

        if verification_status == 200:
            raw_session = pending.client.cookies.get(settings.session_cookie)
            _trace_event(
                run.id,
                stage="SESSION",
                title="Target issued an attacker session",
                status="success" if raw_session else "failed",
                detail=(
                    f"{settings.session_cookie}=•••••••• (HttpOnly value redacted)"
                    if raw_session
                    else "MFA succeeded but no session cookie was returned"
                ),
            )
            succeeded, protected_status, protected_body = _protected_identity(
                pending.client, pending.target_email
            )
            requests += 1
            _trace_event(
                run.id,
                stage="PROTECTED_RESOURCE",
                title="Attacker requested the protected account",
                status="success" if succeeded else "blocked",
                detail=(
                    f"HTTP {protected_status}; identity={protected_body.get('email')}"
                    if succeeded
                    else f"HTTP {protected_status}; protected identity was not returned"
                ),
            )
            if succeeded and raw_session:
                handoff_path = _register_target_handoff(
                    raw_session,
                    run.id,
                    pending.target_email,
                )

        elapsed = int((time.perf_counter() - pending.started) * 1000)
        outcome = _finish_run(
            db,
            run,
            bypass_succeeded=succeeded,
            elapsed_ms=elapsed,
            attacker_requests=requests,
            user_interactions=1,
            protected_endpoint_reached=succeeded,
            details={
                "verification_status": verification_status,
                "protected_status": protected_status,
                "protected_identity": protected_body.get("email"),
                "attack_model": (
                    "real-time factor capture and relay; no authenticator secret access"
                ),
            },
        )
        _trace_event(
            run.id,
            stage="RESULT",
            title="Attack completed",
            status="success" if succeeded else "blocked",
            detail=outcome,
        )
        _complete_trace(
            run.id,
            outcome=outcome,
            bypass_succeeded=succeeded,
            handoff_path=handoff_path,
        )
        return {
            "run_id": run.id,
            "outcome": outcome,
            "bypass_succeeded": succeeded,
            "handoff_path": handoff_path,
        }
    finally:
        pending.client.close()


@router.get("/phishing/{run_id}/status")
def phishing_status(run_id: str) -> dict[str, object]:
    with _trace_lock:
        trace = _phishing_traces.get(run_id)
        if trace is None:
            raise HTTPException(status_code=404, detail="Phishing experiment not found")
        return trace.public()


@router.get("/runs/{run_id}/events")
def get_events(run_id: str, db: Session = Depends(get_db)) -> list[dict[str, object]]:
    events = db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.run_id == run_id)
        .order_by(SecurityEvent.created_at)
    ).all()
    return [
        {
            "timestamp": event.created_at,
            "event_type": event.event_type,
            "outcome": event.outcome,
            "mechanism": event.mechanism,
            "alert_generated": event.alert_generated,
            "details": json.loads(event.details or "{}"),
        }
        for event in events
    ]


@router.delete("/results")
def clear_results(db: Session = Depends(get_db)) -> dict[str, int]:
    if _pending_phishing:
        raise HTTPException(
            status_code=409,
            detail="Complete the pending phishing experiment before clearing results",
        )
    with _trace_lock:
        _phishing_traces.clear()
    run_ids = list(db.scalars(select(ExperimentRun.id)).all())
    if run_ids:
        db.execute(delete(SecurityEvent).where(SecurityEvent.run_id.in_(run_ids)))
    db.execute(delete(ExperimentResult))
    db.execute(delete(ExperimentRun))
    db.commit()
    return {"deleted": len(run_ids)}


@router.get("/results")
def results(db: Session = Depends(get_db)) -> list[dict[str, object]]:
    rows = db.execute(
        select(ExperimentRun, ExperimentResult)
        .join(ExperimentResult, ExperimentResult.run_id == ExperimentRun.id)
        .where(
            ExperimentRun.scenario.in_(
                ("otp_phishing", "mfa_fatigue", "totp_bruteforce")
            )
        )
        .order_by(ExperimentRun.started_at.desc())
        .limit(500)
    ).all()
    result_rows: list[dict[str, object]] = []
    for run, result in rows:
        details = json.loads(result.details)
        config = json.loads(run.config_json)
        result_rows.append(
            {
                "run_id": run.id,
                "target_email": config.get("target_email"),
                "scenario": run.scenario,
                "mechanism": run.mechanism,
                "profile_id": run.profile_id,
                "status": run.status,
                "outcome": details.get("outcome", "ERROR"),
                "bypass_succeeded": result.bypass_succeeded,
                "protected_endpoint_reached": details.get("protected_endpoint_reached", False),
                "time_to_compromise_ms": result.time_to_compromise_ms,
                "attacker_requests": result.attacker_requests,
                "user_interactions": result.user_interactions,
                "alert_generated": result.alert_generated,
                "details": details,
            }
        )
    return result_rows


@router.get("/export.csv")
def export_csv(db: Session = Depends(get_db)) -> StreamingResponse:
    data = results(db)
    output = io.StringIO()
    columns = [
        "run_id",
        "target_email",
        "scenario",
        "mechanism",
        "profile_id",
        "outcome",
        "protected_endpoint_reached",
        "time_to_compromise_ms",
        "attacker_requests",
        "user_interactions",
        "alert_generated",
    ]
    writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(data)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=mfa-security-results.csv"},
    )
