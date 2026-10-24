import hashlib
import hmac
import json
import secrets
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Request
from sqlalchemy.orm import Session

from .models import LabSession, SecurityEvent
from .profiles import SecurityProfile
from .settings import get_settings

password_hasher = PasswordHasher(time_cost=3, memory_cost=65_536, parallelism=4)


def now() -> datetime:
    return datetime.now(UTC)


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def generate_numeric_code(length: int = 6) -> str:
    return f"{secrets.randbelow(10**length):0{length}d}"


def keyed_hash(value: str) -> str:
    key = get_settings().lab_secret.encode()
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def token_hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def client_context_hash(request: Request) -> str:
    address = request.client.host if request.client else "unknown"
    agent = request.headers.get("user-agent", "unknown")
    return hashlib.sha256(f"{address}|{agent}".encode()).hexdigest()


def create_session(
    db: Session,
    user_id: str,
    profile: SecurityProfile,
    context_hash: str,
    run_id: str | None = None,
) -> tuple[LabSession, str]:
    raw_token = secrets.token_urlsafe(32)
    current = now()
    session = LabSession(
        user_id=user_id,
        run_id=run_id,
        token_hash=token_hash(raw_token),
        profile_id=profile.id,
        client_context_hash=context_hash,
        created_at=current,
        last_seen_at=current,
        recent_auth_at=current,
        expires_at=current + timedelta(seconds=profile.session_absolute_seconds),
    )
    db.add(session)
    db.flush()
    return session, raw_token


def record_event(
    db: Session,
    *,
    event_type: str,
    outcome: str,
    actor: str = "system",
    mechanism: str | None = None,
    scenario: str | None = None,
    profile_id: str | None = None,
    run_id: str | None = None,
    alert_generated: bool = False,
    details: dict[str, object] | None = None,
    latency_ms: int | None = None,
    attacker_requests: int | None = None,
    user_interactions: int | None = None,
    context_hash: str | None = None,
) -> SecurityEvent:
    event = SecurityEvent(
        event_type=event_type,
        outcome=outcome,
        actor=actor,
        mechanism=mechanism,
        scenario=scenario,
        profile_id=profile_id,
        run_id=run_id,
        alert_generated=alert_generated,
        details=json.dumps(details or {}, sort_keys=True),
        latency_ms=latency_ms,
        attacker_requests=attacker_requests,
        user_interactions=user_interactions,
        client_context_hash=context_hash,
    )
    db.add(event)
    return event


def session_is_expired(session: LabSession, profile: SecurityProfile) -> bool:
    current = now()
    if session.revoked_at is not None or session.expires_at <= current:
        return True
    idle_limit = session.last_seen_at + timedelta(seconds=profile.session_idle_seconds)
    return idle_limit <= current

