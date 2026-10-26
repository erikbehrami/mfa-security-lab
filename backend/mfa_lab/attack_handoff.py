import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Lock


@dataclass(frozen=True)
class SessionHandoff:
    session_token: str
    run_id: str
    target_email: str
    expires_at: datetime


_lock = Lock()
_tickets: dict[str, SessionHandoff] = {}


def create_session_handoff(
    session_token: str,
    run_id: str,
    target_email: str,
    *,
    lifetime_seconds: int = 120,
) -> str:
    ticket = secrets.token_urlsafe(24)
    handoff = SessionHandoff(
        session_token=session_token,
        run_id=run_id,
        target_email=target_email,
        expires_at=datetime.now(UTC) + timedelta(seconds=lifetime_seconds),
    )
    with _lock:
        _tickets[ticket] = handoff
    return ticket


def consume_session_handoff(ticket: str) -> SessionHandoff | None:
    with _lock:
        handoff = _tickets.pop(ticket, None)
    if handoff is None or handoff.expires_at <= datetime.now(UTC):
        return None
    return handoff
