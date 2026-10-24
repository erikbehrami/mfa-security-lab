from datetime import timedelta

from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import get_db
from .models import LabSession, User
from .profiles import get_profile
from .security import (
    client_context_hash,
    now,
    record_event,
    session_is_expired,
    token_hash,
)
from .settings import get_settings


class AuthenticatedContext:
    def __init__(self, user: User, session: LabSession) -> None:
        self.user = user
        self.session = session


def require_session(
    request: Request,
    db: Session = Depends(get_db),
    session_token: str | None = Cookie(default=None, alias=get_settings().session_cookie),
) -> AuthenticatedContext:
    if not session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing session")
    lab_session = db.scalar(
        select(LabSession).where(LabSession.token_hash == token_hash(session_token))
    )
    if not lab_session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session")
    if lab_session.assurance_level != "mfa":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA not completed")
    profile = get_profile(lab_session.profile_id)
    if session_is_expired(lab_session, profile):
        record_event(
            db,
            event_type="session.rejected",
            outcome="expired_or_revoked",
            profile_id=profile.id,
            run_id=lab_session.run_id,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Expired session")

    current_context = client_context_hash(request)
    if current_context != lab_session.client_context_hash and profile.anomaly_alerting:
        record_event(
            db,
            event_type="session.context_changed",
            outcome="alert",
            profile_id=profile.id,
            alert_generated=True,
            context_hash=current_context,
            run_id=lab_session.run_id,
        )
        if profile.session_context_binding:
            db.commit()
            raise HTTPException(status_code=401, detail="Session context mismatch")

    lab_session.last_seen_at = now()
    user = db.get(User, lab_session.user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown user")
    db.commit()
    return AuthenticatedContext(user, lab_session)


def require_recent_auth(
    context: AuthenticatedContext = Depends(require_session),
) -> AuthenticatedContext:
    profile = get_profile(context.session.profile_id)
    if profile.sensitive_action_step_up:
        if context.session.recent_auth_at + timedelta(minutes=5) <= now():
            raise HTTPException(status_code=403, detail="Step-up authentication required")
    return context

