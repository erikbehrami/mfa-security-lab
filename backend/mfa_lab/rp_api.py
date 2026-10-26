import secrets
from datetime import timedelta

import pyotp
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from .attack_handoff import consume_session_handoff, create_session_handoff
from .database import get_db
from .models import (
    Authenticator,
    AuthTransaction,
    LabSession,
    OTPChallenge,
    PushChallenge,
    RecoveryCode,
    User,
)
from .profiles import PROFILES, get_profile
from .runtime_config import get_active_profile_id, set_active_profile_id
from .schemas import (
    ChallengeRequest,
    PasswordLogin,
    ProfileChange,
    SessionHandoffRegistration,
    VerifyRequest,
)
from .security import (
    client_context_hash,
    create_session,
    generate_numeric_code,
    keyed_hash,
    now,
    record_event,
    token_hash,
    verify_password,
)
from .session_auth import AuthenticatedContext, require_recent_auth, require_session
from .settings import get_settings

router = APIRouter(prefix="/api")
settings = get_settings()


def _transaction(db: Session, transaction_id: str) -> AuthTransaction:
    transaction = db.get(AuthTransaction, transaction_id)
    if not transaction or transaction.expires_at <= now():
        raise HTTPException(status_code=404, detail="Authentication transaction not found")
    return transaction


def _finish_login(
    request: Request,
    response: Response,
    db: Session,
    transaction: AuthTransaction,
) -> dict[str, object]:
    profile = get_profile(transaction.profile_id)
    existing_token = request.cookies.get(settings.session_cookie)
    lab_session = None
    raw_token = existing_token
    if existing_token and not profile.session_rotate_after_mfa:
        candidate = db.scalar(
            select(LabSession).where(LabSession.token_hash == token_hash(existing_token))
        )
        if candidate and candidate.user_id == transaction.user_id:
            lab_session = candidate
            candidate.assurance_level = "mfa"
            candidate.recent_auth_at = now()
    if lab_session is None:
        lab_session, raw_token = create_session(
            db,
            transaction.user_id,
            profile,
            client_context_hash(request),
            transaction.run_id,
        )
    assert raw_token is not None
    transaction.state = "AUTHENTICATED"
    transaction.completed_at = now()
    record_event(
        db,
        event_type="authentication.completed",
        outcome="success",
        actor="victim",
        mechanism=transaction.method,
        profile_id=profile.id,
        run_id=transaction.run_id,
        context_hash=lab_session.client_context_hash,
    )
    db.commit()
    response.set_cookie(
        settings.session_cookie,
        raw_token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=profile.session_absolute_seconds,
        path="/",
    )
    return {
        "state": transaction.state,
        "session_id": lab_session.id,
        "mechanism": transaction.method,
    }


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict[str, str]:
    db.execute(select(1))
    return {"status": "ok", "service": "relying-party"}


@router.get("/profiles")
def profiles() -> list[dict[str, object]]:
    return [profile.public() for profile in PROFILES.values()]


@router.get("/lab/configuration")
def lab_configuration() -> dict[str, object]:
    profile = get_profile(get_active_profile_id())
    return {"profile_id": profile.id, "profile": profile.public()}


def _require_lab_token(token: str | None) -> None:
    if not token or not secrets.compare_digest(token, settings.lab_secret):
        raise HTTPException(status_code=403, detail="Invalid local lab control token")



@router.post("/internal/lab/session-handoff", include_in_schema=False)
def register_attacker_session(
    payload: SessionHandoffRegistration,
    x_lab_control_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    _require_lab_token(x_lab_control_token)
    lab_session = db.scalar(
        select(LabSession).where(
            LabSession.token_hash == token_hash(payload.session_token),
            LabSession.run_id == payload.run_id,
            LabSession.revoked_at.is_(None),
        )
    )
    if not lab_session or lab_session.assurance_level != "mfa":
        raise HTTPException(status_code=404, detail="Attacker session is not active")
    user = db.get(User, lab_session.user_id)
    if not user or user.email != payload.target_email:
        raise HTTPException(status_code=404, detail="Attacker session identity does not match")

    ticket = create_session_handoff(
        payload.session_token,
        payload.run_id,
        payload.target_email,
    )
    return {"ticket": ticket}



@router.get("/internal/lab/session-handoff/{ticket}", include_in_schema=False)
def redeem_attacker_session(
    ticket: str,
    db: Session = Depends(get_db),
) -> RedirectResponse:
    handoff = consume_session_handoff(ticket)
    if handoff is None:
        raise HTTPException(status_code=404, detail="Session handoff expired or already used")

    lab_session = db.scalar(
        select(LabSession).where(
            LabSession.token_hash == token_hash(handoff.session_token),
            LabSession.run_id == handoff.run_id,
            LabSession.revoked_at.is_(None),
        )
    )
    if not lab_session or lab_session.assurance_level != "mfa":
        raise HTTPException(status_code=404, detail="Compromised session is no longer active")
    user = db.get(User, lab_session.user_id)
    if not user or user.email != handoff.target_email:
        raise HTTPException(status_code=404, detail="Compromised identity does not match")

    profile = get_profile(lab_session.profile_id)
    record_event(
        db,
        event_type="session.attack_handoff",
        outcome="success",
        actor="attacker",
        mechanism="session",
        scenario="otp_phishing",
        profile_id=profile.id,
        run_id=handoff.run_id,
    )
    db.commit()

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(
        settings.session_cookie,
        handoff.session_token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=profile.session_absolute_seconds,
        path="/",
    )
    return response


@router.post("/internal/lab/configuration")
def change_lab_configuration(
    payload: ProfileChange,
    x_lab_control_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    _require_lab_token(x_lab_control_token)
    profile_id = set_active_profile_id(payload.profile_id)
    # Every condition starts clean for the next controlled experiment.
    db.execute(delete(OTPChallenge))
    db.execute(delete(PushChallenge))
    db.execute(delete(LabSession))
    db.execute(delete(AuthTransaction))
    db.commit()
    return {"profile_id": profile_id}


@router.post("/auth/password")
def password_login(payload: PasswordLogin, db: Session = Depends(get_db)) -> dict[str, object]:
    profile = get_profile(get_active_profile_id())
    user = db.scalar(select(User).where(User.email == payload.email))
    if not user or not verify_password(user.password_hash, payload.password):
        record_event(
            db,
            event_type="authentication.password",
            outcome="failure",
            actor="unknown",
            profile_id=profile.id,
            run_id=payload.run_id,
            alert_generated=profile.anomaly_alerting,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    transaction = AuthTransaction(
        user_id=user.id,
        state="PASSWORD_VERIFIED",
        profile_id=profile.id,
        run_id=payload.run_id,
        expires_at=now() + timedelta(minutes=10),
    )
    db.add(transaction)
    record_event(
        db,
        event_type="authentication.password",
        outcome="success",
        actor="victim",
        profile_id=profile.id,
        run_id=payload.run_id,
    )
    db.commit()

    methods = ["oob_otp", "totp", "push", "push_number_match"]
    return {
        "transaction_id": transaction.id,
        "state": transaction.state,
        "methods": methods,
        "profile": profile.public(),
    }


@router.post("/auth/{transaction_id}/challenge")
def create_challenge(
    transaction_id: str,
    payload: ChallengeRequest,
    db: Session = Depends(get_db),
) -> dict[str, object]:
    transaction = _transaction(db, transaction_id)
    profile = get_profile(transaction.profile_id)
    if transaction.state not in {"PASSWORD_VERIFIED", "MFA_PENDING"}:
        raise HTTPException(status_code=409, detail="Invalid authentication state")

    transaction.method = payload.method
    transaction.state = "MFA_PENDING"

    if payload.method == "oob_otp":
        code = generate_numeric_code()
        challenge = OTPChallenge(
            transaction_id=transaction.id,
            kind="oob_otp",
            code_hash=keyed_hash(code),
            mock_delivery_value=code,
            expires_at=now() + timedelta(seconds=profile.otp_expiry_seconds),
        )
        db.add(challenge)
        record_event(
            db,
            event_type="oob.challenge_created",
            outcome="success",
            mechanism="oob_otp",
            profile_id=profile.id,
            run_id=transaction.run_id,
        )
        db.commit()
        return {
            "transaction_id": transaction.id,
            "challenge_id": challenge.id,
            "state": transaction.state,
            "delivery": "mock-oob-device",
        }

    if payload.method == "totp":
        db.add(
            OTPChallenge(
                transaction_id=transaction.id,
                kind="totp_attempts",
                code_hash=keyed_hash(transaction.id),
                expires_at=transaction.expires_at,
            )
        )
        db.commit()
        return {"transaction_id": transaction.id, "state": transaction.state}

    if payload.method in {"push", "push_number_match"}:
        recent_count = (
            db.scalar(
                select(func.count())
                .select_from(PushChallenge)
                .join(AuthTransaction, AuthTransaction.id == PushChallenge.transaction_id)
                .where(
                    AuthTransaction.user_id == transaction.user_id,
                    PushChallenge.created_at >= now() - timedelta(minutes=5),
                )
            )
            or 0
        )
        if profile.push_request_limit is not None and recent_count >= profile.push_request_limit:
            record_event(
                db,
                event_type="push.rate_limited",
                outcome="blocked",
                mechanism=payload.method,
                profile_id=profile.id,
                run_id=transaction.run_id,
                alert_generated=True,
            )
            db.commit()
            raise HTTPException(status_code=429, detail="Push request limit reached")

        if profile.push_single_active_challenge:
            active_ids = db.scalars(
                select(PushChallenge.id)
                .join(AuthTransaction, AuthTransaction.id == PushChallenge.transaction_id)
                .where(
                    AuthTransaction.user_id == transaction.user_id,
                    PushChallenge.status == "pending",
                )
            ).all()
            if active_ids:
                db.execute(
                    update(PushChallenge)
                    .where(PushChallenge.id.in_(active_ids))
                    .values(status="cancelled", decided_at=now())
                )

        use_number = payload.method == "push_number_match" or profile.push_number_matching
        challenge = PushChallenge(
            transaction_id=transaction.id,
            number=f"{secrets.randbelow(100):02d}" if use_number else None,
            expires_at=now() + timedelta(seconds=60),
        )
        db.add(challenge)
        record_event(
            db,
            event_type="push.challenge_created",
            outcome="success",
            mechanism=payload.method,
            profile_id=profile.id,
            run_id=transaction.run_id,
            alert_generated=profile.anomaly_alerting and recent_count >= 2,
        )
        db.commit()
        return {
            "transaction_id": transaction.id,
            "challenge_id": challenge.id,
            "state": transaction.state,
            "number": challenge.number,
        }

    raise HTTPException(status_code=400, detail="Unsupported MFA method")


@router.post("/auth/{transaction_id}/verify")
def verify_challenge(
    transaction_id: str,
    payload: VerifyRequest,
    request: Request,
    response: Response,
    x_lab_control_token: str | None = Header(default=None),
    x_lab_attack_mode: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    transaction = _transaction(db, transaction_id)
    profile = get_profile(transaction.profile_id)
    aggregate_bruteforce = (
        x_lab_control_token == settings.lab_secret
        and x_lab_attack_mode == "totp-bruteforce"
    )
    if transaction.state not in {"MFA_PENDING", "AUTHENTICATED"}:
        raise HTTPException(status_code=409, detail="Invalid authentication state")
    if transaction.method not in {"oob_otp", "totp"}:
        raise HTTPException(status_code=400, detail="This method is verified elsewhere")
    if not payload.code:
        raise HTTPException(status_code=422, detail="Code is required")

    valid = False
    if transaction.method == "oob_otp":
        challenges = db.scalars(
            select(OTPChallenge)
            .where(
                OTPChallenge.transaction_id == transaction.id,
                OTPChallenge.kind == "oob_otp",
            )
            .order_by(OTPChallenge.created_at.desc())
        ).all()
        challenge = challenges[0] if challenges else None
        if not challenge or challenge.expires_at <= now():
            raise HTTPException(status_code=401, detail="Expired OTP")
        if profile.otp_single_use and challenge.consumed_at is not None:
            raise HTTPException(status_code=401, detail="OTP already used")
        if (
            profile.otp_attempt_limit is not None
            and challenge.failed_attempts >= profile.otp_attempt_limit
        ):
            raise HTTPException(status_code=429, detail="OTP attempt limit reached")
        valid = secrets.compare_digest(challenge.code_hash, keyed_hash(payload.code))
        if valid and profile.otp_single_use:
            challenge.consumed_at = now()
            challenge.mock_delivery_value = None
        elif not valid:
            challenge.failed_attempts += 1

    if transaction.method == "totp":
        authenticator = db.scalar(
            select(Authenticator).where(
                Authenticator.user_id == transaction.user_id,
                Authenticator.kind == "totp",
                Authenticator.enabled.is_(True),
            )
        )
        if not authenticator or not authenticator.secret:
            raise HTTPException(status_code=400, detail="TOTP is not enrolled")
        attempt_tracker = db.scalar(
            select(OTPChallenge)
            .where(
                OTPChallenge.transaction_id == transaction.id,
                OTPChallenge.kind == "totp_attempts",
            )
            .order_by(OTPChallenge.created_at.desc())
        )
        if (
            profile.otp_attempt_limit is not None
            and attempt_tracker is not None
            and attempt_tracker.failed_attempts >= profile.otp_attempt_limit
        ):
            record_event(
                db,
                event_type="totp.rate_limited",
                outcome="blocked",
                actor="attacker",
                mechanism="totp",
                profile_id=profile.id,
                run_id=transaction.run_id,
                alert_generated=True,
                details={"attempt_limit": profile.otp_attempt_limit},
            )
            db.commit()
            raise HTTPException(status_code=429, detail="TOTP attempt limit reached")
        valid = pyotp.TOTP(authenticator.secret, digits=4).verify(payload.code, valid_window=1)
        reuse_hash = keyed_hash(f"{transaction.user_id}:{payload.code}")
        prior = db.scalar(
            select(OTPChallenge).where(
                OTPChallenge.kind == "totp_accepted",
                OTPChallenge.code_hash == reuse_hash,
                OTPChallenge.consumed_at.is_not(None),
                OTPChallenge.created_at >= now() - timedelta(seconds=90),
            )
        )
        if valid and profile.otp_single_use and prior:
            valid = False
        if valid:
            db.add(
                OTPChallenge(
                    transaction_id=transaction.id,
                    kind="totp_accepted",
                    code_hash=reuse_hash,
                    consumed_at=now() if profile.otp_single_use else None,
                    expires_at=now() + timedelta(seconds=90),
                )
            )
        elif attempt_tracker is not None and profile.otp_attempt_limit is not None:
            attempt_tracker.failed_attempts += 1

    if (
        not valid
        and transaction.method == "totp"
        and aggregate_bruteforce
        and profile.otp_attempt_limit is None
    ):
        raise HTTPException(status_code=401, detail="Invalid code")

    record_event(
        db,
        event_type="mfa.verify",
        outcome="success" if valid else "failure",
        actor="victim",
        mechanism=transaction.method,
        profile_id=profile.id,
        run_id=transaction.run_id,
        alert_generated=profile.anomaly_alerting and not valid,
    )
    if not valid:
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid code")
    return _finish_login(request, response, db, transaction)


@router.post("/auth/{transaction_id}/complete")
def complete_push_login(
    transaction_id: str,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict[str, object]:
    transaction = _transaction(db, transaction_id)
    challenge = db.scalar(
        select(PushChallenge)
        .where(PushChallenge.transaction_id == transaction.id)
        .order_by(PushChallenge.created_at.desc())
    )
    if not challenge or challenge.status != "approved":
        raise HTTPException(status_code=409, detail="Push request has not been approved")
    return _finish_login(request, response, db, transaction)


@router.get("/mock/oob/inbox")
def mock_oob_inbox(email: str, db: Session = Depends(get_db)) -> list[dict[str, object]]:
    user = db.scalar(select(User).where(User.email == email))
    if not user:
        return []
    rows = db.execute(
        select(OTPChallenge, AuthTransaction)
        .join(AuthTransaction, AuthTransaction.id == OTPChallenge.transaction_id)
        .where(AuthTransaction.user_id == user.id, OTPChallenge.kind == "oob_otp")
        .order_by(OTPChallenge.created_at.desc())
        .limit(10)
    ).all()
    return [
        {
            "challenge_id": otp.id,
            "transaction_id": transaction.id,
            "created_at": otp.created_at,
            "expires_at": otp.expires_at,
            "consumed": otp.consumed_at is not None,
            "code": otp.mock_delivery_value,
        }
        for otp, transaction in rows
    ]


@router.get("/session/me")
def session_me(context: AuthenticatedContext = Depends(require_session)) -> dict[str, object]:
    return {
        "user": {
            "id": context.user.id,
            "username": context.user.username,
            "email": context.user.email,
            "role": context.user.role,
        },
        "session": {
            "id": context.session.id,
            "assurance_level": context.session.assurance_level,
            "profile_id": context.session.profile_id,
            "created_at": context.session.created_at,
            "expires_at": context.session.expires_at,
        },
    }


@router.get("/session/active")
def active_sessions(
    context: AuthenticatedContext = Depends(require_session),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    sessions = db.scalars(
        select(LabSession)
        .where(LabSession.user_id == context.user.id, LabSession.revoked_at.is_(None))
        .order_by(LabSession.created_at.desc())
    ).all()
    return [
        {
            "id": item.id,
            "created_at": item.created_at,
            "last_seen_at": item.last_seen_at,
            "expires_at": item.expires_at,
            "current": item.id == context.session.id,
        }
        for item in sessions
    ]


@router.delete("/session/{session_id}")
def revoke_session(
    session_id: str,
    context: AuthenticatedContext = Depends(require_session),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    lab_session = db.get(LabSession, session_id)
    if not lab_session or lab_session.user_id != context.user.id:
        raise HTTPException(status_code=404, detail="Session not found")
    lab_session.revoked_at = now()
    db.commit()
    return {"status": "revoked"}


@router.post("/session/revoke-all")
def revoke_all_sessions(
    context: AuthenticatedContext = Depends(require_session),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    result = db.execute(
        update(LabSession)
        .where(LabSession.user_id == context.user.id, LabSession.revoked_at.is_(None))
        .values(revoked_at=now())
    )
    db.commit()
    return {"revoked": result.rowcount}


@router.post("/auth/logout")
def logout(
    response: Response,
    context: AuthenticatedContext = Depends(require_session),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    context.session.revoked_at = now()
    db.commit()
    response.delete_cookie(settings.session_cookie, path="/")
    return {"status": "logged_out"}


@router.get("/protected/basic")
def protected_basic(context: AuthenticatedContext = Depends(require_session)) -> dict[str, str]:
    return {
        "message": f"Authenticated as {context.user.email}",
        "user_id": context.user.id,
        "username": context.user.username,
        "email": context.user.email,
    }


@router.post("/protected/sensitive")
def protected_sensitive(
    context: AuthenticatedContext = Depends(require_recent_auth),
) -> dict[str, str]:
    return {"status": "authorized", "email": context.user.email}


@router.post("/protected/change-email")
def change_email(
    email: str,
    context: AuthenticatedContext = Depends(require_recent_auth),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    context.user.email = email
    record_event(
        db,
        event_type="account.email_changed",
        outcome="success",
        actor=context.user.username,
        profile_id=context.session.profile_id,
    )
    db.commit()
    return {"status": "changed"}


@router.post("/account/recovery-codes/regenerate")
def regenerate_recovery_codes(
    context: AuthenticatedContext = Depends(require_recent_auth),
    db: Session = Depends(get_db),
) -> dict[str, list[str]]:
    db.execute(
        update(RecoveryCode)
        .where(RecoveryCode.user_id == context.user.id)
        .values(consumed_at=now())
    )
    codes = [secrets.token_hex(5).upper() for _ in range(8)]
    for code in codes:
        db.add(RecoveryCode(user_id=context.user.id, code_hash=keyed_hash(code)))
    db.commit()
    return {"codes": codes}
