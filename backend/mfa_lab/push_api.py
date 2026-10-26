from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import get_db
from .models import AuthTransaction, PushChallenge, User
from .profiles import get_profile
from .schemas import PushDecision
from .security import now, record_event

router = APIRouter(prefix="/api")


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "push-provider"}


@router.get("/push/requests")
def pending_requests(db: Session = Depends(get_db)) -> list[dict[str, object]]:
    rows = db.execute(
        select(PushChallenge, AuthTransaction, User)
        .join(AuthTransaction, AuthTransaction.id == PushChallenge.transaction_id)
        .join(User, User.id == AuthTransaction.user_id)
        .where(
            PushChallenge.status == "pending",
            PushChallenge.expires_at > now(),
        )
        .order_by(PushChallenge.created_at.desc())
    ).all()
    return [
        {
            "id": challenge.id,
            "transaction_id": transaction.id,
            "username": user.username,
            "email": user.email,
            "number_matching": challenge.number is not None,
            "created_at": challenge.created_at,
            "expires_at": challenge.expires_at,
            "profile_id": transaction.profile_id,
            "run_id": transaction.run_id,
        }
        for challenge, transaction, user in rows
    ]


@router.get("/push/runs/{run_id}/status")
def run_push_status(
    run_id: str,
    db: Session = Depends(get_db),
) -> list[dict[str, str]]:
    rows = db.execute(
        select(PushChallenge, AuthTransaction)
        .join(AuthTransaction, AuthTransaction.id == PushChallenge.transaction_id)
        .where(AuthTransaction.run_id == run_id)
        .order_by(PushChallenge.created_at)
    ).all()
    changed = False
    response: list[dict[str, str]] = []
    for challenge, transaction in rows:
        if challenge.status == "pending" and challenge.expires_at <= now():
            challenge.status = "expired"
            challenge.decided_at = now()
            changed = True
        response.append(
            {
                "id": challenge.id,
                "transaction_id": transaction.id,
                "status": challenge.status,
            }
        )
    if changed:
        db.commit()
    return response


@router.post("/push/{challenge_id}/approve")
def approve(
    challenge_id: str,
    payload: PushDecision,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    challenge = db.get(PushChallenge, challenge_id)
    if not challenge or challenge.status != "pending":
        raise HTTPException(status_code=404, detail="Pending push challenge not found")
    transaction = db.get(AuthTransaction, challenge.transaction_id)
    if not transaction:
        raise HTTPException(status_code=404, detail="Transaction not found")
    profile = get_profile(transaction.profile_id)
    if challenge.expires_at <= now():
        challenge.status = "expired"
        db.commit()
        raise HTTPException(status_code=410, detail="Push challenge expired")
    challenge.attempts += 1
    if challenge.number is not None and payload.number != challenge.number:
        record_event(
            db,
            event_type="push.number_mismatch",
            outcome="failure",
            mechanism=transaction.method,
            profile_id=profile.id,
            run_id=transaction.run_id,
            alert_generated=profile.anomaly_alerting,
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Number does not match")
    challenge.status = "approved"
    challenge.decided_at = now()
    transaction.state = "MFA_VERIFIED"
    if transaction.run_id:
        siblings = db.scalars(
            select(PushChallenge)
            .join(AuthTransaction, AuthTransaction.id == PushChallenge.transaction_id)
            .where(
                AuthTransaction.run_id == transaction.run_id,
                PushChallenge.id != challenge.id,
                PushChallenge.status == "pending",
            )
        ).all()
        for sibling in siblings:
            sibling.status = "cancelled"
            sibling.decided_at = now()
    record_event(
        db,
        event_type="push.approved",
        outcome="success",
        actor="victim",
        mechanism=transaction.method,
        profile_id=profile.id,
        run_id=transaction.run_id,
    )
    db.commit()
    return {"status": "approved"}


@router.post("/push/{challenge_id}/deny")
def deny(challenge_id: str, db: Session = Depends(get_db)) -> dict[str, str]:
    challenge = db.get(PushChallenge, challenge_id)
    if not challenge or challenge.status != "pending":
        raise HTTPException(status_code=404, detail="Pending push challenge not found")
    transaction = db.get(AuthTransaction, challenge.transaction_id)
    challenge.status = "denied"
    challenge.decided_at = now()
    if transaction:
        profile = get_profile(transaction.profile_id)
        record_event(
            db,
            event_type="push.denied",
            outcome="denied",
            actor="victim",
            mechanism=transaction.method,
            profile_id=profile.id,
            run_id=transaction.run_id,
            alert_generated=profile.anomaly_alerting,
        )
    db.commit()
    return {"status": "denied"}
