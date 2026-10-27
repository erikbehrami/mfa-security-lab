import pyotp
from sqlalchemy import select

from .database import SessionLocal
from .models import Authenticator, User
from .security import hash_password

SYNTHETIC_PASSWORD = "LabPassword!2026"
SYNTHETIC_ACCOUNTS = (
    ("victim", "victim@mfa-lab.invalid", "JBSWY3DPEHPK3PXP"),
    ("erik-lab", "erik.lab@mfa.invalid", "KRUGS4ZANFZSAYJA"),
    ("valeza-lab", "valeza.lab@mfa.invalid", "MFRGGZDFMZTWQ2LK"),
)


def seed() -> None:
    db = SessionLocal()
    try:
        for username, email, secret in SYNTHETIC_ACCOUNTS:
            user = db.scalar(select(User).where(User.email == email))
            if user is None:
                user = User(
                    username=username,
                    email=email,
                    role="victim",
                    password_hash=hash_password(SYNTHETIC_PASSWORD),
                )
                db.add(user)
                db.flush()
            totp = db.scalar(
                select(Authenticator).where(
                    Authenticator.user_id == user.id,
                    Authenticator.kind == "totp",
                )
            )
            if totp is None:
                db.add(
                    Authenticator(
                        user_id=user.id,
                        kind="totp",
                        label="synthetic-authenticator",
                        secret=secret,
                    )
                )
        db.commit()
        print("Synthetic .invalid accounts seeded.")
        print(f"Shared lab password: {SYNTHETIC_PASSWORD}")
        for _, email, secret in SYNTHETIC_ACCOUNTS:
            uri = pyotp.TOTP(secret, digits=4).provisioning_uri(
                name=email,
                issuer_name="MFA Security Lab",
            )
            print(f"  {email} | TOTP secret: {secret}")
            print(f"  URI: {uri}")
    finally:
        db.close()


if __name__ == "__main__":
    seed()
