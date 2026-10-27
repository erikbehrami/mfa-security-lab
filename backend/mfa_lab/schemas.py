from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ProfileId = Literal["baseline-weak", "hardened"]
MfaMethod = Literal["oob_otp", "totp", "push", "push_number_match"]


class PasswordLogin(BaseModel):
    email: str
    password: str
    run_id: str | None = None


class ChallengeRequest(BaseModel):
    method: MfaMethod


class VerifyRequest(BaseModel):
    code: str | None = None


class PushDecision(BaseModel):
    number: str | None = Field(default=None, pattern=r"^\d{2}$")


class ProfileChange(BaseModel):
    profile_id: ProfileId


class SessionHandoffRegistration(BaseModel):
    session_token: str
    run_id: str
    target_email: str


class ExperimentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: Literal["mfa_fatigue", "totp_bruteforce"]
    mechanism: Literal["push", "totp"]
    profile_id: Literal["baseline-weak", "hardened", "compare"] = "compare"
    target_email: str = "victim@mfa-lab.invalid"
    known_password: str = "LabPassword!2026"
    seed: int = 2026


class PhishingStart(BaseModel):
    target_email: str
    known_password: str
    profile_id: ProfileId
    mechanism: Literal["totp"]


class PhishingComplete(BaseModel):
    code: str | None = None
