from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class SecurityProfile:
    id: str
    otp_attempt_limit: int | None
    otp_single_use: bool
    otp_transaction_binding: bool
    otp_expiry_seconds: int
    push_number_matching: bool
    push_request_limit: int | None
    push_single_active_challenge: bool
    push_cooldown_seconds: int
    session_rotate_after_mfa: bool
    session_idle_seconds: int
    session_absolute_seconds: int
    sensitive_action_step_up: bool
    anomaly_alerting: bool
    session_context_binding: bool
    recovery_code_single_use: bool
    factor_change_requires_reauth: bool

    def public(self) -> dict[str, object]:
        return asdict(self)


PROFILES = {
    "baseline-weak": SecurityProfile(
        id="baseline-weak",
        otp_attempt_limit=None,
        otp_single_use=False,
        otp_transaction_binding=False,
        otp_expiry_seconds=120,
        push_number_matching=False,
        push_request_limit=None,
        push_single_active_challenge=False,
        push_cooldown_seconds=0,
        session_rotate_after_mfa=False,
        session_idle_seconds=3600,
        session_absolute_seconds=28_800,
        sensitive_action_step_up=False,
        session_context_binding=False,
        anomaly_alerting=False,
        recovery_code_single_use=False,
        factor_change_requires_reauth=False,
    ),
    "hardened": SecurityProfile(
        id="hardened",
        otp_attempt_limit=5,
        otp_single_use=True,
        otp_transaction_binding=True,
        otp_expiry_seconds=60,
        push_number_matching=True,
        push_request_limit=3,
        push_single_active_challenge=True,
        push_cooldown_seconds=600,
        session_rotate_after_mfa=True,
        session_idle_seconds=900,
        session_absolute_seconds=14_400,
        sensitive_action_step_up=True,
        anomaly_alerting=True,
        recovery_code_single_use=True,
        factor_change_requires_reauth=True,
        session_context_binding=True,
    ),
}


def get_profile(profile_id: str) -> SecurityProfile:
    try:
        return PROFILES[profile_id]
    except KeyError as exc:
        raise ValueError(f"Unknown security profile: {profile_id}") from exc

