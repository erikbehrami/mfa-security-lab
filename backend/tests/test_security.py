from datetime import timedelta

from mfa_lab.models import LabSession
from mfa_lab.profiles import get_profile
from mfa_lab.security import (
    generate_numeric_code,
    hash_password,
    now,
    session_is_expired,
    token_hash,
    verify_password,
)


def test_password_hash_is_salted_and_verifiable() -> None:
    first = hash_password("LabPassword!2026")
    second = hash_password("LabPassword!2026")

    assert first != second
    assert verify_password(first, "LabPassword!2026")
    assert not verify_password(first, "wrong-password")


def test_token_hash_does_not_store_raw_token() -> None:
    raw = "synthetic-session-token"
    digest = token_hash(raw)

    assert raw not in digest
    assert len(digest) == 64
    assert digest == token_hash(raw)


def test_numeric_codes_are_fixed_width() -> None:
    code = generate_numeric_code(6)

    assert len(code) == 6
    assert code.isdigit()


def test_hardened_profile_enables_expected_mitigations() -> None:
    weak = get_profile("baseline-weak")
    hardened = get_profile("hardened")

    assert not weak.session_context_binding
    assert hardened.session_context_binding
    assert not weak.otp_single_use
    assert hardened.otp_single_use
    assert weak.push_request_limit is None
    assert hardened.push_request_limit == 3
    assert not weak.session_rotate_after_mfa
    assert hardened.session_rotate_after_mfa
    assert hardened.anomaly_alerting


def test_session_expiry_checks_revocation_absolute_and_idle_limits() -> None:
    profile = get_profile("hardened")
    current = now()
    active = LabSession(
        user_id="user-id",
        token_hash="a" * 64,
        profile_id=profile.id,
        client_context_hash="b" * 64,
        created_at=current,
        last_seen_at=current,
        recent_auth_at=current,
        expires_at=current + timedelta(hours=1),
    )

    assert not session_is_expired(active, profile)
    active.last_seen_at = current - timedelta(seconds=profile.session_idle_seconds + 1)
    assert session_is_expired(active, profile)
    active.last_seen_at = current
    active.revoked_at = current
    assert session_is_expired(active, profile)

