from threading import RLock

from .profiles import get_profile

_lock = RLock()
_active_profile_id = "baseline-weak"


def get_active_profile_id() -> str:
    with _lock:
        return _active_profile_id


def set_active_profile_id(profile_id: str) -> str:
    get_profile(profile_id)
    global _active_profile_id
    with _lock:
        _active_profile_id = profile_id
        return _active_profile_id
