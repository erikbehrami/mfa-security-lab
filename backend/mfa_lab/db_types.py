"""Database column types that behave identically across backends.

PostgreSQL ``TIMESTAMP WITH TIME ZONE`` round-trips timezone-aware datetimes,
but SQLite stores naive values. ``UTCDateTime`` normalizes both directions so
the application always works with timezone-aware UTC datetimes regardless of the
configured database. This lets the lab run on SQLite (zero-install, the default)
and PostgreSQL with identical behavior.
"""
from datetime import UTC, datetime

from sqlalchemy import DateTime
from sqlalchemy.types import TypeDecorator


class UTCDateTime(TypeDecorator):
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: object) -> datetime | None:
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value

    def process_result_value(self, value: datetime | None, dialect: object) -> datetime | None:
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value
