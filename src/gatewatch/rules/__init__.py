"""Importing this package registers every rule class."""

from gatewatch.rules import (
    credential_stuffing,  # noqa: F401
    impossible_travel,  # noqa: F401
    mfa_fatigue,  # noqa: F401
    password_spraying,  # noqa: F401
    takeover_export,  # noqa: F401
)
