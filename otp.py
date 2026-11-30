"""Short-lived, single-use verification codes."""

import hmac
import secrets
from enum import Enum, auto
from time import monotonic

OTP_TTL_SECONDS = 120
OTP_MAX_ATTEMPTS = 3


class OTPResult(Enum):
    VERIFIED = auto()
    INVALID = auto()
    EXHAUSTED = auto()
    EXPIRED = auto()
    CLOSED = auto()


class OTPChallenge:
    def __init__(self, code: str):
        self._key = secrets.token_bytes(32)
        self._digest = hmac.digest(self._key, code.encode(), "sha256")
        self._expires_at = monotonic() + OTP_TTL_SECONDS
        self.attempts_remaining = OTP_MAX_ATTEMPTS

    @classmethod
    def issue(cls) -> tuple["OTPChallenge", str]:
        code = f"{secrets.randbelow(1_000_000):06d}"
        return cls(code), code

    def cancel(self) -> None:
        self._digest = None

    def verify(self, candidate: str) -> OTPResult:
        if self._digest is None:
            return OTPResult.CLOSED
        if monotonic() >= self._expires_at:
            self.cancel()
            return OTPResult.EXPIRED

        self.attempts_remaining -= 1
        candidate_digest = hmac.digest(self._key, candidate.encode(errors="surrogatepass"), "sha256")
        if hmac.compare_digest(self._digest, candidate_digest):
            self.cancel()
            return OTPResult.VERIFIED
        if self.attempts_remaining == 0:
            self.cancel()
            return OTPResult.EXHAUSTED
        return OTPResult.INVALID
