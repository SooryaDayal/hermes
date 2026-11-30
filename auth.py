"""Coordinate password authentication, Telegram verification, and lockouts."""

import hashlib
import hmac
import re
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from time import time

import database
from otp import OTP_TTL_SECONDS, OTPChallenge, OTPResult
from telegram_bot import TelegramBot, TelegramError

PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
MAX_FAILURES = 5
LOCKOUT_SECONDS = 300


class AuthenticationError(Exception):
    """An authentication failure whose message is safe for the terminal."""


def _derive_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(errors="surrogatepass"), salt, PBKDF2_ITERATIONS
    )


def hash_password(password: str) -> tuple[bytes, bytes]:
    salt = secrets.token_bytes(SALT_BYTES)
    return salt, _derive_password(password, salt)


def verify_password(password: str, salt: bytes, password_hash: bytes) -> bool:
    return hmac.compare_digest(_derive_password(password, salt), password_hash)


@dataclass(frozen=True)
class PendingRegistration:
    username: str
    chat_id: int
    salt: bytes = field(repr=False)
    password_hash: bytes = field(repr=False)
    otp: OTPChallenge


@dataclass(frozen=True)
class PendingLogin:
    username: str
    otp: OTPChallenge


class AuthService:
    def __init__(self, connection: sqlite3.Connection, telegram: TelegramBot):
        self.db = connection
        self.telegram = telegram

    def start_registration(
        self, username: str, password: str, show_link: Callable[[str], None]
    ) -> PendingRegistration:
        username = username.strip().lower()
        if not re.fullmatch(r"[a-z0-9_]{3,32}", username, flags=re.ASCII):
            raise AuthenticationError("Use 3 to 32 letters, digits, or underscores for the username.")
        if not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
            raise AuthenticationError(
                f"Use a password between {PASSWORD_MIN_LENGTH} and {PASSWORD_MAX_LENGTH} characters."
            )
        if database.get_user(self.db, username) is not None:
            raise AuthenticationError("That username is already registered.")
        salt, password_hash = hash_password(password)

        pairing_token = secrets.token_urlsafe(24)
        try:
            show_link(self.telegram.pairing_link(pairing_token))
            chat_id = self.telegram.wait_for_chat(pairing_token)
        except TelegramError:
            self._audit(username, "registration_pairing_failed")
            raise

        otp = self._deliver_code(username, chat_id, "registration")
        return PendingRegistration(username, chat_id, salt, password_hash, otp)

    def verify_registration(self, pending: PendingRegistration, candidate: str) -> OTPResult:
        result = pending.otp.verify(candidate)
        conflict = False
        with database.write_transaction(self.db):
            if result is OTPResult.VERIFIED:
                conflict = not database.create_user(
                    self.db, pending.username, pending.salt, pending.password_hash, pending.chat_id
                )
                event = "registration_conflict" if conflict else "registration_success"
            else:
                event = f"registration_otp_{result.name.lower()}"
            database.audit(self.db, pending.username, event)
        if conflict:
            raise AuthenticationError("That username or Telegram account is already registered.")
        return result

    def start_login(self, username: str, password: str) -> PendingLogin:
        username = username.strip().lower()
        user = database.get_user(self.db, username)
        # Keep the costly hash computation for unknown usernames as well.
        salt = user["password_salt"] if user is not None else bytes(SALT_BYTES)
        password_hash = user["password_hash"] if user is not None else bytes(32)
        candidate = password if len(password) <= PASSWORD_MAX_LENGTH else ""
        password_valid = verify_password(candidate, salt, password_hash)

        with database.write_transaction(self.db):
            current = database.get_user(self.db, username) if user is not None else None
            now = time()
            locked = current is not None and current["locked_until"] > now
            if locked:
                database.audit(self.db, username, "login_locked")
            elif current is None:
                database.audit(self.db, None, "login_credentials_invalid")
            elif not password_valid:
                self._record_failure(current, now, "login_credentials_invalid")
            else:
                database.audit(self.db, username, "login_password_verified")

        if current is None or not password_valid:
            raise AuthenticationError("Username or password is incorrect.")
        if locked:
            raise AuthenticationError("Account temporarily locked. Try again in a few minutes.")
        otp = self._deliver_code(username, current["telegram_chat_id"], "login")
        return PendingLogin(username, otp)

    def verify_login(self, pending: PendingLogin, candidate: str) -> OTPResult:
        with database.write_transaction(self.db):
            user = database.get_user(self.db, pending.username)
            now = time()
            locked = user is not None and user["locked_until"] > now
            if user is None or locked:
                pending.otp.cancel()
                result = OTPResult.CLOSED
            else:
                result = pending.otp.verify(candidate)

            event = f"login_otp_{result.name.lower()}"
            if locked:
                database.audit(self.db, pending.username, "login_locked")
            elif result is OTPResult.VERIFIED:
                database.set_failure_state(self.db, pending.username, 0, 0)
                database.audit(self.db, pending.username, "login_success")
            elif result in (OTPResult.INVALID, OTPResult.EXHAUSTED):
                locked = self._record_failure(user, now, event)
            else:
                database.audit(self.db, pending.username, event)

        if locked:
            pending.otp.cancel()
            raise AuthenticationError("Account temporarily locked. Try again in a few minutes.")
        return result

    def _record_failure(self, user: sqlite3.Row, now: float, event: str) -> bool:
        # A completed lockout starts a new failure count.
        attempts = 1 if user["locked_until"] else user["failed_attempts"] + 1
        locked = attempts >= MAX_FAILURES
        locked_until = now + LOCKOUT_SECONDS if locked else 0
        database.set_failure_state(self.db, user["username"], attempts, locked_until)
        database.audit(self.db, user["username"], event)
        if locked:
            database.audit(self.db, user["username"], "account_locked")
        return locked

    def _deliver_code(self, username: str, chat_id: int, purpose: str) -> OTPChallenge:
        otp, code = OTPChallenge.issue()
        try:
            self.telegram.send_code(chat_id, code, purpose, OTP_TTL_SECONDS)
        except TelegramError:
            otp.cancel()
            self._audit(username, f"{purpose}_telegram_delivery_failed")
            raise
        return otp

    def _audit(self, username: str, event: str) -> None:
        with database.write_transaction(self.db):
            database.audit(self.db, username, event)
