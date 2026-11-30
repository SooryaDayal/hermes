"""Terminal entry point for HERMES."""

import os
import sqlite3
import sys
import warnings
from collections.abc import Callable
from contextlib import closing
from getpass import GetPassWarning, getpass
from pathlib import Path

from auth import AuthService, AuthenticationError
from database import open_database
from otp import OTP_MAX_ATTEMPTS, OTP_TTL_SECONDS, OTPChallenge, OTPResult
from telegram_bot import PAIRING_TTL_SECONDS, TelegramBot, TelegramError

DATABASE_PATH = Path(__file__).resolve().with_name("hermes.db")


def read_secret(prompt: str) -> str:
    if not sys.stdin.isatty():
        raise GetPassWarning
    # Stop getpass before its fallback can echo a secret.
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass(prompt)


def show_pairing_link(link: str) -> None:
    print(f"\nOpen this link in Telegram and select Start within {PAIRING_TTL_SECONDS} seconds.")
    print("Keep this link private and use the account you want to link.")
    print(link, flush=True)
    print("Waiting for Telegram...", flush=True)


def verify_code(challenge: OTPChallenge, verify: Callable[[str], OTPResult]) -> bool:
    print(f"\n[INFO] Code sent to Telegram. Valid for {OTP_TTL_SECONDS} seconds.")
    print(f"You have up to {OTP_MAX_ATTEMPTS} attempts. Press Ctrl+C to cancel.")
    while True:
        candidate = read_secret("Telegram code: ").strip()
        result = verify(candidate)
        if result is OTPResult.VERIFIED:
            return True
        if result is OTPResult.INVALID:
            print(f"[WARN] Incorrect code. Attempts left: {challenge.attempts_remaining}.")
            continue
        if result is OTPResult.EXPIRED:
            print("[FAIL] Code expired. Start again for a new code.")
        elif result is OTPResult.EXHAUSTED:
            print("[FAIL] Attempt limit reached. Start again for a new code.")
        else:
            print("[FAIL] This challenge is closed. Start again for a new code.")
        return False


def register(auth: AuthService) -> None:
    print("\nRegister an account")
    username = input("Username: ")
    password = read_secret("Password: ")
    if password != read_secret("Confirm password: "):
        print("[FAIL] Passwords do not match.")
        return
    pending = auth.start_registration(username, password, show_pairing_link)
    if verify_code(pending.otp, lambda code: auth.verify_registration(pending, code)):
        print("[OK] Account created and Telegram verified. You can now log in.")


def login(auth: AuthService) -> None:
    print("\nLog in")
    username = input("Username: ")
    pending = auth.start_login(username, read_secret("Password: "))
    if verify_code(pending.otp, lambda code: auth.verify_login(pending, code)):
        print("[OK] Login successful. Both factors verified.")


def run_menu(auth: AuthService) -> None:
    actions = {"1": register, "2": login}
    while True:
        print("\n  1. Register\n  2. Log in\n  3. Exit\n")
        choice = input("Select an option: ").strip()
        if choice == "3":
            break
        action = actions.get(choice)
        if action is None:
            print("[WARN] Choose 1, 2, or 3.")
            continue
        try:
            action(auth)
        except (AuthenticationError, TelegramError) as error:
            print(f"[FAIL] {error}")
        except KeyboardInterrupt:
            print("\n[INFO] Operation cancelled.")
    print("\nGoodbye.")


def main() -> int:
    print("\n  HERMES\n  Trust, delivered.\n  -----------------", flush=True)
    try:
        telegram = TelegramBot(os.environ.get("TELEGRAM_BOT_TOKEN", "").strip())
        with closing(open_database(DATABASE_PATH)) as connection:
            run_menu(AuthService(connection, telegram))
    except TelegramError as error:
        print(f"[FAIL] {error}")
        return 1
    except GetPassWarning:
        print("\n[FAIL] Hidden input is unavailable. Run HERMES in an interactive terminal.")
        return 1
    except sqlite3.Error:
        print("\n[FAIL] Could not access the HERMES database. Check folder permissions and try again.")
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nGoodbye.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
