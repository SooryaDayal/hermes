import os
import unittest
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

import requests

import database
import main
from auth import (
    LOCKOUT_SECONDS,
    MAX_FAILURES,
    AuthService,
    AuthenticationError,
    hash_password,
    verify_password,
)
from otp import OTPResult
from telegram_bot import TelegramBot, TelegramError

PASSWORD = "example test passphrase"
CODE = "000042"
MOCK_TOKEN = "0:mock-only"
CHAT_ID = 9_000_000_001


class PasswordTests(unittest.TestCase):
    def test_password_verification_and_unique_salts(self):
        salt, digest = hash_password(PASSWORD)
        second_salt, second_digest = hash_password(PASSWORD)

        self.assertTrue(verify_password(PASSWORD, salt, digest))
        self.assertFalse(verify_password(PASSWORD + "?", salt, digest))
        self.assertFalse(verify_password(PASSWORD, second_salt, digest))
        self.assertNotEqual(salt, second_salt)
        self.assertNotEqual(digest, second_digest)


class AuthServiceTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.path = Path(directory) / "test.db"
        self.db = self.enterContext(closing(database.open_database(self.path)))
        self.bot = TelegramBot(MOCK_TOKEN)
        self.auth = AuthService(self.db, self.bot)
        self.http = self.enterContext(patch("telegram_bot.requests.post", side_effect=self.reply))
        self.enterContext(patch("auth.PBKDF2_ITERATIONS", 1_000))
        self.enterContext(patch("otp.secrets.randbelow", return_value=42))

    def reply(self, url, **request):
        method = url.rsplit("/", 1)[1]
        if method == "getMe":
            result = {"active_usernames": ["HermesExampleBot"]}
        elif method == "getUpdates":
            result = [{
                "update_id": 1,
                "message": {
                    "chat": {"type": "private", "id": CHAT_ID},
                    "from": {"id": CHAT_ID, "is_bot": False},
                    "text": f"/start {self.pairing_token}",
                },
            }]
        elif method == "sendMessage":
            self.assertEqual(request["json"]["chat_id"], CHAT_ID)
            self.assertIn(CODE, request["json"]["text"])
            self.assertTrue(request["json"]["protect_content"])
            result = {"message_id": 2}
        else:
            self.fail(f"Unexpected Telegram method {method}")
        return Mock(status_code=200, json=Mock(return_value={"ok": True, "result": result}))

    def capture_link(self, link):
        parsed = urlsplit(link)
        self.assertEqual(parsed.netloc, "t.me")
        self.assertEqual(parsed.path, "/HermesExampleBot")
        self.pairing_token = parse_qs(parsed.query)["start"][0]

    def register(self):
        pending = self.auth.start_registration("Alice", PASSWORD, self.capture_link)
        self.assertIs(self.auth.verify_registration(pending, CODE), OTPResult.VERIFIED)

    def audit_events(self):
        return [row["event"] for row in self.db.execute("SELECT event FROM audit_log ORDER BY id")]

    def test_registration_activates_only_after_a_valid_delivered_code(self):
        pending = self.auth.start_registration(" Alice ", PASSWORD, self.capture_link)
        self.assertIsNone(database.get_user(self.db, "alice"))
        self.assertIs(self.auth.verify_registration(pending, "000041"), OTPResult.INVALID)
        self.assertIsNone(database.get_user(self.db, "alice"))

        self.assertIs(self.auth.verify_registration(pending, CODE), OTPResult.VERIFIED)
        self.assertEqual(database.get_user(self.db, "alice")["telegram_chat_id"], CHAT_ID)
        self.assertIs(self.auth.verify_registration(pending, CODE), OTPResult.CLOSED)
        self.assertEqual(self.audit_events().count("registration_success"), 1)

    def test_verified_chat_cannot_be_linked_to_a_second_account(self):
        self.register()
        pending = self.auth.start_registration("bob", PASSWORD, self.capture_link)
        with self.assertRaisesRegex(AuthenticationError, "already registered"):
            self.auth.verify_registration(pending, CODE)
        self.assertIsNone(database.get_user(self.db, "bob"))
        self.assertEqual(database.get_user(self.db, "alice")["telegram_chat_id"], CHAT_ID)

    def test_failed_password_never_contacts_telegram(self):
        self.register()
        self.http.reset_mock()
        for username in ("alice", "' OR 1=1 --"):
            with self.subTest(username=username):
                with self.assertRaisesRegex(AuthenticationError, "Username or password is incorrect"):
                    self.auth.start_login(username, "incorrect")
        self.http.assert_not_called()

    def test_login_is_single_use_and_full_success_resets_failures(self):
        self.register()
        with self.assertRaises(AuthenticationError):
            self.auth.start_login("alice", "incorrect")
        pending = self.auth.start_login("Alice", PASSWORD)
        self.assertEqual(database.get_user(self.db, "alice")["failed_attempts"], 1)

        self.assertIs(self.auth.verify_login(pending, CODE), OTPResult.VERIFIED)
        self.assertIs(self.auth.verify_login(pending, CODE), OTPResult.CLOSED)
        self.assertEqual(database.get_user(self.db, "alice")["failed_attempts"], 0)
        self.assertEqual(self.audit_events().count("login_success"), 1)

    def test_both_factors_count_toward_a_lockout_that_survives_reopening(self):
        self.register()
        with patch("auth.time", return_value=1000) as clock:
            pending = self.auth.start_login("alice", PASSWORD)
            other_pending = self.auth.start_login("alice", PASSWORD)
            for _ in range(MAX_FAILURES - 1):
                with self.assertRaises(AuthenticationError):
                    self.auth.start_login("alice", "incorrect")
            self.assertEqual(database.get_user(self.db, "alice")["locked_until"], 0)
            with self.assertRaisesRegex(AuthenticationError, "temporarily locked"):
                self.auth.verify_login(pending, "000041")
            with self.assertRaisesRegex(AuthenticationError, "temporarily locked"):
                self.auth.verify_login(other_pending, CODE)

            self.http.reset_mock()
            with closing(database.open_database(self.path)) as reopened:
                auth = AuthService(reopened, self.bot)
                with self.assertRaisesRegex(AuthenticationError, "temporarily locked"):
                    auth.start_login("alice", PASSWORD)
                self.http.assert_not_called()

                clock.return_value = 1000 + LOCKOUT_SECONDS
                with self.assertRaisesRegex(AuthenticationError, "Username or password is incorrect"):
                    auth.start_login("alice", "incorrect")
                self.assertEqual(database.get_user(reopened, "alice")["failed_attempts"], 1)
                new_challenge = auth.start_login("alice", PASSWORD)
                self.assertIs(auth.verify_login(new_challenge, CODE), OTPResult.VERIFIED)
        self.assertIn("account_locked", self.audit_events())

    def test_login_network_failure_is_safe_and_does_not_count_as_a_guess(self):
        self.register()
        self.http.side_effect = requests.Timeout(f"Request failed for {MOCK_TOKEN} with code {CODE}")
        with self.assertRaisesRegex(TelegramError, "Could not reach Telegram") as caught:
            self.auth.start_login("alice", PASSWORD)

        audit = self.db.execute("SELECT username, event FROM audit_log").fetchall()
        audit_text = repr([tuple(row) for row in audit])
        for secret in (MOCK_TOKEN, CODE, PASSWORD):
            self.assertNotIn(secret, str(caught.exception))
            self.assertNotIn(secret, audit_text)
        self.assertEqual(database.get_user(self.db, "alice")["failed_attempts"], 0)
        self.assertIn("login_telegram_delivery_failed", self.audit_events())

    def test_registration_delivery_failure_creates_no_account(self):
        def reject_delivery(url, **request):
            if url.endswith("/sendMessage"):
                return Mock(status_code=403)
            return self.reply(url, **request)

        self.http.side_effect = reject_delivery
        with self.assertRaisesRegex(TelegramError, "unblocked"):
            self.auth.start_registration("alice", PASSWORD, self.capture_link)
        self.assertIsNone(database.get_user(self.db, "alice"))
        self.assertIn("registration_telegram_delivery_failed", self.audit_events())

    def test_terminal_register_login_and_exit_without_printing_secrets(self):
        show = main.show_pairing_link

        def print_pairing_link(link):
            self.capture_link(link)
            show(link)

        output = StringIO()
        with (
            patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": MOCK_TOKEN}),
            patch("main.DATABASE_PATH", self.path),
            patch("builtins.input", side_effect=["1", "alice", "2", "alice", "3"]),
            patch("main.sys.stdin.isatty", return_value=True),
            patch("main.getpass", side_effect=[PASSWORD, PASSWORD, CODE, PASSWORD, CODE]) as hidden,
            patch("main.show_pairing_link", side_effect=print_pairing_link),
            redirect_stdout(output),
        ):
            self.assertEqual(main.main(), 0)

        self.assertEqual(hidden.call_count, 5)
        terminal = output.getvalue()
        self.assertIn("Trust, delivered.", terminal)
        self.assertIn("Account created and Telegram verified", terminal)
        self.assertIn("Both factors verified", terminal)
        self.assertIn("Goodbye", terminal)
        for secret in (MOCK_TOKEN, CODE, PASSWORD):
            self.assertNotIn(secret, terminal)

    def test_terminal_refuses_to_read_secrets_from_redirected_input(self):
        output = StringIO()
        with (
            patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": MOCK_TOKEN}),
            patch("main.DATABASE_PATH", self.path),
            patch("builtins.input", side_effect=["2", "alice"]),
            patch("main.sys.stdin.isatty", return_value=False),
            patch("main.getpass") as hidden,
            redirect_stdout(output),
        ):
            self.assertEqual(main.main(), 1)

        hidden.assert_not_called()
        self.assertIn("Hidden input is unavailable", output.getvalue())
        self.http.assert_not_called()
