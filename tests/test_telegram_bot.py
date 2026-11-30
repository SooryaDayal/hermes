import unittest
from unittest.mock import Mock, patch

from telegram_bot import PAIRING_TTL_SECONDS, TelegramBot, TelegramError


def api_response(result):
    return Mock(status_code=200, json=Mock(return_value={"ok": True, "result": result}))


def update(update_id, text, chat_type="private", sender_id=30, **message_fields):
    return {
        "update_id": update_id,
        "message": {
            "chat": {"id": 30, "type": chat_type},
            "from": {"id": sender_id, "is_bot": False},
            "text": text,
            **message_fields,
        },
    }


class TelegramBotTests(unittest.TestCase):
    def setUp(self):
        self.bot = TelegramBot("0:mock-only")
        self.http = self.enterContext(patch("telegram_bot.requests.post"))

    def test_pairing_uses_matching_private_chat_and_advances_polling_offset(self):
        self.http.side_effect = [
            api_response([
                update(2, "/start wrong-nonce"),
                update(3, "/start expected-nonce", "group"),
                update(4, "/start expected-nonce", sender_id=31),
                update(5, "/start expected-nonce", forward_origin={"type": "user"}),
            ]),
            api_response([update(6, "/start expected-nonce")]),
        ]
        self.assertEqual(self.bot.wait_for_chat("expected-nonce"), 30)
        first_call, second_call = self.http.call_args_list
        self.assertNotIn("offset", first_call.kwargs["json"])
        self.assertEqual(second_call.kwargs["json"]["offset"], 6)
        self.assertEqual(second_call.kwargs["json"]["allowed_updates"], ["message"])
        self.assertFalse(second_call.kwargs["allow_redirects"])

    def test_pairing_reply_at_deadline_is_rejected(self):
        self.http.return_value = api_response([update(2, "/start expected-nonce")])
        with patch("telegram_bot.monotonic", side_effect=[10, 11, 10 + PAIRING_TTL_SECONDS]):
            with self.assertRaisesRegex(TelegramError, "Pairing timed out"):
                self.bot.wait_for_chat("expected-nonce")

    def test_telegram_api_error_body_is_not_shown_or_treated_as_delivery(self):
        self.http.return_value = Mock(
            status_code=200, json=Mock(return_value={"ok": False, "description": "sensitive data"})
        )
        with self.assertRaisesRegex(TelegramError, "Telegram could not complete") as caught:
            self.bot.send_code(30, "000042", "login", 120)
        self.assertNotIn("sensitive data", str(caught.exception))

    def test_missing_delivery_confirmation_fails(self):
        self.http.return_value = api_response(None)
        with self.assertRaisesRegex(TelegramError, "did not confirm code delivery"):
            self.bot.send_code(30, "000042", "login", 120)
