"""Minimal Telegram Bot REST API client for pairing and code delivery."""

import hmac
import re
from math import ceil
from time import monotonic

import requests

PAIRING_TTL_SECONDS = 120


class TelegramError(Exception):
    """A Telegram error whose message is safe to show in the terminal."""


class TelegramBot:
    def __init__(self, token: str):
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise TelegramError("Set TELEGRAM_BOT_TOKEN to the token from BotFather.")
        self._base_url = f"https://api.telegram.org/bot{token}"

    def _request(self, method: str, payload: dict):
        # Request exceptions can contain the bot token in the URL.
        try:
            response = requests.post(
                f"{self._base_url}/{method}",
                json=payload,
                timeout=(4, 10),
                allow_redirects=False,
            )
        except requests.RequestException:
            raise TelegramError("Could not reach Telegram. Check your connection.") from None

        if response.status_code == 401:
            raise TelegramError("Telegram rejected the bot token. Check your configuration.")
        if response.status_code == 403:
            raise TelegramError("Telegram could not message this chat. Check that the bot is unblocked.")
        if response.status_code == 409:
            raise TelegramError("Telegram polling is busy. Use one HERMES instance and no webhook.")
        if response.status_code == 429:
            raise TelegramError("Telegram is rate limiting the bot. Try again shortly.")
        if response.status_code != 200:
            raise TelegramError("Telegram rejected the request. Try again shortly.")

        try:
            data = response.json()
        except ValueError:
            raise TelegramError("Telegram returned an unreadable response.") from None
        if not isinstance(data, dict) or data.get("ok") is not True:
            raise TelegramError("Telegram could not complete the request.")
        return data.get("result")

    def pairing_link(self, token: str) -> str:
        bot = self._request("getMe", {})
        if not isinstance(bot, dict):
            raise TelegramError("Telegram did not return the bot profile.")
        usernames = bot.get("active_usernames")
        username = usernames[0] if isinstance(usernames, list) and usernames else bot.get("username")
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_]+", username):
            raise TelegramError("Telegram did not return a valid bot username.")
        return f"https://t.me/{username}?start={token}"

    def wait_for_chat(self, token: str) -> int:
        deadline = monotonic() + PAIRING_TTL_SECONDS
        offset = None
        command = f"/start {token}".encode()
        while (remaining := deadline - monotonic()) > 0:
            payload = {"timeout": min(5, ceil(remaining)), "allowed_updates": ["message"]}
            if offset is not None:
                payload["offset"] = offset
            updates = self._request("getUpdates", payload)
            if not isinstance(updates, list):
                raise TelegramError("Telegram returned unreadable chat updates.")
            if monotonic() >= deadline:
                break
            for update in updates:
                if not isinstance(update, dict) or type(update.get("update_id")) is not int:
                    raise TelegramError("Telegram returned unreadable chat updates.")
                offset = update["update_id"] + 1
                chat_id = _matching_private_chat(update.get("message"), command)
                if chat_id is not None:
                    return chat_id

        raise TelegramError("Pairing timed out. Start registration again for a new link.")

    def send_code(self, chat_id: int, code: str, purpose: str, ttl_seconds: int) -> None:
        result = self._request(
            "sendMessage",
            {
                "chat_id": chat_id,
                "text": f"HERMES {purpose} code: {code}\nValid for {ttl_seconds} seconds. Keep it private.",
                "protect_content": True,
            },
        )
        if not isinstance(result, dict) or type(result.get("message_id")) is not int:
            raise TelegramError("Telegram did not confirm code delivery.")


def _matching_private_chat(message, command: bytes) -> int | None:
    if not isinstance(message, dict) or "forward_origin" in message:
        return None
    chat = message.get("chat")
    sender = message.get("from")
    text = message.get("text")
    if not isinstance(chat, dict) or not isinstance(sender, dict) or not isinstance(text, str):
        return None
    chat_id = chat.get("id")
    if (
        chat.get("type") == "private"
        and type(chat_id) is int
        and chat_id > 0
        and sender.get("id") == chat_id
        and sender.get("is_bot") is False
        and hmac.compare_digest(text.encode(), command)
    ):
        return chat_id
    return None
