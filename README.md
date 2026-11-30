# HERMES

**Trust, delivered.**

HERMES is a terminal-based two-factor authentication system for a Network and System Security assignment. It combines a password you know with access to the Telegram account you control. SQLite stores accounts and authentication events locally. Requests is the only direct dependency outside Python's standard library.

## Windows PowerShell setup

### 1. Create a Telegram bot

1. Open Telegram and start a chat with the official [@BotFather](https://t.me/BotFather).
2. Send `/newbot`. Give the bot a display name such as `HERMES 2FA`.
3. Pick a unique username ending in `bot`, such as `HermesYourNameBot`.
4. Keep the API token BotFather returns private. If it is exposed, revoke it in BotFather and configure the replacement token. [Telegram's BotFather guide](https://core.telegram.org/bots/tutorial#obtain-your-bot-token)

Use a dedicated bot for HERMES. Registration uses `getUpdates` and requires a bot with no webhook or other poller. A newly created bot is suitable by default. [Telegram's guide to receiving updates](https://core.telegram.org/bots/faq#how-do-i-get-updates)

### 2. Install and launch

Open an interactive PowerShell terminal in the HERMES repository. Install Python 3.11 or newer and make `python` available on `PATH`, then run these commands. Calling the virtual environment's Python directly avoids changing the PowerShell execution policy.

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:TELEGRAM_BOT_TOKEN = [System.Net.NetworkCredential]::new('', (Read-Host 'Paste the BotFather token' -AsSecureString)).Password
.\.venv\Scripts\python.exe main.py
```

PowerShell masks the token during entry. Set it again when you open a new PowerShell session. `.env.example` documents the environment variable name. HERMES reads the process environment directly. [PowerShell `Read-Host` documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/read-host)

## Authentication workflow

1. **Register.** Select `1`, choose a username with 3–32 letters, digits, or underscores, and enter a password of 12–128 characters twice. Usernames are case-insensitive.
2. **Verify Telegram.** Privately open the temporary pairing link from the terminal and select **Start** in the bot's private chat within two minutes. HERMES matches the random value in Telegram's `/start` update and uses the private chat ID supplied by Telegram. Enter the six-digit code delivered to that chat. HERMES creates the account only after code verification. Each Telegram chat can be linked to one local account. [Telegram bot deep links](https://core.telegram.org/bots/features#deep-linking)
3. **Log in.** Select `2` and enter your username and password. After the password is verified, HERMES sends a fresh OTP to the stored private chat. Enter it in the terminal to complete both factors. The menu returns after success. Select `3` to exit, or press `Ctrl+C` during registration or login to cancel the current operation.

If pairing times out, start registration again for a new link. If code delivery fails, check the network and that the bot is unblocked in Telegram, then retry. If the code expires or reaches its attempt limit, start the flow again to request a fresh code.

## Architecture

| File | Responsibility |
| --- | --- |
| `main.py` | Terminal menu, hidden input via `getpass`, and user messages |
| `auth.py` | Password hashing, registration and login flow, and account lockout |
| `otp.py` | Secure code generation, expiration, attempts, and single-use verification |
| `telegram_bot.py` | Bot identity, private-chat pairing, and delivery via Telegram HTTPS requests |
| `database.py` | SQLite schema, parameterized queries, transactions, and audit events |
| `tests/` | Unit and integration tests using a temporary database and mocked Telegram requests |

The first launch creates `hermes.db` beside `main.py`. The `users` table holds password salts and hashes, verified chat IDs, and lockout state. The `audit_log` table holds UTC timestamps, usernames when applicable, and event names such as `registration_success`, `account_locked`, and `login_telegram_delivery_failed`.

## Security mechanisms

- **Password storage.** PBKDF2-HMAC-SHA256 uses 600,000 iterations and an independent 16-byte random salt for each account. Password hashes are compared with `hmac.compare_digest`. Unknown usernames also go through password derivation before the generic credential error. [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2)
- **OTP lifecycle.** `secrets.randbelow` generates six digits, including leading zeros. The challenge keeps a keyed digest in memory and uses `hmac.compare_digest` to verify it. It closes after success, three incorrect submissions, or 120 seconds from generation. Closing the program discards pending challenges.
- **Lockout.** Five consecutive wrong password or login OTP submissions for an account trigger a five-minute lockout. A complete two-factor login or an elapsed lockout clears the previous failure count. Delivery failures and expired codes do not count as guesses. SQLite persists lockouts across restarts and updates the failure count and audit log in one transaction.
- **Secret handling.** Password and OTP input use hidden prompts. The app displays fixed error messages for Telegram failures and records event names without request details. Git ignores local environment files and SQLite databases, including their sidecar files.

## Limitations

- Telegram delivery depends on connectivity, the bot token, and the linked Telegram account. Anyone with access to that account or an active Telegram session can read the OTP. Telegram codes can be phished. [Telegram Bot API](https://core.telegram.org/bots/api)
- Run one HERMES instance per bot during registration. SQLite relies on your OS file permissions, and someone who can edit the database can tamper with accounts or audit records.
- Successful login demonstrates two-factor verification and returns to the menu. The demo has no session management, password recovery, or Telegram re-binding.

## Run the tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
```

The suite covers password verification, registration and account binding, OTP expiration and replay prevention, the three-attempt limit, persisted lockouts, Telegram delivery failures, and the terminal workflow. All Telegram calls are mocked, so the suite runs without a live bot or token.
