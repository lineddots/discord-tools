# 1x

A minimal Discord bot with `/ping` and `/about` slash commands, built with
[`discord.py`](https://discordpy.readthedocs.io/).

## Setup

1. Create an application and bot in the [Discord Developer Portal](https://discord.com/developers/applications).
   Set the bot's username to **1x** there; Discord controls the account username,
   not the bot code.
2. In the bot's **Installation** settings, enable the `bot` and
   `applications.commands` scopes. Give it permission to send messages, read
   message history, embed links, and ban members, then install it in your
   server. Keep the bot's role above accounts it needs to ban.
3. In the Developer Portal, enable **Server Members Intent** under **Bot** >
   **Privileged Gateway Intents**. The bot uses this to check new joins.
4. Use Python 3.10 or newer and install dependencies:

   ```sh
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

5. Copy `.env.example` to `.env`, replace the example value with the bot token
   and dashboard settings. Both programs load this file automatically. If you
   prefer shell variables, you can export them before starting:

   ```sh
   set -a
   source .env
   set +a
   ```

6. Start the bot:

   ```sh
   python bot.py
   ```

## Web dashboard

The staff dashboard provides blacklist totals, weekly additions, and tools to
add or remove accounts. It uses Discord OAuth2 and checks the user's staff role
against the configured server on every dashboard request.

1. In the Discord Developer Portal, open the bot's application and add the
   exact redirect URI from `DASHBOARD_REDIRECT_URI` under **OAuth2** >
   **Redirects**. For local setup, use
   `http://127.0.0.1:8000/oauth/callback`.
2. Set `DISCORD_CLIENT_ID` and `DISCORD_CLIENT_SECRET` from that application,
   `DISCORD_GUILD_ID` to the server ID, and `DASHBOARD_SECRET_KEY` to a long
   random secret. The bot must be in that server. Use the same `DISCORD_TOKEN`
   as the bot.
3. Start the bot:

   ```sh
   python bot.py
   ```

   This starts both the Discord bot and web dashboard. Open
   <http://127.0.0.1:8000> and sign in with a Discord account that has staff
   role ID `1583871105339494440` in the configured server.

For deployment, serve the dashboard behind HTTPS, use a persistent secret,
set `DASHBOARD_COOKIE_SECURE=true`, and configure `DASHBOARD_REDIRECT_URI` to
the public HTTPS callback URL. Set `DASHBOARD_HOST=0.0.0.0` and
`DASHBOARD_PORT` to the port assigned by your host. Do not expose the dashboard
over plain HTTP.

The bot registers its slash commands on startup. Keep the token private and
never commit `.env`.

Global slash commands may take a little while to appear after the first sync.

## Blacklisted accounts

Blacklist entries are global across every server where the bot is present and
are stored in `blacklisted_accounts.json` by default. Members with bot staff role ID
`1583871105339494440` can use:

- `/blacklist add account_id reason` to add a Discord user ID to the global
  list using a predefined reason.
- `/mass-blacklist-users file category` to scan a UTF-8 text attachment for
  unique Discord user IDs and add them all using one predefined category. Files
  are limited to 1 MiB, and IDs must be 17–20 digits.
- `/blacklist remove account_id` to remove it globally.
- `/blacklist list` to see all globally blacklisted IDs.
- `/announce channel` to post total and current-week blacklist statistics in a
  text channel. The bot edits this post every five minutes, including after a
  restart; only the latest announcement per server is kept up to date.

Predefined blacklist reasons are scam or phishing, spam or unsolicited
advertising, malicious or abusive bot, raid participation, impersonation,
harassment or threats, malware or malicious links, and other policy violation.

To get an account ID, enable **Developer Mode** in Discord's **User Settings** >
**Advanced**, then right-click the account and choose **Copy User ID**.

The total counts all blacklist additions, including accounts later removed.
The weekly count is additions since Monday at 00:00 UTC. Existing per-server
files are merged automatically; duplicate active accounts become one global
entry, while historical additions are retained in the totals. Dates in the
oldest file format are unknown and do not count toward the weekly number. The
staff role must exist in the server where a command is used.

When a listed account joins any server where 1x is present, 1x attempts to ban
it there. The bot needs the **Ban Members** permission and a role higher than
the joining account in each server. For persistent hosting, keep the blacklist
file on durable storage; set `BLACKLIST_PATH` to use a different file location.