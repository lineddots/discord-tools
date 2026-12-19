# 1x

A minimal Discord bot with `/ping` and `/about` slash commands, built with
[`discord.py`](https://discordpy.readthedocs.io/).

## Setup

1. Create an application and bot in the [Discord Developer Portal](https://discord.com/developers/applications).
   Set the bot's username to **1x** there; Discord controls the account username,
   not the bot code.
2. In the bot's **Installation** settings, enable the `bot` and
   `applications.commands` scopes. Give it permission to send messages,
   embed links, and ban members, then install it in your server. Keep the bot's
   role above accounts it needs to ban.
3. In the Developer Portal, enable **Server Members Intent** under **Bot** >
   **Privileged Gateway Intents**. The bot uses this to check new joins.
4. Use Python 3.10 or newer and install dependencies:

   ```sh
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

5. Copy `.env.example` to `.env`, replace the example value with the bot token
   from the Developer Portal, then export it in your shell:

   ```sh
   set -a
   source .env
   set +a
   ```

6. Start the bot:

   ```sh
   python bot.py
   ```

The bot registers its slash commands on startup. Keep the token private and
never commit `.env`.

Global slash commands may take a little while to appear after the first sync.

## Blacklisted accounts

Blacklist entries are per-server and are stored in
`blacklisted_accounts.json` by default. Members with bot staff role ID
`1583864939184005140` can use:

- `/blacklist add account_id reason` to add a Discord user ID.
- `/blacklist remove account_id` to remove it.
- `/blacklist list` to see the IDs in that server's list.
- `/announce channel` to post total and current-week blacklist statistics in a
  text channel.

To get an account ID, enable **Developer Mode** in Discord's **User Settings** >
**Advanced**, then right-click the account and choose **Copy User ID**.

The total counts all blacklist additions, including accounts later removed.
The weekly count is additions since Monday at 00:00 UTC. Older blacklist files
are migrated automatically; existing entries count toward the total, but their
old add dates are unknown and do not count toward the weekly number. The staff
role must exist in the server where the command is used.

When a listed account joins, 1x attempts to ban it from that server. The bot
needs the **Ban Members** permission and a role higher than the joining
account. For persistent hosting, keep the blacklist file on durable storage;
set `BLACKLIST_PATH` to use a different file location.