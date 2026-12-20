import json
import logging
import os
import re
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, TypedDict

import discord
import portalocker
from discord import app_commands
from discord.ext import commands, tasks
from dotenv import load_dotenv


load_dotenv(Path(__file__).with_name(".env"))


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("1x")
ACCOUNT_ID_PATTERN = re.compile(r"[0-9]{17,20}")
ACCOUNT_ID_SCAN_PATTERN = re.compile(r"(?<![0-9])[0-9]{17,20}(?![0-9])")
MAX_BLACKLIST_UPLOAD_SIZE = 1024 * 1024
BOT_STAFF_ROLE_ID = 1583871105339494440
BLACKLIST_REASONS = (
    "Scam or phishing",
    "Spam or unsolicited advertising",
    "Malicious or abusive bot",
    "Raid participation",
    "Impersonation",
    "Harassment or threats",
    "Malware or malicious links",
    "Other policy violation",
)


class BlacklistEntry(TypedDict):
    reason: str
    added_at: str | None


class BlacklistEvent(TypedDict):
    account_id: str
    added_at: str | None


class BlacklistAnnouncement(TypedDict):
    channel_id: str
    message_id: str


class GuildBlacklist(TypedDict):
    accounts: dict[str, BlacklistEntry]
    history: list[BlacklistEvent]


class BlacklistData(TypedDict):
    version: int
    accounts: dict[str, BlacklistEntry]
    history: list[BlacklistEvent]
    announcements: dict[str, BlacklistAnnouncement]


class AccountBlacklist:
    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def _locked(self) -> Iterator[None]:
        lock_path = self.path.with_name(f"{self.path.name}.lock")
        try:
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            with portalocker.Lock(str(lock_path), mode="a", timeout=10):
                yield
        except (OSError, portalocker.exceptions.LockException) as exc:
            raise RuntimeError(f"Could not lock blacklist file {self.path}") from exc

    @staticmethod
    def _valid_timestamp(value: object) -> bool:
        if value is None:
            return True
        if not isinstance(value, str):
            return False
        try:
            timestamp = datetime.fromisoformat(value)
        except ValueError:
            return False
        return timestamp.tzinfo is not None and timestamp.utcoffset() is not None

    def _read_legacy(self, data: dict[object, object]) -> BlacklistData:
        guilds: dict[str, GuildBlacklist] = {}
        for guild_id, old_accounts in data.items():
            if (
                not isinstance(guild_id, str)
                or ACCOUNT_ID_PATTERN.fullmatch(guild_id) is None
                or not isinstance(old_accounts, dict)
            ):
                raise RuntimeError(f"Blacklist file {self.path} has an invalid format")

            accounts: dict[str, BlacklistEntry] = {}
            history: list[BlacklistEvent] = []
            for account_id, reason in old_accounts.items():
                if (
                    not isinstance(account_id, str)
                    or ACCOUNT_ID_PATTERN.fullmatch(account_id) is None
                    or not isinstance(reason, str)
                ):
                    raise RuntimeError(
                        f"Blacklist file {self.path} has an invalid format"
                    )
                accounts[account_id] = {"reason": reason, "added_at": None}
                history.append({"account_id": account_id, "added_at": None})
            guilds[guild_id] = {"accounts": accounts, "history": history}
        return self._merge_guilds(guilds)

    @staticmethod
    def _merge_guilds(guilds: dict[str, GuildBlacklist]) -> BlacklistData:
        accounts: dict[str, BlacklistEntry] = {}
        history: list[BlacklistEvent] = []
        for guild_data in guilds.values():
            for account_id, entry in guild_data["accounts"].items():
                existing = accounts.get(account_id)
                added_at = entry["added_at"]
                existing_added_at = existing["added_at"] if existing else None
                if existing is None or (
                    added_at is not None
                    and (
                        existing_added_at is None
                        or datetime.fromisoformat(added_at)
                        >= datetime.fromisoformat(existing_added_at)
                    )
                ):
                    accounts[account_id] = dict(entry)
            history.extend(dict(event) for event in guild_data["history"])
        return {
            "version": 4,
            "accounts": accounts,
            "history": history,
            "announcements": {},
        }

    def _read(self) -> BlacklistData:
        try:
            contents = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {
                "version": 4,
                "accounts": {},
                "history": [],
                "announcements": {},
            }
        except OSError as exc:
            raise RuntimeError(f"Could not read blacklist file {self.path}") from exc

        try:
            data = json.loads(contents)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Could not read blacklist file {self.path}") from exc

        if not isinstance(data, dict):
            raise RuntimeError(f"Blacklist file {self.path} has an invalid format")

        if "version" not in data:
            return self._read_legacy(data)
        version = data.get("version")
        if version == 2 and isinstance(data.get("guilds"), dict):
            guilds: dict[str, GuildBlacklist] = {}
            for guild_id, guild_data in data["guilds"].items():
                if (
                    not isinstance(guild_id, str)
                    or ACCOUNT_ID_PATTERN.fullmatch(guild_id) is None
                    or not isinstance(guild_data, dict)
                    or not isinstance(guild_data.get("accounts"), dict)
                    or not isinstance(guild_data.get("history"), list)
                ):
                    raise RuntimeError(
                        f"Blacklist file {self.path} has an invalid format"
                    )

                accounts: dict[str, BlacklistEntry] = {}
                for account_id, entry in guild_data["accounts"].items():
                    if (
                        not isinstance(account_id, str)
                        or ACCOUNT_ID_PATTERN.fullmatch(account_id) is None
                        or not isinstance(entry, dict)
                        or not isinstance(entry.get("reason"), str)
                        or not self._valid_timestamp(entry.get("added_at"))
                    ):
                        raise RuntimeError(
                            f"Blacklist file {self.path} has an invalid format"
                        )
                    accounts[account_id] = {
                        "reason": entry["reason"],
                        "added_at": entry["added_at"],
                    }

                history: list[BlacklistEvent] = []
                for event in guild_data["history"]:
                    if (
                        not isinstance(event, dict)
                        or not isinstance(event.get("account_id"), str)
                        or ACCOUNT_ID_PATTERN.fullmatch(event["account_id"]) is None
                        or not self._valid_timestamp(event.get("added_at"))
                    ):
                        raise RuntimeError(
                            f"Blacklist file {self.path} has an invalid format"
                        )
                    history.append(
                        {
                            "account_id": event["account_id"],
                            "added_at": event["added_at"],
                        }
                    )
                guilds[guild_id] = {"accounts": accounts, "history": history}
            return self._merge_guilds(guilds)

        if (
            version not in {3, 4}
            or not isinstance(data.get("accounts"), dict)
            or not isinstance(data.get("history"), list)
        ):
            raise RuntimeError(f"Blacklist file {self.path} has an invalid format")

        accounts: dict[str, BlacklistEntry] = {}
        for account_id, entry in data["accounts"].items():
            if (
                not isinstance(account_id, str)
                or ACCOUNT_ID_PATTERN.fullmatch(account_id) is None
                or not isinstance(entry, dict)
                or not isinstance(entry.get("reason"), str)
                or not self._valid_timestamp(entry.get("added_at"))
            ):
                raise RuntimeError(f"Blacklist file {self.path} has an invalid format")
            accounts[account_id] = {
                "reason": entry["reason"],
                "added_at": entry["added_at"],
            }

        history: list[BlacklistEvent] = []
        for event in data["history"]:
            if (
                not isinstance(event, dict)
                or not isinstance(event.get("account_id"), str)
                or ACCOUNT_ID_PATTERN.fullmatch(event["account_id"]) is None
                or not self._valid_timestamp(event.get("added_at"))
            ):
                raise RuntimeError(f"Blacklist file {self.path} has an invalid format")
            history.append(
                {
                    "account_id": event["account_id"],
                    "added_at": event["added_at"],
                }
            )
        announcements: dict[str, BlacklistAnnouncement] = {}
        if version == 4:
            saved_announcements = data.get("announcements")
            if not isinstance(saved_announcements, dict):
                raise RuntimeError(
                    f"Blacklist file {self.path} has an invalid format"
                )
            for guild_id, announcement in saved_announcements.items():
                if (
                    not isinstance(guild_id, str)
                    or ACCOUNT_ID_PATTERN.fullmatch(guild_id) is None
                    or not isinstance(announcement, dict)
                    or not isinstance(announcement.get("channel_id"), str)
                    or ACCOUNT_ID_PATTERN.fullmatch(announcement["channel_id"])
                    is None
                    or not isinstance(announcement.get("message_id"), str)
                    or ACCOUNT_ID_PATTERN.fullmatch(announcement["message_id"])
                    is None
                ):
                    raise RuntimeError(
                        f"Blacklist file {self.path} has an invalid format"
                    )
                announcements[guild_id] = {
                    "channel_id": announcement["channel_id"],
                    "message_id": announcement["message_id"],
                }

        return {
            "version": 4,
            "accounts": accounts,
            "history": history,
            "announcements": announcements,
        }

    def _write(self, data: BlacklistData) -> None:
        temporary_path: Path | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)
                json.dump(data, temporary_file, indent=2, sort_keys=True)
                temporary_file.write("\n")
            os.replace(temporary_path, self.path)
        except OSError as exc:
            raise RuntimeError(f"Could not write blacklist file {self.path}") from exc
        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError as exc:
                    raise RuntimeError(
                        f"Could not clean up temporary blacklist file {temporary_path}"
                    ) from exc

    def add(self, account_id: str, reason: str) -> None:
        with self._locked():
            data = self._read()
            if account_id in data["accounts"]:
                raise ValueError("That account is already globally blacklisted")
            added_at = datetime.now(timezone.utc).isoformat()
            data["accounts"][account_id] = {
                "reason": reason,
                "added_at": added_at,
            }
            data["history"].append(
                {"account_id": account_id, "added_at": added_at}
            )
            self._write(data)

    def add_many(self, account_ids: list[str], reason: str) -> tuple[int, int]:
        with self._locked():
            data = self._read()
            added_at = datetime.now(timezone.utc).isoformat()
            added = 0
            already_blacklisted = 0
            for account_id in account_ids:
                if account_id in data["accounts"]:
                    already_blacklisted += 1
                    continue
                data["accounts"][account_id] = {
                    "reason": reason,
                    "added_at": added_at,
                }
                data["history"].append(
                    {"account_id": account_id, "added_at": added_at}
                )
                added += 1
            if added:
                self._write(data)
            return added, already_blacklisted

    def remove(self, account_id: str) -> bool:
        with self._locked():
            data = self._read()
            if account_id not in data["accounts"]:
                return False
            del data["accounts"][account_id]
            self._write(data)
            return True

    def get_reason(self, account_id: int) -> str | None:
        entry = self._read()["accounts"].get(str(account_id))
        return entry["reason"] if entry is not None else None

    def list_accounts(self) -> dict[str, str]:
        accounts = self._read()["accounts"]
        return {
            account_id: entry["reason"]
            for account_id, entry in accounts.items()
        }

    def list_entries(self) -> dict[str, BlacklistEntry]:
        return dict(self._read()["accounts"])

    def stats(
        self,
        now: datetime | None = None,
    ) -> tuple[int, int]:
        current_time = now or datetime.now(timezone.utc)
        if current_time.tzinfo is None or current_time.utcoffset() is None:
            raise ValueError("Stats time must include a timezone")
        current_time = current_time.astimezone(timezone.utc)
        week_start = current_time.replace(
            hour=0,
            minute=0,
            second=0,
            microsecond=0,
        ) - timedelta(days=current_time.weekday())

        history = self._read()["history"]

        total = len(history)
        this_week = sum(
            1
            for event in history
            if event["added_at"] is not None
            and week_start
            <= datetime.fromisoformat(event["added_at"]).astimezone(timezone.utc)
            <= current_time
        )
        return total, this_week

    def list_announcements(self) -> dict[str, BlacklistAnnouncement]:
        return dict(self._read()["announcements"])

    def set_announcement(
        self,
        guild_id: int,
        channel_id: int,
        message_id: int,
    ) -> None:
        with self._locked():
            data = self._read()
            data["announcements"][str(guild_id)] = {
                "channel_id": str(channel_id),
                "message_id": str(message_id),
            }
            self._write(data)

    def remove_announcement(self, guild_id: int, message_id: int) -> None:
        with self._locked():
            data = self._read()
            guild_key = str(guild_id)
            announcement = data["announcements"].get(guild_key)
            if (
                announcement is None
                or announcement["message_id"] != str(message_id)
            ):
                return
            del data["announcements"][guild_key]
            self._write(data)


blacklist_store = AccountBlacklist(
    Path(os.getenv("BLACKLIST_PATH", "blacklisted_accounts.json"))
)


class OneXBot(commands.Bot):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        intents.members = True
        super().__init__(
            command_prefix=commands.when_mentioned,
            intents=intents,
            activity=discord.Game(name="/about"),
        )

    async def setup_hook(self) -> None:
        synced = await self.tree.sync()
        logger.info("Synced %d slash command(s)", len(synced))
        if not refresh_blacklist_statistics.is_running():
            refresh_blacklist_statistics.start()


bot = OneXBot()


def blacklist_statistics_embed() -> discord.Embed:
    total, this_week = blacklist_store.stats()
    embed = discord.Embed(
        title="1x Blacklist Statistics",
        description=(
            f"**Total blacklist additions:** {total:,}\n"
            f"**Blacklist additions this week:** {this_week:,}"
        ),
        color=discord.Color.blurple(),
        timestamp=discord.utils.utcnow(),
    )
    embed.set_footer(text="Global stats • Auto-refreshes every 5 minutes")
    return embed


@tasks.loop(minutes=5)
async def refresh_blacklist_statistics() -> None:
    try:
        announcements = blacklist_store.list_announcements()
        if not announcements:
            return
        embed = blacklist_statistics_embed()
    except RuntimeError:
        logger.exception("Could not read global blacklist statistics")
        return

    for guild_id, announcement in announcements.items():
        channel_id = int(announcement["channel_id"])
        message_id = int(announcement["message_id"])
        try:
            channel = bot.get_channel(channel_id)
            if channel is None:
                channel = await bot.fetch_channel(channel_id)
            if not isinstance(channel, discord.TextChannel):
                logger.error(
                    "Saved stats announcement channel %s is not a text channel",
                    channel_id,
                )
                continue
            message = await channel.fetch_message(message_id)
            await message.edit(
                embed=embed,
                allowed_mentions=discord.AllowedMentions.none(),
            )
        except discord.NotFound:
            logger.info(
                "Removing deleted stats announcement for guild %s",
                guild_id,
            )
            try:
                blacklist_store.remove_announcement(int(guild_id), message_id)
            except RuntimeError:
                logger.exception(
                    "Could not remove deleted stats announcement for guild %s",
                    guild_id,
                )
        except discord.Forbidden:
            logger.warning(
                "Cannot refresh stats announcement %s in channel %s; "
                "check view-channel and read-message-history permissions",
                message_id,
                channel_id,
            )
        except discord.HTTPException:
            logger.exception(
                "Could not refresh stats announcement %s in channel %s",
                message_id,
                channel_id,
            )


@refresh_blacklist_statistics.before_loop
async def wait_for_bot_ready() -> None:
    await bot.wait_until_ready()


blacklist = app_commands.Group(
    name="blacklist",
    description="Manage the global account blacklist.",
    guild_only=True,
)


@bot.tree.command(name="ping", description="Check whether 1x is responding.")
async def ping(interaction: discord.Interaction) -> None:
    latency_ms = round(bot.latency * 1000)
    await interaction.response.send_message(f"Pong! `{latency_ms} ms`")


@bot.tree.command(name="about", description="Learn about 1x.")
async def about(interaction: discord.Interaction) -> None:
    embed = discord.Embed(
        title="1x",
        description="A small, friendly Discord bot.",
        color=discord.Color.blurple(),
    )
    await interaction.response.send_message(embed=embed)


async def require_bot_staff(interaction: discord.Interaction) -> int | None:
    if (
        interaction.guild is None
        or not isinstance(interaction.user, discord.Member)
        or not any(
            role.id == BOT_STAFF_ROLE_ID for role in interaction.user.roles
        )
    ):
        await interaction.response.send_message(
            "Only members with the bot staff role can use this command.",
            ephemeral=True,
        )
        return None
    return interaction.guild.id


@blacklist.command(name="add", description="Add an account to the global blacklist.")
@app_commands.choices(
    reason=[
        app_commands.Choice(name=reason, value=reason)
        for reason in BLACKLIST_REASONS
    ]
)
@app_commands.describe(
    account_id="The account's numeric Discord user ID",
    reason="Choose a reason from the predefined list",
)
async def blacklist_add(
    interaction: discord.Interaction,
    account_id: str,
    reason: app_commands.Choice[str],
) -> None:
    if await require_bot_staff(interaction) is None:
        return
    if ACCOUNT_ID_PATTERN.fullmatch(account_id) is None:
        await interaction.response.send_message(
            "Enter a valid Discord user ID (17–20 digits).",
            ephemeral=True,
        )
        return

    try:
        blacklist_store.add(account_id, reason.value)
    except ValueError as exc:
        await interaction.response.send_message(str(exc), ephemeral=True)
    except RuntimeError:
        logger.exception("Could not add account to the global blacklist")
        await interaction.response.send_message(
            "The blacklist could not be updated. Check the bot's logs and storage.",
            ephemeral=True,
        )
    else:
        await interaction.response.send_message(
            f"Account `{account_id}` was added to the global blacklist.",
            ephemeral=True,
        )


@bot.tree.command(
    name="mass-blacklist-users",
    description="Blacklist every user ID found in an uploaded text file.",
)
@app_commands.choices(
    category=[
        app_commands.Choice(name=reason, value=reason)
        for reason in BLACKLIST_REASONS
    ]
)
@app_commands.describe(
    file="A UTF-8 text file containing Discord user IDs",
    category="Choose the blacklist category for all matched users",
)
async def mass_blacklist_users(
    interaction: discord.Interaction,
    file: discord.Attachment,
    category: app_commands.Choice[str],
) -> None:
    if await require_bot_staff(interaction) is None:
        return
    if file.size > MAX_BLACKLIST_UPLOAD_SIZE:
        await interaction.response.send_message(
            "The file must be no larger than 1 MiB.",
            ephemeral=True,
        )
        return

    await interaction.response.defer(ephemeral=True, thinking=True)
    try:
        contents = await file.read()
    except discord.HTTPException:
        logger.exception("Could not read mass blacklist attachment")
        await interaction.followup.send(
            "The attachment could not be downloaded. Please try again.",
            ephemeral=True,
        )
        return

    if len(contents) > MAX_BLACKLIST_UPLOAD_SIZE:
        await interaction.followup.send(
            "The file must be no larger than 1 MiB.",
            ephemeral=True,
        )
        return
    try:
        text = contents.decode("utf-8")
    except UnicodeDecodeError:
        await interaction.followup.send(
            "Upload a UTF-8 text file containing the user IDs.",
            ephemeral=True,
        )
        return

    account_ids = list(dict.fromkeys(ACCOUNT_ID_SCAN_PATTERN.findall(text)))
    if not account_ids:
        await interaction.followup.send(
            "No valid Discord user IDs (17–20 digits) were found in the file.",
            ephemeral=True,
        )
        return

    try:
        added, already_blacklisted = blacklist_store.add_many(
            account_ids,
            category.value,
        )
    except RuntimeError:
        logger.exception("Could not mass-add accounts to the global blacklist")
        await interaction.followup.send(
            "The blacklist could not be updated. Check the bot's logs and storage.",
            ephemeral=True,
        )
        return

    await interaction.followup.send(
        f"Mass blacklist complete: {added} added, "
        f"{already_blacklisted} already blacklisted "
        f"({len(account_ids)} unique user IDs found).",
        ephemeral=True,
    )


@blacklist.command(
    name="remove",
    description="Remove an account from the global blacklist.",
)
@app_commands.describe(account_id="The account's numeric Discord user ID")
async def blacklist_remove(
    interaction: discord.Interaction,
    account_id: str,
) -> None:
    if await require_bot_staff(interaction) is None:
        return
    if ACCOUNT_ID_PATTERN.fullmatch(account_id) is None:
        await interaction.response.send_message(
            "Enter a valid Discord user ID (17–20 digits).",
            ephemeral=True,
        )
        return

    try:
        removed = blacklist_store.remove(account_id)
    except RuntimeError:
        logger.exception("Could not remove account from the global blacklist")
        await interaction.response.send_message(
            "The blacklist could not be updated. Check the bot's logs and storage.",
            ephemeral=True,
        )
        return

    message = (
        f"Account `{account_id}` was removed from the global blacklist."
        if removed
        else f"Account `{account_id}` was not on the global blacklist."
    )
    await interaction.response.send_message(message, ephemeral=True)


@blacklist.command(name="list", description="List globally blacklisted accounts.")
async def blacklist_list(interaction: discord.Interaction) -> None:
    if await require_bot_staff(interaction) is None:
        return
    try:
        accounts = blacklist_store.list_accounts()
    except RuntimeError:
        logger.exception("Could not read the global blacklist")
        await interaction.response.send_message(
            "The blacklist could not be read. Check the bot's logs and storage.",
            ephemeral=True,
        )
        return

    if not accounts:
        await interaction.response.send_message(
            "The global blacklist is empty.",
            ephemeral=True,
        )
        return

    account_ids = sorted(accounts)
    displayed_ids = account_ids[:80]
    listing = "\n".join(f"`{account_id}`" for account_id in displayed_ids)
    if len(account_ids) > len(displayed_ids):
        listing += f"\n…and {len(account_ids) - len(displayed_ids)} more."
    await interaction.response.send_message(
        f"**Globally blacklisted accounts ({len(account_ids)}):**\n{listing}",
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@bot.tree.command(
    name="announce",
    description="Post blacklist totals to a channel.",
)
@app_commands.guild_only()
@app_commands.describe(
    channel="The text channel where the announcement will be posted",
)
async def announce(
    interaction: discord.Interaction,
    channel: discord.TextChannel,
) -> None:
    guild_id = await require_bot_staff(interaction)
    if guild_id is None:
        return
    if channel.guild.id != guild_id:
        await interaction.response.send_message(
            "Choose a text channel from this server.",
            ephemeral=True,
        )
        return

    try:
        embed = blacklist_statistics_embed()
    except RuntimeError:
        logger.exception("Could not read blacklist statistics for guild %s", guild_id)
        await interaction.response.send_message(
            "Blacklist statistics could not be read. Check the bot's logs and storage.",
            ephemeral=True,
        )
        return

    await interaction.response.defer(ephemeral=True)
    try:
        message = await channel.send(
            embed=embed,
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except discord.HTTPException:
        logger.exception(
            "Could not post an announcement to channel %s in guild %s",
            channel.id,
            guild_id,
        )
        await interaction.followup.send(
            "The announcement could not be posted. Check the bot's channel permissions.",
            ephemeral=True,
        )
        return

    try:
        blacklist_store.set_announcement(guild_id, channel.id, message.id)
    except RuntimeError:
        logger.exception(
            "Could not save stats announcement reference for guild %s",
            guild_id,
        )
        await interaction.followup.send(
            "The announcement was posted, but automatic refresh could not be saved.",
            ephemeral=True,
        )
        return

    await interaction.followup.send(
        f"Announcement posted in {channel.mention}; it refreshes every 5 minutes.",
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@bot.event
async def on_member_join(member: discord.Member) -> None:
    try:
        reason = blacklist_store.get_reason(member.id)
    except RuntimeError:
        logger.exception(
            "Could not check the blacklist for a joining account in guild %s",
            member.guild.id,
        )
        return

    if reason is None:
        return

    try:
        await member.guild.ban(
            member,
            reason=f"1x blacklist match: {reason[:450]}",
        )
    except discord.HTTPException:
        logger.exception(
            "Could not ban blacklisted account %s from guild %s",
            member.id,
            member.guild.id,
        )
        return

    logger.info(
        "Banned blacklisted account %s from guild %s",
        member.id,
        member.guild.id,
    )


bot.tree.add_command(blacklist)


def main() -> None:
    token = os.getenv("DISCORD_TOKEN")
    if not token:
        raise SystemExit(
            "DISCORD_TOKEN is not set. Copy .env.example to .env and add your bot token."
        )

    from dashboard import run_dashboard

    threading.Thread(
        target=run_dashboard,
        name="1x-dashboard",
        daemon=True,
    ).start()
    bot.run(token, log_handler=None)


if __name__ == "__main__":
    main()
