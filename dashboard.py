import hmac
import logging
import os
import secrets
from functools import wraps
from typing import Any, Callable, TypeVar, cast
from urllib.parse import urlencode

import requests
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from waitress import serve

from bot import (
    ACCOUNT_ID_PATTERN,
    BLACKLIST_REASONS,
    BOT_STAFF_ROLE_ID,
    blacklist_store,
)


logger = logging.getLogger("1x.dashboard")
DISCORD_API = "https://discord.com/api/v10"
ViewFunction = TypeVar("ViewFunction", bound=Callable[..., Any])


def create_app(config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("DASHBOARD_SECRET_KEY"),
        DISCORD_TOKEN=os.getenv("DISCORD_TOKEN"),
        DISCORD_CLIENT_ID=os.getenv("DISCORD_CLIENT_ID"),
        DISCORD_CLIENT_SECRET=os.getenv("DISCORD_CLIENT_SECRET"),
        DISCORD_GUILD_ID=os.getenv("DISCORD_GUILD_ID"),
        DISCORD_REDIRECT_URI=os.getenv(
            "DASHBOARD_REDIRECT_URI",
            "http://127.0.0.1:8000/oauth/callback",
        ),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("DASHBOARD_COOKIE_SECURE", "true").lower()
        not in {"0", "false", "no"},
        PERMANENT_SESSION_LIFETIME=1800,
    )
    if config:
        app.config.update(config)

    required = (
        "SECRET_KEY",
        "DISCORD_TOKEN",
        "DISCORD_CLIENT_ID",
        "DISCORD_CLIENT_SECRET",
        "DISCORD_GUILD_ID",
        "DISCORD_REDIRECT_URI",
    )
    missing = [key for key in required if not app.config.get(key)]
    if missing:
        raise RuntimeError(
            "Missing dashboard configuration: " + ", ".join(missing)
        )
    if not str(app.config["DISCORD_GUILD_ID"]).isdigit():
        raise RuntimeError("DISCORD_GUILD_ID must be a numeric Discord server ID")

    def discord_get(path: str) -> requests.Response:
        return requests.get(
            f"{DISCORD_API}{path}",
            headers={"Authorization": f"Bot {app.config['DISCORD_TOKEN']}"},
            timeout=10,
        )

    def user_has_staff_role(user_id: str) -> bool:
        response = discord_get(
            f"/guilds/{app.config['DISCORD_GUILD_ID']}/members/{user_id}"
        )
        if response.status_code in {403, 404}:
            return False
        response.raise_for_status()
        member = response.json()
        roles = member.get("roles") if isinstance(member, dict) else None
        return isinstance(roles, list) and str(BOT_STAFF_ROLE_ID) in roles

    def staff_required(view: ViewFunction) -> ViewFunction:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            user_id = session.get("user_id")
            if not isinstance(user_id, str):
                return redirect(url_for("login"))
            try:
                authorized = user_has_staff_role(user_id)
            except requests.RequestException:
                logger.exception("Could not verify dashboard staff authorization")
                abort(503, description="Could not verify your staff role with Discord.")
            if not authorized:
                session.clear()
                flash("You no longer have the required staff role.", "error")
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return cast(ViewFunction, wrapped)

    def validate_csrf() -> None:
        token = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if (
            not isinstance(expected, str)
            or not expected
            or not hmac.compare_digest(token, expected)
        ):
            abort(400, description="Invalid form token. Reload the page and try again.")

    @app.get("/")
    def index() -> Any:
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    @app.get("/login")
    def login() -> Any:
        state = secrets.token_urlsafe(32)
        session["oauth_state"] = state
        query = urlencode(
            {
                "client_id": app.config["DISCORD_CLIENT_ID"],
                "redirect_uri": app.config["DISCORD_REDIRECT_URI"],
                "response_type": "code",
                "scope": "identify",
                "state": state,
            }
        )
        return redirect(f"https://discord.com/oauth2/authorize?{query}")

    @app.get("/oauth/callback")
    def oauth_callback() -> Any:
        state = session.pop("oauth_state", None)
        returned_state = request.args.get("state", "")
        code = request.args.get("code")
        if (
            not isinstance(state, str)
            or not returned_state
            or not hmac.compare_digest(state, returned_state)
        ):
            abort(
                400,
                description="OAuth state did not match. Please try logging in again.",
            )
        if not code:
            flash("Discord authorization was not completed.", "error")
            return redirect(url_for("index"))

        try:
            token_response = requests.post(
                f"{DISCORD_API}/oauth2/token",
                data={
                    "client_id": app.config["DISCORD_CLIENT_ID"],
                    "client_secret": app.config["DISCORD_CLIENT_SECRET"],
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": app.config["DISCORD_REDIRECT_URI"],
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=10,
            )
            token_response.raise_for_status()
            access_token = token_response.json()["access_token"]
            user_response = requests.get(
                f"{DISCORD_API}/users/@me",
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=10,
            )
            user_response.raise_for_status()
            user = user_response.json()
        except (requests.RequestException, KeyError, ValueError):
            logger.exception("Discord OAuth login failed")
            abort(502, description="Discord login failed. Please try again.")

        user_id = user.get("id") if isinstance(user, dict) else None
        if not isinstance(user_id, str) or not user_id.isdigit():
            abort(502, description="Discord returned an invalid user profile.")
        try:
            authorized = user_has_staff_role(user_id)
        except requests.RequestException:
            logger.exception("Could not verify dashboard staff authorization")
            abort(503, description="Could not verify your staff role with Discord.")
        if not authorized:
            flash("You need the bot staff role to access this dashboard.", "error")
            return redirect(url_for("index"))

        session.clear()
        session.permanent = True
        session["user_id"] = user_id
        session["username"] = str(
            user.get("global_name") or user.get("username") or "Staff"
        )
        session["csrf_token"] = secrets.token_urlsafe(32)
        return redirect(url_for("dashboard"))

    @app.get("/dashboard")
    @staff_required
    def dashboard() -> Any:
        try:
            total, this_week = blacklist_store.stats()
            accounts = blacklist_store.list_entries()
        except RuntimeError:
            logger.exception("Could not read dashboard blacklist data")
            abort(503, description="Blacklist storage could not be read.")
        return render_template(
            "dashboard.html",
            username=session.get("username", "Staff"),
            total=total,
            this_week=this_week,
            accounts=sorted(accounts.items(), reverse=True),
            blacklist_reasons=BLACKLIST_REASONS,
            csrf_token=session["csrf_token"],
        )

    @app.post("/blacklist/add")
    @staff_required
    def add_account() -> Any:
        validate_csrf()
        account_id = request.form.get("account_id", "").strip()
        reason = request.form.get("reason", "")
        if ACCOUNT_ID_PATTERN.fullmatch(account_id) is None:
            flash("Enter a valid Discord user ID (17–20 digits).", "error")
            return redirect(url_for("dashboard"))
        if reason not in BLACKLIST_REASONS:
            flash("Choose a reason from the predefined list.", "error")
            return redirect(url_for("dashboard"))

        try:
            blacklist_store.add(
                account_id,
                reason,
            )
        except ValueError as exc:
            flash(str(exc), "error")
        except RuntimeError:
            logger.exception("Could not add dashboard blacklist entry")
            abort(503, description="Blacklist storage could not be updated.")
        else:
            flash(f"Account {account_id} was added to the blacklist.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/blacklist/remove")
    @staff_required
    def remove_account() -> Any:
        validate_csrf()
        account_id = request.form.get("account_id", "").strip()
        if ACCOUNT_ID_PATTERN.fullmatch(account_id) is None:
            flash("The account ID is invalid.", "error")
            return redirect(url_for("dashboard"))
        try:
            removed = blacklist_store.remove(account_id)
        except RuntimeError:
            logger.exception("Could not remove dashboard blacklist entry")
            abort(503, description="Blacklist storage could not be updated.")
        if removed:
            flash(
                f"Account {account_id} was removed from the active blacklist.",
                "success",
            )
        else:
            flash(f"Account {account_id} is not on the active blacklist.", "error")
        return redirect(url_for("dashboard"))

    @app.post("/logout")
    def logout() -> Any:
        validate_csrf()
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("index"))

    return app


def run_dashboard() -> None:
    try:
        dashboard_app = create_app()
    except RuntimeError as exc:
        logger.error("Dashboard could not start: %s", exc)
        return

    host = os.getenv("DASHBOARD_HOST", "127.0.0.1")
    try:
        port = int(os.getenv("DASHBOARD_PORT", "8000"))
    except ValueError:
        logger.error("DASHBOARD_PORT must be a number")
        return
    if not 1 <= port <= 65535:
        logger.error("DASHBOARD_PORT must be between 1 and 65535")
        return

    logger.info("Starting dashboard on %s:%d", host, port)
    try:
        serve(dashboard_app, host=host, port=port)
    except OSError:
        logger.exception("Dashboard server failed to start")


if __name__ == "__main__":
    run_dashboard()
