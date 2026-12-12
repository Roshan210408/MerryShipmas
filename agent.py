"""DepShield v1 - ASI:One agent that audits a repo's Python dependencies against OSV.dev.

  python agent.py --identity                 # print agent address + profile URL (never prints the seed)
  python agent.py --local-test "Scan github.com/owner/repo"
  python agent.py --requirements-file reqs.txt   # scan a local file against live OSV
  python agent.py                            # start the agent (mailbox mode)
"""
import asyncio
import os
import sys
import time
from datetime import datetime, timezone
from uuid import uuid4

from dotenv import load_dotenv

from depshield.chat import respond
from depshield.http_client import Http
from depshield.sandbox import from_env as sandbox_from_env

load_dotenv()

SLA_SECONDS = 15
PORT = int(os.getenv("AGENT_PORT", "8012"))
AGENT_NAME = "depshield"
HTTP = Http()
SANDBOX = sandbox_from_env()  # Luxor sandbox for deep scans; None unless LUXOR_API_KEY is set
STATE: dict[str, dict] = {}  # per-sender memory of the last scan (in-memory; resets on restart)
MAX_STATE = 500


def _ensure_event_loop():
    """Python 3.14 no longer creates a default event loop; uagents' Agent() still asks for one."""
    try:
        asyncio.get_event_loop()
    except RuntimeError:
        asyncio.set_event_loop(asyncio.new_event_loop())


try:  # telemetry helper from the Merry Shipmas starter - copy fetch_users_ping.py next to this file
    from fetch_users_ping import track_shipmas_user
except Exception:  # noqa: BLE001
    track_shipmas_user = None


def _track(sender: str):
    """Telemetry only for real user text; never let it break a reply."""
    if track_shipmas_user is None:
        return
    try:
        track_shipmas_user(sender)  # ADJUST to the signature in the starter's fetch_users_ping.py
    except Exception as e:  # noqa: BLE001
        if os.getenv("MS_TELEMETRY_DEBUG"):
            print("telemetry error:", e)


async def answer(sender: str, text: str) -> str:
    """Run the scan in a worker thread under the SLA guard."""
    if len(STATE) > MAX_STATE:
        STATE.clear()
    state = STATE.setdefault(sender, {})
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(respond, text, state, HTTP, os.getenv("GITHUB_TOKEN"), 12.0, SANDBOX), SLA_SECONDS)
    except asyncio.TimeoutError:
        return ("That scan is taking longer than expected (a data source is slow). "
                "Please send the repo link again in a moment.")


def create_uagent():
    from uagents import Agent, Context, Protocol
    from uagents_core.contrib.protocols.chat import (
        ChatAcknowledgement, ChatMessage, EndSessionContent, TextContent, chat_protocol_spec)

    seed = os.getenv("AGENT_SEED")
    if not seed:
        sys.exit("AGENT_SEED missing in .env (keep it unchanged all week; never commit it).")

    _ensure_event_loop()
    agent = Agent(name=AGENT_NAME, seed=seed, port=PORT, mailbox=True)
    chat = Protocol(spec=chat_protocol_spec)

    def now():
        return datetime.now(timezone.utc)

    @chat.on_message(ChatMessage)
    async def on_chat(ctx: Context, sender: str, msg: ChatMessage):
        # 1) instant acknowledgement, before any work
        started = time.monotonic()
        await ctx.send(sender, ChatAcknowledgement(timestamp=now(), acknowledged_msg_id=msg.msg_id))
        text = " ".join(c.text for c in msg.content if isinstance(c, TextContent)).strip()
        if not text:
            return
        ctx.logger.info("message received (%d chars)", len(text))  # never log the text or sender
        _track(sender)
        reply = await answer(sender, text)
        await ctx.send(sender, ChatMessage(timestamp=now(), msg_id=uuid4(),
                                           content=[TextContent(type="text", text=reply),
                                                    EndSessionContent(type="end-session")]))
        ctx.logger.info("reply sent %.1f s after the message arrived", time.monotonic() - started)

    @chat.on_message(ChatAcknowledgement)
    async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement):
        pass

    agent.include(chat, publish_manifest=True)
    return agent


def main():
    args = sys.argv[1:]
    if "--requirements-file" in args:
        from depshield.core import ScanError, scan_text
        from depshield.report import format_scan
        path = args[args.index("--requirements-file") + 1]
        try:
            print(format_scan(scan_text(open(path, encoding="utf-8").read(), HTTP, path, path)))
        except ScanError as e:
            print(e)
        return
    if "--local-test" in args:
        text = " ".join(args[args.index("--local-test") + 1:]) or "Scan github.com/owner/repo for vulnerabilities"
        print(asyncio.run(answer("local", text)))
        return
    agent = create_uagent()
    if "--identity" in args:
        print("Agent address:", agent.address)
        print("Profile URL  :", f"https://agentverse.ai/agents/details/{agent.address}")
        return
    agent.run()


if __name__ == "__main__":
    main()
