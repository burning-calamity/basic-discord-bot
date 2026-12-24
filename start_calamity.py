#!/usr/bin/env python3
"""Start the CALAMITY Discord Activity bot and a temporary Cloudflare tunnel.
Place this file next to the Activity package's discord_bot_full.py and .env.
Run with the same Python environment as the bot. Ctrl+C stops both processes.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parent
BOT = ROOT / "discord_bot_full.py"
LINK_FILE = ROOT / "calamity_tunnel_url.txt"
URL_RE = re.compile(r"https://[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.trycloudflare\.com\b", re.I)
LOCAL_OPENER = build_opener(ProxyHandler({}))


def say(message: str = "") -> None:
    print(message, flush=True)


def read_settings() -> int:
    for path in (BOT, ROOT / "activity_backend.py"):
        if not path.is_file():
            raise RuntimeError(f"Missing {path.name}. Extract the Discord Activity ZIP into this folder first.")
    if "ENABLE_ACTIVITY" not in BOT.read_text(encoding="utf-8-sig"):
        raise RuntimeError("discord_bot_full.py does not appear to be the Activity version. Use the bot from the Activity ZIP.")
    from activity_build import verify_build
    verify_build(ROOT / "activity")
    try:
        from dotenv import dotenv_values
    except ImportError as exc:
        raise RuntimeError("python-dotenv is missing. Run python -m pip install -r requirements.txt") from exc
    config = dotenv_values(ROOT / ".env") if (ROOT / ".env").is_file() else {}
    config.update(os.environ)  # Match load_dotenv's default: existing environment wins.
    for key in ("DISCORD_TOKEN", "DISCORD_CLIENT_SECRET"):
        value = (config.get(key) or "").strip()
        if not value or value.upper().startswith(("REPLACE_", "PASTE_", "YOUR_")):
            raise RuntimeError(f"Set {key} in .env first. Do not share your credentials.")
    if (config.get("ENABLE_ACTIVITY") or "").lower() not in {"1", "true", "yes", "on"}:
        raise RuntimeError("Add ENABLE_ACTIVITY=1 to .env (and remove any conflicting environment override).")
    try:
        port = int(config.get("ACTIVITY_PORT", "3000") or "")
    except ValueError as exc:
        raise RuntimeError("ACTIVITY_PORT must be an integer from 1 to 65535.") from exc
    if not 1 <= port <= 65535:
        raise RuntimeError("ACTIVITY_PORT must be from 1 to 65535.")
    return port


def locate_cloudflared() -> str:
    override = os.environ.get("CLOUDFLARED_PATH", "").strip()
    if override:
        p = Path(override.strip('"')).expanduser()
        if not p.is_absolute():
            p = ROOT / p
        if p.is_file():
            return str(p.resolve())
        found = shutil.which(override)
        if found:
            return found
        raise RuntimeError("CLOUDFLARED_PATH does not point to an existing executable.")
    for name in ("cloudflared.exe", "cloudflared-windows-amd64.exe", "cloudflared-windows-arm64.exe", "cloudflared"):
        p = ROOT / name
        if p.is_file():
            return str(p)
    found = shutil.which("cloudflared")
    if found:
        return found
    if os.name == "nt" and os.getenv("LOCALAPPDATA"):
        base = Path(os.environ["LOCALAPPDATA"]) / "Microsoft" / "WinGet"
        candidates = [base / "Links" / "cloudflared.exe"]
        candidates.extend(sorted((base / "Packages").glob("Cloudflare.cloudflared*/cloudflared.exe")))
        for p in candidates:
            if p.is_file():
                return str(p)
    raise RuntimeError("cloudflared not found. On Windows run: winget install --id Cloudflare.cloudflared -e\nThen reopen your terminal, or put cloudflared.exe beside this launcher.")


def check_port_free(port: int) -> None:
    # Never intentionally tunnel to another already-running application.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            raise RuntimeError(f"Port {port} is already occupied or unavailable. Stop the old bot or change ACTIVITY_PORT in .env.") from exc


def healthy(base: str, *, local: bool = True, launch_id: str | None = None) -> bool:
    try:
        opener = LOCAL_OPENER if local else build_opener()
        with opener.open(base + "/health", timeout=3) as response:
            if response.status != 200:
                return False
            return (json.loads(response.read(4096)) == {"status": "ok"}
                    and (launch_id is None or response.headers.get("X-Calamity-Launch-ID") == launch_id))
    except (OSError, ValueError):
        return False


def launch(args: list[str], **kwargs) -> subprocess.Popen:
    return subprocess.Popen(args, cwd=ROOT, start_new_session=(os.name != "nt"), **kwargs)


def stop_process(process: subprocess.Popen | None, name: str, graceful: bool = False) -> None:
    if process is None or process.poll() is not None:
        return
    say(f"Stopping {name}...")
    try:
        if graceful and os.name != "nt":
            process.send_signal(signal.SIGINT)
        elif graceful and os.name == "nt":
            # Both children share the console and receive Ctrl+C from the user.
            # Give the bot a short chance to handle that before terminating.
            try:
                process.wait(timeout=3)
                return
            except subprocess.TimeoutExpired:
                process.terminate()
        else:
            process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired) as exc:
        say(f"Could not fully stop {name}: {exc}")


class TunnelOutput:
    def __init__(self) -> None:
        self.url: str | None = None
        self.ready = threading.Event()

    def read(self, stream) -> None:
        try:
            for line in stream:
                line = line.rstrip("\r\n")
                match = URL_RE.search(line)
                if match and self.url is None:
                    self.url = match.group(0).lower()
                    self.ready.set()
                say("[Cloudflare] " + line)
        except (OSError, ValueError):
            pass
        finally:
            stream.close()


def ensure_running(process: subprocess.Popen, name: str) -> None:
    code = process.poll()
    if code is not None:
        raise RuntimeError(f"{name} exited with code {code}. See the preceding console output.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--startup-timeout", type=int, default=120, help="Seconds to wait for the local Activity server (default 120)")
    parser.add_argument("--tunnel-timeout", type=int, default=90, help="Seconds to wait for a Quick Tunnel URL (default 90)")
    opts = parser.parse_args()
    if not (5 <= opts.startup_timeout <= 900 and 5 <= opts.tunnel_timeout <= 900):
        parser.error("timeouts must be between 5 and 900 seconds")
    bot = tunnel = None
    published_url = None
    interrupted = False
    try:
        port = read_settings()
        cloudflared = locate_cloudflared()
        check_port_free(port)
        # Quick Tunnel does not need a Cloudflare login. A pre-existing
        # Cloudflare config can interfere; never edit or delete it automatically.
        for name in ("config.yaml", "config.yml"):
            if (Path.home() / ".cloudflared" / name).is_file():
                say(f"Note: ~/.cloudflared/{name} exists. If Quick Tunnel fails, check Cloudflare's Quick Tunnel configuration restrictions.")
        local_url = f"http://127.0.0.1:{port}"
        say("=== CALAMITY Activity launcher ===")
        say(f"Starting bot: {BOT.name}")
        launch_id = secrets.token_hex(16)
        bot_env = dict(os.environ, CALAMITY_LAUNCH_ID=launch_id)
        bot = launch([sys.executable, "-u", str(BOT)], env=bot_env)
        say(f"Checking local Activity at {local_url}/health ...")
        deadline = time.monotonic() + opts.startup_timeout
        while time.monotonic() < deadline:
            ensure_running(bot, "CALAMITY")
            if healthy(local_url, launch_id=launch_id):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("Activity health check timed out. Check the bot startup log, client secret, frontend build and ACTIVITY_PORT.")
        ensure_running(bot, "CALAMITY")
        say("Local Activity server is ready. Starting Cloudflare Quick Tunnel...")
        # Do not pass bot credentials to the tunnel child if set in the shell.
        tunnel_env = os.environ.copy()
        for key in ("DISCORD_TOKEN", "DISCORD_CLIENT_SECRET", "BOT_DEV_PIN", "CALAMITY_LAUNCH_ID"):
            tunnel_env.pop(key, None)
        tunnel = launch([cloudflared, "tunnel", "--url", local_url], env=tunnel_env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True, encoding="utf-8", errors="replace", bufsize=1)
        capture = TunnelOutput()
        assert tunnel.stdout is not None
        threading.Thread(target=capture.read, args=(tunnel.stdout,), daemon=True).start()
        deadline = time.monotonic() + opts.tunnel_timeout
        while not capture.ready.wait(timeout=0.25):
            ensure_running(bot, "CALAMITY")
            ensure_running(tunnel, "cloudflared")
            if time.monotonic() >= deadline:
                raise RuntimeError("Cloudflare did not print a Quick Tunnel URL. Check its output, network connection and config files.")
        ensure_running(tunnel, "cloudflared")
        ensure_running(bot, "CALAMITY")
        published_url = capture.url
        assert published_url is not None
        host = urlsplit(published_url).hostname
        say("\n" + "=" * 64)
        say(f"PUBLIC TUNNEL URL: {published_url}")
        say(f"DISCORD URL MAPPING TARGET: {host}")
        say("In Developer Portal > Activities > URL Mappings:")
        say("  Prefix: /")
        say(f"  Target: {host}")
        say("Save the mapping. Keep this window open. Ctrl+C stops both.")
        say("=" * 64 + "\n")
        try:
            LINK_FILE.write_text(published_url + "\n", encoding="utf-8")
            say(f"Link saved in {LINK_FILE.name} (valid only while tunnel is running).")
        except OSError as exc:
            say(f"Could not save URL file: {exc}")
        # Quick Tunnel can print the URL before its edge connection is ready.
        # Verify externally without making a failed check fatal (e.g. local DNS issues).
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            ensure_running(bot, "CALAMITY")
            ensure_running(tunnel, "cloudflared")
            if healthy(published_url, local=False, launch_id=launch_id):
                say("Public Activity health check: OK.")
                break
            time.sleep(1)
        else:
            say("Warning: public health check not yet successful. Check the Cloudflare log or open the tunnel URL + /health in a browser.")
        while True:
            ensure_running(bot, "CALAMITY")
            ensure_running(tunnel, "cloudflared")
            time.sleep(1)
    except KeyboardInterrupt:
        interrupted = True
        say("\nShutdown requested.")
        return 0
    except (RuntimeError, OSError) as exc:
        say(f"\nStartup/runtime error: {exc}")
        return 1
    finally:
        stop_process(tunnel, "Cloudflare tunnel")
        stop_process(bot, "CALAMITY", graceful=(interrupted or os.name != "nt"))
        if published_url:
            try:
                if LINK_FILE.read_text(encoding="utf-8").strip() == published_url:
                    LINK_FILE.unlink()  # Avoid leaving an obsolete link behind.
            except OSError:
                pass
        if bot is not None or tunnel is not None:
            say("Launcher stopped. A new Quick Tunnel will have a new URL.")


if __name__ == "__main__":
    raise SystemExit(main())
