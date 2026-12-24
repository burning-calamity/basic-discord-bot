from __future__ import annotations

import asyncio
import ast
import aiohttp
import base64
import binascii
import collections
import csv
import difflib
import gzip
import hashlib
import io
import itertools
import json
import logging
import math
import mimetypes
import os
import platform
import random
import re
import secrets
import shutil
import sqlite3
import subprocess
import struct
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import urllib.request
import unicodedata
import uuid as uuid_module
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional
from zoneinfo import ZoneInfo

import discord
from discord import app_commands
from discord.ext import commands

# Required third-party dependency for the persistent async DB.
try:
    import aiosqlite
except ImportError as exc:  # fail clearly: scheduler/settings depend on it
    raise RuntimeError("Missing required package: aiosqlite. Install with: pip install -U aiosqlite") from exc

# .env is optional but strongly recommended.
try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

# Modern cryptography is optional. Commands report a clean error if unavailable.
try:
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives import hashes, hmac, serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False
    InvalidSignature = InvalidTag = Exception
    hashes = hmac = serialization = None
    ed25519 = padding = rsa = x25519 = None
    AESGCM = ChaCha20Poly1305 = HKDF = Scrypt = None

# QR/image dependencies are optional.
try:
    import cv2
    import numpy as np
    QR_DECODE_AVAILABLE = True
except ImportError:
    cv2 = np = None
    QR_DECODE_AVAILABLE = False

try:
    import qrcode
    from qrcode.exceptions import DataOverflowError
    QR_ENCODE_AVAILABLE = True
except ImportError:
    qrcode = None
    DataOverflowError = Exception
    QR_ENCODE_AVAILABLE = False

try:
    from PIL import ExifTags, Image
    PIL_AVAILABLE = True
except ImportError:
    ExifTags = Image = None
    PIL_AVAILABLE = False

# File-inspection dependencies are optional.
try:
    from pypdf import PdfReader
    PYPDF_AVAILABLE = True
except ImportError:
    PdfReader = None
    PYPDF_AVAILABLE = False

try:
    from docx import Document
    DOCX_AVAILABLE = True
except ImportError:
    Document = None
    DOCX_AVAILABLE = False

try:
    from openpyxl import load_workbook
    OPENPYXL_AVAILABLE = True
except ImportError:
    load_workbook = None
    OPENPYXL_AVAILABLE = False

try:
    from pptx import Presentation
    PPTX_AVAILABLE = True
except ImportError:
    Presentation = None
    PPTX_AVAILABLE = False

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    pefile = None
    PEFILE_AVAILABLE = False

try:
    from elftools.elf.elffile import ELFFile
    ELFTOOLS_AVAILABLE = True
except ImportError:
    ELFFile = None
    ELFTOOLS_AVAILABLE = False

try:
    import mutagen
    MUTAGEN_AVAILABLE = True
except ImportError:
    mutagen = None
    MUTAGEN_AVAILABLE = False

try:
    from fontTools.ttLib import TTFont
    FONTTOOLS_AVAILABLE = True
except ImportError:
    TTFont = None
    FONTTOOLS_AVAILABLE = False

try:
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.utils import PcapReader
    SCAPY_AVAILABLE = True
except ImportError:
    DNS = DNSQR = IP = TCP = UDP = IPv6 = PcapReader = None
    SCAPY_AVAILABLE = False

try:
    from androguard.core.apk import APK
    ANDROGUARD_AVAILABLE = True
except ImportError:
    try:
        from androguard.core.bytecodes.apk import APK  # older releases
        ANDROGUARD_AVAILABLE = True
    except ImportError:
        APK = None
        ANDROGUARD_AVAILABLE = False

try:
    import nacl  # required by discord.py voice support
    PYNACL_AVAILABLE = True
except ImportError:
    nacl = None
    PYNACL_AVAILABLE = False

# discord.py 2.7+ voice also requires the DAVE implementation.
try:
    import davey  # type: ignore
    DAVEY_AVAILABLE = True
except ImportError:
    davey = None
    DAVEY_AVAILABLE = False


# ============================================================
# PATHS / ENVIRONMENT / LOGGING
# ============================================================

SCRIPT_DIRECTORY = Path(__file__).resolve().parent
BOT_START_TIME = time.time()
DATABASE = str(SCRIPT_DIRECTORY / "bot.db")

if load_dotenv is not None:
    load_dotenv(SCRIPT_DIRECTORY / ".env")

DISCORD_TOKEN = os.getenv("DISCORD_TOKEN", "").strip()

DEV_IDS = {
    int(value.strip())
    for value in os.getenv("BOT_DEV_IDS", "").split(",")
    if value.strip().isdigit()
}
BOT_DEV_PIN = os.getenv("BOT_DEV_PIN", "")

logging.basicConfig(
    level=getattr(logging, os.getenv("BOT_LOG_LEVEL", "INFO").upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("multi_tool_discord_bot")


# ============================================================
# CONSTANTS / LIMITS
# ============================================================

def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read a bounded integer setting from the environment without letting bad input break startup."""
    try:
        value = int(os.getenv(name, str(default)).strip())
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(value, maximum))


ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPHABET25 = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
ALPHABET36 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
TRIFID_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ+"

MAX_GENERAL_INPUT = 50 * 1024 * 1024
FILE_INSPECT_MAX = 25 * 1024 * 1024
MAX_ZIP_ENTRIES = 5000
MAX_ZIP_TOTAL = 100 * 1024 * 1024
MAX_ZIP_MEMBER = 25 * 1024 * 1024
MAX_ZIP_RATIO = 200
MAX_EXTRACTED_OBJECTS = 1000
MAX_EXTRACTED_TOTAL = 100 * 1024 * 1024
MAX_SINGLE_EMBEDDED = 25 * 1024 * 1024
MAX_BINARY_STRINGS = 10000
MAX_OFFICE_TEXT_CHARS = 2_000_000
MAX_OFFICE_ITEMS = 50_000
MAX_XLSX_CELLS = 100_000
# Keep the JSON report itself smaller than the number of cells we may scan.
# A 100k-cell workbook can otherwise create a very large Python object before
# the final Discord upload-size guard ever runs.
MAX_XLSX_REPORT_CELLS = 25_000
MAX_JSON_SAFE_ITEMS = 2_000
MAX_JSON_SAFE_DEPTH = 8
MAX_JSON_SAFE_STRING = 50_000
MAX_RUNTIME_CACHE_ENTRIES = 20_000
MAX_PDF_TEXT_CHARS = 2_000_000
MAX_PDF_PAGE_TEXT_CHARS = 500_000
MAX_SQLITE_BLOB = 1024 * 1024
SQLITE_MAX_ROWS_PER_TABLE = 10000
MAX_PCAP_PACKETS = 100000
MAX_PCAP_PACKET_DETAILS = 5000
MAX_QR_DECOMPRESSED = 25 * 1024 * 1024
MAX_QR_IMAGE_PIXELS = 30_000_000
MAX_GZIP_DECOMPRESSED = 50 * 1024 * 1024
MAX_BASE64_DECODED = 50 * 1024 * 1024
MAX_SCHEDULE_SECONDS = 10 * 365 * 24 * 60 * 60
QR_PART_SIZE = 1900
QR_MAX_ZIP_BYTES = 50 * 1024 * 1024
QR_FILE_PREFIX = "QRF1"
QR_PART_PREFIX = "QRP1"
QR_ENCRYPT_PREFIX = "QRE1"

SOUND_EXTENSIONS = {".mp3", ".wav", ".ogg", ".flac", ".m4a", ".aac", ".opus", ".webm"}
MAX_SOUND_FILE_BYTES = 256 * 1024 * 1024
SOUND_SHORTCUTS_DIRECTORY = SCRIPT_DIRECTORY / "mp3shortcuts"
MAX_SOUND_CATALOG_FILES = _env_int("MAX_SOUND_CATALOG_FILES", 25000, 100, 100000)
MAX_SOUND_SCAN_DEPTH = _env_int("MAX_SOUND_SCAN_DEPTH", 16, 1, 32)
MAX_SOUND_SHORTCUTS = _env_int("MAX_SOUND_SHORTCUTS", 5000, 1, 50000)
SOUND_CATALOG_TTL = float(_env_int("SOUND_CATALOG_TTL", 120, 10, 3600))
SOUND_OPUS_BITRATE_KBPS = _env_int("SOUND_OPUS_BITRATE_KBPS", 128, 16, 512)

# Voice connections use a separate Discord media connection and UDP transport.
# Keep these configurable because some networks complete the handshake slowly.
VOICE_CONNECT_TIMEOUT = _env_int("VOICE_CONNECT_TIMEOUT", 45, 10, 90)
VOICE_CONNECT_RETRIES = _env_int("VOICE_CONNECT_RETRIES", 2, 1, 4)

ACTION_CHOICES = [
    app_commands.Choice(name="Encrypt", value="encrypt"),
    app_commands.Choice(name="Decrypt", value="decrypt"),
]

# Safe built-in defaults for classical cipher commands.  Discord application
# command parameters with Python defaults are optional, so users can run a
# cipher with only the text (or, for demonstrations, with no arguments at all).
DEFAULT_CIPHER_TEXT = "HELLO WORLD"
DEFAULT_SUBSTITUTION_ALPHABET = "QWERTYUIOPASDFGHJKLZXCVBNM"
DEFAULT_ALBERTI_ALPHABET = "PHQGIUMEAYLNOFDXJKRCVSTZWB"
DEFAULT_DEMO_DISKS = "|".join(ALPHABET[n:] + ALPHABET[:n] for n in range(25))
DEFAULT_TYPEX_ROTORS = "|".join(ALPHABET[n:] + ALPHABET[:n] for n in (1, 3, 5, 7, 9))
DEFAULT_SIGABA_CIPHER_ROTORS = "|".join(ALPHABET[n:] + ALPHABET[:n] for n in (1, 5, 9, 13, 17))
DEFAULT_SIGABA_CONTROL_ROTORS = "|".join(ALPHABET[n:] + ALPHABET[:n] for n in (2, 6, 10, 14, 18))
DEFAULT_SIGABA_INDEX_ROTORS = "|".join("0123456789"[n:] + "0123456789"[:n] for n in (1, 3, 5, 7, 9))
DEFAULT_SIGABA_BUNDLES = "01234567890123456789012345"
DEFAULT_HOMOPHONIC_KEY = ";".join(f"{chr(65+i)}={i+1:02d}" for i in range(26))
DEFAULT_GRANDPRE_GRID = (ALPHABET * 4)[:100]

def _demo_switch_table(base: str, step: int = 1) -> str:
    rows = []
    for position in range(25):
        offset = (position * step) % len(base)
        rows.append(base[offset:] + base[:offset])
    return "/".join(rows)

DEFAULT_PURPLE_SIX_TABLE = _demo_switch_table("ABCDEF", 1)
DEFAULT_PURPLE_TWENTY_1 = _demo_switch_table("ABCDEFGHIJKLMNOPQRST", 1)
DEFAULT_PURPLE_TWENTY_2 = _demo_switch_table("ABCDEFGHIJKLMNOPQRST", 3)
DEFAULT_PURPLE_TWENTY_3 = _demo_switch_table("ABCDEFGHIJKLMNOPQRST", 7)


# ============================================================
# GENERAL HELPERS
# ============================================================

def is_bot_developer(user_id: int) -> bool:
    return user_id in DEV_IDS


def safe_filename(name: str) -> str:
    name = os.path.basename(str(name)).replace("\x00", "")
    if not name:
        return "file.bin"
    name = re.sub(r"[<>:\"/\\|?*\x00-\x1f]", "_", name)
    if len(name) > 180:
        stem, ext = os.path.splitext(name)
        name = stem[:150] + ext[:30]
    return name


def safe_embedded_path(name: str) -> str:
    name = str(name).replace("\\", "/")
    parts: list[str] = []
    for part in name.split("/"):
        part = part.strip()
        if not part or part in {".", ".."}:
            continue
        part = re.sub(r"[^A-Za-z0-9._()\- ]", "_", part)
        parts.append(part[:150])
    return "/".join(parts) or "unnamed.bin"


def is_ascii_letter(char: str) -> bool:
    return len(char) == 1 and "A" <= char.upper() <= "Z"


def letters_only(text: str) -> str:
    return "".join(c.upper() for c in str(text) if "A" <= c.upper() <= "Z")


def shift_char(char: str, shift: int) -> str:
    if not is_ascii_letter(char):
        return char
    out = chr((ord(char.upper()) - 65 + shift) % 26 + 65)
    return out.lower() if char.islower() else out


def keyed_alphabet(alphabet: str, key: str) -> str:
    alphabet = "".join(dict.fromkeys(alphabet.upper()))
    result: list[str] = []
    for char in str(key).upper() + alphabet:
        if char in alphabet and char not in result:
            result.append(char)
    if len(result) != len(alphabet):
        raise ValueError("Could not construct keyed alphabet.")
    return "".join(result)


def keyed_square25(key: str) -> str:
    return keyed_alphabet(ALPHABET25, letters_only(key).replace("J", "I"))


def column_order(key: str) -> list[int]:
    clean = letters_only(key)
    if not clean:
        raise ValueError("Key must contain at least one A-Z letter.")
    return sorted(range(len(clean)), key=lambda i: (clean[i], i))


def mod_inverse(value: int, modulus: int) -> int:
    value %= modulus
    if math.gcd(value, modulus) != 1:
        raise ValueError(f"{value} has no inverse modulo {modulus}.")
    return pow(value, -1, modulus)


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64d(value: str) -> bytes:
    value = re.sub(r"\s+", "", value)
    if not value:
        raise ValueError("Empty Base64 value.")
    value += "=" * ((4 - len(value) % 4) % 4)
    try:
        return base64.b64decode(value.encode("ascii"), altchars=b"-_", validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base64 value.") from exc


def strict_base64_decode(data: bytes, maximum: int = MAX_BASE64_DECODED) -> bytes:
    cleaned = re.sub(rb"\s+", b"", data)
    if not cleaned:
        raise ValueError("Base64 input is empty.")
    # Reject obviously oversized output before allocating it.  The decoded
    # length can be at most roughly 3/4 of the encoded length.
    if ((len(cleaned) + 3) // 4) * 3 > maximum + 2:
        raise ValueError("Decoded Base64 output would be too large.")
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Invalid Base64 data.") from exc
    if len(decoded) > maximum:
        raise ValueError("Decoded Base64 output is too large.")
    return decoded


def safe_gzip_decompress(data: bytes, maximum: int = MAX_GZIP_DECOMPRESSED) -> bytes:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
            result = stream.read(maximum + 1)
            if len(result) > maximum:
                raise ValueError("Decompressed gzip output is too large.")
            # If exactly the limit was read, probe one more byte so a stream
            # that is larger than the limit cannot slip through.
            if len(result) == maximum and stream.read(1):
                raise ValueError("Decompressed gzip output is too large.")
            return result
    except (OSError, EOFError) as exc:
        raise ValueError("Invalid or incomplete gzip data.") from exc


def safe_zlib_decompress(compressed: bytes, maximum: int = MAX_QR_DECOMPRESSED) -> bytes:
    if maximum < 0:
        raise ValueError("Invalid decompression limit.")
    decoder = zlib.decompressobj()
    try:
        result = decoder.decompress(compressed, maximum + 1)
    except zlib.error as exc:
        raise ValueError("Invalid compressed payload.") from exc
    if len(result) > maximum or decoder.unconsumed_tail:
        raise ValueError("Decompressed payload is too large.")
    if not decoder.eof:
        raise ValueError("Compressed payload is incomplete.")
    if decoder.unused_data:
        raise ValueError("Unexpected data after compressed payload.")
    # With eof reached, all output has already been returned. Never use an
    # unbounded flush on a stream supplied by a user.
    return result


def json_safe(value: Any, _depth: int = 0) -> Any:
    """Convert arbitrary metadata to bounded JSON-safe values.

    File metadata can contain recursively nested or extremely large structures.
    Keep inspection reports useful without allowing metadata alone to construct
    an unbounded in-memory report.
    """
    if _depth >= MAX_JSON_SAFE_DEPTH:
        return "[maximum metadata depth reached]"
    if value is None or isinstance(value, (int, float, bool)):
        return value
    if isinstance(value, str):
        if len(value) <= MAX_JSON_SAFE_STRING:
            return value
        return value[:MAX_JSON_SAFE_STRING] + "…[truncated]"
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return {
            "type": "bytes",
            "size": len(value),
            "hex": value[:4096].hex(),
            "truncated": len(value) > 4096,
        }
    if isinstance(value, dict):
        result = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_JSON_SAFE_ITEMS:
                result["[truncated]"] = f"{len(value) - MAX_JSON_SAFE_ITEMS} additional item(s)"
                break
            result[str(key)[:500]] = json_safe(item, _depth + 1)
        return result
    if isinstance(value, (list, tuple, set)):
        result = [json_safe(item, _depth + 1) for item in list(value)[:MAX_JSON_SAFE_ITEMS]]
        if len(value) > MAX_JSON_SAFE_ITEMS:
            result.append(f"[{len(value) - MAX_JSON_SAFE_ITEMS} additional item(s) truncated]")
        return result
    text = str(value)
    return text if len(text) <= MAX_JSON_SAFE_STRING else text[:MAX_JSON_SAFE_STRING] + "…[truncated]"


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((count / n) * math.log2(count / n) for count in counts.values())


# ============================================================
# DYNAMIC HEAVY-TASK LIMITER
# ============================================================

class DynamicLimiter:
    def __init__(self, limit: int = 3):
        self.limit = limit
        self.active = 0
        self.condition = asyncio.Condition()

    async def set_limit(self, value: int) -> None:
        value = max(1, min(int(value), 16))
        async with self.condition:
            self.limit = value
            self.condition.notify_all()

    async def __aenter__(self):
        async with self.condition:
            while self.active >= self.limit:
                await self.condition.wait()
            self.active += 1
        return self

    async def __aexit__(self, exc_type, exc, tb):
        async with self.condition:
            self.active = max(0, self.active - 1)
            self.condition.notify_all()


heavy_limiter = DynamicLimiter(3)


_HEAVY_WORKERS: set[asyncio.Task] = set()


async def run_blocking(function, *args, **kwargs):
    # Cancelling an asyncio waiter cannot stop an already running OS thread.
    # Transfer ownership of the limiter slot to the worker, not the waiter.
    await heavy_limiter.__aenter__()

    async def work():
        try:
            return await asyncio.to_thread(function, *args, **kwargs)
        finally:
            await heavy_limiter.__aexit__(None, None, None)

    task = asyncio.create_task(work(), name="bounded-blocking-work")
    _HEAVY_WORKERS.add(task)

    def finished(done):
        _HEAVY_WORKERS.discard(done)
        if not done.cancelled():
            done.exception()  # retrieve even if the original waiter was cancelled

    task.add_done_callback(finished)
    return await asyncio.shield(task)


# ============================================================
# SETTINGS
# ============================================================

GLOBAL_SETTING_DEFAULTS: dict[str, Any] = {
    "maintenance": False,
    "maintenance_reason": "Maintenance in progress.",
    "scheduler_enabled": True,
    "file_commands": True,
    "qr_commands": True,
    "crypto_commands": True,
    "classical_commands": True,
    "sound_commands": True,
    "math_commands": True,
    "member_commands": True,
    "game_commands": True,
    "max_file_mb": 25,
    "max_qr_parts": 100,
    "heavy_task_limit": 3,
    "default_timezone": "UTC",
    "presence_status": "online",
    "presence_type": "playing",
    "presence_text": "",
}

SERVER_SETTING_DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "file_commands": True,
    "qr_commands": True,
    "crypto_commands": True,
    "classical_commands": True,
    "sound_commands": True,
    "math_commands": True,
    "member_commands": True,
    "game_commands": True,
    "scheduler": True,
    "timezone": "UTC",
    "max_repeat": 10,
    "log_channel_id": 0,
}

COMMAND_FAMILY_SETTINGS = {
    "file": "file_commands",
    "qr": "qr_commands",
    "crypto": "crypto_commands",
    "classical": "classical_commands",
    "sound": "sound_commands",
    "math": "math_commands",
    "member": "member_commands",
    "game": "game_commands",
    "activity": "game_commands",
}

SCHEDULER_ROOT_COMMANDS = {
    "schedule", "schedule_long", "scheduled", "cancel_schedule", "remindme",
    "delete_after", "edit_after", "repeat", "reveal",
}


def encode_setting(value: Any) -> str:
    return json.dumps(value)


def decode_setting(value: Optional[str], default: Any) -> Any:
    if value is None:
        return default
    try:
        decoded = json.loads(value)
        return decoded if type(decoded) is type(default) else default
    except (ValueError, TypeError):
        return default


def parse_setting_value(raw: str, default: Any) -> Any:
    raw = raw.strip()
    if isinstance(default, bool):
        low = raw.lower()
        if low in {"true", "yes", "on", "1"}:
            return True
        if low in {"false", "no", "off", "0"}:
            return False
        raise ValueError("Expected true/false.")
    if isinstance(default, int):
        return int(raw)
    return raw


def validate_global_setting_value(key: str, value: Any) -> Any:
    if key == "max_file_mb" and not 1 <= int(value) <= 100:
        raise ValueError("max_file_mb must be 1-100.")
    if key == "max_qr_parts" and not 1 <= int(value) <= 500:
        raise ValueError("max_qr_parts must be 1-500.")
    if key == "heavy_task_limit" and not 1 <= int(value) <= 16:
        raise ValueError("heavy_task_limit must be 1-16.")
    if key == "default_timezone":
        ZoneInfo(str(value))
    if key == "presence_status" and value not in {"online", "idle", "dnd", "invisible"}:
        raise ValueError("Invalid presence status.")
    if key == "presence_type" and value not in {"playing", "watching", "listening", "competing"}:
        raise ValueError("Invalid presence type.")
    if key == "maintenance_reason" and len(str(value)) > 300:
        raise ValueError("Maintenance reason is too long.")
    return value


def validate_server_setting_value(key: str, value: Any) -> Any:
    if key == "timezone":
        ZoneInfo(str(value))
    if key == "max_repeat" and not 1 <= int(value) <= 100:
        raise ValueError("max_repeat must be 1-100.")
    if key == "log_channel_id" and int(value) < 0:
        raise ValueError("Invalid channel ID.")
    return value


SETTING_CACHE_TTL = 5.0
_GLOBAL_SETTING_CACHE: dict[str, tuple[float, Any]] = {}
_SERVER_SETTING_CACHE: dict[tuple[int, str], tuple[float, Any]] = {}
RESPONSE_SETTING_CACHE_TTL = 10.0
_USER_RESPONSE_CACHE: dict[int, tuple[float, int]] = {}
_SERVER_ANON_CACHE: dict[int, tuple[float, bool]] = {}


def _cache_get(cache: dict, key, ttl: float):
    item = cache.get(key)
    if item is None:
        return None, False
    timestamp, value = item
    if time.monotonic() - timestamp > ttl:
        cache.pop(key, None)
        return None, False
    return value, True


def _cache_put(cache: dict, key, value) -> None:
    cache[key] = (time.monotonic(), value)
    # TTL caches only evict an entry when that same key is read again. On a
    # public bot with many one-time users this otherwise grows forever. Prune
    # the oldest quarter when the configured ceiling is crossed.
    if len(cache) > MAX_RUNTIME_CACHE_ENTRIES:
        remove_count = max(1, len(cache) // 4)
        oldest = sorted(cache.items(), key=lambda item: item[1][0])[:remove_count]
        for stale_key, _ in oldest:
            cache.pop(stale_key, None)


async def get_global_setting(key: str) -> Any:
    if key not in GLOBAL_SETTING_DEFAULTS:
        raise ValueError(f"Unknown global setting: {key}")
    cached, found = _cache_get(_GLOBAL_SETTING_CACHE, key, SETTING_CACHE_TTL)
    if found:
        return cached
    default = GLOBAL_SETTING_DEFAULTS[key]
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("SELECT value FROM global_settings WHERE key = ?", (key,))
        row = await cursor.fetchone()
    value = default if row is None else decode_setting(row[0], default)
    _cache_put(_GLOBAL_SETTING_CACHE, key, value)
    return value


async def set_global_setting(key: str, value: Any) -> None:
    if key not in GLOBAL_SETTING_DEFAULTS:
        raise ValueError(f"Unknown global setting: {key}")
    value = validate_global_setting_value(key, value)
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            "INSERT INTO global_settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, encode_setting(value)),
        )
        await db.commit()
    _cache_put(_GLOBAL_SETTING_CACHE, key, value)
    if key == "heavy_task_limit":
        await heavy_limiter.set_limit(int(value))
    if key == "scheduler_enabled":
        bot.scheduler_wakeup.set()


async def get_server_setting(guild_id: int, key: str) -> Any:
    if key not in SERVER_SETTING_DEFAULTS:
        raise ValueError(f"Unknown server setting: {key}")
    cache_key = (int(guild_id), key)
    cached, found = _cache_get(_SERVER_SETTING_CACHE, cache_key, SETTING_CACHE_TTL)
    if found:
        return cached
    default = SERVER_SETTING_DEFAULTS[key]
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "SELECT value FROM server_settings WHERE guild_id=? AND key=?", (guild_id, key)
        )
        row = await cursor.fetchone()
    value = default if row is None else decode_setting(row[0], default)
    _cache_put(_SERVER_SETTING_CACHE, cache_key, value)
    return value


async def set_server_setting(guild_id: int, key: str, value: Any) -> None:
    if key not in SERVER_SETTING_DEFAULTS:
        raise ValueError(f"Unknown server setting: {key}")
    value = validate_server_setting_value(key, value)
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            "INSERT INTO server_settings(guild_id,key,value) VALUES (?,?,?) "
            "ON CONFLICT(guild_id,key) DO UPDATE SET value=excluded.value",
            (guild_id, key, encode_setting(value)),
        )
        await db.commit()
    _cache_put(_SERVER_SETTING_CACHE, (int(guild_id), key), value)


async def get_effective_timezone(guild_id: Optional[int]) -> ZoneInfo:
    name = (
        await get_server_setting(guild_id, "timezone")
        if guild_id is not None
        else await get_global_setting("default_timezone")
    )
    try:
        return ZoneInfo(str(name))
    except Exception as exc:
        raise ValueError(f"Invalid timezone: {name}") from exc


# ============================================================
# DATABASE / MIGRATION
# ============================================================

SCHEDULER_COLUMNS = {
    "status": "TEXT NOT NULL DEFAULT 'pending'",
    "attempts": "INTEGER NOT NULL DEFAULT 0",
    "next_attempt": "REAL",
    "last_error": "TEXT",
    "claimed_at": "REAL",
    "delivery_context": "TEXT NOT NULL DEFAULT 'channel'",
    "delivered_message_id": "INTEGER",
    "interaction_token": "TEXT",
    "interaction_application_id": "INTEGER",
    "interaction_expires_at": "REAL",
}


async def init_database() -> None:
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute("PRAGMA busy_timeout=5000")
        await db.executescript(
            """
            CREATE TABLE IF NOT EXISTS scheduled_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                channel_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                run_at REAL NOT NULL,
                mode TEXT NOT NULL DEFAULT 'send',
                target_message_id INTEGER,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS todos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                text TEXT NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at REAL NOT NULL,
                UNIQUE(user_id, name)
            );

            CREATE TABLE IF NOT EXISTS global_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS server_settings (
                guild_id INTEGER NOT NULL,
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY(guild_id, key)
            );

            CREATE TABLE IF NOT EXISTS dev_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                developer_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                details TEXT,
                success INTEGER NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS channel_lock_state (
                guild_id INTEGER NOT NULL,
                channel_id INTEGER NOT NULL,
                send_messages_state INTEGER,
                PRIMARY KEY(guild_id, channel_id)
            );

            CREATE TABLE IF NOT EXISTS user_response_settings (
                user_id INTEGER PRIMARY KEY,
                mode INTEGER NOT NULL DEFAULT 1,
                updated_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS server_response_settings (
                guild_id INTEGER PRIMARY KEY,
                anonymous_enabled INTEGER NOT NULL DEFAULT 0,
                updated_at REAL NOT NULL
            );
            """
        )
        await db.commit()


async def migrate_database() -> None:
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("PRAGMA table_info(scheduled_messages)")
        existing = {row[1] for row in await cursor.fetchall()}
        for column, definition in SCHEDULER_COLUMNS.items():
            if column not in existing:
                await db.execute(f"ALTER TABLE scheduled_messages ADD COLUMN {column} {definition}")
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_scheduler_due ON scheduled_messages(status, run_at, next_attempt)"
        )
        await db.execute(
            "UPDATE scheduled_messages SET delivery_context='dm' WHERE mode='long_dm' OR channel_id=0"
        )
        await db.commit()


# ============================================================
# COMMAND FEATURE GATE / BOT
# ============================================================

class FeatureDisabled(app_commands.CheckFailure):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


async def command_enabled(interaction: discord.Interaction) -> tuple[bool, Optional[str]]:
    if is_bot_developer(interaction.user.id):
        return True, None

    if await get_global_setting("maintenance"):
        return False, str(await get_global_setting("maintenance_reason"))

    command = interaction.command
    if command is None:
        return True, None
    root = command.qualified_name.split(" ", 1)[0]

    family = COMMAND_FAMILY_SETTINGS.get(root)
    if family:
        if not await get_global_setting(family):
            return False, "That command family is currently disabled."
        if interaction.guild_id is not None and not await get_server_setting(interaction.guild_id, family):
            return False, "That command family is disabled in this server."

    if root in SCHEDULER_ROOT_COMMANDS:
        if not await get_global_setting("scheduler_enabled"):
            return False, "Scheduling is currently disabled."
        if interaction.guild_id is not None and not await get_server_setting(interaction.guild_id, "scheduler"):
            return False, "Scheduling is disabled in this server."

    if interaction.guild_id is not None and not await get_server_setting(interaction.guild_id, "enabled"):
        return False, "The bot is disabled in this server."

    return True, None


class ManagedCommandTree(app_commands.CommandTree):
    async def sync(self, *, guild=None):
        # discord.py 2.7's normal bulk overwrite does not serialize primary
        # Entry Point commands. Preserve the portal-created Activity launcher.
        if guild is not None:
            return await super().sync(guild=guild)
        app_id = self.client.application_id
        existing = await self.client.http.get_global_commands(app_id)
        entry = next((c for c in existing if c.get("type") == 4), None)
        if entry is None:
            if os.getenv("ENABLE_ACTIVITY", "0").lower() in {"1", "true", "yes", "on"}:
                logger.warning("Enable Activities in the Developer Portal to create the default Launch entry point.")
            return await super().sync(guild=guild)
        roots = self.get_commands()
        payload = [await c.get_translated_payload(self, self.translator) if self.translator else c.to_dict(self) for c in roots]
        # Do not silently relax the portal's permissions, contexts or NSFW flag.
        entry_payload = {key: entry[key] for key in (
            "id", "type", "name", "description", "handler", "integration_types", "contexts",
            "default_member_permissions", "nsfw", "name_localizations", "description_localizations"
        ) if key in entry}
        entry_payload.setdefault("handler", 2)
        entry_payload["description"] = entry_payload.get("description") or "Play CALAMITY games with friends"
        payload.append(entry_payload)
        try:
            # The callers only use len(synced); preserve AppCommand return type.
            data = await self.client.http.bulk_upsert_global_commands(app_id, payload=payload)
        except discord.HTTPException as exc:
            if exc.status == 400:
                logger.error("Activity-aware command sync rejected. Check both installation contexts and Activity settings.")
                # The appended Entry Point is not a discord.py Command, so its
                # validation errors cannot safely be indexed into the roots list.
                raise RuntimeError("Invalid Activity command registration; check the preceding Discord error.") from exc
            raise
        return [app_commands.AppCommand(data=d, state=self.client._connection) for d in data if d.get("type") != 4]

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        enabled, reason = await command_enabled(interaction)
        if not enabled:
            raise FeatureDisabled(reason or "This command is disabled.")
        return True


class MyBot(commands.Bot):
    def __init__(self):
        intents = discord.Intents.default()
        intents.message_content = True
        intents.members = os.getenv("ENABLE_MEMBERS_INTENT", "0").lower() in {"1", "true", "yes", "on"}
        super().__init__(
            command_prefix="!",
            intents=intents,
            tree_cls=ManagedCommandTree,
            allowed_mentions=discord.AllowedMentions.none(),
            allowed_contexts=app_commands.AppCommandContext(guild=True, dm_channel=True, private_channel=True),
            allowed_installs=app_commands.AppInstallationType(guild=True, user=True),
            strip_after_prefix=True,
        )
        self.scheduler_wakeup = asyncio.Event()
        self.scheduler_task: Optional[asyncio.Task] = None
        self.presence_task: Optional[asyncio.Task] = None
        self.activity_service = None

    async def setup_hook(self):
        await init_database()
        await migrate_database()
        await recover_abandoned_jobs()
        await heavy_limiter.set_limit(int(await get_global_setting("heavy_task_limit")))
        startup_self_check(self.tree)
        if os.getenv("ENABLE_ACTIVITY", "0").lower() in {"1", "true", "yes", "on"}:
            try:
                from activity_backend import ActivityService
                secret = os.getenv("DISCORD_CLIENT_SECRET", "").strip()
                if not secret:
                    raise RuntimeError("DISCORD_CLIENT_SECRET is missing from .env")
                self.activity_service = ActivityService(sys.modules[__name__], str(self.application_id), secret, DISCORD_TOKEN, SCRIPT_DIRECTORY / "activity" / "dist")
                await self.activity_service.start(int(os.getenv("ACTIVITY_PORT", "3000")))
            except Exception:
                logger.exception("Activity server could not start; normal bot commands remain available")
                self.activity_service = None
        # Do not start the potentially large sound scan until Discord is fully
        # connected.  Sound indexing is optional and must never prevent login.
        self.scheduler_task = asyncio.create_task(scheduler_worker(self), name="scheduler-worker")
        self.presence_task = asyncio.create_task(restore_presence(self), name="presence-restore")
        try:
            synced = await self.tree.sync()
        except app_commands.CommandSyncFailure:
            logger.exception("Application-command sync rejected the local command schema")
            raise
        except discord.Forbidden:
            logger.exception("Application-command sync was forbidden; check the applications.commands installation scope")
            raise
        except discord.HTTPException:
            logger.exception("Application-command sync failed temporarily; continuing with the previously synced command set")
        else:
            logger.info("Synced %d root application commands", len(synced))

    async def close(self):
        if self.activity_service is not None:
            await self.activity_service.close()
        for task in (self.scheduler_task, self.presence_task):
            if task is not None and not task.done():
                task.cancel()
        for task in (self.scheduler_task, self.presence_task):
            if task is not None:
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    logger.exception("Background task failed during shutdown")
        await super().close()


bot = MyBot()


# ============================================================
# RESPONSE MODE SYSTEM
# ============================================================

# Per-user response modes:
#   1 = private interaction response (default)
#   2 = public interaction response
#   3 = detached public message prefixed with "<user> says:"
#   4 = detached anonymous public message
#
# Mode 4 is always available in DMs. In servers it is only effective when a
# member with Manage Server has enabled anonymous responses for that guild.

RESPONSE_MODE_PRIVATE = 1
RESPONSE_MODE_PUBLIC = 2
RESPONSE_MODE_RELAY = 3
RESPONSE_MODE_ANONYMOUS = 4

RESPONSE_MODE_NAMES = {
    RESPONSE_MODE_PRIVATE: "private",
    RESPONSE_MODE_PUBLIC: "public",
    RESPONSE_MODE_RELAY: "relay",
    RESPONSE_MODE_ANONYMOUS: "anonymous",
}


async def get_user_response_mode(user_id: int) -> int:
    cached, found = _cache_get(_USER_RESPONSE_CACHE, int(user_id), RESPONSE_SETTING_CACHE_TTL)
    if found:
        return int(cached)
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "SELECT mode FROM user_response_settings WHERE user_id=?",
            (user_id,),
        )
        row = await cursor.fetchone()
    if row is None:
        mode = RESPONSE_MODE_PRIVATE
    else:
        try:
            mode = int(row[0])
        except (TypeError, ValueError):
            mode = RESPONSE_MODE_PRIVATE
        if mode not in RESPONSE_MODE_NAMES:
            mode = RESPONSE_MODE_PRIVATE
    _cache_put(_USER_RESPONSE_CACHE, int(user_id), mode)
    return mode


async def set_user_response_mode(user_id: int, mode: int) -> None:
    if mode not in RESPONSE_MODE_NAMES:
        raise ValueError("Response mode must be 1, 2, 3, or 4.")
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            """
            INSERT INTO user_response_settings(user_id, mode, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                mode=excluded.mode,
                updated_at=excluded.updated_at
            """,
            (user_id, mode, time.time()),
        )
        await db.commit()
    _cache_put(_USER_RESPONSE_CACHE, int(user_id), int(mode))


async def get_server_anonymous_enabled(guild_id: int) -> bool:
    cached, found = _cache_get(_SERVER_ANON_CACHE, int(guild_id), RESPONSE_SETTING_CACHE_TTL)
    if found:
        return bool(cached)
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "SELECT anonymous_enabled FROM server_response_settings WHERE guild_id=?",
            (guild_id,),
        )
        row = await cursor.fetchone()
    enabled = bool(row[0]) if row is not None else False
    _cache_put(_SERVER_ANON_CACHE, int(guild_id), enabled)
    return enabled


async def set_server_anonymous_enabled(guild_id: int, enabled: bool) -> None:
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            """
            INSERT INTO server_response_settings(guild_id, anonymous_enabled, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(guild_id) DO UPDATE SET
                anonymous_enabled=excluded.anonymous_enabled,
                updated_at=excluded.updated_at
            """,
            (guild_id, int(enabled), time.time()),
        )
        await db.commit()
    _cache_put(_SERVER_ANON_CACHE, int(guild_id), bool(enabled))


async def get_effective_response_mode(interaction: discord.Interaction) -> int:
    # Cache the resolved mode for the lifetime of one interaction. This avoids
    # hitting SQLite on every follow-up sent by the same command.
    cached = interaction.extras.get("_calamity_response_mode")
    if isinstance(cached, int) and cached in RESPONSE_MODE_NAMES:
        return cached

    requested = await get_user_response_mode(interaction.user.id)
    effective = requested

    # Anonymous mode is unconditional in DMs/private contexts. In a guild the
    # server administrator must have explicitly enabled it first.
    if requested == RESPONSE_MODE_ANONYMOUS and interaction.guild_id is not None:
        if not await get_server_anonymous_enabled(interaction.guild_id):
            effective = RESPONSE_MODE_PRIVATE

    interaction.extras["_calamity_response_mode"] = effective
    interaction.extras["_calamity_requested_response_mode"] = requested
    return effective


def _safe_response_display_name(interaction: discord.Interaction) -> str:
    raw = getattr(interaction.user, "display_name", None) or getattr(interaction.user, "name", "User")
    value = discord.utils.escape_mentions(str(raw))
    return discord.utils.escape_markdown(value)


def _decorate_relay_content(interaction: discord.Interaction, content: Any) -> str:
    prefix = f"**{_safe_response_display_name(interaction)} says:**"
    if content is None:
        return prefix
    text = str(content)
    combined = f"{prefix}\n{text}"
    if len(combined) <= 2000:
        return combined
    # All normal result helpers already stay below this size. This final guard
    # only protects direct commands such as /say from a prefix overflow.
    room = max(0, 1999 - len(prefix) - 1)
    return f"{prefix}\n{text[:room]}…"


def _is_private_channel_interaction(interaction: discord.Interaction) -> bool:
    """Return True for a user-install interaction in a DM/GDM that is not the bot DM.

    Discord calls this the PRIVATE_CHANNEL interaction context. In this context a
    user-installed app can answer the interaction in-place, but it does not have a
    normal bot-authored Messageable connection to the conversation.
    """
    context = getattr(interaction, "context", None)
    return bool(context is not None and getattr(context, "private_channel", False))


def _guild_can_detach_response(interaction: discord.Interaction) -> bool:
    """Return whether CALAMITY can post a normal bot-authored message here.

    Do not key this off the installation context used for the interaction. A user
    install can invoke a command in a guild where the bot is also installed, and
    in that case the bot can still have perfectly valid channel permissions.
    """
    if interaction.guild is None:
        return True

    channel = interaction.channel
    member = interaction.guild.me
    if channel is None or member is None or not hasattr(channel, "send"):
        return False

    if hasattr(channel, "permissions_for"):
        permissions = channel.permissions_for(member)
        if not getattr(permissions, "view_channel", False):
            return False
        if isinstance(channel, discord.Thread):
            if not getattr(permissions, "send_messages_in_threads", False):
                return False
        elif not getattr(permissions, "send_messages", False):
            return False

    return True


async def _detached_response_destination(interaction: discord.Interaction):
    if interaction.guild is not None:
        if not _guild_can_detach_response(interaction):
            return None
        return interaction.channel

    # In PRIVATE_CHANNEL (a DM/GDM with other users) routing is handled by the
    # interaction response itself so the result stays in that conversation.
    # This branch is therefore only used for the normal one-to-one bot DM.
    user = interaction.user
    dm = getattr(user, "dm_channel", None)
    if dm is not None:
        return dm
    try:
        return await user.create_dm()
    except (discord.Forbidden, discord.HTTPException):
        return None


async def _delete_routing_ack(interaction: discord.Interaction) -> None:
    try:
        await interaction.delete_original_response()
    except (discord.NotFound, discord.HTTPException, discord.ClientException):
        pass


async def routed_defer(
    interaction: discord.Interaction,
    *,
    force_private: bool = False,
    thinking: bool = True,
    **kwargs,
):
    if interaction.response.is_done():
        return None

    if force_private:
        ephemeral = True
    else:
        mode = await get_effective_response_mode(interaction)
        if mode == RESPONSE_MODE_PRIVATE:
            ephemeral = True
        elif mode == RESPONSE_MODE_PUBLIC:
            ephemeral = False
        elif mode == RESPONSE_MODE_RELAY:
            if _is_private_channel_interaction(interaction):
                # Keep the slash-command acknowledgement private. The actual result
                # is sent as a separate public follow-up so the shared chat does not
                # use the command response itself as the visible message.
                ephemeral = True
            else:
                # In guilds or the bot DM, a detached bot-authored message can be
                # used, so keep the temporary acknowledgement private.
                ephemeral = _guild_can_detach_response(interaction)
        else:  # anonymous
            if _is_private_channel_interaction(interaction):
                # As with relay mode, keep the original slash response private and
                # publish the result through a separate follow-up.
                ephemeral = True
            else:
                # In guilds, anonymous must not fall back to an attributed public
                # interaction response. Keep the acknowledgement private.
                ephemeral = True

    kwargs.pop("ephemeral", None)
    return await interaction.response.defer(
        ephemeral=ephemeral,
        thinking=thinking,
        **kwargs,
    )


async def _recover_original_interaction_response(interaction: discord.Interaction):
    """Return an already-created original response after a lost HTTP reply, if possible."""
    try:
        return await interaction.original_response()
    except Exception:
        return None


async def _initial_interaction_send_resilient(
    interaction: discord.Interaction,
    content: Any,
    kwargs: dict[str, Any],
):
    """Send the initial interaction response with one bounded retry on transport loss.

    A short Windows/network interruption can make aiohttp lose the HTTP response even
    when Discord accepted the interaction acknowledgement.  Retrying blindly can then
    produce Discord error 40060 (already acknowledged).  If that happens we recover
    the original response instead of emitting a duplicate follow-up.
    """
    try:
        return await interaction.response.send_message(content, **kwargs)
    except (aiohttp.ClientError, ConnectionError, OSError, asyncio.TimeoutError) as exc:
        logger.warning(
            "Transient Discord HTTP failure while acknowledging interaction %s: %s: %s; retrying once",
            getattr(interaction, "id", "unknown"),
            type(exc).__name__,
            exc,
        )
        await asyncio.sleep(0.8)

        # If discord.py already knows the acknowledgement completed, recover it.
        if interaction.response.is_done():
            recovered = await _recover_original_interaction_response(interaction)
            if recovered is not None:
                return recovered
            raise

        try:
            return await interaction.response.send_message(content, **kwargs)
        except discord.InteractionResponded:
            recovered = await _recover_original_interaction_response(interaction)
            if recovered is not None:
                return recovered
            raise
        except discord.HTTPException as retry_exc:
            # 40060 = Interaction has already been acknowledged. This can happen
            # when Discord received the first request but Windows lost the reply.
            if getattr(retry_exc, "code", None) == 40060:
                recovered = await _recover_original_interaction_response(interaction)
                if recovered is not None:
                    return recovered
            raise


async def routed_send(
    interaction: discord.Interaction,
    content: Any = None,
    *,
    force_private: bool = False,
    **kwargs,
):
    mode = RESPONSE_MODE_PRIVATE if force_private else await get_effective_response_mode(interaction)
    kwargs.pop("ephemeral", None)
    kwargs.setdefault("allowed_mentions", discord.AllowedMentions.none())

    if mode == RESPONSE_MODE_RELAY:
        content = _decorate_relay_content(interaction, content)
    elif content is not None and not isinstance(content, str):
        content = str(content)

    # PRIVATE_CHANNEL means a DM/GDM with someone other than the bot.
    # We cannot send a normal bot-authored message there, but we can keep the
    # original slash acknowledgement ephemeral and then create a separate public
    # follow-up. This keeps the visible shared-chat result separate from the
    # original command response. Discord still retains interaction metadata
    # internally for follow-ups, which an app cannot remove.
    if mode in {RESPONSE_MODE_RELAY, RESPONSE_MODE_ANONYMOUS} and _is_private_channel_interaction(interaction):
        ack_text = "Sending…"

        if not interaction.response.is_done():
            await interaction.response.send_message(
                ack_text,
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
        else:
            # routed_defer uses an ephemeral deferred response for these modes.
            # Fulfil that deferred original first; otherwise Discord may treat the
            # first follow-up as the original response and preserve its ephemeral flag.
            try:
                await interaction.edit_original_response(
                    content=ack_text,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
            except (discord.NotFound, discord.HTTPException):
                pass

        public_kwargs = dict(kwargs)
        public_kwargs["ephemeral"] = False
        try:
            sent = await interaction.followup.send(content, **public_kwargs)
        except (discord.Forbidden, discord.HTTPException) as exc:
            # Keep failures private instead of exposing an anonymous/relay command
            # through a fallback response with different visibility semantics.
            try:
                await interaction.edit_original_response(
                    content=f"CALAMITY could not post the shared-chat result: {exc}",
                    allowed_mentions=discord.AllowedMentions.none(),
                )
            except (discord.NotFound, discord.HTTPException):
                pass
            return None

        interaction.extras["_calamity_detached_message"] = sent
        await _delete_routing_ack(interaction)
        return sent

    # Modes 3 and 4 are intentionally detached from the slash-command reply in
    # guilds where the bot has normal channel access. The slash invocation gets
    # a short private acknowledgement which is then deleted, leaving only the
    # detached bot-authored message visible in the channel.
    if mode in {RESPONSE_MODE_RELAY, RESPONSE_MODE_ANONYMOUS}:
        destination = await _detached_response_destination(interaction)
        if destination is not None:
            if not interaction.response.is_done():
                try:
                    await interaction.response.defer(ephemeral=True, thinking=True)
                except discord.InteractionResponded:
                    pass

            send_kwargs = dict(kwargs)
            send_kwargs.pop("ephemeral", None)
            try:
                sent = await destination.send(content, **send_kwargs)
            except (discord.Forbidden, discord.HTTPException):
                # Do not retry a potentially already-consumed file object or
                # accidentally reveal an anonymous invocation. Fail closed.
                private_kwargs = {"ephemeral": True, "allowed_mentions": discord.AllowedMentions.none()}
                failure = "CALAMITY could not post the detached response in this channel."
                if interaction.response.is_done():
                    return await interaction.followup.send(failure, **private_kwargs)
                return await interaction.response.send_message(failure, **private_kwargs)

            interaction.extras["_calamity_detached_message"] = sent
            await _delete_routing_ack(interaction)
            return sent

        # Relay has a useful public fallback for User-Install-only guilds where
        # there is no normal bot channel connection. Anonymous does not: falling
        # back publicly could expose who invoked it, so it fails closed to private.
        if mode == RESPONSE_MODE_RELAY:
            mode = RESPONSE_MODE_PUBLIC
        else:
            mode = RESPONSE_MODE_PRIVATE
            if content is None:
                content = "Anonymous response could not be posted in this context."

    ephemeral = mode == RESPONSE_MODE_PRIVATE
    kwargs["ephemeral"] = ephemeral

    if interaction.response.is_done():
        return await interaction.followup.send(content, **kwargs)
    return await _initial_interaction_send_resilient(interaction, content, kwargs)


async def routed_edit_original(
    interaction: discord.Interaction,
    *,
    force_private: bool = False,
    **kwargs,
):
    mode = RESPONSE_MODE_PRIVATE if force_private else await get_effective_response_mode(interaction)

    if mode == RESPONSE_MODE_RELAY and "content" in kwargs:
        kwargs["content"] = _decorate_relay_content(interaction, kwargs.get("content"))

    if mode in {RESPONSE_MODE_RELAY, RESPONSE_MODE_ANONYMOUS}:
        message = interaction.extras.get("_calamity_detached_message")
        if isinstance(message, discord.Message):
            allowed = {"content", "embed", "embeds", "attachments", "view", "allowed_mentions", "suppress"}
            edit_kwargs = {key: value for key, value in kwargs.items() if key in allowed}
            edit_kwargs.setdefault("allowed_mentions", discord.AllowedMentions.none())
            return await message.edit(**edit_kwargs)

    kwargs.setdefault("allowed_mentions", discord.AllowedMentions.none())
    return await interaction.edit_original_response(**kwargs)


# ============================================================
# OUTPUT HELPERS
# ============================================================

async def send_text_result(
    interaction: discord.Interaction,
    text: Any,
    *,
    filename: str = "result.txt",
    ephemeral: bool = True,
    force_private: bool = False,
):
    text = str(text)
    if len(text) <= 1750 and "```" not in text:
        return await routed_send(
            interaction,
            content=f"```text\n{text}\n```",
            ephemeral=ephemeral,
            force_private=force_private,
        )

    raw = text.encode("utf-8", errors="replace")
    limit = int(getattr(interaction, "filesize_limit", 0) or 0)
    if not limit or len(raw) <= limit:
        return await routed_send(
            interaction,
            content="Result attached.",
            file=discord.File(io.BytesIO(raw), filename=safe_filename(filename)),
            ephemeral=ephemeral,
            force_private=force_private,
        )

    compressed = gzip.compress(raw, compresslevel=6)
    gz_name = safe_filename(filename) + ".gz"
    if len(compressed) <= limit:
        return await routed_send(
            interaction,
            content=(
                "Result exceeded the Discord upload limit as plain text, so it was gzip-compressed. "
                f"Original: {len(raw):,} bytes; compressed: {len(compressed):,} bytes."
            ),
            file=discord.File(io.BytesIO(compressed), filename=gz_name),
            ephemeral=ephemeral,
            force_private=force_private,
        )

    return await routed_send(
        interaction,
        (
            "The generated text is too large to upload even after gzip compression. "
            f"Original: {len(raw):,} bytes; compressed: {len(compressed):,} bytes; "
            f"Discord limit: {limit:,} bytes."
        ),
        force_private=True,
    )


async def send_generated_file(
    interaction: discord.Interaction,
    data: bytes | io.BytesIO,
    filename: str,
    *,
    content: str = "Result attached.",
    ephemeral: bool = True,
    force_private: bool = False,
) -> bool:
    raw = data.getvalue() if isinstance(data, io.BytesIO) else bytes(data)
    limit = getattr(interaction, "filesize_limit", None)
    if limit is not None and len(raw) > limit:
        message = (
            "Generated output exceeds Discord's file limit for this interaction.\n"
            f"Generated: {len(raw):,} bytes\nLimit: {limit:,} bytes"
        )
        await routed_send(interaction, message, force_private=True)
        return False
    file = discord.File(io.BytesIO(raw), filename=safe_filename(filename))
    await routed_send(interaction, content, file=file, ephemeral=ephemeral, force_private=force_private)
    return True


async def read_attachment_checked(
    attachment: discord.Attachment,
    *,
    maximum: Optional[int] = None,
) -> bytes:
    if maximum is None:
        max_mb = max(1, min(int(await get_global_setting("max_file_mb")), 100))
        maximum = max_mb * 1024 * 1024
    if attachment.size > maximum:
        raise ValueError(
            f"Attachment is too large. Size: {attachment.size:,} bytes; maximum: {maximum:,} bytes."
        )
    try:
        return await attachment.read()
    except discord.Forbidden as exc:
        raise ValueError("Bot cannot access that attachment.") from exc
    except discord.NotFound as exc:
        raise ValueError("Attachment no longer exists.") from exc
    except discord.HTTPException as exc:
        raise ValueError("Discord failed to download the attachment.") from exc


# ============================================================
# PERSISTENT SCHEDULER
# ============================================================

class PermanentJobError(Exception):
    pass


SCHEDULER_LEASE = 120


def parse_when_value(value: str, tz: ZoneInfo) -> float:
    value = value.strip()
    match = re.fullmatch(r"(\d+)\s*([smhd])", value, re.I)
    if match:
        amount = int(match.group(1))
        unit = match.group(2).lower()
        seconds = amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        if seconds <= 0:
            raise ValueError("Delay must be positive.")
        if seconds > MAX_SCHEDULE_SECONDS:
            raise ValueError("Scheduled time is too far in the future (maximum 10 years).")
        return time.time() + seconds

    formats = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M")
    for fmt in formats:
        try:
            dt = datetime.strptime(value, fmt).replace(tzinfo=tz)
            ts = dt.timestamp()
            now = time.time()
            if ts <= now:
                raise ValueError("Scheduled time must be in the future.")
            if ts - now > MAX_SCHEDULE_SECONDS:
                raise ValueError("Scheduled time is too far in the future (maximum 10 years).")
            return ts
        except ValueError as exc:
            if "future" in str(exc):
                raise
            continue
    raise ValueError("Use a relative time like 30m/2h/3d or YYYY-MM-DD HH:MM[:SS].")


async def create_scheduled_job(
    *,
    user_id: int,
    channel_id: int,
    message: str,
    run_at: float,
    mode: str,
    target_message_id: Optional[int] = None,
    delivery_context: str = "channel",
    interaction_token: Optional[str] = None,
    interaction_application_id: Optional[int] = None,
    interaction_expires_at: Optional[float] = None,
) -> int:
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            """
            INSERT INTO scheduled_messages(
                user_id, channel_id, message, run_at, mode,
                target_message_id, created_at, status, attempts,
                delivery_context, interaction_token, interaction_application_id,
                interaction_expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?)
            """,
            (
                user_id, channel_id, message, run_at, mode, target_message_id,
                time.time(), delivery_context, interaction_token,
                interaction_application_id, interaction_expires_at,
            ),
        )
        await db.commit()
        job_id = int(cursor.lastrowid)
    bot.scheduler_wakeup.set()
    return job_id


async def claim_next_job() -> Optional[dict[str, Any]]:
    now = time.time()
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        await db.execute("BEGIN IMMEDIATE")
        cursor = await db.execute(
            """
            SELECT * FROM scheduled_messages
            WHERE status='pending' AND run_at<=?
              AND (next_attempt IS NULL OR next_attempt<=?)
            ORDER BY run_at, id
            LIMIT 1
            """,
            (now, now),
        )
        row = await cursor.fetchone()
        if row is None:
            await db.commit()
            return None
        cursor = await db.execute(
            "UPDATE scheduled_messages SET status='running', claimed_at=? WHERE id=? AND status='pending'",
            (now, row["id"]),
        )
        if cursor.rowcount != 1:
            await db.rollback()
            return None
        await db.commit()
        return dict(row)


async def recover_abandoned_jobs() -> None:
    cutoff = time.time() - SCHEDULER_LEASE
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            """
            UPDATE scheduled_messages
            SET status='pending', claimed_at=NULL
            WHERE status='running' AND claimed_at IS NOT NULL AND claimed_at<?
            """,
            (cutoff,),
        )
        await db.commit()


async def release_claim(job_id: int) -> None:
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            "UPDATE scheduled_messages SET status='pending', claimed_at=NULL WHERE id=? AND status='running'",
            (job_id,),
        )
        await db.commit()


async def mark_job_success(job_id: int) -> None:
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute("DELETE FROM scheduled_messages WHERE id=?", (job_id,))
        await db.commit()


async def mark_job_permanent_failure(job_id: int, error: Exception) -> None:
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            """
            UPDATE scheduled_messages
            SET status='failed', last_error=?, claimed_at=NULL,
                interaction_token=NULL, interaction_application_id=NULL, interaction_expires_at=NULL
            WHERE id=?
            """,
            (str(error)[:1000], job_id),
        )
        await db.commit()


async def mark_job_failure(job_id: int, error: Exception, attempts: int) -> None:
    attempts += 1
    if attempts >= 8:
        await mark_job_permanent_failure(job_id, error)
        return
    delay = min(10 * (2 ** (attempts - 1)), 3600)
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            """
            UPDATE scheduled_messages
            SET status='pending', attempts=?, next_attempt=?, last_error=?, claimed_at=NULL
            WHERE id=?
            """,
            (attempts, time.time() + delay, str(error)[:1000], job_id),
        )
        await db.commit()


async def record_job_delivery(job_id: int, message_id: int) -> None:
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            "UPDATE scheduled_messages SET delivered_message_id=? WHERE id=?",
            (message_id, job_id),
        )
        await db.commit()


async def get_job_user(client: commands.Bot, user_id: int) -> discord.User:
    user = client.get_user(user_id)
    if user is None:
        try:
            user = await client.fetch_user(user_id)
        except discord.NotFound as exc:
            raise PermanentJobError("User no longer exists.") from exc
    return user


async def resolve_job_channel(client: commands.Bot, job: dict[str, Any]):
    if job.get("delivery_context") == "dm" or job["mode"] == "long_dm":
        user = await get_job_user(client, job["user_id"])
        return user.dm_channel or await user.create_dm()
    channel = client.get_channel(job["channel_id"])
    if channel is not None:
        return channel
    try:
        return await client.fetch_channel(job["channel_id"])
    except discord.NotFound as exc:
        raise PermanentJobError("Scheduled channel no longer exists.") from exc
    except discord.Forbidden as exc:
        raise PermanentJobError("Bot can no longer access the scheduled channel.") from exc


async def execute_scheduled_job(client: commands.Bot, job: dict[str, Any]) -> None:
    mode = job["mode"]

    # User-install shared-DM/GDM jobs use the interaction webhook because a bot
    # does not have a normal persistent Messageable connection to somebody else's
    # private conversation. Interaction tokens expire after 15 minutes, therefore
    # command creation limits these jobs to a shorter safety window.
    if mode in {"interaction_followup", "interaction_edit", "interaction_delete"}:
        token = job.get("interaction_token")
        application_id = job.get("interaction_application_id")
        expires_at = job.get("interaction_expires_at")

        if not token or not application_id:
            raise PermanentJobError("Same-chat job is missing its interaction credentials.")

        if expires_at is not None and time.time() >= float(expires_at):
            # A late reminder can still be salvaged by DM. Edits/deletes cannot be
            # reproduced safely somewhere else, so notify the owner instead.
            user = await get_job_user(client, job["user_id"])
            dm = user.dm_channel or await user.create_dm()
            if mode == "interaction_followup":
                if job.get("delivered_message_id"):
                    return
                sent = await dm.send(
                    "Same-chat delivery expired, so I delivered the reminder here instead:\n"
                    + job["message"],
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                await record_job_delivery(job["id"], sent.id)
                return

            action = "edit" if mode == "interaction_edit" else "delete"
            await dm.send(
                f"A scheduled same-chat {action} could not run because Discord's "
                "interaction token expired before the job executed.",
                allowed_mentions=discord.AllowedMentions.none(),
            )
            raise PermanentJobError(f"Same-chat {action} token expired.")

        webhook = discord.Webhook.partial(
            int(application_id),
            str(token),
            client=client,
        )

        try:
            if mode == "interaction_followup":
                if job.get("delivered_message_id"):
                    return
                sent = await webhook.send(
                    job["message"],
                    wait=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                await record_job_delivery(job["id"], sent.id)
                return

            message_id = job.get("target_message_id")
            if not message_id:
                raise PermanentJobError(f"{mode} job has no target message.")

            if mode == "interaction_edit":
                await webhook.edit_message(
                    int(message_id),
                    content=job["message"],
                    allowed_mentions=discord.AllowedMentions.none(),
                )
            else:
                try:
                    await webhook.delete_message(int(message_id))
                except discord.NotFound:
                    # The desired final state is already true.
                    pass
            return

        except discord.NotFound as exc:
            if mode == "interaction_delete":
                return
            raise PermanentJobError("The same-chat message no longer exists.") from exc
        except discord.Forbidden as exc:
            raise PermanentJobError("Discord no longer allows access to this same-chat message.") from exc

    channel = await resolve_job_channel(client, job)
    if mode in {"send", "long_dm"}:
        # If Discord accepted the message and the process crashed after the
        # delivery ID was persisted but before the job row was deleted, do not
        # send a duplicate when the lease recovery picks the job up again.
        if job.get("delivered_message_id"):
            return
        sent = await channel.send(job["message"], allowed_mentions=discord.AllowedMentions.none())
        await record_job_delivery(job["id"], sent.id)
        return

    if mode in {"edit", "delete"}:
        message_id = job.get("target_message_id")
        if not message_id:
            raise PermanentJobError(f"{mode} job has no target message.")
        try:
            target = await channel.fetch_message(message_id)
        except discord.NotFound as exc:
            if mode == "delete":
                return
            raise PermanentJobError("Target message no longer exists.") from exc
        if mode == "edit":
            await target.edit(content=job["message"], allowed_mentions=discord.AllowedMentions.none())
        else:
            await target.delete()
        return

    raise PermanentJobError(f"Unknown scheduler mode: {mode}")


async def process_job(client: commands.Bot, job: dict[str, Any]) -> None:
    try:
        await execute_scheduled_job(client, job)
    except asyncio.CancelledError:
        await release_claim(job["id"])
        raise
    except (PermanentJobError, discord.Forbidden, discord.NotFound) as exc:
        await mark_job_permanent_failure(job["id"], exc)
    except Exception as exc:
        await mark_job_failure(job["id"], exc, int(job.get("attempts", 0)))
    else:
        await mark_job_success(job["id"])


async def next_scheduler_delay() -> float:
    now = time.time()
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            """
            SELECT MIN(CASE WHEN next_attempt IS NOT NULL THEN MAX(run_at,next_attempt) ELSE run_at END)
            FROM scheduled_messages WHERE status='pending'
            """
        )
        row = await cursor.fetchone()
    if row is None or row[0] is None:
        return 60.0
    return max(0.0, min(float(row[0]) - now, 60.0))


async def scheduler_worker(client: MyBot) -> None:
    await client.wait_until_ready()
    last_recovery = -60.0
    failures = 0
    while not client.is_closed():
        try:
            # Clear before reading DB/settings so a concurrent enqueue or
            # settings change cannot be lost between the query and the wait.
            client.scheduler_wakeup.clear()
            now = time.monotonic()
            if now - last_recovery >= 60:
                await recover_abandoned_jobs()
                last_recovery = now
            if await get_global_setting("scheduler_enabled"):
                job = await claim_next_job()
                if job is not None:
                    await process_job(client, job)
                    failures = 0
                    continue
                delay = await next_scheduler_delay()
            else:
                delay = 60.0
            failures = 0
            try:
                await asyncio.wait_for(client.scheduler_wakeup.wait(), timeout=max(0.05, delay))
            except asyncio.TimeoutError:
                pass
        except asyncio.CancelledError:
            raise
        except Exception:
            # An unavailable/locked database must not permanently kill the
            # scheduler. Claims left running are recovered by the existing lease.
            failures = min(failures + 1, 6)
            logger.exception("Scheduler iteration failed; will retry")
            await asyncio.sleep(min(2 ** failures, 60))


async def cancel_scheduled_job(job_id: int, user_id: int) -> bool:
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "DELETE FROM scheduled_messages WHERE id=? AND user_id=? AND status='pending'",
            (job_id, user_id),
        )
        removed = cursor.rowcount == 1
        await db.commit()
    if removed:
        bot.scheduler_wakeup.set()
    return removed


# ============================================================
# PRESENCE
# ============================================================

VALID_PRESENCE_STATUS = {
    "online": discord.Status.online,
    "idle": discord.Status.idle,
    "dnd": discord.Status.dnd,
    "invisible": discord.Status.invisible,
}


def make_activity(activity_type: str, text: str):
    if not text:
        return None
    activity_type = activity_type.lower()
    if activity_type == "playing":
        return discord.Game(name=text)
    mapping = {
        "watching": discord.ActivityType.watching,
        "listening": discord.ActivityType.listening,
        "competing": discord.ActivityType.competing,
    }
    if activity_type not in mapping:
        raise ValueError("Activity must be playing, watching, listening or competing.")
    return discord.Activity(type=mapping[activity_type], name=text)


async def apply_saved_presence() -> None:
    status_name = str(await get_global_setting("presence_status"))
    activity_type = str(await get_global_setting("presence_type"))
    text = str(await get_global_setting("presence_text"))
    await bot.change_presence(
        status=VALID_PRESENCE_STATUS.get(status_name, discord.Status.online),
        activity=make_activity(activity_type, text),
    )


async def restore_presence(client: MyBot) -> None:
    await client.wait_until_ready()
    try:
        await apply_saved_presence()
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception("Could not restore saved presence")


# ============================================================
# WORD SYSTEM
# ============================================================

WORD_GROUPS: dict[str, tuple[str, ...]] = {
    "countries": tuple(x for x in """
Afghanistan
Albania
Algeria
Andorra
Angola
Argentina
Armenia
Australia
Austria
Azerbaijan
Bahamas
Bahrain
Bangladesh
Barbados
Belarus
Belgium
Belize
Benin
Bhutan
Bolivia
Bosnia and Herzegovina
Botswana
Brazil
Brunei
Bulgaria
Burkina Faso
Burundi
Cabo Verde
Cambodia
Cameroon
Canada
Central African Republic
Chad
Chile
China
Colombia
Comoros
Costa Rica
Croatia
Cuba
Cyprus
Czechia
Denmark
Djibouti
Dominica
Dominican Republic
Ecuador
Egypt
El Salvador
Equatorial Guinea
Eritrea
Estonia
Eswatini
Ethiopia
Fiji
Finland
France
Gabon
Gambia
Georgia
Germany
Ghana
Greece
Grenada
Guatemala
Guinea
Guinea-Bissau
Guyana
Haiti
Honduras
Hungary
Iceland
India
Indonesia
Iran
Iraq
Ireland
Israel
Italy
Ivory Coast
Jamaica
Japan
Jordan
Kazakhstan
Kenya
Kiribati
Kuwait
Kyrgyzstan
Laos
Latvia
Lebanon
Lesotho
Liberia
Libya
Liechtenstein
Lithuania
Luxembourg
Madagascar
Malawi
Malaysia
Maldives
Mali
Malta
Marshall Islands
Mauritania
Mauritius
Mexico
Micronesia
Moldova
Monaco
Mongolia
Montenegro
Morocco
Mozambique
Myanmar
Namibia
Nauru
Nepal
Netherlands
New Zealand
Nicaragua
Niger
Nigeria
North Korea
North Macedonia
Norway
Oman
Pakistan
Palau
Panama
Papua New Guinea
Paraguay
Peru
Philippines
Poland
Portugal
Qatar
Romania
Russia
Rwanda
Saint Kitts and Nevis
Saint Lucia
Saint Vincent and the Grenadines
Samoa
San Marino
Sao Tome and Principe
Saudi Arabia
Senegal
Serbia
Seychelles
Sierra Leone
Singapore
Slovakia
Slovenia
Solomon Islands
Somalia
South Africa
South Korea
South Sudan
Spain
Sri Lanka
Sudan
Suriname
Sweden
Switzerland
Syria
Tajikistan
Tanzania
Thailand
Timor-Leste
Togo
Tonga
Trinidad and Tobago
Tunisia
Turkey
Turkmenistan
Tuvalu
Uganda
Ukraine
United Arab Emirates
United Kingdom
United States
Uruguay
Uzbekistan
Vanuatu
Vatican City
Venezuela
Vietnam
Yemen
Zambia
Zimbabwe
""".splitlines() if x.strip()),
    "capitals": tuple("Amsterdam Ankara Athens Baghdad Bangkok Beijing Berlin Bern Bogota Bratislava Brussels Bucharest Budapest Cairo Canberra Copenhagen Damascus Dhaka Dublin Helsinki Islamabad Jakarta Kabul Kampala Kathmandu Kyiv Lisbon Ljubljana London Madrid Manila MexicoCity Minsk Montevideo Moscow Nairobi NewDelhi Oslo Ottawa Paris Prague Pretoria Reykjavik Riga Riyadh Rome Santiago Sarajevo Seoul Singapore Sofia Stockholm Tallinn Tbilisi Tehran Tirana Tokyo Tunis Vienna Vilnius Warsaw Washington Wellington Yerevan Zagreb".split()),
    "geography": tuple("archipelago bay canyon cape coast continent delta desert dune estuary fjord glacier gulf harbor hill island isthmus lagoon lake mountain ocean peninsula plain plateau reef river savanna sea shoreline strait stream tundra valley volcano waterfall wetland".split()),
    "science": tuple("atom molecule electron proton neutron photon plasma gravity energy matter isotope element crystal mineral enzyme protein genome neuron cell organism bacteria virus fungus quantum orbit galaxy nebula comet asteroid meteor planet star supernova spectrum magnet prism frequency wavelength voltage current circuit catalyst entropy vector matrix theorem equation".split()),
    "technology": tuple("algorithm archive binary bit byte cache cipher client cloud compiler console database debugger encryption ethernet firewall firmware gateway hash internet kernel keyboard latency memory network packet pixel protocol python router script server socket software terminal thread token vector virtual machine processor register cryptography checksum container emulator filesystem repository runtime opcode API".split()),
    "animals": tuple("albatross alligator antelope badger bat bear beaver bison butterfly camel capybara cat cheetah cobra cougar coyote crab crocodile deer dolphin eagle elephant falcon ferret flamingo fox frog gazelle gecko giraffe goat gorilla hamster hawk hedgehog heron horse hyena jaguar kangaroo koala leopard lion llama lobster lynx meerkat mole monkey moose octopus otter owl panda panther parrot penguin rabbit raccoon raven rhinoceros salmon seal shark sloth snake sparrow squid squirrel swan tiger turtle whale wolf wombat zebra".split()),
    "food": tuple("almond apple apricot avocado banana basil bean berry bread broccoli cabbage carrot cashew cherry cinnamon coconut coffee corn cucumber fig garlic grape hazelnut honey kiwi lemon lentil lime mango melon mint mushroom oat olive onion orange paprika peach pear pepper pineapple pistachio plum potato pumpkin raspberry rice rosemary saffron sesame spinach strawberry thyme tomato vanilla walnut watermelon wheat yogurt".split()),
    "objects": tuple("anchor backpack basket bell blanket bottle box bridge brush bucket button cabinet candle chair clock compass cup curtain desk door drum envelope flag flashlight fork frame gate glass hammer helmet key kettle ladder lamp lantern map mirror needle notebook paper pencil piano pillow plate pocket radio rope ruler sail scissors shelf shield spoon table telescope thread tower umbrella wallet watch wheel window".split()),
    "nature": tuple("acorn amber autumn blossom breeze brook cedar cloud clover coral dawn dew ember evergreen feather fern flame flower forest frost garden grass hazel horizon ivy jasmine lavender leaf lily maple meadow midnight mist moon moss oak ocean orchid pine rain river rose sand shadow silver sky snow spring star stone storm summer sunrise sunset thunder twilight violet water willow wind winter woodland".split()),
}

WORDLIST_FILES = ("EnglishSml.txt", "English.txt", "words.txt")
MAX_WORDLIST_FILE = 10 * 1024 * 1024
MAX_EXTERNAL_WORDS = 100000
MAX_RANDOM_WORD_LENGTH = 50


def safe_external_word(value: str) -> Optional[str]:
    value = value.strip()
    if not 2 <= len(value) <= MAX_RANDOM_WORD_LENGTH:
        return None
    if not re.fullmatch(r"[A-Za-z][A-Za-z'\-]*", value):
        return None
    return value


def load_external_words() -> list[str]:
    result: list[str] = []
    for filename in WORDLIST_FILES:
        path = SCRIPT_DIRECTORY / filename
        if not path.is_file():
            continue
        try:
            if path.stat().st_size > MAX_WORDLIST_FILE:
                continue
            with path.open("r", encoding="utf-8", errors="ignore") as file:
                for line in file:
                    word = safe_external_word(line)
                    if word:
                        result.append(word)
                    if len(result) >= MAX_EXTERNAL_WORDS:
                        return result
        except OSError:
            continue
    return result


def build_random_word_pool() -> tuple[str, ...]:
    words: list[str] = []
    for group in WORD_GROUPS.values():
        words.extend(group)
    words.extend(load_external_words())
    unique: dict[str, str] = {}
    for word in words:
        unique.setdefault(word.casefold(), word)
    return tuple(unique.values())


RANDOM_WORDS = build_random_word_pool()
WORD_COOLDOWN: dict[int, float] = {}
WORD_COOLDOWN_SECONDS = 1.5


def check_word_cooldown(user_id: int) -> float:
    now = time.monotonic()
    previous = WORD_COOLDOWN.get(user_id, 0.0)
    remaining = WORD_COOLDOWN_SECONDS - (now - previous)
    if remaining > 0:
        return remaining
    WORD_COOLDOWN[user_id] = now
    if len(WORD_COOLDOWN) > 10000:
        cutoff = now - 60
        for uid, stamp in list(WORD_COOLDOWN.items()):
            if stamp < cutoff:
                WORD_COOLDOWN.pop(uid, None)
    return 0.0


# ============================================================
# DEVELOPER SESSION SECURITY / AUDIT
# ============================================================

DEV_SESSION_SECONDS = 15 * 60
DEV_MAX_PIN_FAILURES = 5
DEV_FAILURE_WINDOW = 5 * 60
DEV_LOCKOUT_SECONDS = 10 * 60
DEV_CHALLENGE_TTL = 60
DEV_SESSIONS: dict[int, float] = {}
DEV_PIN_FAILURES: dict[int, list[float]] = {}
DEV_LOCKOUTS: dict[int, float] = {}
DEV_CHALLENGES: dict[int, dict[str, Any]] = {}
DANGEROUS_DEV_ACTIONS = {"shutdown", "leave_guild", "reset_server", "clear_failed"}


class DevSessionRequired(commands.CheckFailure):
    pass


def dev_session_remaining(user_id: int) -> float:
    expiry = DEV_SESSIONS.get(user_id, 0.0)
    remaining = expiry - time.monotonic()
    if remaining <= 0:
        DEV_SESSIONS.pop(user_id, None)
        return 0.0
    return remaining


def dev_session_active(user_id: int) -> bool:
    return dev_session_remaining(user_id) > 0


def dev_lockout_remaining(user_id: int) -> float:
    expiry = DEV_LOCKOUTS.get(user_id, 0.0)
    remaining = expiry - time.monotonic()
    if remaining <= 0:
        DEV_LOCKOUTS.pop(user_id, None)
        return 0.0
    return remaining


def record_dev_pin_failure(user_id: int) -> bool:
    now = time.monotonic()
    attempts = DEV_PIN_FAILURES.setdefault(user_id, [])
    cutoff = now - DEV_FAILURE_WINDOW
    attempts[:] = [stamp for stamp in attempts if stamp >= cutoff]
    attempts.append(now)
    if len(attempts) >= DEV_MAX_PIN_FAILURES:
        DEV_LOCKOUTS[user_id] = now + DEV_LOCKOUT_SECONDS
        attempts.clear()
        return True
    return False


def create_dev_challenge(user_id: int, action: str, target: str = "") -> str:
    token = secrets.token_hex(3).upper()
    DEV_CHALLENGES[user_id] = {
        "action": action,
        "target": str(target),
        "token": token,
        "expires": time.monotonic() + DEV_CHALLENGE_TTL,
    }
    return token


def consume_dev_challenge(user_id: int, action: str, token: str, target: str = "") -> bool:
    challenge = DEV_CHALLENGES.pop(user_id, None)
    if not challenge or time.monotonic() > challenge["expires"]:
        return False
    if challenge["action"] != action or challenge["target"] != str(target):
        return False
    return secrets.compare_digest(challenge["token"], token.upper())


def developer_only():
    async def predicate(ctx: commands.Context):
        return is_bot_developer(ctx.author.id) and ctx.guild is None
    return commands.check(predicate)


def developer_unlocked():
    async def predicate(ctx: commands.Context):
        if not (is_bot_developer(ctx.author.id) and ctx.guild is None):
            return False
        if not dev_session_active(ctx.author.id):
            raise DevSessionRequired("Developer console is locked.")
        return True
    return commands.check(predicate)


async def audit_dev_action(
    developer_id: int,
    action: str,
    *,
    target: str = "",
    details: str = "",
    success: bool = True,
):
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            """
            INSERT INTO dev_audit(developer_id,action,target,details,success,created_at)
            VALUES (?,?,?,?,?,?)
            """,
            (developer_id, action, str(target)[:200], str(details)[:500], int(success), time.time()),
        )
        await db.commit()


@bot.group(name="dev", invoke_without_command=True, hidden=True)
async def dev(ctx: commands.Context):
    if not is_bot_developer(ctx.author.id) or ctx.guild is not None:
        return
    await ctx.send("Developer console. Use `!dev status`, `!dev session`, or `/word` for the command summary.")


@dev.command(name="unlock", hidden=True)
@developer_only()
async def dev_unlock(ctx: commands.Context, pin: str):
    locked = dev_lockout_remaining(ctx.author.id)
    if locked > 0:
        await ctx.send(f"Developer console temporarily locked. Remaining: {locked:.0f}s")
        return
    if not BOT_DEV_PIN:
        await ctx.send("Developer mutations are disabled because BOT_DEV_PIN is not configured.")
        return
    if not secrets.compare_digest(pin, BOT_DEV_PIN):
        locked_out = record_dev_pin_failure(ctx.author.id)
        await ctx.send("Too many failed attempts. Console locked." if locked_out else "Incorrect PIN.")
        return
    DEV_PIN_FAILURES.pop(ctx.author.id, None)
    DEV_SESSIONS[ctx.author.id] = time.monotonic() + DEV_SESSION_SECONDS
    await ctx.send(f"Developer session unlocked for {DEV_SESSION_SECONDS // 60} minutes.")


@dev.command(name="lock", hidden=True)
@developer_only()
async def dev_lock(ctx: commands.Context):
    DEV_SESSIONS.pop(ctx.author.id, None)
    DEV_CHALLENGES.pop(ctx.author.id, None)
    await ctx.send("Developer session locked.")


@dev.command(name="session", hidden=True)
@developer_only()
async def dev_session(ctx: commands.Context):
    remaining = dev_session_remaining(ctx.author.id)
    await ctx.send("Developer session is locked." if remaining <= 0 else f"Developer session active. Expires in {remaining:.0f}s.")


@dev.command(name="arm", hidden=True)
@developer_unlocked()
async def dev_arm(ctx: commands.Context, action: str, target: str = ""):
    action = action.lower()
    if action not in DANGEROUS_DEV_ACTIONS:
        await ctx.send("Action must be one of: " + ", ".join(sorted(DANGEROUS_DEV_ACTIONS)))
        return
    token = create_dev_challenge(ctx.author.id, action, target)
    await ctx.send(
        f"Action armed: `{action}`\nTarget: `{target or '[none]'}`\n"
        f"Confirmation token: `{token}`\nExpires in {DEV_CHALLENGE_TTL}s."
    )


@dev.command(name="status", hidden=True)
@developer_only()
async def dev_status(ctx: commands.Context):
    async with aiosqlite.connect(DATABASE) as db:
        pending = (await (await db.execute("SELECT COUNT(*) FROM scheduled_messages WHERE status='pending'")).fetchone())[0]
        failed = (await (await db.execute("SELECT COUNT(*) FROM scheduled_messages WHERE status='failed'")).fetchone())[0]
    uptime = time.time() - BOT_START_TIME
    await ctx.send(
        "```text\n"
        f"Guilds: {len(bot.guilds)}\nUsers cached: {len(bot.users)}\nLatency: {bot.latency * 1000:.1f} ms\n"
        f"Uptime: {uptime:.0f}s\nPending jobs: {pending}\nFailed jobs: {failed}\n"
        f"Word pool: {len(RANDOM_WORDS):,}\n```"
    )


@dev.group(name="global", invoke_without_command=True, hidden=True)
@developer_only()
async def dev_global(ctx: commands.Context):
    await ctx.send("Use list/get/set/reset.")


@dev_global.command(name="list", hidden=True)
@developer_only()
async def dev_global_list(ctx: commands.Context):
    lines = [f"{key} = {await get_global_setting(key)}" for key in GLOBAL_SETTING_DEFAULTS]
    await ctx.send("```text\n" + "\n".join(lines) + "\n```")


@dev_global.command(name="get", hidden=True)
@developer_only()
async def dev_global_get(ctx: commands.Context, key: str):
    try:
        await ctx.send(f"`{key}` = `{await get_global_setting(key)}`")
    except ValueError as exc:
        await ctx.send(str(exc))


@dev_global.command(name="set", hidden=True)
@developer_unlocked()
async def dev_global_set(ctx: commands.Context, key: str, *, value: str):
    if key not in GLOBAL_SETTING_DEFAULTS:
        await ctx.send("Unknown global setting.")
        return
    try:
        parsed = parse_setting_value(value, GLOBAL_SETTING_DEFAULTS[key])
        parsed = validate_global_setting_value(key, parsed)
        await set_global_setting(key, parsed)
        if key.startswith("presence_"):
            await apply_saved_presence()
        if key == "scheduler_enabled":
            bot.scheduler_wakeup.set()
    except Exception as exc:
        await ctx.send(f"Invalid value: {exc}")
        return
    await audit_dev_action(ctx.author.id, "global_set", target=key, details=str(parsed))
    await ctx.send(f"`{key}` -> `{parsed}`")


@dev_global.command(name="reset", hidden=True)
@developer_unlocked()
async def dev_global_reset(ctx: commands.Context, key: str):
    if key not in GLOBAL_SETTING_DEFAULTS:
        await ctx.send("Unknown global setting.")
        return
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute("DELETE FROM global_settings WHERE key=?", (key,))
        await db.commit()
    _GLOBAL_SETTING_CACHE.pop(key, None)
    if key == "heavy_task_limit":
        await heavy_limiter.set_limit(GLOBAL_SETTING_DEFAULTS[key])
    if key.startswith("presence_"):
        await apply_saved_presence()
    await audit_dev_action(ctx.author.id, "global_reset", target=key)
    await ctx.send(f"`{key}` reset to default.")


@dev.group(name="server", invoke_without_command=True, hidden=True)
@developer_only()
async def dev_server(ctx: commands.Context):
    await ctx.send("Use list/get/set/reset.")


@dev_server.command(name="list", hidden=True)
@developer_only()
async def dev_server_list(ctx: commands.Context, guild_id: int):
    guild = bot.get_guild(guild_id)
    lines = [f"Server: {guild.name if guild else guild_id}"]
    for key in SERVER_SETTING_DEFAULTS:
        lines.append(f"{key} = {await get_server_setting(guild_id, key)}")
    await ctx.send("```text\n" + "\n".join(lines) + "\n```")


@dev_server.command(name="get", hidden=True)
@developer_only()
async def dev_server_get(ctx: commands.Context, guild_id: int, key: str):
    try:
        await ctx.send(f"`{guild_id}:{key}` = `{await get_server_setting(guild_id, key)}`")
    except ValueError as exc:
        await ctx.send(str(exc))


@dev_server.command(name="set", hidden=True)
@developer_unlocked()
async def dev_server_set(ctx: commands.Context, guild_id: int, key: str, *, value: str):
    if bot.get_guild(guild_id) is None:
        await ctx.send("Bot is not in that server.")
        return
    if key not in SERVER_SETTING_DEFAULTS:
        await ctx.send("Unknown server setting.")
        return
    try:
        parsed = parse_setting_value(value, SERVER_SETTING_DEFAULTS[key])
        parsed = validate_server_setting_value(key, parsed)
        await set_server_setting(guild_id, key, parsed)
    except Exception as exc:
        await ctx.send(f"Invalid value: {exc}")
        return
    await audit_dev_action(ctx.author.id, "server_set", target=f"{guild_id}:{key}", details=str(parsed))
    await ctx.send(f"`{guild_id}:{key}` -> `{parsed}`")


@dev_server.command(name="reset", hidden=True)
@developer_unlocked()
async def dev_server_reset(ctx: commands.Context, guild_id: int, key: str):
    if key not in SERVER_SETTING_DEFAULTS:
        await ctx.send("Unknown server setting.")
        return
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute("DELETE FROM server_settings WHERE guild_id=? AND key=?", (guild_id, key))
        await db.commit()
    _SERVER_SETTING_CACHE.pop((int(guild_id), key), None)
    await audit_dev_action(ctx.author.id, "server_reset", target=f"{guild_id}:{key}")
    await ctx.send(f"`{guild_id}:{key}` reset to default.")


@dev.command(name="servers", hidden=True)
@developer_only()
async def dev_servers(ctx: commands.Context):
    text = "\n".join(f"{g.id} | {g.name} | {g.member_count or '?'} members" for g in bot.guilds) or "No guilds."
    if len(text) <= 1900:
        await ctx.send(f"```text\n{text}\n```")
    else:
        await ctx.send(file=discord.File(io.BytesIO(text.encode()), filename="servers.txt"))


@dev.command(name="guild_info", hidden=True)
@developer_only()
async def dev_guild_info(ctx: commands.Context, guild_id: int):
    guild = bot.get_guild(guild_id)
    if guild is None:
        await ctx.send("Bot is not in that server.")
        return
    owner = guild.owner
    text = (
        f"Name: {guild.name}\nID: {guild.id}\nOwner: {owner} ({owner.id if owner else 'unknown'})\n"
        f"Members: {guild.member_count}\nChannels: {len(guild.channels)}\nText channels: {len(guild.text_channels)}\n"
        f"Voice channels: {len(guild.voice_channels)}\nRoles: {len(guild.roles)}\nEmojis: {len(guild.emojis)}\n"
        f"Boosts: {guild.premium_subscription_count}\nVerification: {guild.verification_level}\nCreated: {guild.created_at.isoformat()}"
    )
    await ctx.send(f"```text\n{text}\n```")


@dev.command(name="join_server", hidden=True)
@developer_unlocked()
async def dev_join_server(ctx: commands.Context, *, server: str):
    """Create a zero-requested-permission guild-install link for a server invite or guild ID.

    Discord does not allow bot accounts to redeem normal discord.gg invites. A human
    with permission to add apps to the target guild must authorize the generated OAuth2
    installation link.
    """
    target = server.strip().strip("<>")
    if not target:
        await ctx.send("Provide a Discord server invite link/code or a guild ID.")
        return

    guild_id = None
    guild_name = None
    member_count = None
    source = "guild_id"

    if target.isdigit():
        try:
            guild_id = int(target)
        except ValueError:
            guild_id = None
    else:
        source = "invite"
        try:
            invite = await bot.fetch_invite(target, with_counts=True)
        except discord.NotFound:
            await ctx.send("That server invite is invalid or expired.")
            return
        except discord.Forbidden:
            await ctx.send("Discord refused access to that invite.")
            return
        except discord.HTTPException as exc:
            await ctx.send(f"Could not inspect that invite: `{type(exc).__name__}`")
            return

        invite_guild = getattr(invite, "guild", None)
        if invite_guild is None or getattr(invite_guild, "id", None) is None:
            await ctx.send("That invite does not resolve to a guild that can be installed to.")
            return

        guild_id = int(invite_guild.id)
        guild_name = getattr(invite_guild, "name", None)
        member_count = getattr(invite, "approximate_member_count", None)

    if guild_id is None or guild_id <= 0:
        await ctx.send("Invalid guild ID or invite link.")
        return

    current = bot.get_guild(guild_id)
    if current is not None:
        await ctx.send(f"CALAMITY is already installed in `{current.name}` (`{current.id}`).")
        return

    if bot.user is None:
        await ctx.send("The bot user is not ready yet. Try again after startup finishes.")
        return

    install_url = discord.utils.oauth_url(
        bot.user.id,
        permissions=discord.Permissions.none(),
        guild=discord.Object(id=guild_id),
        scopes=("bot", "applications.commands"),
        disable_guild_select=True,
    )

    await audit_dev_action(
        ctx.author.id,
        "join_server_link",
        target=str(guild_id),
        details=f"source={source}; requested_permissions=0",
    )

    details = []
    if guild_name:
        details.append(f"Server: `{guild_name}`")
    details.append(f"Guild ID: `{guild_id}`")
    if member_count is not None:
        details.append(f"Approx. members: `{member_count}`")

    await ctx.send(
        "\n".join(details)
        + "\n\nDiscord bots cannot accept ordinary server invite links as normal users. "
          "This link asks to install CALAMITY as a **bot member with 0 requested bot permissions**. "
          "A person who is allowed to add apps/bots to that server must open and authorize it.\n\n"
        + install_url
        + "\n\nNote: `0 requested permissions` means CALAMITY receives no extra bot permissions from the install request; "
          "it can still inherit anything the server's `@everyone` role grants."
    )


@dev.command(name="scheduler", hidden=True)
@developer_only()
async def dev_scheduler(ctx: commands.Context):
    async with aiosqlite.connect(DATABASE) as db:
        rows = await (await db.execute("SELECT status,COUNT(*) FROM scheduled_messages GROUP BY status")).fetchall()
    values = dict(rows)
    await ctx.send(
        "```text\n"
        f"pending = {values.get('pending',0)}\nrunning = {values.get('running',0)}\n"
        f"failed = {values.get('failed',0)}\ncancelled = {values.get('cancelled',0)}\n```"
    )


@dev.command(name="job", hidden=True)
@developer_only()
async def dev_job(ctx: commands.Context, job_id: int):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        row = await (await db.execute("SELECT * FROM scheduled_messages WHERE id=?", (job_id,))).fetchone()
    if row is None:
        await ctx.send("Job not found.")
        return
    lines = []
    for key in row.keys():
        value = row[key]
        if key == "interaction_token" and value:
            value = "[REDACTED]"
        if key == "message" and value:
            value = f"[private content omitted; {len(value)} characters]"
        lines.append(f"{key} = {value}")
    text = "\n".join(lines)
    if len(text) <= 1900:
        await ctx.send(f"```text\n{text}\n```")
    else:
        await ctx.send(file=discord.File(io.BytesIO(text.encode()), filename=f"job_{job_id}.txt"))


@dev.command(name="failed_jobs", hidden=True)
@developer_only()
async def dev_failed_jobs(ctx: commands.Context):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        rows = await (await db.execute(
            "SELECT id,user_id,mode,attempts,last_error FROM scheduled_messages WHERE status='failed' ORDER BY id DESC LIMIT 25"
        )).fetchall()
    if not rows:
        await ctx.send("No failed jobs.")
        return
    text = "\n\n".join(
        f"#{r['id']} {r['mode']} user={r['user_id']} attempts={r['attempts']}\n{r['last_error']}" for r in rows
    )
    await ctx.send(f"```text\n{text[:1900]}\n```")


@dev.command(name="retry_job", hidden=True)
@developer_unlocked()
async def dev_retry_job(ctx: commands.Context, job_id: int):
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "UPDATE scheduled_messages SET status='pending',attempts=0,next_attempt=NULL,last_error=NULL,claimed_at=NULL WHERE id=? AND status='failed'",
            (job_id,),
        )
        changed = cursor.rowcount == 1
        await db.commit()
    if changed:
        bot.scheduler_wakeup.set()
        await audit_dev_action(ctx.author.id, "retry_job", target=str(job_id))
    await ctx.send(f"Job #{job_id} queued again." if changed else "Failed job not found.")


@dev.command(name="retry_failed", hidden=True)
@developer_unlocked()
async def dev_retry_failed(ctx: commands.Context):
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "UPDATE scheduled_messages SET status='pending',attempts=0,next_attempt=NULL,last_error=NULL,claimed_at=NULL WHERE status='failed'"
        )
        count = cursor.rowcount
        await db.commit()
    bot.scheduler_wakeup.set()
    await audit_dev_action(ctx.author.id, "retry_failed", details=f"count={count}")
    await ctx.send(f"Requeued {count} failed jobs.")


@dev.command(name="run_job", hidden=True)
@developer_unlocked()
async def dev_run_job(ctx: commands.Context, job_id: int):
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            """
            UPDATE scheduled_messages SET status='pending',run_at=?,next_attempt=NULL,attempts=0,claimed_at=NULL,last_error=NULL
            WHERE id=? AND status IN ('pending','failed')
            """,
            (time.time(), job_id),
        )
        changed = cursor.rowcount == 1
        await db.commit()
    if changed:
        bot.scheduler_wakeup.set()
        await audit_dev_action(ctx.author.id, "run_job", target=str(job_id))
    await ctx.send(f"Job #{job_id} queued immediately." if changed else "Job cannot currently be run.")


@dev.command(name="cancel_job", hidden=True)
@developer_unlocked()
async def dev_cancel_job(ctx: commands.Context, job_id: int):
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "UPDATE scheduled_messages SET status='cancelled',claimed_at=NULL, "
            "interaction_token=NULL,interaction_application_id=NULL,interaction_expires_at=NULL "
            "WHERE id=? AND status IN ('pending','failed')",
            (job_id,),
        )
        changed = cursor.rowcount == 1
        await db.commit()
    if changed:
        bot.scheduler_wakeup.set()
        await audit_dev_action(ctx.author.id, "cancel_job", target=str(job_id))
    await ctx.send(f"Job #{job_id} cancelled." if changed else "Job not found or already running/completed.")


@dev.command(name="clear_failed", hidden=True)
@developer_unlocked()
async def dev_clear_failed(ctx: commands.Context, token: str):
    if not consume_dev_challenge(ctx.author.id, "clear_failed", token):
        await ctx.send("Invalid or expired token. Run `!dev arm clear_failed` first.")
        return
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("DELETE FROM scheduled_messages WHERE status='failed'")
        count = cursor.rowcount
        await db.commit()
    await audit_dev_action(ctx.author.id, "clear_failed", details=f"deleted={count}")
    await ctx.send(f"Deleted {count} failed jobs.")


@dev.command(name="reset_server", hidden=True)
@developer_unlocked()
async def dev_reset_server(ctx: commands.Context, guild_id: int, token: str):
    if not consume_dev_challenge(ctx.author.id, "reset_server", token, guild_id):
        await ctx.send(f"Invalid confirmation. Run `!dev arm reset_server {guild_id}` first.")
        return
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("DELETE FROM server_settings WHERE guild_id=?", (guild_id,))
        count = cursor.rowcount
        await db.commit()
    for cache_key in [cache_key for cache_key in _SERVER_SETTING_CACHE if cache_key[0] == int(guild_id)]:
        _SERVER_SETTING_CACHE.pop(cache_key, None)
    await audit_dev_action(ctx.author.id, "reset_server", target=str(guild_id), details=f"removed={count}")
    await ctx.send(f"Removed {count} custom server settings.")


@dev.command(name="leave_guild", hidden=True)
@developer_unlocked()
async def dev_leave_guild(ctx: commands.Context, guild_id: int, token: str):
    guild = bot.get_guild(guild_id)
    if guild is None:
        await ctx.send("Bot is not in that server.")
        return
    if not consume_dev_challenge(ctx.author.id, "leave_guild", token, guild_id):
        await ctx.send(f"Invalid confirmation. Run `!dev arm leave_guild {guild_id}` first.")
        return
    name = guild.name
    await audit_dev_action(ctx.author.id, "leave_guild", target=str(guild_id), details=name)
    await guild.leave()
    await ctx.send(f"Left `{name}`.")


@dev.command(name="shutdown", hidden=True)
@developer_unlocked()
async def dev_shutdown(ctx: commands.Context, token: str):
    if not consume_dev_challenge(ctx.author.id, "shutdown", token):
        await ctx.send("Invalid or expired token. Run `!dev arm shutdown` first.")
        return
    await audit_dev_action(ctx.author.id, "shutdown")
    await ctx.send("Shutting down.")
    await bot.close()


@dev.command(name="presence", hidden=True)
@developer_unlocked()
async def dev_presence(ctx: commands.Context, status: str = "online", activity_type: str = "playing", *, text: str = ""):
    status = status.lower()
    activity_type = activity_type.lower()
    if status not in VALID_PRESENCE_STATUS:
        await ctx.send("Status: online / idle / dnd / invisible")
        return
    try:
        make_activity(activity_type, text)
    except ValueError as exc:
        await ctx.send(str(exc))
        return
    await set_global_setting("presence_status", status)
    await set_global_setting("presence_type", activity_type)
    await set_global_setting("presence_text", text)
    await apply_saved_presence()
    await audit_dev_action(ctx.author.id, "presence", details=f"{status}/{activity_type}/{text[:100]}")
    await ctx.send(f"Presence updated: `{status}` / `{activity_type}` / `{text or '[none]'}`")


@dev.command(name="maintenance", hidden=True)
@developer_unlocked()
async def dev_maintenance(ctx: commands.Context, state: str, *, reason: str = "Maintenance in progress."):
    state = state.lower()
    if state not in {"on", "off"}:
        await ctx.send("Use `on` or `off`.")
        return
    enabled = state == "on"
    await set_global_setting("maintenance", enabled)
    if enabled:
        await set_global_setting("maintenance_reason", reason)
    await audit_dev_action(ctx.author.id, "maintenance", details=f"enabled={enabled}")
    await ctx.send("Maintenance enabled." if enabled else "Maintenance disabled.")


@dev.command(name="audit", hidden=True)
@developer_only()
async def dev_audit(ctx: commands.Context, limit: int = 20):
    limit = max(1, min(limit, 100))
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        rows = await (await db.execute("SELECT * FROM dev_audit ORDER BY id DESC LIMIT ?", (limit,))).fetchall()
    if not rows:
        await ctx.send("No developer audit entries.")
        return
    text = "\n".join(
        f"#{r['id']} dev={r['developer_id']} {r['action']} target={r['target']} success={bool(r['success'])}" for r in rows
    )
    if len(text) <= 1900:
        await ctx.send(f"```text\n{text}\n```")
    else:
        await ctx.send(file=discord.File(io.BytesIO(text.encode()), filename="dev_audit.txt"))


@dev.command(name="commands", hidden=True)
@developer_only()
async def dev_commands(ctx: commands.Context):
    lines = sorted(command.qualified_name for command in bot.tree.walk_commands())
    text = f"Total application commands: {len(lines)}\n\n" + "\n".join(lines)
    if len(text) <= 1900:
        await ctx.send(f"```text\n{text}\n```")
    else:
        await ctx.send(file=discord.File(io.BytesIO(text.encode()), filename="commands.txt"))


@dev.command(name="validate", hidden=True)
@developer_only()
async def dev_validate(ctx: commands.Context):
    try:
        startup_self_check(bot.tree)
    except Exception as exc:
        await ctx.send(f"Validation FAILED:\n`{exc}`")
        return
    await ctx.send("Startup/command-tree validation passed.")


@dev.command(name="sync", hidden=True)
@developer_unlocked()
async def dev_sync(ctx: commands.Context):
    try:
        startup_self_check(bot.tree)
        synced = await bot.tree.sync()
    except Exception as exc:
        await ctx.send(f"Sync failed:\n`{exc}`")
        return
    await audit_dev_action(ctx.author.id, "sync", details=f"roots={len(synced)}")
    await ctx.send(f"Synced {len(synced)} root commands.")


@dev.command(name="export_settings", hidden=True)
@developer_only()
async def dev_export_settings(ctx: commands.Context):
    result: dict[str, Any] = {"global": {}, "servers": {}}
    for key in GLOBAL_SETTING_DEFAULTS:
        result["global"][key] = await get_global_setting(key)
    for guild in bot.guilds:
        settings = {key: await get_server_setting(guild.id, key) for key in SERVER_SETTING_DEFAULTS}
        result["servers"][str(guild.id)] = {"name": guild.name, "settings": settings}
    raw = json.dumps(result, ensure_ascii=False, indent=2).encode()
    await ctx.send(file=discord.File(io.BytesIO(raw), filename="bot_settings.json"))


@dev.command(name="wordstats", hidden=True)
@developer_only()
async def dev_wordstats(ctx: commands.Context):
    lengths = collections.Counter(map(len, RANDOM_WORDS))
    await ctx.send(
        "```text\n"
        f"Words: {len(RANDOM_WORDS)}\nShortest: {min(map(len,RANDOM_WORDS))}\nLongest: {max(map(len,RANDOM_WORDS))}\n"
        f"Unique: {len(set(w.casefold() for w in RANDOM_WORDS))}\nLengths: {dict(sorted(lengths.items()))}\n```"
    )


@dev.command(name="dependencies", hidden=True)
@developer_only()
async def dev_dependencies(ctx: commands.Context):
    status = await run_blocking(dependency_status)
    text = "\n".join(f"{name:<15} {'OK' if available else 'MISSING'}" for name, available in status.items())
    await ctx.send(f"```text\n{text}\n```")


# ============================================================
# RESPONSE SETTINGS COMMANDS
# ============================================================

RESPONSE_MODE_CHOICES = [
    app_commands.Choice(name="1 - Private (default)", value=RESPONSE_MODE_PRIVATE),
    app_commands.Choice(name="2 - Public reply", value=RESPONSE_MODE_PUBLIC),
    app_commands.Choice(name="3 - '<user> says:' detached message", value=RESPONSE_MODE_RELAY),
    app_commands.Choice(name="4 - Anonymous detached message", value=RESPONSE_MODE_ANONYMOUS),
]


async def _response_status_text(interaction: discord.Interaction) -> str:
    requested = await get_user_response_mode(interaction.user.id)
    anonymous_enabled = (
        True
        if interaction.guild_id is None
        else await get_server_anonymous_enabled(interaction.guild_id)
    )

    effective = requested
    if (
        requested == RESPONSE_MODE_ANONYMOUS
        and interaction.guild_id is not None
        and not anonymous_enabled
    ):
        effective = RESPONSE_MODE_PRIVATE

    location = (
        "DM/private context"
        if interaction.guild_id is None
        else f"server {interaction.guild_id}"
    )

    return (
        f"Saved mode: **{requested} - {RESPONSE_MODE_NAMES[requested]}**\n"
        f"Effective here: **{effective} - {RESPONSE_MODE_NAMES[effective]}**\n"
        f"Context: `{location}`\n"
        f"Anonymous allowed here: **{'yes' if anonymous_enabled else 'no'}**"
    )


@dev.command(name="cache_status",hidden=True)
@developer_only()
async def dev_cache_status(ctx:commands.Context):
    lines=[f"global_settings_cache={len(_GLOBAL_SETTING_CACHE)}",f"server_settings_cache={len(_SERVER_SETTING_CACHE)}",f"user_response_cache={len(_USER_RESPONSE_CACHE)}",f"server_anonymous_cache={len(_SERVER_ANON_CACHE)}",f"voice_locks={len(VOICE_LOCKS)}",f"voice_errors={len(LAST_VOICE_ERRORS)}",f"sound_catalog={sound_scan_status()[2]}",f"shortcut_cache={len(_SOUND_SHORTCUT_CACHE)}"]
    await ctx.send("```text\n"+"\n".join(lines)+"\n```")

@dev.command(name="clear_caches",hidden=True)
@developer_unlocked()
async def dev_clear_caches(ctx:commands.Context):
    _GLOBAL_SETTING_CACHE.clear();_SERVER_SETTING_CACHE.clear();_USER_RESPONSE_CACHE.clear();_SERVER_ANON_CACHE.clear();LAST_VOICE_ERRORS.clear();await audit_dev_action(ctx.author.id,"clear_caches",success=True);await ctx.send("Runtime settings/response/voice-error caches cleared.")

@dev.command(name="sound_stats",hidden=True)
@developer_only()
async def dev_sound_stats(ctx:commands.Context):
    running,complete,loaded=sound_scan_status();catalog=await asyncio.to_thread(get_sound_catalog);total=sum(e.size_bytes for e in catalog);ext=collections.Counter(e.path.suffix.lower() for e in catalog);text=f"loaded={loaded}\nscan_running={running}\nscan_complete={complete}\ncatalog_bytes={total}\nshortcut_cache={len(_SOUND_SHORTCUT_CACHE)}\nextensions={dict(sorted(ext.items()))}";await ctx.send("```text\n"+text[:1900]+"\n```")


@bot.tree.command(
    name="response",
    description="Set or show how CALAMITY returns your command results.",
)
@app_commands.allowed_contexts(guilds=True, dms=True, private_channels=True)
@app_commands.allowed_installs(guilds=True, users=True)
@app_commands.choices(mode=RESPONSE_MODE_CHOICES)
async def response_command(
    interaction: discord.Interaction,
    mode: Optional[app_commands.Choice[int]] = None,
):
    # /response with no option is deliberately useful: it shows the current
    # setting. Selecting a mode updates the persistent per-user preference.
    if mode is None:
        await routed_send(
            interaction,
            await _response_status_text(interaction),
            force_private=True,
        )
        return

    selected = int(mode.value)
    await set_user_response_mode(interaction.user.id, selected)

    # Clear any interaction-local cache so this invocation immediately reflects
    # the newly saved value rather than a value resolved earlier in the pipeline.
    interaction.extras.pop("_calamity_response_mode", None)
    interaction.extras.pop("_calamity_requested_response_mode", None)

    note = ""
    if selected in {RESPONSE_MODE_PUBLIC, RESPONSE_MODE_RELAY, RESPONSE_MODE_ANONYMOUS}:
        note += (
            "\nWarning: this mode can expose command output such as generated "
            "passwords, keys, decrypted text, notes, or files."
        )

    if selected == RESPONSE_MODE_ANONYMOUS and _is_private_channel_interaction(interaction):
        note += (
            "\nIn a DM/GDM with other users, CALAMITY can hide your name in the "
            "message content, but Discord may still expose interaction metadata "
            "showing who invoked the slash command."
        )

    if selected == RESPONSE_MODE_ANONYMOUS and interaction.guild_id is not None:
        enabled = await get_server_anonymous_enabled(interaction.guild_id)
        if not enabled:
            note += (
                "\nAnonymous responses are disabled by this server's administrators, "
                "so mode 4 will fall back to private here until enabled."
            )

    await routed_send(
        interaction,
        f"Response mode set to **{selected} - {RESPONSE_MODE_NAMES[selected]}**.{note}",
        force_private=True,
    )


@bot.tree.command(
    name="response_anonymous",
    description="Enable or disable anonymous command responses in this server.",
)
@app_commands.allowed_contexts(guilds=True, dms=False, private_channels=False)
@app_commands.allowed_installs(guilds=True, users=False)
@app_commands.default_permissions(manage_guild=True)
async def response_anonymous_admin(
    interaction: discord.Interaction,
    enabled: bool,
):
    if interaction.guild is None or interaction.guild_id is None:
        await routed_send(
            interaction,
            "Anonymous mode is always available in DMs.",
            force_private=True,
        )
        return

    if not getattr(interaction.permissions, "manage_guild", False):
        await routed_send(
            interaction,
            "You need **Manage Server** to change the anonymous-response setting.",
            force_private=True,
        )
        return

    await set_server_anonymous_enabled(interaction.guild_id, enabled)
    await routed_send(
        interaction,
        f"Anonymous command responses are now **{'enabled' if enabled else 'disabled'}** in this server.",
        force_private=True,
    )


# ============================================================
# PUBLIC ROOT COMMANDS
# ============================================================

@bot.tree.command(name="word", description="Get a random word.")
async def word_command(interaction: discord.Interaction):
    if is_bot_developer(interaction.user.id):
        guild_text = f"{interaction.guild.name} ({interaction.guild.id})" if interaction.guild else "Direct Message"
        await routed_send(interaction, 
            "**Developer controls**\n\n"
            f"Context: `{guild_text}`\nWord pool: `{len(RANDOM_WORDS):,}`\n\n"
            "**Security**\n`!dev unlock <PIN>`\n`!dev lock`\n`!dev session`\n`!dev arm <action> [target]`\n`!dev audit [count]`\n\n"
            "**Bot**\n`!dev status`\n`!dev presence ...`\n`!dev maintenance ...`\n`!dev shutdown <token>`\n\n"
            "**Servers**\n`!dev servers`\n`!dev guild_info <id>`\n`!dev join_server <invite-or-guild-id>`\n`!dev server list/get/set/reset ...`\n"
            "`!dev reset_server <id> <token>`\n`!dev leave_guild <id> <token>`\n\n"
            "**Scheduler**\n`!dev scheduler`\n`!dev job <id>`\n`!dev run_job <id>`\n`!dev cancel_job <id>`\n"
            "`!dev failed_jobs`\n`!dev retry_job <id>`\n`!dev retry_failed`\n`!dev clear_failed <token>`\n\n"
            "**Diagnostics**\n`!dev commands`\n`!dev validate`\n`!dev selftest`\n`!dev sync`\n`!dev dependencies`\n`!dev export_settings`",
            force_private=True,
        )
        return
    remaining = check_word_cooldown(interaction.user.id)
    if remaining > 0:
        await routed_send(interaction, f"Try again in {remaining:.1f}s.", ephemeral=True)
        return
    await routed_send(interaction, secrets.choice(RANDOM_WORDS))


@bot.tree.command(name="ping", description="Show bot and Discord latency.")
async def ping(interaction: discord.Interaction):
    started = time.perf_counter()
    await routed_send(interaction, "Checking...", ephemeral=True)
    response_ms = (time.perf_counter() - started) * 1000
    await routed_edit_original(interaction, 
        content=f"WebSocket: **{bot.latency * 1000:.1f} ms**\nInteraction response: **{response_ms:.1f} ms**"
    )


@bot.tree.command(name="hello", description="Say hello.")
async def hello(interaction: discord.Interaction):
    await routed_send(interaction, f"Hello, {interaction.user.mention}!", ephemeral=True)


@bot.tree.command(name="dm_test", description="Test persistent DM delivery from CALAMITY.")
async def dm_test(interaction: discord.Interaction):
    try:
        dm = await resolve_user_bot_dm(interaction)
        sent = await dm.send(
            "DM test successful. Persistent DM delivery is working.",
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True)
        return
    except discord.Forbidden:
        await routed_send(interaction, 
            "Discord blocked the DM. Open a direct message with CALAMITY and try again.",
            ephemeral=True,
        )
        return
    except discord.HTTPException as exc:
        await routed_send(interaction, 
            f"Discord could not send the DM: {exc}",
            ephemeral=True,
        )
        return

    await routed_send(interaction, 
        f"Persistent DM access works. Test message ID: `{sent.id}`.",
        ephemeral=True,
    )


@bot.tree.command(name="say", description="Make the bot say text in the current channel.")
async def say(interaction: discord.Interaction, text: app_commands.Range[str, 1, 1850]):
    await routed_send(interaction, text, allowed_mentions=discord.AllowedMentions.none())


@bot.tree.command(name="choose", description="Choose randomly from comma-separated options.")
async def choose(interaction: discord.Interaction, options: str):
    values = [v.strip() for v in options.split(",") if v.strip()]
    if len(values) < 2:
        await routed_send(interaction, "Provide at least two comma-separated options.", ephemeral=True)
        return
    await routed_send(interaction, secrets.choice(values))


@bot.tree.command(name="roll", description="Roll dice using NdM notation, e.g. 2d6.")
async def roll(interaction: discord.Interaction, dice: str = "1d6"):
    match = re.fullmatch(r"(\d{1,2})d(\d{1,6})", dice.lower().strip())
    if not match:
        await routed_send(interaction, "Use NdM notation, e.g. 2d6.", ephemeral=True)
        return
    count, sides = map(int, match.groups())
    if not 1 <= count <= 50 or not 2 <= sides <= 1_000_000:
        await routed_send(interaction, "Dice limits: 1-50 dice, 2-1,000,000 sides.", ephemeral=True)
        return
    values = [secrets.randbelow(sides) + 1 for _ in range(count)]
    await routed_send(interaction, f"{values} | total = **{sum(values)}**")


@bot.tree.command(name="coinflip", description="Flip a coin.")
async def coinflip(interaction: discord.Interaction):
    await routed_send(interaction, secrets.choice(("Heads", "Tails")))


@bot.tree.command(name="random_number", description="Generate a random integer in a range.")
async def random_number(interaction: discord.Interaction, minimum: int, maximum: int):
    if minimum > maximum:
        minimum, maximum = maximum, minimum
    if maximum - minimum > 10**18:
        await routed_send(interaction, "Range is too large.", ephemeral=True)
        return
    await routed_send(interaction, str(minimum + secrets.randbelow(maximum - minimum + 1)))


@bot.tree.command(name="password", description="Generate a cryptographically random password.")
async def password_command(interaction: discord.Interaction, length: app_commands.Range[int, 8, 256] = 24):
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+"
    password = "".join(secrets.choice(alphabet) for _ in range(length))
    await routed_send(interaction, f"```text\n{password}\n```", ephemeral=True)


@bot.tree.command(name="uuid", description="Generate a UUID4.")
async def uuid_command(interaction: discord.Interaction):
    await routed_send(interaction, str(uuid_module.uuid4()), ephemeral=True)


@bot.tree.command(name="timestamp", description="Create a Discord timestamp from a date/time.")
async def timestamp_command(interaction: discord.Interaction, when: str):
    try:
        tz = await get_effective_timezone(interaction.guild_id)
        run_at = parse_when_value(when, tz)
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True)
        return
    unix = int(run_at)
    await routed_send(interaction, f"`<t:{unix}:F>` -> <t:{unix}:F>\n`<t:{unix}:R>` -> <t:{unix}:R>", ephemeral=True)


@bot.tree.command(name="url_encode", description="Percent-encode text for URLs.")
async def url_encode(interaction: discord.Interaction, text: str):
    await send_text_result(interaction, urllib.parse.quote(text, safe=""))


@bot.tree.command(name="url_decode", description="Decode percent-encoded text.")
async def url_decode(interaction: discord.Interaction, text: str):
    await send_text_result(interaction, urllib.parse.unquote(text))


@bot.tree.command(name="reverse", description="Reverse text.")
async def reverse(interaction: discord.Interaction, text: str):
    await send_text_result(interaction, text[::-1])


@bot.tree.command(name="upper", description="Convert text to uppercase.")
async def upper(interaction: discord.Interaction, text: str):
    await send_text_result(interaction, text.upper())


@bot.tree.command(name="lower", description="Convert text to lowercase.")
async def lower(interaction: discord.Interaction, text: str):
    await send_text_result(interaction, text.lower())


@bot.tree.command(name="length", description="Count characters, words and UTF-8 bytes.")
async def length_command(interaction: discord.Interaction, text: str):
    await routed_send(interaction, 
        f"Characters: **{len(text)}**\nWords: **{len(text.split())}**\nUTF-8 bytes: **{len(text.encode('utf-8'))}**",
        ephemeral=True,
    )


@bot.tree.command(name="avatar", description="Show a user's avatar.")
async def avatar(interaction: discord.Interaction, user: Optional[discord.User] = None):
    user = user or interaction.user
    await routed_send(interaction, user.display_avatar.url, ephemeral=True)


@bot.tree.command(name="user_id", description="Show a user's ID.")
async def user_id(interaction: discord.Interaction, user: Optional[discord.User] = None):
    user = user or interaction.user
    await routed_send(interaction, str(user.id), ephemeral=True)


@bot.tree.command(name="channel_id", description="Show the current channel ID.")
async def channel_id(interaction: discord.Interaction):
    await routed_send(interaction, str(interaction.channel_id), ephemeral=True)


@bot.tree.command(name="uptime", description="Show bot uptime.")
async def uptime(interaction: discord.Interaction):
    seconds = int(time.time() - BOT_START_TIME)
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    await routed_send(interaction, f"{days}d {hours}h {minutes}m {seconds}s", ephemeral=True)


@bot.tree.command(name="bot_status", description="Show current bot status.")
async def bot_status(interaction: discord.Interaction):
    async with aiosqlite.connect(DATABASE) as db:
        pending = (await (await db.execute("SELECT COUNT(*) FROM scheduled_messages WHERE status='pending'")).fetchone())[0]
    uptime_s = max(0, int(time.time() - BOT_START_TIME))
    hours, remainder = divmod(uptime_s, 3600)
    minutes, seconds = divmod(remainder, 60)
    embed = discord.Embed(title="Bot status")
    embed.add_field(name="Latency", value=f"{bot.latency * 1000:.1f} ms")
    embed.add_field(name="Uptime", value=f"{hours}h {minutes}m {seconds}s")
    embed.add_field(name="Servers", value=str(len(bot.guilds)))
    embed.add_field(name="Pending jobs", value=str(pending))
    embed.add_field(name="Word pool", value=f"{len(RANDOM_WORDS):,}")
    if hasattr(interaction, "filesize_limit"):
        embed.add_field(name="Upload limit", value=f"{interaction.filesize_limit / 1024 / 1024:.1f} MB")
    await routed_send(interaction, embed=embed, ephemeral=True)


@bot.tree.command(name="permissions", description="Show your and the bot's permissions in this channel.")
async def permissions_command(interaction: discord.Interaction):
    if interaction.guild is None:
        await routed_send(interaction, "This command is for servers.", ephemeral=True)
        return
    important = [
        "view_channel", "send_messages", "embed_links", "attach_files", "read_message_history",
        "manage_messages", "manage_channels", "manage_roles", "kick_members", "ban_members",
    ]
    lines = []
    for permission in important:
        lines.append(
            f"{permission:<22} user={str(getattr(interaction.permissions, permission, False)):<5} "
            f"bot={str(getattr(interaction.app_permissions, permission, False)):<5}"
        )
    await send_text_result(interaction, "\n".join(lines), filename="permissions.txt")


@bot.tree.command(name="userinfo", description="Show basic information about a user.")
async def userinfo(interaction: discord.Interaction, user: Optional[discord.User] = None):
    user = user or interaction.user
    embed = discord.Embed(title=str(user))
    embed.set_thumbnail(url=user.display_avatar.url)
    embed.add_field(name="ID", value=str(user.id), inline=False)
    embed.add_field(name="Created", value=discord.utils.format_dt(user.created_at, "F"), inline=False)
    await routed_send(interaction, embed=embed, ephemeral=True)


@bot.tree.command(name="serverinfo", description="Show basic server information.")
async def serverinfo(interaction: discord.Interaction):
    guild = interaction.guild
    if guild is None:
        await routed_send(interaction, "This command is for servers.", ephemeral=True)
        return
    embed = discord.Embed(title=guild.name)
    embed.add_field(name="ID", value=str(guild.id))
    embed.add_field(name="Members", value=str(guild.member_count or "Unknown"))
    embed.add_field(name="Channels", value=str(len(guild.channels)))
    embed.add_field(name="Roles", value=str(len(guild.roles)))
    embed.add_field(name="Created", value=discord.utils.format_dt(guild.created_at, "F"), inline=False)
    if guild.icon:
        embed.set_thumbnail(url=guild.icon.url)
    await routed_send(interaction, embed=embed, ephemeral=True)


# ============================================================
# SCHEDULER COMMANDS
# ============================================================

async def resolve_user_bot_dm(
    interaction: discord.Interaction,
):
    """Return the persistent one-to-one DM channel between the caller and the bot."""

    user = interaction.user
    dm = getattr(user, "dm_channel", None)

    if dm is None:
        try:
            dm = await user.create_dm()
        except discord.Forbidden as exc:
            raise ValueError(
                "Discord would not let CALAMITY open a DM with you. "
                "Open CALAMITY's profile, start a DM, then try again."
            ) from exc
        except discord.HTTPException as exc:
            raise ValueError(
                "CALAMITY could not open your DM channel right now. Try again shortly."
            ) from exc

    return dm


async def resolve_persistent_interaction_channel(
    interaction: discord.Interaction,
):
    """Resolve a channel the bot can use after the interaction token expires.

    Guild channels require a real bot installation and normal channel access. A
    direct DM with CALAMITY is also persistent. A PRIVATE_CHANNEL (friend DM/GDM)
    is deliberately *not* resolved here because it must use the short-lived
    interaction webhook instead of being silently redirected to CALAMITY's DM.
    """

    if interaction.guild is not None:
        channel = interaction.channel
        if channel is None or not hasattr(channel, "send"):
            raise ValueError("This server channel cannot be used for persistent bot messages.")

        bot_member = interaction.guild.me
        if bot_member is None:
            raise ValueError(
                "CALAMITY is not installed as a bot in this server. Add the bot to "
                "the server before using persistent channel messages."
            )

        if hasattr(channel, "permissions_for"):
            permissions = channel.permissions_for(bot_member)
            if not getattr(permissions, "view_channel", False):
                raise ValueError("The bot cannot view this channel.")
            if isinstance(channel, discord.Thread):
                if not getattr(permissions, "send_messages_in_threads", False):
                    raise ValueError("The bot cannot send messages in this thread.")
            elif not getattr(permissions, "send_messages", False):
                raise ValueError("The bot cannot send messages in this channel.")

        return channel, "channel"

    if _is_private_channel_interaction(interaction):
        raise ValueError(
            "This shared private chat must use same-chat interaction delivery rather "
            "than CALAMITY's one-to-one DM."
        )

    dm = await resolve_user_bot_dm(interaction)
    return dm, "dm"


async def send_persistent_interaction_message(
    interaction: discord.Interaction,
    content: str,
):
    channel, delivery = await resolve_persistent_interaction_channel(interaction)
    try:
        sent = await channel.send(
            content,
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except discord.Forbidden as exc:
        raise ValueError(
            "Discord denied normal message access to this channel. Check that the bot "
            "is installed here and can View Channel + Send Messages."
        ) from exc
    except discord.HTTPException as exc:
        raise ValueError(f"Discord could not create the message: {exc}") from exc
    return sent, delivery


def _same_chat_job_deadline(interaction: discord.Interaction, run_at: float) -> float:
    """Validate a friend-DM/GDM job against Discord's interaction-token lifetime."""

    delay = run_at - time.time()
    if delay > PRIVATE_SAME_CHAT_REMINDER_MAX_SECONDS:
        raise ValueError(
            "In a DM/GDM with another person, Discord only keeps the interaction "
            "webhook usable for 15 minutes. Same-chat schedule/edit/reveal/delete "
            "jobs are therefore limited to 13 minutes. Use a shorter delay."
        )

    expires_at = interaction.expires_at.timestamp()
    if run_at >= expires_at - 30:
        raise ValueError(
            "That time is too close to Discord's interaction expiry. Use a slightly shorter delay."
        )
    return expires_at


async def _private_job_ack_start(interaction: discord.Interaction) -> None:
    """Create a private acknowledgement before a visible shared-DM follow-up."""

    if interaction.response.is_done():
        return
    await interaction.response.send_message(
        "Creating job…",
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


async def _private_job_ack_finish(interaction: discord.Interaction, content: str) -> None:
    """Keep scheduler bookkeeping private regardless of /response mode."""

    try:
        if interaction.response.is_done():
            await interaction.edit_original_response(
                content=content,
                allowed_mentions=discord.AllowedMentions.none(),
            )
        else:
            await interaction.response.send_message(
                content,
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
    except (discord.NotFound, discord.HTTPException):
        # Last-resort private follow-up.
        try:
            await interaction.followup.send(
                content,
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
        except discord.HTTPException:
            pass


async def _shared_private_visible_content(
    interaction: discord.Interaction,
    content: str,
) -> str:
    """Apply relay naming to scheduler content while leaving anonymous/public raw."""

    mode = await get_effective_response_mode(interaction)
    if mode == RESPONSE_MODE_RELAY:
        return _decorate_relay_content(interaction, content)
    return str(content)


async def _use_shared_private_job(interaction: discord.Interaction) -> bool:
    """Use the friend DM/GDM for modes 2-4; mode 1 remains private in bot DM."""

    if not _is_private_channel_interaction(interaction):
        return False
    return await get_effective_response_mode(interaction) != RESPONSE_MODE_PRIVATE


async def _create_shared_private_followup(
    interaction: discord.Interaction,
    content: str,
):
    """Post the actual message in the friend DM/GDM, not in CALAMITY's DM."""

    await _private_job_ack_start(interaction)
    visible = await _shared_private_visible_content(interaction, content)
    try:
        return await interaction.followup.send(
            visible,
            ephemeral=False,
            wait=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except (discord.Forbidden, discord.HTTPException) as exc:
        raise ValueError(f"Discord could not post the same-chat message: {exc}") from exc


@bot.tree.command(name="schedule", description="Schedule a message in the current chat when possible.")
async def schedule_command(
    interaction: discord.Interaction,
    when: str,
    message: app_commands.Range[str, 1, 2000],
):
    try:
        tz = await get_effective_timezone(interaction.guild_id)
        run_at = parse_when_value(when, tz)

        if await _use_shared_private_job(interaction):
            expires_at = _same_chat_job_deadline(interaction, run_at)
            visible = await _shared_private_visible_content(interaction, message)
            job_id = await create_scheduled_job(
                user_id=interaction.user.id,
                channel_id=interaction.channel_id or 0,
                message=visible,
                run_at=run_at,
                mode="interaction_followup",
                delivery_context="interaction",
                interaction_token=interaction.token,
                interaction_application_id=interaction.application_id,
                interaction_expires_at=expires_at,
            )
        else:
            if _is_private_channel_interaction(interaction):
                # Response mode 1: keep the scheduled result private in the user's
                # one-to-one CALAMITY DM instead of exposing it to the shared chat.
                job_id = await create_scheduled_job(
                    user_id=interaction.user.id,
                    channel_id=0,
                    message=message,
                    run_at=run_at,
                    mode="long_dm",
                    delivery_context="dm",
                )
            else:
                channel, delivery = await resolve_persistent_interaction_channel(interaction)
                job_id = await create_scheduled_job(
                    user_id=interaction.user.id,
                    channel_id=0 if delivery == "dm" else channel.id,
                    message=message,
                    run_at=run_at,
                    mode="send",
                    delivery_context=delivery,
                )

    except ValueError as exc:
        await routed_send(interaction, str(exc), force_private=True)
        return

    await _private_job_ack_finish(
        interaction,
        f"Scheduled job `{job_id}` for <t:{int(run_at)}:F> (<t:{int(run_at)}:R>).",
    )


@bot.tree.command(name="schedule_long", description="Schedule a persistent DM reminder.")
async def schedule_long(
    interaction: discord.Interaction,
    when: str,
    message: app_commands.Range[str, 1, 2000],
):
    try:
        tz = await get_effective_timezone(interaction.guild_id)
        run_at = parse_when_value(when, tz)
        job_id = await create_scheduled_job(
            user_id=interaction.user.id,
            channel_id=0,
            message=message,
            run_at=run_at,
            mode="long_dm",
            delivery_context="dm",
        )
    except ValueError as exc:
        await routed_send(interaction, str(exc), force_private=True)
        return
    await routed_send(
        interaction,
        f"Persistent DM job `{job_id}` scheduled for <t:{int(run_at)}:F>.",
        force_private=True,
    )


REMINDER_DELIVERY_CHOICES = [
    app_commands.Choice(name="Bot DM (persistent, default)", value="bot_dm"),
    app_commands.Choice(name="Same chat", value="same_chat"),
]

# Discord interaction tokens last 15 minutes. Leave a two-minute safety margin
# for scheduling/clock skew/retries when same-chat is a friend DM or GDM.
PRIVATE_SAME_CHAT_REMINDER_MAX_SECONDS = 13 * 60


@bot.tree.command(name="remindme", description="Schedule a reminder in your bot DM or the current chat.")
@app_commands.choices(delivery=REMINDER_DELIVERY_CHOICES)
async def remindme(
    interaction: discord.Interaction,
    when: str,
    reminder: app_commands.Range[str, 1, 2000],
    delivery: Optional[app_commands.Choice[str]] = None,
):
    selected_delivery = delivery.value if delivery is not None else "bot_dm"

    try:
        tz = await get_effective_timezone(interaction.guild_id)
        run_at = parse_when_value(when, tz)

        if selected_delivery == "bot_dm":
            job_id = await create_scheduled_job(
                user_id=interaction.user.id,
                channel_id=0,
                message=reminder,
                run_at=run_at,
                mode="long_dm",
                delivery_context="dm",
            )
            destination_text = "your CALAMITY DM"

        elif selected_delivery == "same_chat":
            if interaction.guild is not None and _guild_can_detach_response(interaction):
                channel = interaction.channel
                if channel is None:
                    raise ValueError("The current channel could not be resolved.")
                job_id = await create_scheduled_job(
                    user_id=interaction.user.id,
                    channel_id=channel.id,
                    message=reminder,
                    run_at=run_at,
                    mode="send",
                    delivery_context="channel",
                )
                destination_text = "this channel"

            elif interaction.guild is None and not _is_private_channel_interaction(interaction):
                job_id = await create_scheduled_job(
                    user_id=interaction.user.id,
                    channel_id=0,
                    message=reminder,
                    run_at=run_at,
                    mode="long_dm",
                    delivery_context="dm",
                )
                destination_text = "this DM"

            else:
                expires_at = _same_chat_job_deadline(interaction, run_at)
                visible = await _shared_private_visible_content(interaction, reminder)
                job_id = await create_scheduled_job(
                    user_id=interaction.user.id,
                    channel_id=interaction.channel_id or 0,
                    message=visible,
                    run_at=run_at,
                    mode="interaction_followup",
                    delivery_context="interaction",
                    interaction_token=interaction.token,
                    interaction_application_id=interaction.application_id,
                    interaction_expires_at=expires_at,
                )
                destination_text = "this chat"

        else:
            raise ValueError("Unknown reminder delivery mode.")

    except ValueError as exc:
        await routed_send(interaction, str(exc), force_private=True)
        return

    await routed_send(
        interaction,
        f"Reminder `{job_id}` set for <t:{int(run_at)}:R> in **{destination_text}**.",
        force_private=True,
    )


@bot.tree.command(name="reveal", description="Post a placeholder and reveal it later in the same chat when possible.")
async def reveal(
    interaction: discord.Interaction,
    when: str,
    message: app_commands.Range[str, 1, 2000],
):
    try:
        tz = await get_effective_timezone(interaction.guild_id)
        run_at = parse_when_value(when, tz)

        if await _use_shared_private_job(interaction):
            expires_at = _same_chat_job_deadline(interaction, run_at)
            sent = await _create_shared_private_followup(
                interaction,
                "[This message will be revealed later]",
            )
            final_content = await _shared_private_visible_content(interaction, message)
            job_id = await create_scheduled_job(
                user_id=interaction.user.id,
                channel_id=interaction.channel_id or 0,
                message=final_content,
                run_at=run_at,
                mode="interaction_edit",
                target_message_id=sent.id,
                delivery_context="interaction",
                interaction_token=interaction.token,
                interaction_application_id=interaction.application_id,
                interaction_expires_at=expires_at,
            )
        else:
            if _is_private_channel_interaction(interaction):
                dm = await resolve_user_bot_dm(interaction)
                try:
                    sent = await dm.send(
                        "[This message will be revealed later]",
                        allowed_mentions=discord.AllowedMentions.none(),
                    )
                except (discord.Forbidden, discord.HTTPException) as exc:
                    raise ValueError(f"Discord could not create the private DM message: {exc}") from exc
                delivery = "dm"
            else:
                sent, delivery = await send_persistent_interaction_message(
                    interaction,
                    "[This message will be revealed later]",
                )
            job_id = await create_scheduled_job(
                user_id=interaction.user.id,
                channel_id=0 if delivery == "dm" else sent.channel.id,
                message=message,
                run_at=run_at,
                mode="edit",
                target_message_id=sent.id,
                delivery_context=delivery,
            )

    except ValueError as exc:
        await routed_send(interaction, str(exc), force_private=True)
        return

    await _private_job_ack_finish(interaction, f"Reveal job `{job_id}` created.")


@bot.tree.command(name="delete_after", description="Send a message in the current chat and delete it later when possible.")
async def delete_after(
    interaction: discord.Interaction,
    when: str,
    message: app_commands.Range[str, 1, 2000],
):
    try:
        tz = await get_effective_timezone(interaction.guild_id)
        run_at = parse_when_value(when, tz)

        if await _use_shared_private_job(interaction):
            expires_at = _same_chat_job_deadline(interaction, run_at)
            sent = await _create_shared_private_followup(interaction, message)
            job_id = await create_scheduled_job(
                user_id=interaction.user.id,
                channel_id=interaction.channel_id or 0,
                message="",
                run_at=run_at,
                mode="interaction_delete",
                target_message_id=sent.id,
                delivery_context="interaction",
                interaction_token=interaction.token,
                interaction_application_id=interaction.application_id,
                interaction_expires_at=expires_at,
            )
        else:
            if _is_private_channel_interaction(interaction):
                dm = await resolve_user_bot_dm(interaction)
                try:
                    sent = await dm.send(message, allowed_mentions=discord.AllowedMentions.none())
                except (discord.Forbidden, discord.HTTPException) as exc:
                    raise ValueError(f"Discord could not create the private DM message: {exc}") from exc
                delivery = "dm"
            else:
                sent, delivery = await send_persistent_interaction_message(interaction, message)
            job_id = await create_scheduled_job(
                user_id=interaction.user.id,
                channel_id=0 if delivery == "dm" else sent.channel.id,
                message="",
                run_at=run_at,
                mode="delete",
                target_message_id=sent.id,
                delivery_context=delivery,
            )

    except ValueError as exc:
        await routed_send(interaction, str(exc), force_private=True)
        return

    await _private_job_ack_finish(interaction, f"Delete job `{job_id}` created.")


@bot.tree.command(name="edit_after", description="Create a message in the current chat and edit it later when possible.")
async def edit_after(
    interaction: discord.Interaction,
    when: str,
    original: app_commands.Range[str, 1, 2000],
    replacement: app_commands.Range[str, 1, 2000],
):
    try:
        tz = await get_effective_timezone(interaction.guild_id)
        run_at = parse_when_value(when, tz)

        if await _use_shared_private_job(interaction):
            expires_at = _same_chat_job_deadline(interaction, run_at)
            sent = await _create_shared_private_followup(interaction, original)
            final_content = await _shared_private_visible_content(interaction, replacement)
            job_id = await create_scheduled_job(
                user_id=interaction.user.id,
                channel_id=interaction.channel_id or 0,
                message=final_content,
                run_at=run_at,
                mode="interaction_edit",
                target_message_id=sent.id,
                delivery_context="interaction",
                interaction_token=interaction.token,
                interaction_application_id=interaction.application_id,
                interaction_expires_at=expires_at,
            )
        else:
            if _is_private_channel_interaction(interaction):
                dm = await resolve_user_bot_dm(interaction)
                try:
                    sent = await dm.send(original, allowed_mentions=discord.AllowedMentions.none())
                except (discord.Forbidden, discord.HTTPException) as exc:
                    raise ValueError(f"Discord could not create the private DM message: {exc}") from exc
                delivery = "dm"
            else:
                sent, delivery = await send_persistent_interaction_message(interaction, original)
            job_id = await create_scheduled_job(
                user_id=interaction.user.id,
                channel_id=0 if delivery == "dm" else sent.channel.id,
                message=replacement,
                run_at=run_at,
                mode="edit",
                target_message_id=sent.id,
                delivery_context=delivery,
            )

    except ValueError as exc:
        await routed_send(interaction, str(exc), force_private=True)
        return

    await _private_job_ack_finish(interaction, f"Edit job `{job_id}` created.")


@bot.tree.command(name="repeat", description="Repeat a bot message in the appropriate current response context.")
async def repeat(
    interaction: discord.Interaction,
    text: app_commands.Range[str, 1, 2000],
    count: app_commands.Range[int, 1, 100] = 2,
):
    max_repeat = 10 if interaction.guild_id is None else int(
        await get_server_setting(interaction.guild_id, "max_repeat")
    )
    count = min(count, max_repeat)

    if _is_private_channel_interaction(interaction):
        mode = await get_effective_response_mode(interaction)
        if mode == RESPONSE_MODE_PRIVATE:
            try:
                channel = await resolve_user_bot_dm(interaction)
            except ValueError as exc:
                await routed_send(interaction, str(exc), force_private=True)
                return
            await routed_send(interaction, f"Sending {count} private message(s) to your CALAMITY DM.", force_private=True)
            try:
                for _ in range(count):
                    await channel.send(text, allowed_mentions=discord.AllowedMentions.none())
            except (discord.Forbidden, discord.HTTPException) as exc:
                await routed_send(interaction, f"Discord stopped the repeat operation: {exc}", force_private=True)
            return

        await _private_job_ack_start(interaction)
        visible = await _shared_private_visible_content(interaction, text)
        try:
            for _ in range(count):
                await interaction.followup.send(visible, ephemeral=False, allowed_mentions=discord.AllowedMentions.none())
        except (discord.Forbidden, discord.HTTPException) as exc:
            await _private_job_ack_finish(interaction, f"Discord stopped the repeat operation: {exc}")
            return
        await _private_job_ack_finish(interaction, f"Sent {count} message(s) in this chat.")
        return

    try:
        channel, _ = await resolve_persistent_interaction_channel(interaction)
    except ValueError as exc:
        await routed_send(interaction, str(exc), force_private=True)
        return

    await routed_send(interaction, f"Sending {count} message(s).", force_private=True)
    try:
        for _ in range(count):
            await channel.send(text, allowed_mentions=discord.AllowedMentions.none())
    except discord.Forbidden:
        await routed_send(interaction, "Discord removed the bot's message access while the command was running.", force_private=True)
    except discord.HTTPException as exc:
        await routed_send(interaction, f"Discord stopped the repeat operation: {exc}", force_private=True)


@bot.tree.command(name="scheduled", description="List your scheduled jobs.")
async def scheduled(interaction: discord.Interaction):
    async with aiosqlite.connect(DATABASE) as db:
        db.row_factory = aiosqlite.Row
        rows = await (await db.execute(
            """
            SELECT id,run_at,mode,status,message FROM scheduled_messages
            WHERE user_id=? AND status IN ('pending','failed','cancelled')
            ORDER BY run_at LIMIT 50
            """,
            (interaction.user.id,),
        )).fetchall()
    if not rows:
        await routed_send(interaction, "You have no scheduled jobs.", ephemeral=True)
        return
    lines = []
    for row in rows:
        preview = (row["message"] or "")[:80].replace("\n", " ")
        lines.append(f"#{row['id']} | {row['status']} | {row['mode']} | <t:{int(row['run_at'])}:R> | {preview}")
    await send_text_result(interaction, "\n".join(lines), filename="scheduled.txt")


@bot.tree.command(name="cancel_schedule", description="Cancel one of your pending scheduled jobs.")
async def cancel_schedule(interaction: discord.Interaction, job_id: int):
    removed = await cancel_scheduled_job(job_id, interaction.user.id)
    await routed_send(interaction, 
        f"Scheduled job `{job_id}` cancelled." if removed else "That job does not exist, is not yours, or has already started.",
        ephemeral=True,
    )


# ============================================================
# TODO / NOTES
# ============================================================

todo_group = app_commands.Group(name="todo", description="Personal todo list.")
note_group = app_commands.Group(name="note", description="Personal notes.")


@todo_group.command(name="add", description="Add a todo item.")
async def todo_add(interaction: discord.Interaction, text: app_commands.Range[str, 1, 1000]):
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "INSERT INTO todos(user_id,text,completed,created_at) VALUES (?,?,0,?)",
            (interaction.user.id, text, time.time()),
        )
        await db.commit()
        item_id = cursor.lastrowid
    await routed_send(interaction, f"Todo `{item_id}` added.", ephemeral=True)


@todo_group.command(name="list", description="List your todos.")
async def todo_list(interaction: discord.Interaction):
    async with aiosqlite.connect(DATABASE) as db:
        rows = await (await db.execute(
            "SELECT id,text,completed FROM todos WHERE user_id=? ORDER BY completed,id LIMIT 100",
            (interaction.user.id,),
        )).fetchall()
    if not rows:
        await routed_send(interaction, "No todos.", ephemeral=True)
        return
    text = "\n".join(f"{'[x]' if done else '[ ]'} #{item_id} {item}" for item_id, item, done in rows)
    await send_text_result(interaction, text, filename="todos.txt")


@todo_group.command(name="done", description="Mark a todo complete or incomplete.")
async def todo_done(interaction: discord.Interaction, item_id: int, completed: bool = True):
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "UPDATE todos SET completed=? WHERE id=? AND user_id=?",
            (int(completed), item_id, interaction.user.id),
        )
        await db.commit()
    await routed_send(interaction, "Updated." if cursor.rowcount else "Todo not found.", ephemeral=True)


@todo_group.command(name="remove", description="Remove a todo.")
async def todo_remove(interaction: discord.Interaction, item_id: int):
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("DELETE FROM todos WHERE id=? AND user_id=?", (item_id, interaction.user.id))
        await db.commit()
    await routed_send(interaction, "Removed." if cursor.rowcount else "Todo not found.", ephemeral=True)


@todo_group.command(name="clear", description="Clear completed todos or all todos.")
async def todo_clear(interaction: discord.Interaction, all_items: bool = False):
    query = "DELETE FROM todos WHERE user_id=?" if all_items else "DELETE FROM todos WHERE user_id=? AND completed=1"
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(query, (interaction.user.id,))
        await db.commit()
    await routed_send(interaction, f"Removed {cursor.rowcount} todo(s).", ephemeral=True)


@note_group.command(name="set", description="Create or replace a named note.")
async def note_set(interaction: discord.Interaction, name: app_commands.Range[str, 1, 100], content: app_commands.Range[str, 1, 4000]):
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            """
            INSERT INTO notes(user_id,name,content,created_at) VALUES (?,?,?,?)
            ON CONFLICT(user_id,name) DO UPDATE SET content=excluded.content,created_at=excluded.created_at
            """,
            (interaction.user.id, name, content, time.time()),
        )
        await db.commit()
    await routed_send(interaction, f"Note `{name}` saved.", ephemeral=True)


@note_group.command(name="get", description="Read a named note.")
async def note_get(interaction: discord.Interaction, name: str):
    async with aiosqlite.connect(DATABASE) as db:
        row = await (await db.execute("SELECT content FROM notes WHERE user_id=? AND name=?", (interaction.user.id, name))).fetchone()
    if row is None:
        await routed_send(interaction, "Note not found.", ephemeral=True)
        return
    await send_text_result(interaction, row[0], filename=f"{safe_filename(name)}.txt")


@note_group.command(name="list", description="List your note names.")
async def note_list(interaction: discord.Interaction):
    async with aiosqlite.connect(DATABASE) as db:
        rows = await (await db.execute("SELECT name FROM notes WHERE user_id=? ORDER BY name LIMIT 200", (interaction.user.id,))).fetchall()
    await send_text_result(interaction, "\n".join(row[0] for row in rows) if rows else "No notes.", filename="notes.txt")


@note_group.command(name="delete", description="Delete a note.")
async def note_delete(interaction: discord.Interaction, name: str):
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute("DELETE FROM notes WHERE user_id=? AND name=?", (interaction.user.id, name))
        await db.commit()
    await routed_send(interaction, "Deleted." if cursor.rowcount else "Note not found.", ephemeral=True)


bot.tree.add_command(todo_group)
bot.tree.add_command(note_group)


# ============================================================
# TEXT / CHECKSUM GROUPS
# ============================================================

text_tools = app_commands.Group(name="text", description="Text conversion and analysis.")
checksum_tools = app_commands.Group(name="checksum", description="Create and verify checksums.")

CHECKSUM_ALGORITHMS = {
    "md5": lambda d: hashlib.md5(d, usedforsecurity=False),
    "sha1": lambda d: hashlib.sha1(d, usedforsecurity=False),
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
    "sha3_256": hashlib.sha3_256,
    "blake2b": hashlib.blake2b,
}
CHECKSUM_CHOICES = [
    app_commands.Choice(name="SHA-256", value="sha256"),
    app_commands.Choice(name="SHA-512", value="sha512"),
    app_commands.Choice(name="SHA3-256", value="sha3_256"),
    app_commands.Choice(name="BLAKE2b", value="blake2b"),
    app_commands.Choice(name="SHA-1", value="sha1"),
    app_commands.Choice(name="MD5", value="md5"),
]


@text_tools.command(name="info", description="Show detailed information about text.")
async def text_info(interaction: discord.Interaction, text: str):
    raw = text.encode("utf-8")
    report = (
        f"Characters: {len(text)}\nUTF-8 bytes: {len(raw)}\nWords: {len(re.findall(r'\\S+', text))}\n"
        f"Lines: {len(text.splitlines()) or 1}\nUnique characters: {len(set(text))}\n"
        f"ASCII characters: {sum(ord(c)<128 for c in text)}\nEntropy: {shannon_entropy(raw):.4f} bits/byte\n\n"
        f"SHA-256:\n{hashlib.sha256(raw).hexdigest()}"
    )
    await send_text_result(interaction, report, filename="text_info.txt")


@text_tools.command(name="hex_encode", description="Encode UTF-8 text as hexadecimal.")
async def text_hex_encode(interaction: discord.Interaction, text: str):
    await send_text_result(interaction, text.encode().hex())


@text_tools.command(name="hex_decode", description="Decode hexadecimal into UTF-8 text.")
async def text_hex_decode(interaction: discord.Interaction, hexadecimal: str):
    try:
        result = bytes.fromhex(re.sub(r"\s+", "", hexadecimal)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        await routed_send(interaction, "Invalid UTF-8 hexadecimal input.", ephemeral=True)
        return
    await send_text_result(interaction, result)


@text_tools.command(name="binary_encode", description="Turn UTF-8 text into binary bytes.")
async def text_binary_encode(interaction: discord.Interaction, text: str):
    await send_text_result(interaction, " ".join(f"{b:08b}" for b in text.encode()))


@text_tools.command(name="binary_decode", description="Decode binary bytes into UTF-8 text.")
async def text_binary_decode(interaction: discord.Interaction, binary: str):
    bits = re.sub(r"\s+", "", binary)
    if not bits or set(bits) - {"0", "1"} or len(bits) % 8:
        await routed_send(interaction, "Binary input must contain complete 8-bit bytes.", ephemeral=True)
        return
    try:
        result = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8)).decode("utf-8")
    except UnicodeDecodeError:
        await routed_send(interaction, "The binary data is not valid UTF-8.", ephemeral=True)
        return
    await send_text_result(interaction, result)


@text_tools.command(name="base32_encode", description="Encode text using Base32.")
async def text_base32_encode(interaction: discord.Interaction, text: str):
    await send_text_result(interaction, base64.b32encode(text.encode()).decode())


def decode_base32_text(text: str) -> bytes:
    clean = re.sub(r"\s+", "", text).upper()
    if not clean:
        raise ValueError("Base32 input is empty.")
    clean += "=" * ((8 - len(clean) % 8) % 8)
    try:
        return base64.b32decode(clean, casefold=True)
    except binascii.Error as exc:
        raise ValueError("Invalid Base32 input.") from exc


@text_tools.command(name="base32_decode", description="Decode Base32 into UTF-8 text.")
async def text_base32_decode(interaction: discord.Interaction, text: str):
    try:
        result = decode_base32_text(text).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        await routed_send(interaction, str(exc), ephemeral=True)
        return
    await send_text_result(interaction, result)


@text_tools.command(name="base64_encode", description="Encode text using Base64.")
async def text_base64_encode(interaction: discord.Interaction, text: str):
    await send_text_result(interaction, base64.b64encode(text.encode()).decode())


@text_tools.command(name="base64_decode", description="Decode Base64 into UTF-8 text.")
async def text_base64_decode(interaction: discord.Interaction, text: str):
    try:
        result = strict_base64_decode(text.encode()).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        await routed_send(interaction, str(exc), ephemeral=True)
        return
    await send_text_result(interaction, result)


@text_tools.command(name="frequency", description="Count the most common characters in text.")
async def text_frequency(interaction: discord.Interaction, text: str, limit: int = 30):
    limit = max(1, min(int(limit), 100))
    counts = collections.Counter(text)
    if not counts:
        await routed_send(interaction, "The text is empty.", ephemeral=True); return
    def label(ch: str) -> str:
        return {" ": "SPACE", "\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(ch, ch)
    await send_text_result(interaction, "\n".join(f"{label(ch)!r}: {count}" for ch, count in counts.most_common(limit)), filename="character_frequency.txt")

@text_tools.command(name="sort_lines", description="Sort text lines alphabetically.")
async def text_sort_lines(interaction: discord.Interaction, text: str, reverse: bool = False, ignore_case: bool = True):
    lines = text.splitlines(); lines.sort(key=(lambda v: v.casefold()) if ignore_case else None, reverse=reverse)
    await send_text_result(interaction, "\n".join(lines), filename="sorted_lines.txt")

@text_tools.command(name="unique_lines", description="Remove duplicate lines while preserving the first occurrence.")
async def text_unique_lines(interaction: discord.Interaction, text: str, ignore_case: bool = False):
    seen=set(); output=[]
    for line in text.splitlines():
        key=line.casefold() if ignore_case else line
        if key not in seen: seen.add(key); output.append(line)
    await send_text_result(interaction, "\n".join(output), filename="unique_lines.txt")

@text_tools.command(name="normalize", description="Normalize whitespace and Unicode text.")
async def text_normalize(interaction: discord.Interaction, text: str, collapse_whitespace: bool = True, lowercase: bool = False):
    result=unicodedata.normalize("NFKC", text)
    if collapse_whitespace: result=re.sub(r"\s+", " ", result).strip()
    if lowercase: result=result.casefold()
    await send_text_result(interaction, result, filename="normalized.txt")

@text_tools.command(name="unicode", description="Show Unicode code points and names for text.")
async def text_unicode(interaction: discord.Interaction, text: str):
    if not text:
        await routed_send(interaction, "The text is empty.", ephemeral=True); return
    lines=[f"{i:03d}  U+{ord(ch):04X}  {ch!r:<8}  {unicodedata.name(ch, 'UNNAMED')}" for i,ch in enumerate(text[:200],1)]
    if len(text)>200: lines.append(f"... {len(text)-200} additional characters omitted")
    await send_text_result(interaction, "\n".join(lines), filename="unicode_info.txt")

@text_tools.command(name="slugify", description="Convert text into a simple URL/file-friendly slug.")
async def text_slugify(interaction: discord.Interaction, text: str, separator: str = "-"):
    if not separator or len(separator)>3 or any(ch.isalnum() for ch in separator):
        await routed_send(interaction, "Separator must be 1-3 non-alphanumeric characters.", ephemeral=True); return
    normalized=unicodedata.normalize("NFKD", text).encode("ascii","ignore").decode("ascii").casefold()
    result=re.sub(r"[^a-z0-9]+", separator, normalized).strip(separator)
    await send_text_result(interaction, result or "(empty slug)", filename="slug.txt")


@checksum_tools.command(name="text", description="Calculate a checksum for text.")
@app_commands.choices(algorithm=CHECKSUM_CHOICES)
async def checksum_text(interaction: discord.Interaction, text: str, algorithm: app_commands.Choice[str]):
    digest = CHECKSUM_ALGORITHMS[algorithm.value](text.encode()).hexdigest()
    await send_text_result(interaction, digest, filename="checksum.txt")


@checksum_tools.command(name="file", description="Calculate a checksum for a file.")
@app_commands.choices(algorithm=CHECKSUM_CHOICES)
async def checksum_file(interaction: discord.Interaction, attachment: discord.Attachment, algorithm: app_commands.Choice[str]):
    try:
        data = await read_attachment_checked(attachment)
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True)
        return
    digest = await run_blocking(lambda: CHECKSUM_ALGORITHMS[algorithm.value](data).hexdigest())
    await routed_send(interaction, f"`{attachment.filename}`\n**{algorithm.name}**\n```text\n{digest}\n```", ephemeral=True)


@checksum_tools.command(name="verify", description="Check whether a file matches a checksum.")
@app_commands.choices(algorithm=CHECKSUM_CHOICES)
async def checksum_verify(
    interaction: discord.Interaction,
    attachment: discord.Attachment,
    expected: str,
    algorithm: app_commands.Choice[str],
):
    try:
        data = await read_attachment_checked(attachment)
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True)
        return
    actual = await run_blocking(lambda: CHECKSUM_ALGORITHMS[algorithm.value](data).hexdigest())
    expected = expected.strip().lower().replace(" ", "")
    matched = secrets.compare_digest(actual.lower(), expected)
    await routed_send(interaction, 
        ("**MATCH**" if matched else "**DOES NOT MATCH**") + f"\n\nExpected:\n`{expected}`\n\nActual:\n`{actual}`",
        ephemeral=True,
    )



# ============================================================
# SAFE MATH TOOLKIT
# ============================================================
math_tools = app_commands.Group(name="math", description="Safe calculator and number utilities.")
_MATH_CONSTANTS={"pi":math.pi,"e":math.e,"tau":math.tau}
_MATH_FUNCTIONS={"abs":abs,"sqrt":math.sqrt,"sin":math.sin,"cos":math.cos,"tan":math.tan,"asin":math.asin,"acos":math.acos,"atan":math.atan,"log":math.log,"log10":math.log10,"exp":math.exp,"floor":math.floor,"ceil":math.ceil,"round":round}

def _safe_math_eval(expression: str) -> int | float:
    if not expression or len(expression)>300: raise ValueError("Expression must contain 1-300 characters.")
    try: tree=ast.parse(expression,mode="eval")
    except SyntaxError as exc: raise ValueError("Invalid mathematical expression.") from exc
    budget=[0]
    def checked(v):
        if isinstance(v,bool) or not isinstance(v,(int,float)): raise ValueError("Expression produced an unsupported value.")
        if isinstance(v,float) and not math.isfinite(v): raise ValueError("Result is not finite.")
        if abs(v)>10**100: raise ValueError("Result is too large.")
        return v
    def visit(node):
        budget[0]+=1
        if budget[0]>120: raise ValueError("Expression is too complex.")
        if isinstance(node,ast.Constant):
            if isinstance(node.value,bool) or not isinstance(node.value,(int,float)): raise ValueError("Only numeric constants are allowed.")
            return checked(node.value)
        if isinstance(node,ast.Name):
            if node.id in _MATH_CONSTANTS: return _MATH_CONSTANTS[node.id]
            raise ValueError(f"Unknown name: {node.id}")
        if isinstance(node,ast.UnaryOp):
            v=visit(node.operand)
            if isinstance(node.op,ast.UAdd): return checked(+v)
            if isinstance(node.op,ast.USub): return checked(-v)
            raise ValueError("Unsupported unary operator.")
        if isinstance(node,ast.BinOp):
            a=visit(node.left); b=visit(node.right)
            if isinstance(node.op,ast.Add): r=a+b
            elif isinstance(node.op,ast.Sub): r=a-b
            elif isinstance(node.op,ast.Mult): r=a*b
            elif isinstance(node.op,ast.Div): r=a/b
            elif isinstance(node.op,ast.FloorDiv): r=a//b
            elif isinstance(node.op,ast.Mod): r=a%b
            elif isinstance(node.op,ast.Pow):
                if abs(b)>100 or abs(a)>10**20: raise ValueError("Exponentiation is too large.")
                r=a**b
            else: raise ValueError("Unsupported operator.")
            return checked(r)
        if isinstance(node,ast.Call):
            if not isinstance(node.func,ast.Name) or node.func.id not in _MATH_FUNCTIONS or node.keywords or len(node.args)>4: raise ValueError("Unsupported function.")
            try: return checked(_MATH_FUNCTIONS[node.func.id](*[visit(arg) for arg in node.args]))
            except (ValueError,OverflowError,ZeroDivisionError,TypeError) as exc: raise ValueError(f"Math error: {exc}") from exc
        raise ValueError("Unsupported expression element.")
    try: return visit(tree.body)
    except ZeroDivisionError as exc: raise ValueError("Division by zero.") from exc

def _parse_integer_list(text: str, maximum_items: int=50) -> list[int]:
    parts=[p for p in re.split(r"[\s,;]+",text.strip()) if p]
    if not parts or len(parts)>maximum_items: raise ValueError(f"Provide between 1 and {maximum_items} integers.")
    try: return [int(p,10) for p in parts]
    except ValueError as exc: raise ValueError("The list contains a non-integer value.") from exc

def _parse_float_list(text: str, maximum_items: int=1000) -> list[float]:
    parts=[p for p in re.split(r"[\s,;]+",text.strip()) if p]
    if not parts or len(parts)>maximum_items: raise ValueError(f"Provide between 1 and {maximum_items} numbers.")
    try: values=[float(p) for p in parts]
    except ValueError as exc: raise ValueError("The list contains a non-numeric value.") from exc
    if not all(math.isfinite(v) for v in values): raise ValueError("All numbers must be finite.")
    return values

def _integer_to_base(value:int,base:int)->str:
    digits="0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if value==0:return "0"
    sign="-" if value<0 else ""; value=abs(value); out=[]
    while value: value,r=divmod(value,base); out.append(digits[r])
    return sign+"".join(reversed(out))

def _is_prime_64(n:int)->bool:
    if n<2:return False
    for p in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n%p==0:return n==p
    d=n-1;s_count=0
    while d%2==0:s_count+=1;d//=2
    for a in (2,325,9375,28178,450775,9780504,1795265022):
        if a%n==0:continue
        x=pow(a,d,n)
        if x in (1,n-1):continue
        for _ in range(s_count-1):
            x=pow(x,2,n)
            if x==n-1:break
        else:return False
    return True

def _factor_integer(number:int)->list[int]:
    if number==0:raise ValueError("0 has infinitely many divisors.")
    n=abs(number);f=[];d=2
    while d*d<=n:
        while n%d==0:f.append(d);n//=d
        d=3 if d==2 else d+2
    if n>1:f.append(n)
    if number<0:f.insert(0,-1)
    return f

@math_tools.command(name="calculate",description="Safely evaluate a mathematical expression.")
async def math_calculate(interaction:discord.Interaction,expression:str):
    try:r=_safe_math_eval(expression)
    except ValueError as exc:await routed_send(interaction,str(exc),ephemeral=True);return
    await send_text_result(interaction,f"{expression} = {r}",filename="calculation.txt")

@math_tools.command(name="base_convert",description="Convert an integer between bases 2 and 36.")
async def math_base_convert(interaction:discord.Interaction,number:str,from_base:int=10,to_base:int=16):
    if not 2<=from_base<=36 or not 2<=to_base<=36:await routed_send(interaction,"Bases must be between 2 and 36.",ephemeral=True);return
    clean=number.strip().replace("_","")
    if not clean or len(clean)>256:await routed_send(interaction,"Number must contain 1-256 characters.",ephemeral=True);return
    try:value=int(clean,from_base)
    except ValueError:await routed_send(interaction,f"That is not a valid base-{from_base} integer.",ephemeral=True);return
    if value.bit_length()>4096:await routed_send(interaction,"Number is too large.",ephemeral=True);return
    await send_text_result(interaction,_integer_to_base(value,to_base),filename="base_conversion.txt")

@math_tools.command(name="gcd",description="Find the greatest common divisor of several integers.")
async def math_gcd(interaction:discord.Interaction,numbers:str):
    try:values=_parse_integer_list(numbers)
    except ValueError as exc:await routed_send(interaction,str(exc),ephemeral=True);return
    result=0
    for v in values:result=math.gcd(result,v)
    await routed_send(interaction,f"GCD = `{result}`")

@math_tools.command(name="lcm",description="Find the least common multiple of several integers.")
async def math_lcm(interaction:discord.Interaction,numbers:str):
    try:values=_parse_integer_list(numbers)
    except ValueError as exc:await routed_send(interaction,str(exc),ephemeral=True);return
    result=1
    for v in values:
        result=math.lcm(result,v)
        if result.bit_length()>4096:await routed_send(interaction,"LCM is too large.",ephemeral=True);return
    await send_text_result(interaction,f"LCM = {result}",filename="lcm.txt")

@math_tools.command(name="prime",description="Test whether an integer up to 64 bits is prime.")
async def math_prime(interaction:discord.Interaction,number:str):
    try:n=int(number.strip(),10)
    except ValueError:await routed_send(interaction,"Enter a base-10 integer.",ephemeral=True);return
    if n<0 or n.bit_length()>64:await routed_send(interaction,"Number must be between 0 and 2^64-1.",ephemeral=True);return
    await routed_send(interaction,f"`{n}` is **{'prime' if _is_prime_64(n) else 'not prime'}**.")

@math_tools.command(name="factors",description="Prime-factor an integer up to 10 billion.")
async def math_factors(interaction:discord.Interaction,number:int):
    if abs(number)>10_000_000_000:await routed_send(interaction,"For predictable runtime, this command is limited to |n| <= 10,000,000,000.",ephemeral=True);return
    try:factors=await run_blocking(_factor_integer,number)
    except ValueError as exc:await routed_send(interaction,str(exc),ephemeral=True);return
    await routed_send(interaction,f"`{number}` = `{' × '.join(map(str,factors)) if factors else '1'}`")

@math_tools.command(name="stats",description="Calculate basic statistics for a list of numbers.")
async def math_stats(interaction:discord.Interaction,numbers:str):
    try:values=_parse_float_list(numbers)
    except ValueError as exc:await routed_send(interaction,str(exc),ephemeral=True);return
    ordered=sorted(values);count=len(values);total=math.fsum(values);mean=total/count;median=ordered[count//2] if count%2 else (ordered[count//2-1]+ordered[count//2])/2;variance=math.fsum((v-mean)**2 for v in values)/count
    await send_text_result(interaction,f"Count: {count}\nSum: {total}\nMean: {mean}\nMedian: {median}\nMinimum: {ordered[0]}\nMaximum: {ordered[-1]}\nPopulation stdev: {math.sqrt(variance)}",filename="statistics.txt")

@math_tools.command(name="percentage",description="Calculate a percentage or percentage change.")
async def math_percentage(interaction:discord.Interaction,value:float,total:float,change_from:float|None=None):
    if not all(math.isfinite(x) for x in (value,total)) or (change_from is not None and not math.isfinite(change_from)):await routed_send(interaction,"Values must be finite.",ephemeral=True);return
    if total==0:await routed_send(interaction,"`total` cannot be zero.",ephemeral=True);return
    text=f"{value} is **{value/total*100:.10g}%** of {total}."
    if change_from is not None:text += " Percentage change from 0 is undefined." if change_from==0 else f" Change from {change_from}: **{((value-change_from)/abs(change_from)*100):.10g}%**."
    await routed_send(interaction,text)


bot.tree.add_command(text_tools)
bot.tree.add_command(checksum_tools)
bot.tree.add_command(math_tools)


# ============================================================
# QR SYSTEM
# ============================================================

qr_group = app_commands.Group(name="qr", description="Create and decode QR codes.")


def require_qr_encode():
    if not QR_ENCODE_AVAILABLE:
        raise ValueError("QR generation requires qrcode[pil].")


def require_qr_decode():
    if not QR_DECODE_AVAILABLE:
        raise ValueError("QR decoding requires opencv-python and numpy.")


def create_qr_png(payload: str) -> io.BytesIO:
    require_qr_encode()
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=8,
        border=4,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    output = io.BytesIO()
    image.save(output, format="PNG")
    output.seek(0)
    return output


def make_file_payload(filename: str, raw: bytes) -> str:
    filename_token = b64e(safe_filename(filename).encode())
    digest = hashlib.sha256(raw).hexdigest()
    compressed = zlib.compress(raw, 9)
    return f"{QR_FILE_PREFIX}|{filename_token}|{digest}|{b64e(compressed)}"


def decode_file_payload(payload: str) -> tuple[str, bytes]:
    try:
        prefix, filename_token, expected_hash, data_token = payload.split("|", 3)
    except ValueError as exc:
        raise ValueError("Invalid file QR payload.") from exc
    if prefix != QR_FILE_PREFIX:
        raise ValueError("Not a bot file QR.")
    filename = safe_filename(b64d(filename_token).decode("utf-8"))
    raw = safe_zlib_decompress(b64d(data_token))
    if not secrets.compare_digest(hashlib.sha256(raw).hexdigest(), expected_hash):
        raise ValueError("File checksum does not match.")
    return filename, raw


def create_file_qr_archive(filename: str, raw: bytes, max_parts: int) -> tuple[io.BytesIO, int]:
    require_qr_encode()
    filename = safe_filename(filename)
    filename_token = b64e(filename.encode())
    digest = hashlib.sha256(raw).hexdigest()
    encoded = b64e(zlib.compress(raw, 9))
    parts = [encoded[i:i+QR_PART_SIZE] for i in range(0, len(encoded), QR_PART_SIZE)]
    if not parts:
        parts = [""]
    if len(parts) > max_parts:
        raise ValueError(f"File requires {len(parts)} QR codes; limit is {max_parts}.")
    file_id = secrets.token_hex(8)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for index, chunk in enumerate(parts, 1):
            payload = f"{QR_PART_PREFIX}|{file_id}|{index}|{len(parts)}|{filename_token}|{digest}|{chunk}"
            png = create_qr_png(payload)
            zf.writestr(f"qr_{index:03d}_of_{len(parts):03d}.png", png.getvalue())
        zf.writestr(
            "README.txt",
            f"Multipart QR file\nOriginal filename: {filename}\nQR parts: {len(parts)}\nSHA-256: {digest}\n",
        )
    archive.seek(0)
    return archive, len(parts)


def validate_qr_image(raw: bytes) -> None:
    if not PIL_AVAILABLE:
        raise ValueError("Pillow is required for safe QR image validation.")
    try:
        with Image.open(io.BytesIO(raw)) as image:
            width, height = image.size
            if width <= 0 or height <= 0 or width * height > MAX_QR_IMAGE_PIXELS:
                raise ValueError("QR image dimensions are invalid or too large.")
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Attachment is not a readable image.") from exc


def decode_qr_image_bytes(raw: bytes) -> list[str]:
    require_qr_decode()
    validate_qr_image(raw)
    array = np.frombuffer(raw, dtype=np.uint8)
    image = cv2.imdecode(array, cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("Could not decode image.")
    detector = cv2.QRCodeDetector()
    try:
        result = detector.detectAndDecodeMulti(image)
        if result and result[0]:
            decoded = [v for v in result[1] if v]
            if decoded:
                return list(dict.fromkeys(decoded))
    except (cv2.error, ValueError, TypeError):
        pass
    try:
        text, _, _ = detector.detectAndDecode(image)
        if text:
            return [text]
    except cv2.error:
        pass
    try:
        text, _, _ = detector.detectAndDecodeCurved(image)
        if text:
            return [text]
    except cv2.error:
        pass
    raise ValueError("No readable QR code was found.")


def validate_zip_info(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    infos = archive.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise ValueError("Archive contains too many files.")
    total = 0
    for info in infos:
        if info.is_dir():
            continue
        if info.file_size > MAX_ZIP_MEMBER:
            raise ValueError(f"Archive member too large: {info.filename}")
        total += info.file_size
        if total > MAX_ZIP_TOTAL:
            raise ValueError("Archive expands beyond the allowed total size.")
        if info.compress_size > 0 and info.file_size / info.compress_size > MAX_ZIP_RATIO:
            raise ValueError(f"Suspicious compression ratio: {info.filename}")
    return infos


def validate_zip_bytes(data: bytes) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
            validate_zip_info(archive)
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid ZIP-based file.") from exc


def decode_qr_archive(archive_data: bytes, max_parts: int) -> tuple[str, bytes]:
    require_qr_decode()
    with zipfile.ZipFile(io.BytesIO(archive_data), "r") as archive:
        infos = validate_zip_info(archive)
        png_infos = [i for i in infos if not i.is_dir() and i.filename.lower().endswith(".png")]
        if not png_infos:
            raise ValueError("ZIP contains no QR PNG files.")
        if len(png_infos) > max_parts:
            raise ValueError("Too many QR images in archive.")
        parts: dict[int, str] = {}
        expected_id = expected_total = expected_filename = expected_hash = None
        for info in png_infos:
            values = decode_qr_image_bytes(archive.read(info))
            if len(values) != 1:
                raise ValueError(f"{info.filename} must contain exactly one QR code.")
            try:
                prefix, file_id, index_s, total_s, filename_token, digest, chunk = values[0].split("|", 6)
                index, total = int(index_s), int(total_s)
            except Exception as exc:
                raise ValueError(f"{info.filename} is not a multipart file QR.") from exc
            if prefix != QR_PART_PREFIX or not 1 <= total <= max_parts or not 1 <= index <= total:
                raise ValueError(f"Invalid multipart metadata in {info.filename}.")
            if index in parts:
                raise ValueError(f"Duplicate QR part: {index}")
            filename = safe_filename(b64d(filename_token).decode())
            if expected_id is None:
                expected_id, expected_total, expected_filename, expected_hash = file_id, total, filename, digest
            elif (file_id, total, filename, digest) != (expected_id, expected_total, expected_filename, expected_hash):
                raise ValueError("ZIP contains QR codes from different files.")
            parts[index] = chunk
        missing = [i for i in range(1, int(expected_total) + 1) if i not in parts]
        if missing:
            raise ValueError("Missing QR parts: " + ", ".join(map(str, missing)))
        raw = safe_zlib_decompress(b64d("".join(parts[i] for i in range(1, int(expected_total) + 1))))
        if not secrets.compare_digest(hashlib.sha256(raw).hexdigest(), str(expected_hash)):
            raise ValueError("Reconstructed file failed SHA-256 verification.")
        return str(expected_filename), raw


def qr_escape_wifi(value: str) -> str:
    return value.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace(":", "\\:")


@qr_group.command(name="text", description="Turn text into a QR code.")
async def qr_text_command(interaction: discord.Interaction, text: str):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        png = await run_blocking(create_qr_png, text)
    except Exception as exc:
        await routed_send(interaction, f"QR creation failed: {exc}", ephemeral=True)
        return
    await send_generated_file(interaction, png, "text_qr.png")


@qr_group.command(name="url", description="Turn a URL into a QR code.")
async def qr_url(interaction: discord.Interaction, url: str):
    if not url.startswith(("http://", "https://")):
        await routed_send(interaction, "URL must begin with http:// or https://", ephemeral=True)
        return
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        png = await run_blocking(create_qr_png, url)
    except Exception as exc:
        await routed_send(interaction, f"QR creation failed: {exc}", ephemeral=True)
        return
    await send_generated_file(interaction, png, "url_qr.png")


@qr_group.command(name="wifi", description="Generate a Wi-Fi QR code.")
@app_commands.choices(security=[
    app_commands.Choice(name="WPA/WPA2/WPA3", value="WPA"),
    app_commands.Choice(name="WEP", value="WEP"),
    app_commands.Choice(name="Open", value="nopass"),
])
async def qr_wifi(
    interaction: discord.Interaction,
    ssid: str,
    security: app_commands.Choice[str],
    password: str = "",
    hidden: bool = False,
):
    if security.value != "nopass" and not password:
        await routed_send(interaction, "A password is required for protected networks.", ephemeral=True)
        return
    if security.value == "nopass":
        password = ""
    payload = f"WIFI:T:{security.value};S:{qr_escape_wifi(ssid)};P:{qr_escape_wifi(password)};H:{str(hidden).lower()};;"
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        png = await run_blocking(create_qr_png, payload)
    except Exception as exc:
        await routed_send(interaction, f"QR creation failed: {exc}", ephemeral=True)
        return
    await send_generated_file(interaction, png, "wifi_qr.png")


@qr_group.command(name="contact", description="Create a QR code containing a vCard contact.")
async def qr_contact(interaction: discord.Interaction, name: str, phone: str = "", email: str = ""):
    clean_name = name.replace("\n", " ").replace("\r", " ")
    clean_phone = phone.replace("\n", " ").replace("\r", " ")
    clean_email = email.replace("\n", " ").replace("\r", " ")
    vcard = "BEGIN:VCARD\nVERSION:3.0\n" + f"FN:{clean_name}\n"
    if clean_phone:
        vcard += f"TEL:{clean_phone}\n"
    if clean_email:
        vcard += f"EMAIL:{clean_email}\n"
    vcard += "END:VCARD"
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        png = await run_blocking(create_qr_png, vcard)
    except Exception as exc:
        await routed_send(interaction, f"QR creation failed: {exc}", ephemeral=True)
        return
    await send_generated_file(interaction, png, "contact_qr.png")


@qr_group.command(name="file", description="Encode a file into one or more QR codes.")
async def qr_file_command(interaction: discord.Interaction, attachment: discord.Attachment):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        raw = await read_attachment_checked(attachment)
        payload = await run_blocking(make_file_payload, attachment.filename, raw)
        try:
            png = await run_blocking(create_qr_png, payload)
        except DataOverflowError:
            png = None
        if png is not None:
            await send_generated_file(interaction, png, safe_filename(attachment.filename) + ".qr.png", content=f"`{attachment.filename}` fits in one QR.")
            return
        max_parts = max(1, min(int(await get_global_setting("max_qr_parts")), 500))
        archive, count = await run_blocking(create_file_qr_archive, attachment.filename, raw, max_parts)
        await send_generated_file(
            interaction,
            archive,
            safe_filename(attachment.filename) + ".qr.zip",
            content=f"`{attachment.filename}` was split into **{count} QR codes**. Use `/qr decode_zip` to restore it.",
        )
    except Exception as exc:
        await routed_send(interaction, f"Could not encode file: {exc}", ephemeral=True)


@qr_group.command(name="decode", description="Decode text or a file stored in a QR image.")
async def qr_decode_command(interaction: discord.Interaction, image: discord.Attachment):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        raw = await read_attachment_checked(image, maximum=25 * 1024 * 1024)
        values = await run_blocking(decode_qr_image_bytes, raw)
    except Exception as exc:
        await routed_send(interaction, f"QR decode failed: {exc}", ephemeral=True)
        return
    if len(values) == 1:
        payload = values[0]
        if payload.startswith(QR_FILE_PREFIX + "|"):
            try:
                filename, file_data = await run_blocking(decode_file_payload, payload)
            except Exception as exc:
                await routed_send(interaction, f"File QR is damaged: {exc}", ephemeral=True)
                return
            await send_generated_file(interaction, file_data, filename, content=f"Recovered file: `{filename}`")
            return
        if payload.startswith(QR_PART_PREFIX + "|"):
            try:
                _, _, index, total, filename_token, _, _ = payload.split("|", 6)
                filename = b64d(filename_token).decode()
                await routed_send(interaction, 
                    f"This is part **{index}/{total}** of `{filename}`. Use `/qr decode_zip` with the full multipart ZIP.",
                    ephemeral=True,
                )
            except Exception:
                await routed_send(interaction, "This is a multipart file QR.", ephemeral=True)
            return
        await send_text_result(interaction, payload, filename="decoded_qr.txt")
        return
    text = "\n\n".join(f"QR #{i}\n{value}" for i, value in enumerate(values, 1))
    await send_generated_file(interaction, text.encode(), "decoded_qrs.txt", content=f"Found **{len(values)} QR codes**.")


@qr_group.command(name="decode_zip", description="Restore a file from a multipart QR ZIP.")
async def qr_decode_zip_command(interaction: discord.Interaction, archive: discord.Attachment):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        raw = await read_attachment_checked(archive, maximum=QR_MAX_ZIP_BYTES)
        max_parts = max(1, min(int(await get_global_setting("max_qr_parts")), 500))
        filename, file_data = await run_blocking(decode_qr_archive, raw, max_parts)
    except Exception as exc:
        await routed_send(interaction, f"Could not reconstruct file: {exc}", ephemeral=True)
        return
    await send_generated_file(interaction, file_data, filename, content=f"Successfully reconstructed `{filename}` ({len(file_data):,} bytes).")


@qr_group.command(name="encrypt_text", description="Encrypt text with AES-GCM and put it in a QR code.")
async def qr_encrypt_text(interaction: discord.Interaction, text: str, password: str):
    if not CRYPTOGRAPHY_AVAILABLE:
        await routed_send(interaction, "Install the cryptography package first.", ephemeral=True)
        return
    if len(password) < 8:
        await routed_send(interaction, "Password must contain at least 8 characters.", ephemeral=True)
        return
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        def work():
            salt = os.urandom(16)
            key = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())
            nonce = os.urandom(12)
            encrypted = AESGCM(key).encrypt(nonce, text.encode(), None)
            return create_qr_png(f"{QR_ENCRYPT_PREFIX}|{b64e(salt)}|{b64e(nonce)}|{b64e(encrypted)}")
        png = await run_blocking(work)
    except Exception as exc:
        await routed_send(interaction, f"Encryption/QR creation failed: {exc}", ephemeral=True)
        return
    await send_generated_file(interaction, png, "encrypted_qr.png")


@qr_group.command(name="decrypt", description="Decrypt an encrypted QR generated by this bot.")
async def qr_decrypt(interaction: discord.Interaction, image: discord.Attachment, password: str):
    if not CRYPTOGRAPHY_AVAILABLE:
        await routed_send(interaction, "Install the cryptography package first.", ephemeral=True)
        return
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        raw = await read_attachment_checked(image, maximum=25 * 1024 * 1024)
        values = await run_blocking(decode_qr_image_bytes, raw)
        if len(values) != 1:
            raise ValueError("Expected exactly one QR code.")
        prefix, salt_s, nonce_s, cipher_s = values[0].split("|", 3)
        if prefix != QR_ENCRYPT_PREFIX:
            raise ValueError("This is not an encrypted bot QR.")
        salt = require_key_size(b64d(salt_s), 16, "Scrypt salt")
        nonce = require_key_size(b64d(nonce_s), 12, "AES-GCM nonce")
        encrypted = require_min_size(b64d(cipher_s), 16, "AES-GCM ciphertext")
        def work():
            key = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())
            return AESGCM(key).decrypt(nonce, encrypted, None).decode("utf-8")
        plaintext = await run_blocking(work)
    except InvalidTag:
        await routed_send(interaction, "Wrong password or damaged QR.", ephemeral=True)
        return
    except Exception as exc:
        await routed_send(interaction, f"Could not decode encrypted QR: {exc}", ephemeral=True)
        return
    await send_text_result(interaction, plaintext, filename="decrypted.txt")


bot.tree.add_command(qr_group)


# ============================================================
# FILE UTILITIES / STATIC INSPECTOR
# ============================================================

import importlib.util

file_tools = app_commands.Group(name="file", description="File utilities and static inspection.")


def universal_file_info(filename: str, data: bytes, content_type: Optional[str] = None) -> dict[str, Any]:
    guessed_mime, guessed_encoding = mimetypes.guess_type(filename)
    return {
        "filename": filename,
        "extension": Path(filename).suffix.lower(),
        "size_bytes": len(data),
        "discord_content_type": content_type,
        "guessed_mime": guessed_mime,
        "guessed_encoding": guessed_encoding,
        "entropy": shannon_entropy(data),
        "hashes": {
            "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
            "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "sha512": hashlib.sha512(data).hexdigest(),
            "blake2b": hashlib.blake2b(data).hexdigest(),
        },
        "first_128_bytes_hex": data[:128].hex(),
        "last_128_bytes_hex": data[-128:].hex() if data else "",
    }


def decode_text_file(data: bytes) -> tuple[Optional[str], Optional[str]]:
    for encoding in ("utf-8-sig", "utf-16", "utf-32"):
        try:
            text = data.decode(encoding)
        except UnicodeError:
            continue
        if not text:
            return text, encoding
        printable = sum(c.isprintable() or c in "\r\n\t" for c in text)
        if printable / max(1, len(text)) >= 0.90:
            return text, encoding
    return None, None


def extract_binary_strings(data: bytes) -> list[dict[str, Any]]:
    strings: list[dict[str, Any]] = []
    for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
        strings.append({"offset": match.start(), "text": match.group().decode("ascii", errors="replace")})
        if len(strings) >= MAX_BINARY_STRINGS:
            break
    return strings


def inspect_pdf(data: bytes, password: str = "") -> tuple[dict[str, Any], str]:
    if not PYPDF_AVAILABLE:
        return {"error": "pypdf is not installed"}, ""
    reader = PdfReader(io.BytesIO(data))
    report: dict[str, Any] = {"encrypted": reader.is_encrypted}
    if reader.is_encrypted:
        if not password:
            report["text_extraction"] = "PDF is encrypted; supply a password."
            return report, ""
        try:
            if not reader.decrypt(password):
                report["decryption_error"] = "Incorrect password."
                return report, ""
        except Exception as exc:
            report["decryption_error"] = str(exc)
            return report, ""
    try:
        report["page_count"] = len(reader.pages)
    except Exception:
        report["page_count"] = None
    try:
        metadata = reader.metadata
        report["metadata"] = {str(k): json_safe(v) for k, v in metadata.items()} if metadata else {}
    except Exception as exc:
        report["metadata_error"] = str(exc)
    pages = []
    output = []
    output_chars = 0
    for number, page in enumerate(reader.pages, 1):
        text = ""
        skipped = False
        try:
            # Do not call ContentStream.get_data() just to measure the page: that
            # can itself decompress a hostile stream before the size check runs.
            try:
                text = page.extract_text(extraction_mode="layout") or ""
            except Exception:
                text = page.extract_text() or ""
            if len(text) > MAX_PDF_PAGE_TEXT_CHARS:
                text = text[:MAX_PDF_PAGE_TEXT_CHARS] + "\n[Page text truncated by safety limit]"
                skipped = True
        except Exception as exc:
            text = f"[Extraction error: {exc}]"
        pages.append({
            "page": number,
            "width": float(page.mediabox.width),
            "height": float(page.mediabox.height),
            "text_characters": len(text),
            "skipped_for_size": skipped,
        })
        page_block = f"\n===== PAGE {number} =====\n{text}"
        output.append(page_block)
        output_chars += len(page_block)
        if output_chars >= MAX_PDF_TEXT_CHARS:
            output.append("\n[PDF text extraction stopped at global safety limit]")
            report["text_truncated"] = True
            break
    report["pages"] = pages
    combined = "".join(output)
    if len(combined) > MAX_PDF_TEXT_CHARS:
        combined = combined[:MAX_PDF_TEXT_CHARS] + "\n[PDF text truncated]"
    return report, combined


def inspect_docx(data: bytes) -> tuple[dict[str, Any], str]:
    if not DOCX_AVAILABLE:
        return {"error": "python-docx is not installed"}, ""
    validate_zip_bytes(data)
    document = Document(io.BytesIO(data))
    props = document.core_properties
    prop_names = [
        "title", "subject", "author", "keywords", "comments", "category", "content_status",
        "identifier", "language", "last_modified_by", "version", "revision", "created", "modified", "last_printed",
    ]
    core = {name: json_safe(getattr(props, name, None)) for name in prop_names}
    paragraphs = []
    text_chars = 0
    truncated = False
    for paragraph in document.paragraphs:
        if len(paragraphs) >= MAX_OFFICE_ITEMS or text_chars >= MAX_OFFICE_TEXT_CHARS:
            truncated = True
            break
        value = paragraph.text
        remaining = MAX_OFFICE_TEXT_CHARS - text_chars
        if len(value) > remaining:
            value = value[:remaining]
            truncated = True
        paragraphs.append(value)
        text_chars += len(value)

    tables = []
    text_parts = ["\n".join(paragraphs)]
    table_items = 0
    for table_no, table in enumerate(document.tables, 1):
        if table_items >= MAX_OFFICE_ITEMS or text_chars >= MAX_OFFICE_TEXT_CHARS:
            truncated = True
            break
        rows = []
        for row in table.rows:
            if table_items >= MAX_OFFICE_ITEMS or text_chars >= MAX_OFFICE_TEXT_CHARS:
                truncated = True
                break
            values = [cell.text for cell in row.cells]
            row_text = " | ".join(values)
            remaining = MAX_OFFICE_TEXT_CHARS - text_chars
            if len(row_text) > remaining:
                row_text = row_text[:remaining]
                values = [row_text]
                truncated = True
            rows.append(values)
            text_chars += len(row_text)
            table_items += 1
        tables.append({"table": table_no, "rows": rows})
        text_parts.append(f"\n===== TABLE {table_no} =====\n" + "\n".join(" | ".join(r) for r in rows))
    headers = []
    footers = []
    # Headers/footers were previously outside the report limits. A document
    # with many sections or huge header text could therefore bypass the same
    # caps applied to body paragraphs and tables.
    section_items = 0
    for section_no, section in enumerate(document.sections, 1):
        if text_chars >= MAX_OFFICE_TEXT_CHARS or section_items >= MAX_OFFICE_ITEMS:
            truncated = True
            break
        for destination, paragraphs in (
            (headers, section.header.paragraphs),
            (footers, section.footer.paragraphs),
        ):
            value = "\n".join(paragraph.text for paragraph in paragraphs)
            remaining = max(0, MAX_OFFICE_TEXT_CHARS - text_chars)
            if len(value) > remaining:
                value = value[:remaining]
                truncated = True
            destination.append({"section": section_no, "text": value})
            text_chars += len(value)
            section_items += 1
            if text_chars >= MAX_OFFICE_TEXT_CHARS or section_items >= MAX_OFFICE_ITEMS:
                truncated = True
                break
        if truncated and (text_chars >= MAX_OFFICE_TEXT_CHARS or section_items >= MAX_OFFICE_ITEMS):
            break
    return {
        "core_properties": core,
        "paragraph_count": len(paragraphs),
        "table_count": len(tables),
        "section_count": len(document.sections),
        "inline_shape_count": len(document.inline_shapes),
        "paragraphs": paragraphs,
        "tables": tables,
        "headers": headers,
        "footers": footers,
        "truncated": truncated,
    }, "\n".join(text_parts)[:MAX_OFFICE_TEXT_CHARS]


def inspect_xlsx(data: bytes) -> tuple[dict[str, Any], str]:
    if not OPENPYXL_AVAILABLE:
        return {"error": "openpyxl is not installed"}, ""
    validate_zip_bytes(data)
    read_only = len(data) > 5 * 1024 * 1024
    workbook = load_workbook(io.BytesIO(data), data_only=False, read_only=read_only, keep_links=False)
    try:
        props = workbook.properties
        report: dict[str, Any] = {
            "read_only": read_only,
            "properties": {
                "title": json_safe(props.title), "subject": json_safe(props.subject), "creator": json_safe(props.creator),
                "keywords": json_safe(props.keywords), "description": json_safe(props.description),
                "last_modified_by": json_safe(props.lastModifiedBy), "created": json_safe(props.created),
                "modified": json_safe(props.modified), "category": json_safe(props.category),
            },
            "sheet_names": workbook.sheetnames,
            "sheets": [],
        }
        extracted: list[str] = []
        extracted_chars = 0
        total_cells = 0
        report_cells = 0
        for sheet in workbook.worksheets:
            merged_ranges: list[str] = []
            merged = getattr(sheet, "merged_cells", None)
            if merged is not None:
                try:
                    merged_ranges = [str(v) for v in list(merged.ranges)[:MAX_OFFICE_ITEMS]]
                    if len(getattr(merged, "ranges", ())) > MAX_OFFICE_ITEMS:
                        report["merged_cells_truncated"] = True
                except Exception:
                    pass
            sheet_info = {
                "title": sheet.title,
                "dimensions": getattr(sheet, "dimensions", None),
                "max_row": getattr(sheet, "max_row", None),
                "max_column": getattr(sheet, "max_column", None),
                "merged_cells": merged_ranges,
                "cells": [],
            }
            header = f"\n===== SHEET: {sheet.title} =====\n"
            if extracted_chars < MAX_OFFICE_TEXT_CHARS:
                remaining = MAX_OFFICE_TEXT_CHARS - extracted_chars
                piece = header[:remaining]
                extracted.append(piece)
                extracted_chars += len(piece)

            stop_scan = False
            for row in sheet.iter_rows():
                display: list[str] = []
                for cell in row:
                    if cell.value is None:
                        continue
                    if total_cells >= MAX_XLSX_CELLS:
                        sheet_info["truncated"] = True
                        report["cell_limit_reached"] = True
                        stop_scan = True
                        break
                    total_cells += 1

                    safe_value = json_safe(cell.value)
                    if report_cells < MAX_XLSX_REPORT_CELLS:
                        info = {
                            "coordinate": cell.coordinate,
                            "value": safe_value,
                            "data_type": getattr(cell, "data_type", None),
                            "number_format": getattr(cell, "number_format", None),
                            "style_id": getattr(cell, "style_id", None),
                        }
                        sheet_info["cells"].append(info)
                        report_cells += 1
                    else:
                        report["cell_report_truncated"] = True

                    if (
                        extracted_chars >= MAX_OFFICE_TEXT_CHARS
                        and report_cells >= MAX_XLSX_REPORT_CELLS
                    ):
                        # Both useful outputs have reached their limits. There is
                        # no value in iterating tens of thousands more cells only
                        # to discard them.
                        report["scan_truncated"] = True
                        stop_scan = True
                        break

                    if extracted_chars < MAX_OFFICE_TEXT_CHARS:
                        display_value = str(safe_value)
                        remaining = MAX_OFFICE_TEXT_CHARS - extracted_chars
                        # Leave room for coordinate/separator overhead and never
                        # let a single pathological cell create a huge row string.
                        display_value = display_value[: min(len(display_value), max(0, remaining), 50_000)]
                        display.append(f"{cell.coordinate}={display_value}")

                if display and extracted_chars < MAX_OFFICE_TEXT_CHARS:
                    row_text = " | ".join(display) + "\n"
                    remaining = MAX_OFFICE_TEXT_CHARS - extracted_chars
                    piece = row_text[:remaining]
                    extracted.append(piece)
                    extracted_chars += len(piece)
                    if len(piece) < len(row_text):
                        report["text_truncated"] = True
                if stop_scan:
                    break
                if extracted_chars >= MAX_OFFICE_TEXT_CHARS:
                    report["text_truncated"] = True
                    # Continue collecting a bounded cell report, but avoid
                    # constructing any further extracted-text strings.

            report["sheets"].append(sheet_info)
            if stop_scan:
                break
        extracted_text = "".join(extracted)
        if report.get("text_truncated"):
            extracted_text = extracted_text[:MAX_OFFICE_TEXT_CHARS] + "\n[Spreadsheet text truncated]"
        return report, extracted_text
    finally:
        workbook.close()


def inspect_pptx(data: bytes) -> tuple[dict[str, Any], str]:
    if not PPTX_AVAILABLE:
        return {"error": "python-pptx is not installed"}, ""
    validate_zip_bytes(data)
    presentation = Presentation(io.BytesIO(data))
    props = presentation.core_properties
    report = {
        "slide_count": len(presentation.slides),
        "properties": {
            "title": json_safe(props.title), "subject": json_safe(props.subject), "author": json_safe(props.author),
            "keywords": json_safe(props.keywords), "comments": json_safe(props.comments),
            "created": json_safe(props.created), "modified": json_safe(props.modified),
            "last_modified_by": json_safe(props.last_modified_by),
        },
        "slides": [],
    }
    extracted = []
    text_chars = 0
    item_count = 0
    truncated = False
    for number, slide in enumerate(presentation.slides, 1):
        texts = []
        for shape in slide.shapes:
            if item_count >= MAX_OFFICE_ITEMS or text_chars >= MAX_OFFICE_TEXT_CHARS:
                truncated = True
                break
            if hasattr(shape, "text"):
                value = shape.text.strip()
                if value:
                    remaining = MAX_OFFICE_TEXT_CHARS - text_chars
                    if len(value) > remaining:
                        value = value[:remaining]
                        truncated = True
                    texts.append(value)
                    text_chars += len(value)
                    item_count += 1
        report["slides"].append({"slide": number, "text": texts})
        extracted.append(f"\n===== SLIDE {number} =====\n" + "\n".join(texts))
        if truncated:
            break
    if truncated:
        report["truncated"] = True
    return report, "\n".join(extracted)[:MAX_OFFICE_TEXT_CHARS]


def inspect_image(data: bytes) -> dict[str, Any]:
    if not PIL_AVAILABLE:
        return {"error": "Pillow is not installed"}
    with Image.open(io.BytesIO(data)) as image:
        report = {
            "format": image.format,
            "mode": image.mode,
            "width": image.width,
            "height": image.height,
            "frames": getattr(image, "n_frames", 1),
            "animated": bool(getattr(image, "is_animated", False)),
            "info": json_safe(image.info),
            "exif": {},
        }
        try:
            for tag_id, value in image.getexif().items():
                report["exif"][ExifTags.TAGS.get(tag_id, str(tag_id))] = json_safe(value)
        except Exception as exc:
            report["exif_error"] = str(exc)
        return report


def inspect_zip(data: bytes) -> dict[str, Any]:
    with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
        infos = validate_zip_info(archive)
        return {
            "entry_count": len(infos),
            "entries": [
                {
                    "filename": i.filename,
                    "compressed_size": i.compress_size,
                    "uncompressed_size": i.file_size,
                    "compression_type": i.compress_type,
                    "crc32": f"{i.CRC:08X}",
                    "timestamp": list(i.date_time),
                    "is_directory": i.is_dir(),
                }
                for i in infos
            ],
        }


def inspect_pe(data: bytes) -> dict[str, Any]:
    if not PEFILE_AVAILABLE:
        return {"error": "pefile is not installed"}
    pe = pefile.PE(data=data, fast_load=False)
    try:
        pe.parse_data_directories()
        report: dict[str, Any] = {
            "machine": hex(pe.FILE_HEADER.Machine),
            "number_of_sections": pe.FILE_HEADER.NumberOfSections,
            "timestamp": pe.FILE_HEADER.TimeDateStamp,
            "characteristics": hex(pe.FILE_HEADER.Characteristics),
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "subsystem": pe.OPTIONAL_HEADER.Subsystem,
            "dll_characteristics": hex(pe.OPTIONAL_HEADER.DllCharacteristics),
            "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
            "sections": [], "imports": [], "exports": [],
        }
        for section in pe.sections:
            raw = section.get_data()
            report["sections"].append({
                "name": section.Name.rstrip(b"\x00").decode(errors="replace"),
                "virtual_address": hex(section.VirtualAddress),
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "characteristics": hex(section.Characteristics),
                "entropy": section.get_entropy(),
                "sha256": hashlib.sha256(raw).hexdigest(),
            })
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                report["imports"].append({
                    "dll": entry.dll.decode(errors="replace"),
                    "functions": [
                        {
                            "name": imp.name.decode(errors="replace") if imp.name else None,
                            "ordinal": imp.ordinal,
                            "address": hex(imp.address),
                        }
                        for imp in entry.imports
                    ],
                })
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            report["exports"] = [
                {
                    "name": s.name.decode(errors="replace") if s.name else None,
                    "ordinal": s.ordinal,
                    "address": hex(s.address),
                }
                for s in pe.DIRECTORY_ENTRY_EXPORT.symbols
            ]
        return report
    finally:
        pe.close()


def inspect_dex(data: bytes) -> dict[str, Any]:
    if len(data) < 112 or not data.startswith(b"dex\n"):
        raise ValueError("Invalid DEX file.")
    u32 = lambda offset: struct.unpack_from("<I", data, offset)[0]
    return {
        "version": data[4:7].decode("ascii", errors="replace"),
        "magic_hex": data[:8].hex(),
        "adler32_checksum": f"{u32(8):08X}",
        "sha1_signature": data[12:32].hex(),
        "file_size": u32(32), "header_size": u32(36), "endian_tag": f"{u32(40):08X}",
        "link_size": u32(44), "link_offset": u32(48), "map_offset": u32(52),
        "string_ids": {"count": u32(56), "offset": u32(60)},
        "type_ids": {"count": u32(64), "offset": u32(68)},
        "proto_ids": {"count": u32(72), "offset": u32(76)},
        "field_ids": {"count": u32(80), "offset": u32(84)},
        "method_ids": {"count": u32(88), "offset": u32(92)},
        "class_definitions": {"count": u32(96), "offset": u32(100)},
        "data": {"size": u32(104), "offset": u32(108)},
    }


def inspect_apk(data: bytes) -> dict[str, Any]:
    report: dict[str, Any] = {
        "files": 0, "manifest": None, "dex_files": [], "native_libraries": {},
        "assets": [], "resources": 0, "signature_files": [], "meta_inf": [],
    }
    with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
        infos = validate_zip_info(archive)
        report["files"] = len(infos)
        for info in infos:
            path = info.filename.replace("\\", "/")
            if path == "AndroidManifest.xml":
                report["manifest"] = {"compressed_size": info.compress_size, "size": info.file_size}
            if re.fullmatch(r"classes\d*\.dex", path):
                try:
                    dex_info = inspect_dex(archive.read(info))
                except Exception as exc:
                    dex_info = {"error": str(exc)}
                report["dex_files"].append({"filename": path, "size": info.file_size, "header": dex_info})
            if path.startswith("lib/"):
                parts = path.split("/")
                if len(parts) >= 3:
                    report["native_libraries"].setdefault(parts[1], []).append(path)
            if path.startswith("assets/"):
                report["assets"].append(path)
            if path.startswith("res/"):
                report["resources"] += 1
            if path.startswith("META-INF/"):
                report["meta_inf"].append(path)
                if path.upper().endswith((".RSA", ".DSA", ".EC", ".SF")):
                    report["signature_files"].append(path)
    return report


def inspect_apk_certificates(data: bytes) -> dict[str, Any]:
    if not ANDROGUARD_AVAILABLE:
        return {"error": "androguard is not installed"}
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as temp:
            temp.write(data)
            temp_path = temp.name
        apk = APK(temp_path)
        certificates = []
        for cert in apk.get_certificates():
            try:
                der = cert.dump()
            except Exception:
                der = cert.contents
            certificates.append({
                "subject": cert.subject.human_friendly,
                "issuer": cert.issuer.human_friendly,
                "serial_number": str(cert.serial_number),
                "sha1": hashlib.sha1(der, usedforsecurity=False).hexdigest(),
                "sha256": hashlib.sha256(der).hexdigest(),
            })
        return {
            "package": apk.get_package(),
            "app_name": apk.get_app_name(),
            "version_name": apk.get_androidversion_name(),
            "version_code": apk.get_androidversion_code(),
            "permissions": apk.get_permissions(),
            "activities": apk.get_activities(),
            "services": apk.get_services(),
            "receivers": apk.get_receivers(),
            "providers": apk.get_providers(),
            "certificates": certificates,
        }
    finally:
        if temp_path:
            try:
                os.remove(temp_path)
            except OSError:
                pass


def inspect_jar(data: bytes) -> dict[str, Any]:
    report: dict[str, Any] = {"entries": 0, "classes": 0, "packages": set(), "manifest": None, "signatures": [], "services": []}
    with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
        infos = validate_zip_info(archive)
        report["entries"] = len(infos)
        for info in infos:
            path = info.filename
            if path.endswith(".class"):
                report["classes"] += 1
                if "/" in path:
                    report["packages"].add(path.rsplit("/", 1)[0])
            upper = path.upper()
            if upper == "META-INF/MANIFEST.MF":
                report["manifest"] = archive.read(info).decode("utf-8", errors="replace")
            if path.startswith("META-INF/services/"):
                report["services"].append(path)
            if upper.endswith((".SF", ".RSA", ".DSA", ".EC")):
                report["signatures"].append(path)
    report["packages"] = sorted(report["packages"])
    return report


def decode_modified_utf8(data: bytes) -> str:
    """Decode Java modified UTF-8 with strict continuation validation.

    Unlike normal UTF-8, Java encodes NUL as C0 80 and permits UTF-16
    surrogate code units which are combined below. Invalid continuation bytes
    and other overlong two/three-byte forms are rejected instead of being
    silently accepted.
    """
    units: list[int] = []
    index = 0
    while index < len(data):
        first = data[index]
        if 0x01 <= first <= 0x7F:
            units.append(first)
            index += 1
            continue
        if first == 0x00:
            raise ValueError("Raw NUL is invalid in modified UTF-8; expected C0 80.")
        if 0xC0 <= first <= 0xDF:
            if index + 1 >= len(data):
                raise ValueError("Truncated modified UTF-8.")
            second = data[index + 1]
            if not 0x80 <= second <= 0xBF:
                raise ValueError("Invalid modified UTF-8 continuation byte.")
            value = ((first & 0x1F) << 6) | (second & 0x3F)
            if value == 0:
                if first != 0xC0 or second != 0x80:
                    raise ValueError("Invalid modified UTF-8 NUL encoding.")
            elif value < 0x80:
                raise ValueError("Overlong modified UTF-8 sequence.")
            units.append(value)
            index += 2
            continue
        if 0xE0 <= first <= 0xEF:
            if index + 2 >= len(data):
                raise ValueError("Truncated modified UTF-8.")
            second, third = data[index + 1], data[index + 2]
            if not (0x80 <= second <= 0xBF and 0x80 <= third <= 0xBF):
                raise ValueError("Invalid modified UTF-8 continuation byte.")
            value = ((first & 0x0F) << 12) | ((second & 0x3F) << 6) | (third & 0x3F)
            if value < 0x800:
                raise ValueError("Overlong modified UTF-8 sequence.")
            units.append(value)
            index += 3
            continue
        raise ValueError("Invalid modified UTF-8 leading byte.")

    result: list[str] = []
    index = 0
    while index < len(units):
        value = units[index]
        if 0xD800 <= value <= 0xDBFF:
            if index + 1 >= len(units) or not 0xDC00 <= units[index + 1] <= 0xDFFF:
                raise ValueError("Unpaired high surrogate in modified UTF-8.")
            low = units[index + 1]
            codepoint = 0x10000 + ((value - 0xD800) << 10) + (low - 0xDC00)
            result.append(chr(codepoint))
            index += 2
            continue
        if 0xDC00 <= value <= 0xDFFF:
            raise ValueError("Unpaired low surrogate in modified UTF-8.")
        result.append(chr(value))
        index += 1
    return "".join(result)


def inspect_java_class(data: bytes) -> dict[str, Any]:
    stream = io.BytesIO(data)
    def read_exact(n: int) -> bytes:
        raw = stream.read(n)
        if len(raw) != n:
            raise ValueError("Unexpected end of Java class file.")
        return raw
    def u1(): return read_exact(1)[0]
    def u2(): return struct.unpack(">H", read_exact(2))[0]
    def u4(): return struct.unpack(">I", read_exact(4))[0]
    if u4() != 0xCAFEBABE:
        raise ValueError("Invalid Java class magic.")
    minor, major, cp_count = u2(), u2(), u2()
    pool: list[Any] = [None] * cp_count
    strings: list[str] = []
    index = 1
    while index < cp_count:
        tag = u1()
        if tag == 1:
            raw = read_exact(u2())
            value = decode_modified_utf8(raw)
            pool[index] = {"tag": "Utf8", "value": value}; strings.append(value)
        elif tag in (3, 4):
            pool[index] = {"tag": "Integer" if tag == 3 else "Float", "raw": u4()}
        elif tag in (5, 6):
            pool[index] = {"tag": "Long" if tag == 5 else "Double", "raw": (u4() << 32) | u4()}; index += 1
        elif tag in (7, 8, 16, 19, 20):
            pool[index] = {"tag": tag, "index": u2()}
        elif tag in (9, 10, 11, 12, 17, 18):
            pool[index] = {"tag": tag, "index1": u2(), "index2": u2()}
        elif tag == 15:
            pool[index] = {"tag": "MethodHandle", "reference_kind": u1(), "reference_index": u2()}
        else:
            raise ValueError(f"Unknown constant-pool tag {tag}.")
        index += 1
    access_flags, this_class, super_class = u2(), u2(), u2()
    interfaces = [u2() for _ in range(u2())]
    return {
        "magic": "CAFEBABE", "major_version": major, "minor_version": minor,
        "constant_pool_entries": cp_count - 1, "access_flags": hex(access_flags),
        "this_class_index": this_class, "super_class_index": super_class,
        "interfaces": interfaces, "utf8_strings": strings, "constant_pool": pool[1:],
    }


def inspect_pyc(data: bytes) -> dict[str, Any]:
    if len(data) < 16:
        raise ValueError("PYC file is too short.")
    magic = data[:4]
    flags = struct.unpack("<I", data[4:8])[0]
    hash_based = bool(flags & 1)
    report = {
        "magic_hex": magic.hex(),
        "current_python_magic_hex": importlib.util.MAGIC_NUMBER.hex(),
        "matches_running_python": magic == importlib.util.MAGIC_NUMBER,
        "flags": flags, "hash_based": hash_based, "body_size": len(data) - 16,
        "printable_strings": extract_binary_strings(data[16:]),
    }
    if hash_based:
        report["source_hash"] = data[8:16].hex(); report["check_source"] = bool(flags & 2)
    else:
        stamp = struct.unpack("<I", data[8:12])[0]
        report["source_timestamp"] = stamp
        try:
            report["source_timestamp_iso"] = datetime.fromtimestamp(stamp, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            report["source_timestamp_iso"] = None
        report["source_size"] = struct.unpack("<I", data[12:16])[0]
    return report


def inspect_elf(data: bytes) -> dict[str, Any]:
    if not ELFTOOLS_AVAILABLE:
        return {"error": "pyelftools is not installed"}
    elf = ELFFile(io.BytesIO(data))
    report: dict[str, Any] = {
        "class_bits": elf.elfclass, "little_endian": elf.little_endian,
        "machine": str(elf["e_machine"]), "type": str(elf["e_type"]),
        "entry_point": hex(elf["e_entry"]), "sections": [], "segments": [],
        "symbols": [], "needed_libraries": [], "has_dwarf": elf.has_dwarf_info(),
    }
    for section in elf.iter_sections():
        report["sections"].append({
            "name": section.name, "type": str(section["sh_type"]), "address": hex(section["sh_addr"]),
            "offset": section["sh_offset"], "size": section["sh_size"], "flags": hex(section["sh_flags"]),
        })
        if hasattr(section, "iter_symbols") and len(report["symbols"]) < 10000:
            for symbol in section.iter_symbols():
                if len(report["symbols"]) >= 10000: break
                report["symbols"].append({
                    "name": symbol.name, "value": hex(symbol["st_value"]), "size": symbol["st_size"],
                    "binding": str(symbol["st_info"]["bind"]), "type": str(symbol["st_info"]["type"]),
                })
    for segment in elf.iter_segments():
        report["segments"].append({
            "type": str(segment["p_type"]), "offset": segment["p_offset"],
            "virtual_address": hex(segment["p_vaddr"]), "file_size": segment["p_filesz"],
            "memory_size": segment["p_memsz"], "flags": segment["p_flags"],
        })
        if str(segment["p_type"]) == "PT_DYNAMIC":
            try:
                for tag in segment.iter_tags():
                    if str(tag.entry.d_tag) == "DT_NEEDED":
                        report["needed_libraries"].append(tag.needed)
            except Exception:
                pass
    return report


def sqlite_json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        if len(value) > MAX_SQLITE_BLOB:
            return {"type": "blob", "size": len(value), "sha256": hashlib.sha256(value).hexdigest(), "content": "[not exported: too large]"}
        return {"type": "blob", "size": len(value), "hex": value.hex()}
    return json_safe(value)


def inspect_sqlite(data: bytes, include_rows: bool = True) -> dict[str, Any]:
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as temp:
            temp.write(data); temp_path = temp.name
        uri = Path(temp_path).resolve().as_uri() + "?mode=ro&immutable=1"
        db = sqlite3.connect(uri, uri=True)
        db.row_factory = sqlite3.Row
        try:
            report: dict[str, Any] = {"pragma": {}, "tables": [], "views": [], "indexes": [], "triggers": []}
            for pragma in ("user_version", "application_id", "page_size", "page_count", "encoding", "schema_version"):
                try:
                    report["pragma"][pragma] = db.execute(f"PRAGMA {pragma}").fetchone()[0]
                except Exception:
                    pass
            objects = db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()
            for obj in objects:
                item = {"name": obj["name"], "table": obj["tbl_name"], "sql": obj["sql"]}
                if obj["type"] == "table":
                    try:
                        columns = db.execute(
                            'SELECT cid,name,type,"notnull",dflt_value,pk FROM pragma_table_info(?)', (obj["name"],)
                        ).fetchall()
                        item["columns"] = [dict(r) for r in columns]
                    except Exception:
                        pass
                    if include_rows and not str(obj["name"]).startswith("sqlite_"):
                        quoted = '"' + str(obj["name"]).replace('"', '""') + '"'
                        try:
                            count = db.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
                            rows = db.execute(f"SELECT * FROM {quoted} LIMIT ?", (SQLITE_MAX_ROWS_PER_TABLE,)).fetchall()
                            item["row_count"] = count
                            item["rows_exported"] = len(rows)
                            item["truncated"] = count > len(rows)
                            item["rows"] = [{key: sqlite_json_value(row[key]) for key in row.keys()} for row in rows]
                        except Exception as exc:
                            item["row_export_error"] = str(exc)
                    report["tables"].append(item)
                elif obj["type"] == "view": report["views"].append(item)
                elif obj["type"] == "index": report["indexes"].append(item)
                elif obj["type"] == "trigger": report["triggers"].append(item)
            return report
        finally:
            db.close()
    finally:
        if temp_path:
            try: os.remove(temp_path)
            except OSError: pass


def inspect_media(filename: str, data: bytes) -> dict[str, Any]:
    if not MUTAGEN_AVAILABLE:
        return {"error": "mutagen is not installed"}
    stream = io.BytesIO(data)
    try: stream.name = filename
    except Exception: pass
    media = mutagen.File(stream, easy=False)
    if media is None:
        raise ValueError("Unsupported media format.")
    report: dict[str, Any] = {"parser": type(media).__name__, "mime": list(getattr(media, "mime", [])), "info": {}, "tags": {}}
    info = getattr(media, "info", None)
    if info:
        for attr in ("length", "bitrate", "sample_rate", "channels", "bits_per_sample", "codec", "codec_description", "encoder_info"):
            if hasattr(info, attr): report["info"][attr] = json_safe(getattr(info, attr))
        try: report["info"]["description"] = info.pprint()
        except Exception: pass
    tags = getattr(media, "tags", None)
    if tags:
        for key in tags.keys():
            try:
                text = str(tags[key])
                report["tags"][str(key)] = text[:10000] + ("...[truncated]" if len(text) > 10000 else "")
            except Exception: pass
    return report


def inspect_font(data: bytes) -> dict[str, Any]:
    if not FONTTOOLS_AVAILABLE:
        return {"error": "fonttools is not installed"}
    font = TTFont(io.BytesIO(data), lazy=True, ignoreDecompileErrors=True)
    try:
        report: dict[str, Any] = {
            "sfnt_version": str(font.sfntVersion), "flavor": font.flavor,
            "tables": list(font.keys()), "glyph_count": len(font.getGlyphOrder()),
            "names": [], "units_per_em": None, "vendor_id": None, "variable_axes": [],
        }
        if "head" in font: report["units_per_em"] = font["head"].unitsPerEm
        if "OS/2" in font: report["vendor_id"] = str(font["OS/2"].achVendID)
        if "name" in font:
            seen = set()
            for rec in font["name"].names:
                try: value = rec.toUnicode()
                except Exception: value = str(rec.string)
                identity = (rec.nameID, value)
                if identity in seen: continue
                seen.add(identity)
                report["names"].append({"name_id": rec.nameID, "platform_id": rec.platformID, "language_id": rec.langID, "value": value})
        if "fvar" in font:
            for axis in font["fvar"].axes:
                report["variable_axes"].append({"tag": axis.axisTag, "minimum": axis.minValue, "default": axis.defaultValue, "maximum": axis.maxValue})
        return report
    finally:
        font.close()


def inspect_pcap(data: bytes) -> dict[str, Any]:
    if not SCAPY_AVAILABLE:
        return {"error": "scapy is not installed"}
    endpoints = collections.Counter(); conversations = collections.Counter(); protocols = collections.Counter(); ports = collections.Counter(); dns_queries = collections.Counter()
    packets = []; packet_count = 0
    reader = PcapReader(io.BytesIO(data))
    try:
        for number, packet in enumerate(reader, 1):
            if number > MAX_PCAP_PACKETS: break
            packet_count += 1
            item: dict[str, Any] = {"number": number, "length": len(packet), "summary": packet.summary()}
            src = dst = None
            if packet.haslayer(IP):
                layer = packet[IP]; src, dst = layer.src, layer.dst
                item["ip"] = {"version": 4, "source": src, "destination": dst, "ttl": layer.ttl, "protocol": layer.proto}
            elif packet.haslayer(IPv6):
                layer = packet[IPv6]; src, dst = layer.src, layer.dst
                item["ip"] = {"version": 6, "source": src, "destination": dst, "hop_limit": layer.hlim}
            if src: endpoints[src] += 1
            if dst: endpoints[dst] += 1
            if packet.haslayer(TCP):
                tcp = packet[TCP]; protocols["TCP"] += 1; ports[tcp.sport] += 1; ports[tcp.dport] += 1
                item["tcp"] = {"source_port": tcp.sport, "destination_port": tcp.dport, "sequence": tcp.seq, "acknowledgement": tcp.ack, "flags": str(tcp.flags), "window": tcp.window}
                if src and dst: conversations[(src,tcp.sport,dst,tcp.dport,"TCP")] += 1
            elif packet.haslayer(UDP):
                udp = packet[UDP]; protocols["UDP"] += 1; ports[udp.sport] += 1; ports[udp.dport] += 1
                item["udp"] = {"source_port": udp.sport, "destination_port": udp.dport, "length": udp.len}
                if src and dst: conversations[(src,udp.sport,dst,udp.dport,"UDP")] += 1
            if packet.haslayer(DNS):
                protocols["DNS"] += 1; dns = packet[DNS]
                item["dns"] = {"id": dns.id, "query_response": dns.qr, "questions": dns.qdcount, "answers": dns.ancount, "rcode": dns.rcode}
                if dns.qr == 0 and packet.haslayer(DNSQR):
                    try:
                        name = packet[DNSQR].qname.decode(errors="replace").rstrip(".")
                        dns_queries[name] += 1; item["dns"]["query"] = name
                    except Exception: pass
            if number <= MAX_PCAP_PACKET_DETAILS: packets.append(item)
    finally:
        reader.close()
    return {
        "packets_parsed": packet_count, "detailed_packets_saved": len(packets),
        "protocol_counts": dict(protocols),
        "endpoints": [{"address": a, "packets": c} for a,c in endpoints.most_common()],
        "ports": [{"port": p, "occurrences": c} for p,c in ports.most_common()],
        "dns_queries": [{"name": n, "count": c} for n,c in dns_queries.most_common()],
        "conversations": [{"source": k[0], "source_port": k[1], "destination": k[2], "destination_port": k[3], "protocol": k[4], "packets": c} for k,c in conversations.most_common()],
        "packets": packets,
    }


OFFICE_EXTRACTION_PREFIXES = {
    ".docx": ("word/media/", "word/embeddings/"),
    ".docm": ("word/media/", "word/embeddings/", "word/vbaProject.bin"),
    ".xlsx": ("xl/media/", "xl/embeddings/"),
    ".xlsm": ("xl/media/", "xl/embeddings/", "xl/vbaProject.bin"),
    ".pptx": ("ppt/media/", "ppt/embeddings/"),
    ".pptm": ("ppt/media/", "ppt/embeddings/", "ppt/vbaProject.bin"),
}


def append_embedded_object(objects: list[dict[str, Any]], *, kind: str, name: str, data: bytes, source: str, state: dict[str, int]) -> bool:
    size = len(data)
    if size > MAX_SINGLE_EMBEDDED or state["bytes"] + size > MAX_EXTRACTED_TOTAL or len(objects) >= MAX_EXTRACTED_OBJECTS:
        return False
    objects.append({"kind": kind, "name": name, "data": data, "source": source, "size": size, "sha256": hashlib.sha256(data).hexdigest()})
    state["bytes"] += size
    return True


def extract_office_objects(data: bytes, extension: str) -> list[dict[str, Any]]:
    prefixes = OFFICE_EXTRACTION_PREFIXES.get(extension.lower())
    if not prefixes or not zipfile.is_zipfile(io.BytesIO(data)):
        return []
    objects: list[dict[str, Any]] = []; state = {"bytes": 0}
    with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
        infos = validate_zip_info(archive)
        for info in infos:
            if info.is_dir(): continue
            path = info.filename.replace("\\", "/")
            matches = any(path == p if p.endswith(".bin") else path.startswith(p) for p in prefixes)
            if not matches: continue
            raw = archive.read(info)
            kind = "office_media" if "/media/" in path else "office_embedded_object" if "/embeddings/" in path else "office_vba_project" if "vbaProject.bin" in path else "office_object"
            append_embedded_object(objects, kind=kind, name=path, data=raw, source=extension, state=state)
    return objects


def extract_zip_objects(data: bytes) -> list[dict[str, Any]]:
    objects: list[dict[str, Any]] = []; state = {"bytes": 0}
    with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
        infos = validate_zip_info(archive)
        for info in infos:
            if info.is_dir(): continue
            raw = archive.read(info)
            if not append_embedded_object(objects, kind="archive_file", name=info.filename, data=raw, source="ZIP archive", state=state):
                break
    return objects


def extract_pdf_objects(data: bytes, password: str = "") -> list[dict[str, Any]]:
    if not PYPDF_AVAILABLE:
        return []
    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        if not password or not reader.decrypt(password): return []
    objects: list[dict[str, Any]] = []; state = {"bytes": 0}
    try:
        for name, contents in reader.attachments.items():
            for number, content in enumerate(contents, 1):
                filename = name if len(contents) == 1 else f"{number}_{name}"
                append_embedded_object(objects, kind="pdf_attachment", name=filename, data=bytes(content), source="PDF attachments", state=state)
    except Exception:
        pass
    for page_no, page in enumerate(reader.pages, 1):
        try:
            for image_no, image in enumerate(page.images, 1):
                raw = bytes(image.data)
                name = getattr(image, "name", None) or f"image_{image_no}.bin"
                if not append_embedded_object(objects, kind="pdf_image", name=f"page_{page_no:04d}_{name}", data=raw, source=f"PDF page {page_no}", state=state):
                    return objects
        except Exception:
            pass
    return objects


def find_embedded_objects(filename: str, data: bytes, password: str = "") -> list[dict[str, Any]]:
    ext = Path(filename).suffix.lower()
    if ext == ".pdf": return extract_pdf_objects(data, password)
    if ext in OFFICE_EXTRACTION_PREFIXES: return extract_office_objects(data, ext)
    if ext == ".zip": return extract_zip_objects(data)
    return []


def inspect_uploaded_file(filename: str, data: bytes, content_type: Optional[str] = None, password: str = "") -> tuple[dict[str, Any], str]:
    ext = Path(filename).suffix.lower()
    report: dict[str, Any] = {"general": universal_file_info(filename, data, content_type)}
    extracted_text = ""
    errors: list[dict[str, str]] = []
    try:
        if data.startswith(b"MZ"):
            report["portable_executable"] = inspect_pe(data)
        elif data.startswith(b"\x7fELF"):
            report["elf"] = inspect_elf(data)
        elif data.startswith(b"dex\n"):
            report["dex"] = inspect_dex(data)
        elif data.startswith(b"SQLite format 3\x00"):
            report["sqlite"] = inspect_sqlite(data)
        elif data.startswith(b"\xCA\xFE\xBA\xBE"):
            report["java_class"] = inspect_java_class(data)
        elif ext == ".pdf":
            report["pdf"], extracted_text = inspect_pdf(data, password)
        elif ext in {".docx", ".docm"}:
            report["docx"], extracted_text = inspect_docx(data)
        elif ext in {".xlsx", ".xlsm"}:
            report["spreadsheet"], extracted_text = inspect_xlsx(data)
        elif ext in {".pptx", ".pptm"}:
            report["powerpoint"], extracted_text = inspect_pptx(data)
        elif ext in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".tif", ".tiff", ".bmp"}:
            report["image"] = inspect_image(data)
        elif ext == ".apk":
            report["apk"] = inspect_apk(data); report["apk_signing"] = inspect_apk_certificates(data)
        elif ext == ".jar":
            report["jar"] = inspect_jar(data)
        elif ext == ".class":
            report["java_class"] = inspect_java_class(data)
        elif ext == ".pyc":
            report["python_bytecode"] = inspect_pyc(data)
        elif ext in {".sqlite", ".sqlite3", ".db"}:
            report["sqlite"] = inspect_sqlite(data)
        elif ext in {".pcap", ".pcapng"}:
            report["packet_capture"] = inspect_pcap(data)
        elif ext in {".ttf", ".otf", ".woff", ".woff2"}:
            report["font"] = inspect_font(data)
        elif ext in {".mp3", ".flac", ".ogg", ".opus", ".m4a", ".aac", ".wav", ".wma", ".mp4"}:
            report["media"] = inspect_media(filename, data)
        elif ext == ".zip":
            report["archive"] = inspect_zip(data)
        elif ext == ".json":
            text, encoding = decode_text_file(data)
            if text is None: raise ValueError("Could not decode JSON text.")
            report["text_encoding"] = encoding; report["json"] = json_safe(json.loads(text)); extracted_text = text
        else:
            text, encoding = decode_text_file(data)
            if text is not None:
                report["text"] = {"encoding": encoding, "characters": len(text), "lines": len(text.splitlines())}
                extracted_text = text
            else:
                report["binary_strings"] = extract_binary_strings(data)
        if zipfile.is_zipfile(io.BytesIO(data)):
            try: report["zip_package"] = inspect_zip(data)
            except Exception as exc: errors.append({"type": type(exc).__name__, "message": f"ZIP inspection: {exc}"})
    except Exception as exc:
        errors.append({"type": type(exc).__name__, "message": str(exc)})
    if errors: report["errors"] = errors
    return report, extracted_text


def build_file_inspection_bundle(filename: str, data: bytes, content_type: Optional[str] = None, password: str = "") -> tuple[io.BytesIO, dict[str, Any]]:
    report, extracted_text = inspect_uploaded_file(filename, data, content_type, password)
    embedded = find_embedded_objects(filename, data, password)
    # Deduplicate identical embedded payloads.
    deduped = []
    seen = set()
    for obj in embedded:
        ident = (obj["sha256"], obj["size"])
        if ident not in seen:
            seen.add(ident); deduped.append(obj)
    archive = io.BytesIO(); manifest = []
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as out:
        out.writestr("report.json", json.dumps(report, ensure_ascii=False, indent=2))
        if extracted_text: out.writestr("extracted_text.txt", extracted_text)
        if report.get("binary_strings"):
            out.writestr("binary_strings.txt", "\n".join(f"0x{x['offset']:08X}  {x['text']}" for x in report["binary_strings"]))
        for index, obj in enumerate(deduped[:MAX_EXTRACTED_OBJECTS], 1):
            path = f"embedded/{index:04d}_{safe_embedded_path(obj['name'])}"
            out.writestr(path, obj["data"])
            entry = {k: obj[k] for k in ("kind", "name", "source", "size", "sha256")}; entry["archive_path"] = path
            manifest.append(entry)
            try:
                embedded_report, embedded_text = inspect_uploaded_file(obj["name"], obj["data"])
                out.writestr(f"embedded_reports/{index:04d}.json", json.dumps(embedded_report, ensure_ascii=False, indent=2))
                if embedded_text: out.writestr(f"embedded_reports/{index:04d}.txt", embedded_text)
            except Exception as exc:
                entry["inspection_error"] = str(exc)
        out.writestr("embedded_manifest.json", json.dumps({"objects_extracted": len(manifest), "objects": manifest}, ensure_ascii=False, indent=2))
    archive.seek(0)
    report["embedded_objects"] = {"count": len(manifest), "total_bytes": sum(x["size"] for x in manifest)}
    return archive, report


@file_tools.command(name="info", description="Show basic information and hashes for a file.")
async def file_info(interaction: discord.Interaction, attachment: discord.Attachment):
    try: data = await read_attachment_checked(attachment)
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    info = await run_blocking(universal_file_info, attachment.filename, data, attachment.content_type)
    await send_text_result(interaction, json.dumps(info, indent=2), filename="file_info.json")


@file_tools.command(name="hash", description="Hash an uploaded file.")
@app_commands.choices(algorithm=CHECKSUM_CHOICES)
async def file_hash(interaction: discord.Interaction, attachment: discord.Attachment, algorithm: app_commands.Choice[str]):
    try: data = await read_attachment_checked(attachment)
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    digest = await run_blocking(lambda: CHECKSUM_ALGORITHMS[algorithm.value](data).hexdigest())
    await send_text_result(interaction, digest, filename=f"{algorithm.value}.txt")


@file_tools.command(name="gzip", description="Compress a file using gzip.")
async def file_gzip(interaction: discord.Interaction, attachment: discord.Attachment):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        data = await read_attachment_checked(attachment)
        compressed = await run_blocking(gzip.compress, data, 9)
        await send_generated_file(interaction, compressed, safe_filename(attachment.filename) + ".gz", content=f"{len(data):,} -> {len(compressed):,} bytes")
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True)


@file_tools.command(name="gunzip", description="Decompress a gzip file.")
async def file_gunzip(interaction: discord.Interaction, attachment: discord.Attachment):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        data = await read_attachment_checked(attachment)
        decompressed = await run_blocking(safe_gzip_decompress, data, MAX_GZIP_DECOMPRESSED)
        filename = attachment.filename[:-3] if attachment.filename.lower().endswith(".gz") else attachment.filename + ".decompressed"
        await send_generated_file(interaction, decompressed, filename)
    except Exception as exc:
        await routed_send(interaction, f"Decompression failed: {exc}", ephemeral=True)


@file_tools.command(name="base64_encode", description="Convert a file to Base64 text.")
async def file_base64_encode(interaction: discord.Interaction, attachment: discord.Attachment):
    try: data = await read_attachment_checked(attachment)
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    encoded = await run_blocking(base64.b64encode, data)
    await send_generated_file(interaction, encoded, safe_filename(attachment.filename) + ".base64.txt")


@file_tools.command(name="base64_decode", description="Turn a Base64 text file back into binary.")
async def file_base64_decode(interaction: discord.Interaction, attachment: discord.Attachment, filename: str = "decoded.bin"):
    try:
        data = await read_attachment_checked(attachment)
        decoded = await run_blocking(strict_base64_decode, data)
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_generated_file(interaction, decoded, safe_filename(filename))


@file_tools.command(name="inspect", description="Extract as much static information as possible from a file.")
async def file_inspect(interaction: discord.Interaction, attachment: discord.Attachment, password: str = ""):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        data = await read_attachment_checked(attachment, maximum=FILE_INSPECT_MAX)
        bundle, report = await run_blocking(build_file_inspection_bundle, attachment.filename, data, attachment.content_type, password)
        detected = [k for k in report if k not in {"general", "errors", "zip_package"}]
        content = f"Inspection complete. Detected: `{', '.join(detected) or 'generic binary'}`"
        await send_generated_file(interaction, bundle, safe_filename(attachment.filename) + ".inspection.zip", content=content)
    except Exception as exc:
        await routed_send(interaction, f"Inspection failed: {exc}", ephemeral=True)


@file_tools.command(name="extract", description="Extract embedded files, media and objects.")
async def file_extract(interaction: discord.Interaction, attachment: discord.Attachment, password: str = ""):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        data = await read_attachment_checked(attachment, maximum=FILE_INSPECT_MAX)
        objects = await run_blocking(find_embedded_objects, attachment.filename, data, password)
        if not objects:
            await routed_send(interaction, "No extractable embedded objects were found.", ephemeral=True); return
        archive = io.BytesIO(); manifest = []; total = 0
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as out:
            seen = set()
            for index, obj in enumerate(objects, 1):
                ident = (obj["sha256"], obj["size"])
                if ident in seen: continue
                seen.add(ident)
                if total + obj["size"] > MAX_EXTRACTED_TOTAL: break
                name = f"{index:04d}_{safe_embedded_path(obj['name'])}"
                out.writestr(name, obj["data"]); total += obj["size"]
                manifest.append({"file": name, "kind": obj["kind"], "size": obj["size"], "sha256": obj["sha256"]})
            out.writestr("manifest.json", json.dumps(manifest, indent=2))
        archive.seek(0)
        await send_generated_file(interaction, archive, safe_filename(attachment.filename) + ".extracted.zip", content=f"Extracted **{len(manifest)}** objects ({total:,} bytes).")
    except Exception as exc:
        await routed_send(interaction, f"Extraction failed: {exc}", ephemeral=True)


@file_tools.command(name="compare",description="Compare two files by size, SHA-256 and byte differences.")
async def file_compare(interaction:discord.Interaction,first:discord.Attachment,second:discord.Attachment):
    await routed_defer(interaction,ephemeral=True,thinking=True); maximum=25*1024*1024
    try:left,right=await asyncio.gather(read_attachment_checked(first,maximum=maximum),read_attachment_checked(second,maximum=maximum))
    except ValueError as exc:await routed_send(interaction,str(exc),ephemeral=True);return
    def compare_bytes():
        same=left==right;first_diff=None;differences=0;shared=min(len(left),len(right))
        if not same:
            for i in range(shared):
                if left[i]!=right[i]:differences+=1;first_diff=i if first_diff is None else first_diff
            differences+=abs(len(left)-len(right))
            if first_diff is None and len(left)!=len(right):first_diff=shared
        return same,first_diff,differences,hashlib.sha256(left).hexdigest(),hashlib.sha256(right).hexdigest()
    same,fd,diffs,h1,h2=await run_blocking(compare_bytes)
    await send_text_result(interaction,f"First: {first.filename} ({len(left):,} bytes)\nSecond: {second.filename} ({len(right):,} bytes)\nIdentical: {same}\nDiffering bytes/length: {diffs:,}\nFirst difference: {'none' if fd is None else f'0x{fd:X} ({fd})'}\n\nSHA-256 first:  {h1}\nSHA-256 second: {h2}",filename="file_compare.txt")

@file_tools.command(name="hexdump",description="Show a bounded hexadecimal/ASCII view of a file.")
async def file_hexdump(interaction:discord.Interaction,attachment:discord.Attachment,offset:int=0,length:int=512):
    if offset<0 or not 1<=length<=4096:await routed_send(interaction,"Offset must be >= 0 and length must be 1-4096 bytes.",ephemeral=True);return
    try:data=await read_attachment_checked(attachment,maximum=25*1024*1024)
    except ValueError as exc:await routed_send(interaction,str(exc),ephemeral=True);return
    if offset>=len(data):await routed_send(interaction,f"Offset is beyond the end of the {len(data):,}-byte file.",ephemeral=True);return
    chunk=data[offset:offset+length];lines=[]
    for rel in range(0,len(chunk),16):
        row=chunk[rel:rel+16];hexp=" ".join(f"{b:02X}" for b in row);asc="".join(chr(b) if 32<=b<=126 else "." for b in row);lines.append(f"{offset+rel:08X}  {hexp:<47}  |{asc}|")
    await send_text_result(interaction,"\n".join(lines),filename="hexdump.txt")

@file_tools.command(name="entropy",description="Calculate Shannon entropy and byte distribution for a file.")
async def file_entropy(interaction:discord.Interaction,attachment:discord.Attachment):
    await routed_defer(interaction,ephemeral=True,thinking=True)
    try:data=await read_attachment_checked(attachment,maximum=50*1024*1024)
    except ValueError as exc:await routed_send(interaction,str(exc),ephemeral=True);return
    def analyze():
        c=collections.Counter(data);n=len(data);e=0.0 if not n else -sum((v/n)*math.log2(v/n) for v in c.values());return e,c.most_common(16),len(c)
    entropy,top,distinct=await run_blocking(analyze);lines=[f"Size: {len(data):,} bytes",f"Entropy: {entropy:.6f} bits/byte",f"Distinct byte values: {distinct}","","Most common bytes:"];lines += [f"0x{b:02X}: {c:,} ({c/max(1,len(data))*100:.3f}%)" for b,c in top]
    await send_text_result(interaction,"\n".join(lines),filename="file_entropy.txt")

@file_tools.command(name="strings",description="Extract printable ASCII strings from a binary file.")
async def file_strings(interaction:discord.Interaction,attachment:discord.Attachment):
    await routed_defer(interaction,ephemeral=True,thinking=True)
    try:data=await read_attachment_checked(attachment,maximum=50*1024*1024)
    except ValueError as exc:await routed_send(interaction,str(exc),ephemeral=True);return
    strings=await run_blocking(extract_binary_strings,data)
    if not strings:await routed_send(interaction,"No printable ASCII strings of length >= 4 were found.",ephemeral=True);return
    await send_text_result(interaction,"\n".join(f"0x{x['offset']:08X}  {x['text']}" for x in strings),filename="strings.txt")


bot.tree.add_command(file_tools)


# ============================================================
# MODERN CRYPTOGRAPHY
# ============================================================

crypto_tools = app_commands.Group(name="crypto", description="Modern cryptographic utilities.")


def require_crypto() -> None:
    if not CRYPTOGRAPHY_AVAILABLE:
        raise ValueError("Install the cryptography package: pip install -U cryptography")


def require_key_size(key: bytes, expected: int, name: str = "key") -> bytes:
    if len(key) != expected:
        raise ValueError(f"{name} must contain exactly {expected} bytes.")
    return key


def require_min_size(data: bytes, minimum: int, name: str) -> bytes:
    if len(data) < minimum:
        raise ValueError(f"{name} is too short or damaged.")
    return data


def parse_crypto_package(package: str, prefix: str, fields: int) -> list[str]:
    parts = package.strip().split(".")
    if len(parts) != fields + 1 or parts[0] != prefix:
        raise ValueError(f"Invalid {prefix} package.")
    return parts[1:]


def derive_scrypt_key(password: str, salt: bytes) -> bytes:
    require_crypto()
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())


@crypto_tools.command(name="random_key", description="Generate cryptographically random key material.")
@app_commands.choices(encoding=[app_commands.Choice(name="Base64", value="base64"), app_commands.Choice(name="Hex", value="hex")])
async def crypto_random_key(interaction: discord.Interaction, bytes_count: app_commands.Range[int, 8, 1024] = 32, encoding: Optional[app_commands.Choice[str]] = None):
    raw = secrets.token_bytes(bytes_count)
    value = b64e(raw) if encoding is None or encoding.value == "base64" else raw.hex()
    await send_text_result(interaction, value, filename="random_key.txt")


@crypto_tools.command(name="fingerprint", description="Create a SHA-256 fingerprint for text or a key.")
async def crypto_fingerprint(interaction: discord.Interaction, data: str):
    digest = hashlib.sha256(data.encode()).hexdigest().upper()
    await send_text_result(interaction, ":".join(digest[i:i+4] for i in range(0, len(digest), 4)))


@crypto_tools.command(name="aes_keygen", description="Generate an AES-256-GCM key.")
async def aes_keygen(interaction: discord.Interaction):
    await send_text_result(interaction, b64e(secrets.token_bytes(32)))


@crypto_tools.command(name="aes_encrypt", description="Encrypt text with AES-256-GCM.")
async def aes_encrypt(interaction: discord.Interaction, text: str, key: str):
    try:
        require_crypto(); raw_key = require_key_size(b64d(key), 32, "AES-256 key")
        nonce = os.urandom(12); cipher = AESGCM(raw_key).encrypt(nonce, text.encode(), None)
        result = f"AESGCM1.{b64e(nonce)}.{b64e(cipher)}"
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, result, filename="aes_ciphertext.txt")


@crypto_tools.command(name="aes_decrypt", description="Decrypt an AES-256-GCM package.")
async def aes_decrypt(interaction: discord.Interaction, package: str, key: str):
    try:
        require_crypto(); raw_key = require_key_size(b64d(key), 32, "AES-256 key")
        nonce_s, cipher_s = parse_crypto_package(package, "AESGCM1", 2)
        nonce = require_key_size(b64d(nonce_s), 12, "AES-GCM nonce")
        cipher = require_min_size(b64d(cipher_s), 16, "AES-GCM ciphertext")
        result = AESGCM(raw_key).decrypt(nonce, cipher, None).decode()
    except InvalidTag:
        await routed_send(interaction, "Wrong key or damaged ciphertext.", ephemeral=True); return
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, result, filename="aes_plaintext.txt")


@crypto_tools.command(name="chacha_keygen", description="Generate a ChaCha20-Poly1305 key.")
async def chacha_keygen(interaction: discord.Interaction):
    await send_text_result(interaction, b64e(secrets.token_bytes(32)))


@crypto_tools.command(name="chacha_encrypt", description="Encrypt text with ChaCha20-Poly1305.")
async def chacha_encrypt(interaction: discord.Interaction, text: str, key: str):
    try:
        require_crypto(); raw_key = require_key_size(b64d(key), 32, "ChaCha20-Poly1305 key")
        nonce = os.urandom(12); cipher = ChaCha20Poly1305(raw_key).encrypt(nonce, text.encode(), None)
        result = f"CHACHA1.{b64e(nonce)}.{b64e(cipher)}"
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, result)


@crypto_tools.command(name="chacha_decrypt", description="Decrypt a ChaCha20-Poly1305 package.")
async def chacha_decrypt(interaction: discord.Interaction, package: str, key: str):
    try:
        require_crypto(); raw_key = require_key_size(b64d(key), 32, "ChaCha20-Poly1305 key")
        nonce_s, cipher_s = parse_crypto_package(package, "CHACHA1", 2)
        nonce = require_key_size(b64d(nonce_s), 12, "ChaCha20-Poly1305 nonce")
        cipher = require_min_size(b64d(cipher_s), 16, "ChaCha20-Poly1305 ciphertext")
        result = ChaCha20Poly1305(raw_key).decrypt(nonce, cipher, None).decode()
    except InvalidTag:
        await routed_send(interaction, "Wrong key or damaged ciphertext.", ephemeral=True); return
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, result)


@crypto_tools.command(name="password_encrypt", description="Encrypt text with a password using Scrypt + AES-256-GCM.")
async def password_encrypt(interaction: discord.Interaction, text: str, password: str):
    if len(password) < 8:
        await routed_send(interaction, "Use a password of at least 8 characters.", ephemeral=True); return
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        def work():
            salt = os.urandom(16); key = derive_scrypt_key(password, salt); nonce = os.urandom(12)
            cipher = AESGCM(key).encrypt(nonce, text.encode(), None)
            return f"PASSAES1.{b64e(salt)}.{b64e(nonce)}.{b64e(cipher)}"
        result = await run_blocking(work)
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, result)


@crypto_tools.command(name="password_decrypt", description="Decrypt a password-encrypted package.")
async def password_decrypt(interaction: discord.Interaction, package: str, password: str):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        salt_s, nonce_s, cipher_s = parse_crypto_package(package, "PASSAES1", 3)
        salt = require_key_size(b64d(salt_s), 16, "Scrypt salt")
        nonce = require_key_size(b64d(nonce_s), 12, "AES-GCM nonce")
        cipher = require_min_size(b64d(cipher_s), 16, "AES-GCM ciphertext")
        def work(): return AESGCM(derive_scrypt_key(password, salt)).decrypt(nonce, cipher, None).decode()
        result = await run_blocking(work)
    except InvalidTag:
        await routed_send(interaction, "Wrong password or damaged ciphertext.", ephemeral=True); return
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, result)


@crypto_tools.command(name="hmac_keygen", description="Generate a 256-bit HMAC key.")
async def hmac_keygen(interaction: discord.Interaction):
    await send_text_result(interaction, b64e(secrets.token_bytes(32)))


@crypto_tools.command(name="hmac_create", description="Create HMAC-SHA256 for text.")
async def hmac_create(interaction: discord.Interaction, text: str, key: str):
    try:
        require_crypto(); raw_key = b64d(key)
        if len(raw_key) < 16: raise ValueError("HMAC key should be at least 16 bytes.")
        signer = hmac.HMAC(raw_key, hashes.SHA256()); signer.update(text.encode()); tag = signer.finalize()
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, b64e(tag))


@crypto_tools.command(name="hmac_verify", description="Verify HMAC-SHA256 for text.")
async def hmac_verify(interaction: discord.Interaction, text: str, key: str, tag: str):
    try:
        require_crypto(); raw_key = b64d(key)
        if len(raw_key) < 16: raise ValueError("HMAC key should be at least 16 bytes.")
        raw_tag = require_key_size(b64d(tag), 32, "HMAC-SHA256 tag")
        signer = hmac.HMAC(raw_key, hashes.SHA256()); signer.update(text.encode()); signer.verify(raw_tag)
        ok = True
    except InvalidSignature:
        ok = False
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await routed_send(interaction, "**VALID**" if ok else "**INVALID**", ephemeral=True)


@crypto_tools.command(name="x25519_keygen", description="Generate an X25519 key pair.")
async def x25519_keygen(interaction: discord.Interaction):
    try:
        require_crypto(); private = x25519.X25519PrivateKey.generate(); public = private.public_key()
        private_raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        public_raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        result = f"PRIVATE={b64e(private_raw)}\nPUBLIC={b64e(public_raw)}"
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, result)


@crypto_tools.command(name="x25519_derive", description="Derive a session key from X25519 keys using HKDF-SHA256.")
async def x25519_derive(interaction: discord.Interaction, private_key: str, peer_public_key: str, context: str = "discord-bot-session"):
    try:
        require_crypto(); priv = x25519.X25519PrivateKey.from_private_bytes(require_key_size(b64d(private_key), 32, "X25519 private key"))
        pub = x25519.X25519PublicKey.from_public_bytes(require_key_size(b64d(peer_public_key), 32, "X25519 public key"))
        shared = priv.exchange(pub)
        derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context.encode()).derive(shared)
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, b64e(derived))


@crypto_tools.command(name="ed25519_keygen", description="Generate an Ed25519 signing key pair.")
async def ed25519_keygen(interaction: discord.Interaction):
    try:
        require_crypto(); private = ed25519.Ed25519PrivateKey.generate(); public = private.public_key()
        private_raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        public_raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, f"PRIVATE={b64e(private_raw)}\nPUBLIC={b64e(public_raw)}")


@crypto_tools.command(name="sign", description="Sign text using Ed25519.")
async def ed25519_sign(interaction: discord.Interaction, text: str, private_key: str):
    try:
        require_crypto(); private = ed25519.Ed25519PrivateKey.from_private_bytes(require_key_size(b64d(private_key), 32, "Ed25519 private key")); signature = private.sign(text.encode())
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, b64e(signature))


@crypto_tools.command(name="verify_signature", description="Verify an Ed25519 signature.")
async def ed25519_verify(interaction: discord.Interaction, text: str, public_key: str, signature: str):
    try:
        require_crypto(); public = ed25519.Ed25519PublicKey.from_public_bytes(require_key_size(b64d(public_key), 32, "Ed25519 public key")); signature_raw = require_key_size(b64d(signature), 64, "Ed25519 signature"); public.verify(signature_raw, text.encode()); ok = True
    except InvalidSignature: ok = False
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await routed_send(interaction, "**VALID**" if ok else "**INVALID**", ephemeral=True)


@crypto_tools.command(name="rsa_keygen", description="Generate a 2048-bit RSA key pair.")
async def rsa_keygen(interaction: discord.Interaction):
    if not CRYPTOGRAPHY_AVAILABLE:
        await routed_send(interaction, "Install the cryptography package first.", ephemeral=True); return
    await routed_defer(interaction, ephemeral=True, thinking=True)
    try:
        def work():
            private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            public_pem = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            return private_pem, public_pem
        private_pem, public_pem = await run_blocking(work)
        out = b"# PRIVATE KEY\n" + private_pem + b"\n# PUBLIC KEY\n" + public_pem
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_generated_file(interaction, out, "rsa_keypair.pem", content="RSA key pair generated. Keep the private key secret.")


@crypto_tools.command(name="rsa_hybrid_encrypt", description="Encrypt text using RSA-OAEP + AES-256-GCM.")
async def rsa_hybrid_encrypt(interaction: discord.Interaction, text: str, public_key_b64: str):
    try:
        require_crypto(); public_pem = b64d(public_key_b64); public = serialization.load_pem_public_key(public_pem)
        if not isinstance(public, rsa.RSAPublicKey): raise ValueError("Public key is not RSA.")
        aes_key = os.urandom(32); nonce = os.urandom(12); cipher = AESGCM(aes_key).encrypt(nonce, text.encode(), None)
        wrapped = public.encrypt(aes_key, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        result = f"RSAHYB1.{b64e(wrapped)}.{b64e(nonce)}.{b64e(cipher)}"
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, result)


@crypto_tools.command(name="rsa_hybrid_decrypt", description="Decrypt an RSA-OAEP + AES-256-GCM package.")
async def rsa_hybrid_decrypt(interaction: discord.Interaction, package: str, private_key_b64: str):
    try:
        require_crypto(); private = serialization.load_pem_private_key(b64d(private_key_b64), password=None)
        if not isinstance(private, rsa.RSAPrivateKey): raise ValueError("Private key is not RSA.")
        wrapped_s, nonce_s, cipher_s = parse_crypto_package(package, "RSAHYB1", 3)
        wrapped = b64d(wrapped_s)
        nonce = require_key_size(b64d(nonce_s), 12, "AES-GCM nonce")
        cipher = require_min_size(b64d(cipher_s), 16, "AES-GCM ciphertext")
        aes_key = private.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        require_key_size(aes_key, 32, "unwrapped AES key")
        result = AESGCM(aes_key).decrypt(nonce, cipher, None).decode()
    except InvalidTag:
        await routed_send(interaction, "Damaged package or wrong key.", ephemeral=True); return
    except Exception as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    await send_text_result(interaction, result)


bot.tree.add_command(crypto_tools)


# ============================================================
# SOUND / VOICE
# ============================================================

sound_group = app_commands.Group(
    name="sound",
    description="Play local sound effects in server voice channels.",
    guild_only=True,
    allowed_contexts=app_commands.AppCommandContext(guild=True, dm_channel=False, private_channel=False),
    allowed_installs=app_commands.AppInstallationType(guild=True, user=False),
)
VOICE_LOCKS: dict[int, asyncio.Lock] = {}
LAST_VOICE_ERRORS: dict[int, str] = {}


@dataclass(frozen=True)
class SoundEntry:
    label: str
    path: Path
    origin: str
    size_bytes: int
    folder: str


# The sound library is scanned in the background.  Entries are published as
# soon as they are discovered, so /sound play does not have to wait for a
# large shortcut tree to finish loading.
_SOUND_CATALOG_INDEX: dict[str, SoundEntry] = {}
_SOUND_CATALOG_CACHE: tuple[SoundEntry, ...] = ()
_SOUND_CATALOG_CACHE_TIME = 0.0
_SOUND_CATALOG_LOCK = threading.RLock()
_SOUND_SCAN_WARNINGS: tuple[str, ...] = ()
_SOUND_SCAN_RUNNING = False
_SOUND_SCAN_COMPLETE = False
_SOUND_SCAN_GENERATION = 0
_SOUND_SCAN_STARTED_AT = 0.0
_SOUND_SCAN_FINISHED_AT = 0.0
_SOUND_SCAN_THREAD: Optional[threading.Thread] = None
# Cache unchanged shortcut resolutions so a refresh does not spawn one
# PowerShell process per .lnk again. Keyed by resolved shortcut path + stat.
_SOUND_SHORTCUT_CACHE: dict[str, tuple[int, int, Optional[Path]]] = {}


def _sound_sort_key(entry: SoundEntry):
    # Requested ordering: smallest files first, then a stable name order.
    return (entry.size_bytes, entry.label.casefold(), os.path.normcase(str(entry.path)))


def _sound_entry_key(entry: SoundEntry) -> str:
    # Keep different shortcut/folder aliases to the same physical audio file.
    return os.path.normcase(str(entry.path)) + "\0" + entry.label.casefold()


def _sound_folder_from_label(label: str, origin: str) -> str:
    normalized = re.sub(r"\s*»\s*", "/", label).replace("\\", "/")
    parts = [part.strip() for part in normalized.split("/") if part.strip()]
    if len(parts) > 1:
        return "/".join(parts[:-1])
    if origin == "script directory":
        return "(script)"
    if origin.startswith("shortcut:"):
        return "(shortcuts)"
    return "(root)"


def _publish_sound_entry(entry: SoundEntry, generation: int) -> None:
    """Publish one discovered sound without re-sorting the whole library.

    The old implementation rebuilt a sorted tuple for every discovered file,
    which becomes O(n^2 log n) for large libraries and can make startup appear
    to freeze or run out of resources.  The index is O(1) to update; snapshots
    are sorted only when a command actually requests the current catalog or
    when the scan completes.
    """
    global _SOUND_CATALOG_CACHE_TIME
    with _SOUND_CATALOG_LOCK:
        if generation != _SOUND_SCAN_GENERATION:
            return
        _SOUND_CATALOG_INDEX[_sound_entry_key(entry)] = entry
        _SOUND_CATALOG_CACHE_TIME = time.monotonic()


class _ProgressSoundList(list[SoundEntry]):
    def __init__(self, callback=None):
        super().__init__()
        self._callback = callback

    def append(self, item: SoundEntry) -> None:
        super().append(item)
        if self._callback is not None:
            self._callback(item)


def _usable_sound_file(path: Path) -> Optional[Path]:
    """Return a resolved, readable audio file or None."""
    try:
        resolved = path.expanduser().resolve(strict=True)
        if not resolved.is_file():
            return None
        if resolved.suffix.lower() not in SOUND_EXTENSIONS:
            return None
        size = resolved.stat().st_size
        if size <= 0 or size > MAX_SOUND_FILE_BYTES:
            return None
        return resolved
    except (OSError, RuntimeError):
        return None


def _short_sound_label(label: str, path: Path) -> str:
    label = re.sub(r"\s+", " ", str(label)).strip()
    label = label.replace("\n", " ").replace("\r", " ")
    if not label:
        label = path.name
    # Discord autocomplete choice names/values are limited to 100 characters.
    if len(label) > 96:
        digest = hashlib.sha1(str(path).encode("utf-8", "replace"), usedforsecurity=False).hexdigest()[:8]
        label = label[:84].rstrip() + "…#" + digest
    return label


def _add_sound_entry(
    entries: list[SoundEntry],
    label_counts: dict[str, int],
    *,
    path: Path,
    label: str,
    origin: str,
) -> bool:
    if len(entries) >= MAX_SOUND_CATALOG_FILES:
        return False
    resolved = _usable_sound_file(path)
    if resolved is None:
        return True
    base = _short_sound_label(label, resolved)
    key = base.casefold()
    count = label_counts.get(key, 0) + 1
    label_counts[key] = count
    final_label = base
    if count > 1:
        suffix = f" ({count})"
        final_label = base[: max(1, 100 - len(suffix))] + suffix
    try:
        size = resolved.stat().st_size
    except OSError:
        return True
    folder = _sound_folder_from_label(label, origin)
    entries.append(SoundEntry(final_label, resolved, origin, size, folder))
    return len(entries) < MAX_SOUND_CATALOG_FILES


def _resolve_windows_lnk(path: Path) -> Optional[Path]:
    """Resolve a Windows .lnk without requiring pywin32.

    WScript.Shell is part of Windows. Resolution is performed without shell=True,
    and the result is only accepted later if it is an audio file or directory.
    """
    if os.name != "nt":
        return None
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if not powershell:
        return None
    escaped = str(path.resolve()).replace("'", "''")
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{escaped}'); "
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
        "Write-Output $s.TargetPath"
    )
    try:
        result = subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            check=False,
            creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    target = result.stdout.strip().splitlines()
    if not target:
        return None
    raw = os.path.expandvars(target[-1].strip().strip('"'))
    return Path(raw) if raw else None


def _resolve_file_url_shortcut(path: Path) -> Optional[Path]:
    """Resolve a Windows Internet Shortcut only when it points to a local file:// path."""
    try:
        if path.stat().st_size > 64 * 1024:
            return None
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r"(?im)^URL\s*=\s*(.+?)\s*$", text)
    if not match:
        return None
    value = match.group(1).strip()
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme.casefold() != "file":
        # Remote HTTP/HTTPS shortcuts are intentionally not fetched.
        return None
    try:
        local = urllib.request.url2pathname(urllib.parse.unquote(parsed.path))
    except Exception:
        return None
    if os.name == "nt":
        if parsed.netloc:
            local = "\\\\" + parsed.netloc + local.replace("/", "\\")
        elif re.match(r"^/[A-Za-z]:", local):
            local = local[1:]
    return Path(local) if local else None


def _resolve_sound_shortcut(path: Path) -> Optional[Path]:
    suffix = path.suffix.casefold()
    if suffix not in {".lnk", ".url"}:
        return None

    try:
        resolved_shortcut = path.expanduser().resolve(strict=True)
        stat = resolved_shortcut.stat()
        cache_key = os.path.normcase(str(resolved_shortcut))
        fingerprint = (int(stat.st_mtime_ns), int(stat.st_size))
    except (OSError, RuntimeError):
        return None

    with _SOUND_CATALOG_LOCK:
        cached = _SOUND_SHORTCUT_CACHE.get(cache_key)
        if cached is not None and cached[:2] == fingerprint:
            return cached[2]

    target = (
        _resolve_windows_lnk(resolved_shortcut)
        if suffix == ".lnk"
        else _resolve_file_url_shortcut(resolved_shortcut)
    )

    with _SOUND_CATALOG_LOCK:
        # Do not cache failed resolutions forever: a network drive or Windows
        # shell service can be temporarily unavailable and recover later.
        if target is not None:
            _SOUND_SHORTCUT_CACHE[cache_key] = (fingerprint[0], fingerprint[1], target)
        else:
            _SOUND_SHORTCUT_CACHE.pop(cache_key, None)
        # Keep stale/deleted shortcut entries from growing forever across many refreshes.
        if len(_SOUND_SHORTCUT_CACHE) > MAX_SOUND_SHORTCUTS * 2:
            for stale_key in list(_SOUND_SHORTCUT_CACHE)[: len(_SOUND_SHORTCUT_CACHE) - MAX_SOUND_SHORTCUTS]:
                _SOUND_SHORTCUT_CACHE.pop(stale_key, None)

    return target


def _scan_audio_target_directory(
    root: Path,
    *,
    source_name: str,
    entries: list[SoundEntry],
    label_counts: dict[str, int],
    visited_dirs: set[str],
    warnings: list[str],
    shortcut_budget: Optional[dict[str, int]] = None,
    depth: int = 0,
    relative_prefix: Path = Path(),
) -> None:
    if depth > MAX_SOUND_SCAN_DEPTH or len(entries) >= MAX_SOUND_CATALOG_FILES:
        return
    shortcut_budget = shortcut_budget if shortcut_budget is not None else {"count": 0}
    try:
        resolved_root = root.expanduser().resolve(strict=True)
        if not resolved_root.is_dir():
            return
    except (OSError, RuntimeError):
        return

    # Track only ancestors for this branch. This prevents cycles while allowing
    # two separate shortcut aliases to expose the same physical folder.
    key = os.path.normcase(str(resolved_root))
    branch_visited = set(visited_dirs)
    if key in branch_visited:
        return
    branch_visited.add(key)

    try:
        children = list(resolved_root.iterdir())
    except OSError as exc:
        warnings.append(f"Cannot scan {source_name}: {type(exc).__name__}")
        return

    audio_children: list[tuple[int, Path, Path]] = []
    directory_children: list[Path] = []
    shortcut_children: list[Path] = []
    for child in children:
        audio = _usable_sound_file(child)
        if audio is not None:
            try:
                audio_children.append((audio.stat().st_size, child, audio))
            except OSError:
                pass
            continue
        if child.suffix.casefold() in {".lnk", ".url"}:
            shortcut_children.append(child)
            continue
        try:
            if child.is_dir():
                directory_children.append(child)
        except OSError:
            pass

    # Publish smaller files from this directory before larger ones.
    for _, child, audio in sorted(audio_children, key=lambda item: (item[0], item[1].name.casefold())):
        if len(entries) >= MAX_SOUND_CATALOG_FILES:
            return
        rel = relative_prefix / child.name
        _add_sound_entry(
            entries,
            label_counts,
            path=audio,
            label=f"{source_name} » {rel.as_posix()}",
            origin=f"folder shortcut: {source_name}",
        )

    # Follow shortcuts nested inside a shortcut-target folder too. Explorer
    # libraries often contain chains such as Music.lnk -> folder -> Album.lnk.
    for child in sorted(shortcut_children, key=lambda p: p.name.casefold()):
        if len(entries) >= MAX_SOUND_CATALOG_FILES:
            return
        shortcut_budget["count"] = shortcut_budget.get("count", 0) + 1
        if shortcut_budget["count"] > MAX_SOUND_SHORTCUTS:
            warnings.append(f"Shortcut scan stopped after {MAX_SOUND_SHORTCUTS} shortcuts")
            return
        target = _resolve_sound_shortcut(child)
        logical = relative_prefix / child.stem
        if target is None:
            warnings.append(f"Could not resolve nested shortcut: {source_name} » {(relative_prefix / child.name).as_posix()}")
            continue
        audio_target = _usable_sound_file(target)
        if audio_target is not None:
            _add_sound_entry(
                entries,
                label_counts,
                path=audio_target,
                label=f"{source_name} » {logical.as_posix()}",
                origin=f"nested shortcut: {source_name}",
            )
            continue
        try:
            target_is_dir = target.expanduser().resolve(strict=True).is_dir()
        except (OSError, RuntimeError):
            target_is_dir = False
        if target_is_dir:
            _scan_audio_target_directory(
                target,
                source_name=source_name,
                entries=entries,
                label_counts=label_counts,
                visited_dirs=branch_visited,
                warnings=warnings,
                shortcut_budget=shortcut_budget,
                depth=depth + 1,
                relative_prefix=logical,
            )
        else:
            warnings.append(f"Nested shortcut target is not a supported audio file/folder: {child.name}")

    for child in sorted(directory_children, key=lambda p: p.name.casefold()):
        if len(entries) >= MAX_SOUND_CATALOG_FILES:
            return
        _scan_audio_target_directory(
            child,
            source_name=source_name,
            entries=entries,
            label_counts=label_counts,
            visited_dirs=branch_visited,
            warnings=warnings,
            shortcut_budget=shortcut_budget,
            depth=depth + 1,
            relative_prefix=relative_prefix / child.name,
        )


def _build_sound_catalog(progress_callback=None) -> tuple[tuple[SoundEntry, ...], tuple[str, ...]]:
    entries: list[SoundEntry] = _ProgressSoundList(progress_callback)
    labels: dict[str, int] = {}
    warnings: list[str] = []

    # Real audio files beside the bot are indexed first.  Each discovered entry
    # is published immediately; the visible cache is always sorted by size.
    try:
        local_candidates: list[tuple[int, Path]] = []
        for path in SCRIPT_DIRECTORY.iterdir():
            try:
                if path.is_symlink():
                    continue
                usable = _usable_sound_file(path)
                if usable is not None:
                    local_candidates.append((usable.stat().st_size, path))
            except OSError:
                continue
        for _, path in sorted(local_candidates, key=lambda item: (item[0], item[1].name.casefold())):
            if len(entries) >= MAX_SOUND_CATALOG_FILES:
                break
            _add_sound_entry(entries, labels, path=path, label=path.name, origin="script directory")
    except OSError as exc:
        warnings.append(f"Cannot scan script directory: {type(exc).__name__}")

    shortcut_root = SOUND_SHORTCUTS_DIRECTORY
    if not shortcut_root.exists():
        return tuple(sorted(entries, key=_sound_sort_key)), tuple(warnings)
    if not shortcut_root.is_dir():
        warnings.append("mp3shortcuts exists but is not a directory")
        return tuple(sorted(entries, key=_sound_sort_key)), tuple(warnings)

    shortcut_budget = {"count": 0}

    def scan_container(
        directory: Path,
        depth: int = 0,
        logical_prefix: Path = Path(),
        ancestors: Optional[set[str]] = None,
    ) -> None:
        """Scan the logical mp3shortcuts tree without losing alias paths.

        `directory.resolve()` can jump to a junction/symlink target outside the
        mp3shortcuts folder. `logical_prefix` preserves what the user actually
        sees in the shortcut tree, while the per-branch ancestor set prevents
        cycles without suppressing a second legitimate alias to the same folder.
        """
        if depth > MAX_SOUND_SCAN_DEPTH or len(entries) >= MAX_SOUND_CATALOG_FILES:
            return
        try:
            resolved_directory = directory.resolve(strict=True)
            if not resolved_directory.is_dir():
                return
            directory_key = os.path.normcase(str(resolved_directory))
            branch_ancestors = set(ancestors or ())
            if directory_key in branch_ancestors:
                warnings.append(f"Skipped cyclic sound directory: {(logical_prefix or Path('.')).as_posix()}")
                return
            branch_ancestors.add(directory_key)
            raw_children = list(resolved_directory.iterdir())
        except (OSError, RuntimeError) as exc:
            warnings.append(f"Cannot scan mp3shortcuts item: {type(exc).__name__}")
            return

        audio_children: list[tuple[int, Path, Path]] = []
        other_children: list[Path] = []
        for item in raw_children:
            audio = _usable_sound_file(item)
            if audio is not None:
                try:
                    audio_children.append((audio.stat().st_size, item, audio))
                except OSError:
                    pass
            else:
                other_children.append(item)

        for _, item, audio in sorted(audio_children, key=lambda value: (value[0], value[1].name.casefold())):
            if len(entries) >= MAX_SOUND_CATALOG_FILES:
                return
            rel = logical_prefix / item.name
            _add_sound_entry(
                entries,
                labels,
                path=audio,
                label=f"mp3shortcuts » {rel.as_posix()}",
                origin="mp3shortcuts file",
            )

        for item in sorted(other_children, key=lambda p: p.name.casefold()):
            if len(entries) >= MAX_SOUND_CATALOG_FILES:
                return

            suffix = item.suffix.casefold()
            if suffix in {".lnk", ".url"}:
                shortcut_budget["count"] += 1
                if shortcut_budget["count"] > MAX_SOUND_SHORTCUTS:
                    warnings.append(f"Shortcut scan stopped after {MAX_SOUND_SHORTCUTS} shortcuts")
                    return
                target = _resolve_sound_shortcut(item)
                logical_shortcut = logical_prefix / item.stem
                if target is None:
                    warnings.append(f"Could not resolve shortcut: {(logical_prefix / item.name).as_posix()}")
                    continue
                audio_target = _usable_sound_file(target)
                if audio_target is not None:
                    _add_sound_entry(
                        entries,
                        labels,
                        path=audio_target,
                        label=f"mp3shortcuts » {logical_shortcut.as_posix()}",
                        origin=f"shortcut: {(logical_prefix / item.name).as_posix()}",
                    )
                    continue
                try:
                    target_is_dir = target.expanduser().resolve(strict=True).is_dir()
                except (OSError, RuntimeError):
                    target_is_dir = False
                if target_is_dir:
                    # Use a fresh visited set per shortcut alias. Two shortcuts
                    # pointing at the same real folder should both remain visible
                    # in the command hierarchy, while recursion inside each alias
                    # is still protected against loops.
                    _scan_audio_target_directory(
                        target,
                        source_name=f"mp3shortcuts » {logical_shortcut.as_posix()}",
                        entries=entries,
                        label_counts=labels,
                        visited_dirs=set(),
                        warnings=warnings,
                        shortcut_budget=shortcut_budget,
                    )
                else:
                    warnings.append(
                        f"Shortcut target is not a supported audio file/folder: "
                        f"{(logical_prefix / item.name).as_posix()}"
                    )
                continue

            try:
                is_dir = item.is_dir()
            except OSError:
                is_dir = False
            if is_dir:
                scan_container(
                    item,
                    depth + 1,
                    logical_prefix / item.name,
                    branch_ancestors,
                )

    scan_container(shortcut_root)
    if len(entries) >= MAX_SOUND_CATALOG_FILES:
        warnings.append(
            f"Sound catalog reached its configured limit of {MAX_SOUND_CATALOG_FILES} files; "
            "raise MAX_SOUND_CATALOG_FILES in .env to index more."
        )
    return tuple(sorted(entries, key=_sound_sort_key)), tuple(warnings[:50])


def _sound_scan_worker(generation: int) -> None:
    global _SOUND_CATALOG_CACHE, _SOUND_CATALOG_CACHE_TIME, _SOUND_SCAN_WARNINGS
    global _SOUND_SCAN_RUNNING, _SOUND_SCAN_COMPLETE, _SOUND_SCAN_FINISHED_AT

    def publish(entry: SoundEntry) -> None:
        _publish_sound_entry(entry, generation)

    try:
        catalog, warnings = _build_sound_catalog(progress_callback=publish)
    except Exception as exc:
        logger.exception("Background sound-library scan failed")
        catalog = ()
        warnings = (f"Background scan failed: {type(exc).__name__}: {exc}",)

    with _SOUND_CATALOG_LOCK:
        if generation != _SOUND_SCAN_GENERATION:
            return
        # The completed scan becomes authoritative, removing stale paths from a
        # previous refresh while preserving the requested smallest-first order.
        _SOUND_CATALOG_INDEX.clear()
        for entry in catalog:
            _SOUND_CATALOG_INDEX[_sound_entry_key(entry)] = entry
        _SOUND_CATALOG_CACHE = tuple(sorted(_SOUND_CATALOG_INDEX.values(), key=_sound_sort_key))
        _SOUND_SCAN_WARNINGS = warnings
        _SOUND_CATALOG_CACHE_TIME = time.monotonic()
        _SOUND_SCAN_RUNNING = False
        _SOUND_SCAN_COMPLETE = True
        _SOUND_SCAN_FINISHED_AT = time.monotonic()
        completed_count = len(_SOUND_CATALOG_CACHE)
        completed_warnings = tuple(_SOUND_SCAN_WARNINGS)

    logger.info(
        "Background sound-library scan complete: %d sounds%s",
        completed_count,
        f" | warnings={len(completed_warnings)}" if completed_warnings else "",
    )
    if completed_count == 0:
        logger.warning(
            "Sound scan found no audio. Expected direct audio beside the script or local targets under %s",
            SOUND_SHORTCUTS_DIRECTORY,
        )
    for warning in completed_warnings[:10]:
        logger.warning("Sound scan: %s", warning)


def start_sound_scan(force: bool = False) -> bool:
    """Start a non-blocking library scan.

    The previous catalog stays usable during refreshes, while newly discovered
    entries are published immediately.
    """
    global _SOUND_SCAN_RUNNING, _SOUND_SCAN_COMPLETE, _SOUND_SCAN_GENERATION
    global _SOUND_SCAN_STARTED_AT, _SOUND_SCAN_THREAD

    with _SOUND_CATALOG_LOCK:
        now = time.monotonic()
        if _SOUND_SCAN_RUNNING:
            return False
        if (
            not force
            and _SOUND_SCAN_COMPLETE
            and _SOUND_CATALOG_CACHE_TIME > 0
            and now - _SOUND_CATALOG_CACHE_TIME < SOUND_CATALOG_TTL
        ):
            return False

        _SOUND_SCAN_GENERATION += 1
        generation = _SOUND_SCAN_GENERATION
        _SOUND_SCAN_RUNNING = True
        _SOUND_SCAN_COMPLETE = False
        _SOUND_SCAN_STARTED_AT = now
        thread = threading.Thread(
            target=_sound_scan_worker,
            args=(generation,),
            name="sound-library-scan",
            daemon=True,
        )
        _SOUND_SCAN_THREAD = thread
        thread.start()
        return True


def get_sound_catalog(force: bool = False, wait: bool = False, timeout: float = 0.0) -> tuple[SoundEntry, ...]:
    try:
        start_sound_scan(force=force)
    except Exception:
        # Sound indexing is optional and must never take the rest of the bot
        # down.  Commands can still resolve an exact sound on demand.
        logger.exception("Could not start the sound-library scanner")

    with _SOUND_CATALOG_LOCK:
        thread = _SOUND_SCAN_THREAD

    if wait and thread is not None and thread.is_alive():
        thread.join(timeout=None if timeout <= 0 else timeout)

    with _SOUND_CATALOG_LOCK:
        if _SOUND_SCAN_RUNNING:
            # Newly discovered files are immediately visible to /sound play,
            # but sorting happens only when somebody asks for the catalog.
            values = tuple(_SOUND_CATALOG_INDEX.values())
        else:
            values = tuple(_SOUND_CATALOG_CACHE)

    return tuple(sorted(values, key=_sound_sort_key))


def sound_scan_status() -> tuple[bool, bool, int]:
    with _SOUND_CATALOG_LOCK:
        count = len(_SOUND_CATALOG_INDEX) if _SOUND_SCAN_RUNNING else len(_SOUND_CATALOG_CACHE)
        return _SOUND_SCAN_RUNNING, _SOUND_SCAN_COMPLETE, count


def get_sound_files() -> list[Path]:
    """Compatibility helper returning currently discovered unique targets."""
    result: list[Path] = []
    seen: set[str] = set()
    for entry in get_sound_catalog():
        key = os.path.normcase(str(entry.path))
        if key in seen:
            continue
        seen.add(key)
        result.append(entry.path)
    return result


def _publish_on_demand(path: Path, label: str, origin: str) -> Optional[SoundEntry]:
    resolved = _usable_sound_file(path)
    if resolved is None:
        return None
    try:
        size = resolved.stat().st_size
    except OSError:
        return None
    base = _short_sound_label(label, resolved)
    folder = _sound_folder_from_label(label, origin)
    entry = SoundEntry(base, resolved, origin, size, folder)
    with _SOUND_CATALOG_LOCK:
        _SOUND_CATALOG_INDEX[_sound_entry_key(entry)] = entry
        global _SOUND_CATALOG_CACHE, _SOUND_CATALOG_CACHE_TIME
        _SOUND_CATALOG_CACHE = tuple(sorted(_SOUND_CATALOG_INDEX.values(), key=_sound_sort_key))
        _SOUND_CATALOG_CACHE_TIME = time.monotonic()
    return entry


def _find_sound_on_demand(name: str) -> list[SoundEntry]:
    """Find an exact sound while the background catalog is still scanning.

    This is intentionally an exact-name search, not an arbitrary path loader.
    It only traverses the script directory and targets reachable through the
    mp3shortcuts tree.
    """
    requested = name.casefold().strip()
    requested_leaf = re.split(r"[\\/»]", name)[-1].strip().casefold()
    matches: dict[str, SoundEntry] = {}
    visited_dirs: set[str] = set()
    nodes = 0
    shortcut_count = 0
    max_nodes = min(max(MAX_SOUND_CATALOG_FILES * 2, 20000), 200000)

    def maybe_add(path: Path, label: str, origin: str) -> None:
        nonlocal matches
        usable = _usable_sound_file(path)
        if usable is None:
            return
        candidates = {usable.name.casefold(), usable.stem.casefold(), label.casefold()}
        if requested not in candidates and requested_leaf not in candidates:
            return
        entry = _publish_on_demand(usable, label, origin)
        if entry is not None:
            matches[os.path.normcase(str(entry.path))] = entry

    try:
        for child in SCRIPT_DIRECTORY.iterdir():
            maybe_add(child, child.name, "script directory")
            if len(matches) > 1:
                break
    except OSError:
        pass

    def walk(directory: Path, prefix: str, depth: int) -> None:
        nonlocal nodes, shortcut_count
        if depth > MAX_SOUND_SCAN_DEPTH or nodes >= max_nodes or len(matches) > 1:
            return
        try:
            resolved = directory.expanduser().resolve(strict=True)
            if not resolved.is_dir():
                return
            key = os.path.normcase(str(resolved))
            if key in visited_dirs:
                return
            visited_dirs.add(key)
            children = list(resolved.iterdir())
        except (OSError, RuntimeError):
            return

        # Small files are considered first for consistency with the catalog.
        def child_key(item: Path):
            try:
                usable = _usable_sound_file(item)
                if usable is not None:
                    return (0, usable.stat().st_size, item.name.casefold())
            except OSError:
                pass
            return (1, 0, item.name.casefold())

        for item in sorted(children, key=child_key):
            nodes += 1
            if nodes >= max_nodes or len(matches) > 1:
                return
            audio = _usable_sound_file(item)
            if audio is not None:
                maybe_add(audio, f"{prefix} » {item.name}" if prefix else item.name, "on-demand")
                continue

            if item.suffix.casefold() in {".lnk", ".url"}:
                shortcut_count += 1
                if shortcut_count > MAX_SOUND_SHORTCUTS:
                    return
                target = _resolve_sound_shortcut(item)
                if target is None:
                    continue
                audio_target = _usable_sound_file(target)
                if audio_target is not None:
                    maybe_add(audio_target, item.stem, f"shortcut: {item.name}")
                    continue
                try:
                    if target.expanduser().resolve(strict=True).is_dir():
                        walk(target, item.stem, depth + 1)
                except (OSError, RuntimeError):
                    pass
                continue

            try:
                if item.is_dir():
                    next_prefix = f"{prefix}/{item.name}" if prefix else item.name
                    walk(item, next_prefix, depth + 1)
            except OSError:
                pass

    if len(matches) <= 1 and SOUND_SHORTCUTS_DIRECTORY.is_dir():
        walk(SOUND_SHORTCUTS_DIRECTORY, "mp3shortcuts", 0)

    return list(matches.values())


def resolve_sound_file(name: str, folder: str = "") -> Path:
    name = name.strip()
    if not name:
        raise ValueError("Sound name is empty.")

    catalog = get_sound_catalog()
    resolved_folder = _resolve_folder_selector(catalog, folder) if folder else ""
    folder_folded = resolved_folder.casefold().strip()
    scoped = [entry for entry in catalog if not folder_folded or entry.folder.casefold() == folder_folded]

    exact = [entry for entry in scoped if entry.label.casefold() == name.casefold()]
    if len(exact) == 1:
        return exact[0].path

    filename_matches = [entry for entry in scoped if entry.path.name.casefold() == name.casefold()]
    stem_matches = [entry for entry in scoped if entry.path.stem.casefold() == name.casefold()]
    combined = {os.path.normcase(str(entry.path)): entry for entry in (*exact, *filename_matches, *stem_matches)}
    if len(combined) == 1:
        return next(iter(combined.values())).path
    if len(combined) > 1:
        raise ValueError("Multiple sounds match that name; choose the folder and select one from autocomplete.")

    # Do not wait for the entire library.  Search exact names immediately and
    # publish the result into the live catalog if found.
    on_demand = _find_sound_on_demand(name)
    if folder_folded:
        on_demand = [entry for entry in on_demand if entry.folder.casefold() == folder_folded or not entry.folder]
    if len(on_demand) == 1:
        return on_demand[0].path
    if len(on_demand) > 1:
        raise ValueError("Multiple sounds match that name; wait for the catalog or narrow it by folder.")

    running, _, loaded = sound_scan_status()
    suffix = f" The library is still scanning ({loaded} loaded)." if running else ""
    raise ValueError(f"Sound not found: {name}.{suffix}")


SOUND_AUTOCOMPLETE_PAGE = 25


def _human_sound_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def _folder_names(catalog: tuple[SoundEntry, ...]) -> list[str]:
    return sorted({entry.folder for entry in catalog}, key=str.casefold)


def _folder_choice_value(folder: str) -> str:
    if len(folder) <= 100:
        return folder
    digest = hashlib.sha1(folder.encode("utf-8", "replace"), usedforsecurity=False).hexdigest()[:10]
    return folder[:88].rstrip() + "#" + digest


def _resolve_folder_selector(catalog: tuple[SoundEntry, ...], selector: str) -> str:
    if not selector:
        return ""
    folded = selector.casefold()
    for folder in _folder_names(catalog):
        if folder.casefold() == folded or _folder_choice_value(folder).casefold() == folded:
            return folder
    return selector


_FFMPEG_CACHE: Optional[str] = None


def get_ffmpeg_executable() -> str:
    global _FFMPEG_CACHE
    if _FFMPEG_CACHE and os.path.isfile(_FFMPEG_CACHE):
        return _FFMPEG_CACHE

    candidates: list[str] = []
    configured = os.getenv("FFMPEG_PATH", "").strip().strip('"')
    if configured:
        candidates.append(configured)
    for local in (
        SCRIPT_DIRECTORY / "ffmpeg.exe",
        SCRIPT_DIRECTORY / "ffmpeg",
        SCRIPT_DIRECTORY / "ffmpeg" / "bin" / "ffmpeg.exe",
        SCRIPT_DIRECTORY / "ffmpeg" / "bin" / "ffmpeg",
    ):
        candidates.append(str(local))
    system_ffmpeg = shutil.which("ffmpeg")
    if system_ffmpeg:
        candidates.append(system_ffmpeg)

    seen: set[str] = set()
    failures: list[str] = []
    for candidate in candidates:
        candidate = os.path.abspath(os.path.expanduser(candidate))
        key = os.path.normcase(candidate)
        if key in seen:
            continue
        seen.add(key)
        if not os.path.isfile(candidate):
            continue
        try:
            probe = subprocess.run(
                [candidate, "-version"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            failures.append(f"{candidate}: {type(exc).__name__}")
            continue
        if probe.returncode == 0:
            _FFMPEG_CACHE = candidate
            return candidate
        failures.append(f"{candidate}: exit code {probe.returncode}")

    extra = f" Tested: {'; '.join(failures)}" if failures else ""
    raise ValueError(
        "FFmpeg was not found or could not be started. Install FFmpeg, add it to PATH, "
        "put ffmpeg.exe beside the bot script, or set FFMPEG_PATH in .env." + extra
    )


def get_voice_lock(guild_id: int) -> asyncio.Lock:
    lock = VOICE_LOCKS.get(guild_id)
    if lock is None:
        lock = asyncio.Lock()
        VOICE_LOCKS[guild_id] = lock
    return lock


def require_voice_control(interaction: discord.Interaction, voice) -> None:
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        raise ValueError("Sound commands only work in servers.")
    if getattr(interaction.permissions, "move_members", False) or getattr(interaction.permissions, "administrator", False):
        return
    state = interaction.user.voice
    if state is None or state.channel is None:
        raise ValueError("Join the bot's voice channel first.")
    if voice.channel is None or state.channel.id != voice.channel.id:
        raise ValueError("You must be in the same voice channel as the bot to control it.")


def get_member_voice_channel(interaction: discord.Interaction):
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        raise ValueError("Sound commands only work in servers.")
    if interaction.user.voice is None or interaction.user.voice.channel is None:
        raise ValueError("Join a voice channel first.")
    return interaction.user.voice.channel


def check_voice_permissions(interaction: discord.Interaction, channel) -> None:
    guild = interaction.guild
    if guild is None or guild.me is None:
        raise ValueError("Could not determine bot permissions.")
    permissions = channel.permissions_for(guild.me)
    if not permissions.connect:
        raise ValueError("The bot cannot connect to that voice channel.")
    if not permissions.speak:
        raise ValueError("The bot cannot speak in that voice channel.")


class VoiceConnectionTimeout(ValueError):
    pass


async def _cleanup_voice_after_failure(guild: discord.Guild) -> None:
    voice = guild.voice_client
    if voice is None:
        return
    try:
        await voice.disconnect(force=True)
    except Exception:
        logger.debug("Voice cleanup after failed connection raised an exception", exc_info=True)


async def _connect_voice_with_retries(channel, guild: discord.Guild):
    last_error: Exception | None = None
    for attempt in range(1, VOICE_CONNECT_RETRIES + 1):
        try:
            logger.info(
                "Voice connection attempt %s/%s to guild=%s channel=%s timeout=%ss",
                attempt, VOICE_CONNECT_RETRIES, guild.id, channel.id, VOICE_CONNECT_TIMEOUT,
            )
            voice = await channel.connect(
                timeout=float(VOICE_CONNECT_TIMEOUT),
                reconnect=True,
                self_deaf=True,
            )
            LAST_VOICE_ERRORS.pop(guild.id, None)
            logger.info("Voice connection established for guild=%s channel=%s", guild.id, channel.id)
            return voice
        except asyncio.TimeoutError as exc:
            last_error = exc
            message = (
                f"Discord voice connection timed out after {VOICE_CONNECT_TIMEOUT}s "
                f"(attempt {attempt}/{VOICE_CONNECT_RETRIES}). The media connection did not finish; "
                "check UDP/firewall/VPN/NAT connectivity."
            )
            LAST_VOICE_ERRORS[guild.id] = message
            logger.warning(message)
            await _cleanup_voice_after_failure(guild)
        except Exception as exc:
            last_error = exc
            LAST_VOICE_ERRORS[guild.id] = f"{type(exc).__name__}: {exc}"
            logger.exception("Discord voice connection failed for guild=%s channel=%s", guild.id, channel.id)
            await _cleanup_voice_after_failure(guild)
            if not isinstance(exc, discord.HTTPException):
                break
        if attempt < VOICE_CONNECT_RETRIES:
            await asyncio.sleep(min(1.5 * attempt, 4.0))

    if isinstance(last_error, asyncio.TimeoutError):
        raise VoiceConnectionTimeout(
            "Voice connection timed out before playback started. Discord voice uses UDP; "
            "check Windows Firewall/VPN/network settings and run /sound diagnose."
        ) from last_error
    if last_error is not None:
        raise ValueError(f"Voice connection failed: {type(last_error).__name__}: {last_error}") from last_error
    raise ValueError("Voice connection failed for an unknown reason.")


async def get_or_connect_voice(interaction: discord.Interaction):
    channel = get_member_voice_channel(interaction)
    check_voice_permissions(interaction, channel)
    guild = interaction.guild
    assert guild is not None
    voice = guild.voice_client
    if voice is None:
        return await _connect_voice_with_retries(channel, guild)
    if not voice.is_connected():
        await _cleanup_voice_after_failure(guild)
        return await _connect_voice_with_retries(channel, guild)
    if voice.channel is None or voice.channel.id != channel.id:
        if not (
            getattr(interaction.permissions, "move_members", False)
            or getattr(interaction.permissions, "administrator", False)
        ):
            raise ValueError("The bot is already in another voice channel. You need Move Members to move it.")
        try:
            await voice.move_to(channel, timeout=float(VOICE_CONNECT_TIMEOUT))
        except asyncio.TimeoutError as exc:
            LAST_VOICE_ERRORS[guild.id] = "Timed out while moving between voice channels."
            raise VoiceConnectionTimeout(
                "Timed out while moving the bot between voice channels. Check the network/firewall and try again."
            ) from exc
    return voice


def _entries_for_folder(catalog: tuple[SoundEntry, ...], folder: str) -> list[SoundEntry]:
    folder = folder.strip()
    if not folder:
        return list(catalog)
    resolved = _resolve_folder_selector(catalog, folder)
    folded = resolved.casefold()
    return [entry for entry in catalog if entry.folder.casefold() == folded]


def _namespace_text(interaction: discord.Interaction, name: str) -> str:
    namespace = getattr(interaction, "namespace", None)
    if namespace is None:
        return ""
    try:
        value = getattr(namespace, name, "")
    except Exception:
        return ""
    return str(value or "")


SOUND_NAV_FOLDER_SLOTS = 12
_SOUND_FOLDER_TOKEN_PREFIX = "D:"
_SOUND_FOLDER_RANGE_PREFIX = "R:"
_SOUND_BROWSE_TOKEN = "Q:SOUNDS"
_SOUND_RANGE_PREFIX = "S:"
_SOUND_ENTRY_TOKEN_PREFIX = "E:"


def _sound_normalized_folder(folder: str) -> str:
    value = str(folder or "").replace("\\", "/").strip("/")
    return value


def _sound_folder_segments_from_entry(entry: SoundEntry) -> tuple[str, ...]:
    folder = _sound_normalized_folder(entry.folder)
    if not folder or folder == "(root)":
        return ()
    return tuple(part for part in folder.split("/") if part)


def _sound_display_folder_segment(segment: str) -> str:
    if segment == "(script)":
        return "Script directory"
    return segment


def _sound_folder_token(segment: str) -> str:
    digest = hashlib.sha256(segment.encode("utf-8", "surrogatepass")).hexdigest()[:32]
    return _SOUND_FOLDER_TOKEN_PREFIX + digest


def _sound_entry_token(entry: SoundEntry) -> str:
    identity = (
        os.path.normcase(str(entry.path))
        + "\0"
        + entry.label
        + "\0"
        + entry.folder
    )
    digest = hashlib.sha256(identity.encode("utf-8", "surrogatepass")).hexdigest()[:32]
    return _SOUND_ENTRY_TOKEN_PREFIX + digest


def _sound_nav_children(catalog: tuple[SoundEntry, ...], prefix: tuple[str, ...]) -> list[str]:
    children: set[str] = set()
    depth = len(prefix)
    for entry in catalog:
        parts = _sound_folder_segments_from_entry(entry)
        if len(parts) <= depth or parts[:depth] != prefix:
            continue
        children.add(parts[depth])
    return sorted(children, key=lambda value: (_sound_display_folder_segment(value).casefold(), value.casefold()))


def _sound_nav_direct_entries(catalog: tuple[SoundEntry, ...], prefix: tuple[str, ...]) -> list[SoundEntry]:
    return [entry for entry in catalog if _sound_folder_segments_from_entry(entry) == prefix]


def _sound_parse_range_token(value: str, prefix: str) -> Optional[tuple[int, int]]:
    if not value.startswith(prefix):
        return None
    try:
        body = value[len(prefix):]
        start_text, end_text = body.split(":", 1)
        start = int(start_text)
        end = int(end_text)
    except (TypeError, ValueError):
        return None
    if start < 0 or end <= start:
        return None
    return start, end


def _sound_nav_range_choices(
    names: list[str],
    *,
    start: int,
    end: int,
    token_prefix: str,
    noun: str,
    max_choices: int = 25,
) -> list[app_commands.Choice[str]]:
    start = max(0, min(start, len(names)))
    end = max(start, min(end, len(names)))
    span = end - start
    if span <= 0:
        return []

    # Prefer 25-item pages because that yields intuitive ranges such as
    # 76-100.  If that would itself create more than 25 choices, make a wider
    # first-stage range; choosing it exposes another narrowing level.
    chunk = 25
    page_count = (span + chunk - 1) // chunk
    if page_count > max_choices:
        chunk = (span + max_choices - 1) // max_choices
        # Round upward to a multiple of 25 so subsequent ranges remain clean.
        chunk = max(25, ((chunk + 24) // 25) * 25)

    choices: list[app_commands.Choice[str]] = []
    cursor = start
    while cursor < end and len(choices) < max_choices:
        next_cursor = min(end, cursor + chunk)
        first = names[cursor]
        last = names[next_cursor - 1]
        numeric = f"{cursor + 1}-{next_cursor}"
        label = f"{noun} {numeric} · {first[:24]} … {last[:24]}"
        choices.append(
            app_commands.Choice(
                name=label[:100],
                value=f"{token_prefix}{cursor}:{next_cursor}",
            )
        )
        cursor = next_cursor
    return choices


def _sound_nav_previous_values(interaction: discord.Interaction, before_slot: int) -> list[str]:
    return [
        _namespace_text(interaction, f"folder{index}")
        for index in range(1, before_slot)
        if _namespace_text(interaction, f"folder{index}")
    ]


def _sound_nav_all_values(interaction: discord.Interaction) -> list[str]:
    return [
        _namespace_text(interaction, f"folder{index}")
        for index in range(1, SOUND_NAV_FOLDER_SLOTS + 1)
        if _namespace_text(interaction, f"folder{index}")
    ]


def _sound_nav_state(
    catalog: tuple[SoundEntry, ...],
    selections: list[str],
) -> tuple[tuple[str, ...], Optional[tuple[int, int]], bool, Optional[tuple[int, int]], bool]:
    """Return (folder_prefix, folder_scope, sound_mode, sound_scope, valid)."""
    prefix: tuple[str, ...] = ()
    folder_scope: Optional[tuple[int, int]] = None
    sound_mode = False
    sound_scope: Optional[tuple[int, int]] = None

    for raw_value in selections:
        value = str(raw_value or "").strip()
        if not value:
            continue

        if value == _SOUND_BROWSE_TOKEN:
            if sound_mode:
                return prefix, folder_scope, sound_mode, sound_scope, False
            sound_mode = True
            entries = sorted(
                _sound_nav_direct_entries(catalog, prefix),
                key=lambda entry: (entry.path.name.casefold(), entry.label.casefold()),
            )
            sound_scope = (0, len(entries))
            folder_scope = None
            continue

        sound_range = _sound_parse_range_token(value, _SOUND_RANGE_PREFIX)
        if sound_range is not None:
            entries = sorted(
                _sound_nav_direct_entries(catalog, prefix),
                key=lambda entry: (entry.path.name.casefold(), entry.label.casefold()),
            )
            # A sound range can be selected directly from a folder slot.  This
            # keeps the visible command path compact, e.g. folder3 -> Sounds
            # 76-100 -> music89, without requiring an intermediate selector.
            if not sound_mode:
                sound_mode = True
                sound_scope = (0, len(entries))
                folder_scope = None
            start, end = sound_range
            if start < 0 or end > len(entries) or start >= end:
                return prefix, folder_scope, sound_mode, sound_scope, False
            if sound_scope is not None:
                outer_start, outer_end = sound_scope
                if start < outer_start or end > outer_end:
                    return prefix, folder_scope, sound_mode, sound_scope, False
            sound_scope = (start, end)
            continue

        folder_range = _sound_parse_range_token(value, _SOUND_FOLDER_RANGE_PREFIX)
        if folder_range is not None:
            if sound_mode:
                return prefix, folder_scope, sound_mode, sound_scope, False
            children = _sound_nav_children(catalog, prefix)
            start, end = folder_range
            if start < 0 or end > len(children) or start >= end:
                return prefix, folder_scope, sound_mode, sound_scope, False
            if folder_scope is not None:
                outer_start, outer_end = folder_scope
                if start < outer_start or end > outer_end:
                    return prefix, folder_scope, sound_mode, sound_scope, False
            folder_scope = (start, end)
            continue

        if sound_mode:
            return prefix, folder_scope, sound_mode, sound_scope, False

        children = _sound_nav_children(catalog, prefix)
        candidate_children = children
        if folder_scope is not None:
            start, end = folder_scope
            candidate_children = children[start:end]

        selected: Optional[str] = None
        if value.startswith(_SOUND_FOLDER_TOKEN_PREFIX):
            matches = [child for child in candidate_children if _sound_folder_token(child) == value]
            if len(matches) == 1:
                selected = matches[0]
        else:
            # Backward/manual compatibility: allow an exact raw/display name.
            folded = value.casefold()
            matches = [
                child for child in candidate_children
                if child.casefold() == folded or _sound_display_folder_segment(child).casefold() == folded
            ]
            if len(matches) == 1:
                selected = matches[0]

        if selected is None:
            return prefix, folder_scope, sound_mode, sound_scope, False

        prefix = (*prefix, selected)
        folder_scope = None

    return prefix, folder_scope, sound_mode, sound_scope, True


async def _sound_folder_slot_autocomplete(
    interaction: discord.Interaction,
    current: str,
    slot: int,
):
    start_sound_scan()
    catalog = get_sound_catalog()
    selections = _sound_nav_previous_values(interaction, slot)
    prefix, folder_scope, sound_mode, sound_scope, valid = _sound_nav_state(catalog, selections)
    if not valid:
        return []

    folded = current.casefold().strip()

    if sound_mode:
        entries = sorted(
            _sound_nav_direct_entries(catalog, prefix),
            key=lambda entry: (entry.path.name.casefold(), entry.label.casefold()),
        )
        if not entries:
            return []
        scope_start, scope_end = sound_scope or (0, len(entries))
        scope_start = max(0, min(scope_start, len(entries)))
        scope_end = max(scope_start, min(scope_end, len(entries)))
        if scope_end - scope_start <= 25:
            # The final sound field can now expose every item.
            return []
        names = [entry.path.name for entry in entries]
        choices = _sound_nav_range_choices(
            names,
            start=scope_start,
            end=scope_end,
            token_prefix=_SOUND_RANGE_PREFIX,
            noun="Sounds",
        )
        if folded:
            choices = [
                choice for choice in choices
                if folded in choice.name.casefold() or folded in str(choice.value).casefold()
            ]
        return choices[:25]

    children = _sound_nav_children(catalog, prefix)
    direct_entries = _sound_nav_direct_entries(catalog, prefix)
    scope_start, scope_end = folder_scope or (0, len(children))
    scope_start = max(0, min(scope_start, len(children)))
    scope_end = max(scope_start, min(scope_end, len(children)))
    scoped_children = children[scope_start:scope_end]

    # Typed folder searches directly expose matching children in the currently
    # selected range, while an empty field always provides deterministic
    # pagination so nothing is permanently hidden by the 25-choice ceiling.
    if folded:
        matching = [
            child for child in scoped_children
            if folded in child.casefold() or folded in _sound_display_folder_segment(child).casefold()
        ]
        results = [
            app_commands.Choice(
                name=_sound_display_folder_segment(child)[:100],
                value=_sound_folder_token(child),
            )
            for child in matching[:24]
        ]
        if direct_entries and ("sound" in folded or "music" in folded):
            results.insert(
                0,
                app_commands.Choice(
                    name=f"Sounds in this folder ({len(direct_entries)}) →"[:100],
                    value=_SOUND_BROWSE_TOKEN,
                ),
            )
        return results[:25]

    # If this folder contains more than 25 direct sounds, reserve at least one
    # choice for sound-range navigation.  A single reserved choice can cover a
    # very large range and be narrowed again in the next folder field.
    needs_sound_ranges = len(direct_entries) > 25
    reserve_for_sounds = 1 if needs_sound_ranges else 0
    max_folder_choices = 25 - reserve_for_sounds
    results: list[app_commands.Choice[str]] = []

    if len(scoped_children) <= max_folder_choices:
        results.extend(
            app_commands.Choice(
                name=_sound_display_folder_segment(child)[:100],
                value=_sound_folder_token(child),
            )
            for child in scoped_children
        )
    elif scoped_children:
        display_names = [_sound_display_folder_segment(child) for child in children]
        results.extend(
            _sound_nav_range_choices(
                display_names,
                start=scope_start,
                end=scope_end,
                token_prefix=_SOUND_FOLDER_RANGE_PREFIX,
                noun="Folders",
                max_choices=max_folder_choices,
            )
        )

    if needs_sound_ranges:
        alphabetical_sounds = sorted(
            direct_entries,
            key=lambda entry: (entry.path.name.casefold(), entry.label.casefold()),
        )
        sound_names = [entry.path.name for entry in alphabetical_sounds]
        remaining = max(1, 25 - len(results))
        results.extend(
            _sound_nav_range_choices(
                sound_names,
                start=0,
                end=len(sound_names),
                token_prefix=_SOUND_RANGE_PREFIX,
                noun="Sounds",
                max_choices=remaining,
            )
        )

    # With 25 or fewer direct sounds no range is necessary: the final `sound`
    # option can expose all of them immediately.
    return results[:25]


async def _safe_sound_autocomplete(label: str, awaitable):
    try:
        return await awaitable
    except Exception:
        logger.exception("Sound autocomplete failed for %s", label)
        return []


async def sound_folder1_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder1", _sound_folder_slot_autocomplete(interaction, current, 1))


async def sound_folder2_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder2", _sound_folder_slot_autocomplete(interaction, current, 2))


async def sound_folder3_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder3", _sound_folder_slot_autocomplete(interaction, current, 3))


async def sound_folder4_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder4", _sound_folder_slot_autocomplete(interaction, current, 4))


async def sound_folder5_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder5", _sound_folder_slot_autocomplete(interaction, current, 5))


async def sound_folder6_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder6", _sound_folder_slot_autocomplete(interaction, current, 6))


async def sound_folder7_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder7", _sound_folder_slot_autocomplete(interaction, current, 7))


async def sound_folder8_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder8", _sound_folder_slot_autocomplete(interaction, current, 8))


async def sound_folder9_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder9", _sound_folder_slot_autocomplete(interaction, current, 9))


async def sound_folder10_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder10", _sound_folder_slot_autocomplete(interaction, current, 10))


async def sound_folder11_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder11", _sound_folder_slot_autocomplete(interaction, current, 11))


async def sound_folder12_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete("folder12", _sound_folder_slot_autocomplete(interaction, current, 12))


async def _sound_hierarchical_name_autocomplete_impl(interaction: discord.Interaction, current: str):
    # Choices are produced from whatever portion of the catalog has already
    # loaded.  If the hierarchy is still changing, typed searches fall back to
    # the whole live catalog so a sound can still be found immediately.
    start_sound_scan()
    catalog = get_sound_catalog()
    selections = _sound_nav_all_values(interaction)
    prefix, _, sound_mode, sound_scope, valid = _sound_nav_state(catalog, selections)
    folded = current.casefold().strip()

    if valid:
        entries = sorted(
            _sound_nav_direct_entries(catalog, prefix),
            key=lambda entry: (entry.path.name.casefold(), entry.label.casefold()),
        )
    else:
        entries = []

    if folded:
        scoped_matches = [
            entry for entry in entries
            if folded in f"{entry.path.name} {entry.path.stem} {entry.label}".casefold()
        ]

        # If nothing matches in the selected folder, or no folder has been
        # selected, search the entire partially-loaded catalog.  This preserves
        # early playback while the background scan is still progressing.
        if scoped_matches:
            entries = scoped_matches
        else:
            entries = [
                entry for entry in catalog
                if folded in f"{entry.path.name} {entry.path.stem} {entry.label} {entry.folder}".casefold()
            ]
    elif valid and sound_mode and sound_scope is not None:
        start, end = sound_scope
        entries = entries[start:end]
    elif not selections:
        # Quick access before choosing any folder: expose the currently loaded
        # smallest sounds.  The folder navigator remains available for the full
        # library.
        entries = list(catalog[:25])
    elif len(entries) > 25:
        entries = entries[:25]

    entries = sorted(entries, key=_sound_sort_key)
    results: list[app_commands.Choice[str]] = []
    seen_tokens: set[str] = set()
    for entry in entries:
        token = _sound_entry_token(entry)
        if token in seen_tokens:
            continue
        seen_tokens.add(token)
        display = entry.path.name
        if not selections and entry.folder:
            display = f"{entry.folder} / {display}"
        results.append(
            app_commands.Choice(
                name=f"{display} · {_human_sound_size(entry.size_bytes)}"[:100],
                value=token,
            )
        )
        if len(results) >= 25:
            break
    return results




async def sound_hierarchical_name_autocomplete(interaction: discord.Interaction, current: str):
    return await _safe_sound_autocomplete(
        "sound", _sound_hierarchical_name_autocomplete_impl(interaction, current)
    )


def _sound_selected_folder_and_entry(
    sound: str,
    folder_values: list[str],
) -> tuple[str, Optional[SoundEntry]]:
    """Resolve a selected hierarchy path without making live scans fragile.

    Autocomplete interactions can span several seconds while the background
    scanner is still adding entries.  Numeric/range state can therefore become
    stale between folder selections.  A final sound token uniquely identifies
    an entry, so resolve it globally first and only use the folder path as a
    navigation hint.
    """
    catalog = get_sound_catalog()
    value = sound.strip()

    if value.startswith(_SOUND_ENTRY_TOKEN_PREFIX):
        global_matches = [entry for entry in catalog if _sound_entry_token(entry) == value]
        if len(global_matches) == 1:
            entry = global_matches[0]
            return entry.folder, entry

    prefix, _, _, _, valid = _sound_nav_state(catalog, folder_values)
    if not valid:
        # Do not make manually typed filenames unusable just because a folder
        # range shifted while the background scan was running.
        if not value.startswith(_SOUND_ENTRY_TOKEN_PREFIX):
            return "", None
        raise ValueError(
            "That sound selection changed while the library was loading. "
            "Re-open the sound autocomplete (or type the filename directly)."
        )

    folder = "/".join(prefix)
    if value.startswith(_SOUND_ENTRY_TOKEN_PREFIX):
        direct = _sound_nav_direct_entries(catalog, prefix)
        matches = [entry for entry in direct if _sound_entry_token(entry) == value]
        if len(matches) == 1:
            return folder, matches[0]
        raise ValueError(
            "That sound selection is no longer available. Re-open the autocomplete list."
        )
    return folder, None

@sound_group.command(name="join", description="Join your current voice channel.")
async def sound_join(interaction: discord.Interaction):
    await routed_defer(interaction, ephemeral=True, thinking=True)
    if interaction.guild_id is None:
        await routed_send(interaction, "Sound commands only work in servers.", ephemeral=True)
        return
    lock = get_voice_lock(interaction.guild_id)
    async with lock:
        try:
            voice = await get_or_connect_voice(interaction)
        except Exception as exc:
            logger.error("/sound join failed: %s: %s", type(exc).__name__, exc)
            await routed_send(interaction, f"Could not join: {type(exc).__name__}: {exc}", ephemeral=True)
            return
    await routed_send(interaction, f"Connected to **{voice.channel.name}**.", ephemeral=True)


async def sound_folder_autocomplete(interaction: discord.Interaction, current: str):
    async def build():
        start_sound_scan()
        folded = current.casefold().strip()
        folders = _folder_names(get_sound_catalog())
        if folded:
            folders = [folder for folder in folders if folded in folder.casefold()]
        return [
            app_commands.Choice(name=folder[:100], value=_folder_choice_value(folder))
            for folder in folders[:25]
        ]
    return await _safe_sound_autocomplete("list-folder", build())


@sound_group.command(name="list", description="List discovered sounds from smallest file to largest.")
@app_commands.autocomplete(folder=sound_folder_autocomplete)
async def sound_list(interaction: discord.Interaction, folder: str = ""):
    if interaction.guild is None:
        await routed_send(interaction, "Sound commands only work in servers.", ephemeral=True)
        return

    # Start/continue the scan but never wait for the full library.
    start_sound_scan()
    await asyncio.sleep(0.05)
    catalog = get_sound_catalog()
    entries = _entries_for_folder(catalog, folder)
    entries = sorted(entries, key=_sound_sort_key)
    running, complete, loaded = sound_scan_status()

    if not entries:
        text = "No matching sound files have been loaded yet."
        if running:
            text += f" The library is still scanning ({loaded} loaded so far). Run `/sound list` again shortly."
    else:
        header = [
            f"Loaded sounds: {len(entries)}" + (f" in {folder}" if folder else ""),
            "Order: smallest file -> largest file",
        ]
        if running:
            header.append(f"Library scan: still running ({loaded} total loaded so far)")
        elif complete:
            header.append(f"Library scan: complete ({loaded} total)")
        lines = [
            f"{index:04d}. {_human_sound_size(entry.size_bytes):>9}  {entry.label}"
            for index, entry in enumerate(entries, start=1)
        ]
        text = "\n".join(header) + "\n\n" + "\n".join(lines)

    await send_text_result(interaction, text, filename="sounds.txt")


@sound_group.command(name="refresh", description="Start a fresh background scan of the sound library.")
async def sound_refresh(interaction: discord.Interaction):
    if interaction.guild is None:
        await routed_send(interaction, "Sound commands only work in servers.", ephemeral=True)
        return
    started = start_sound_scan(force=True)
    await asyncio.sleep(0.05)
    running, complete, loaded = sound_scan_status()
    await routed_send(
        interaction,
        (
            f"Sound-library refresh {'started' if started else 'is already running'}. "
            f"**{loaded}** entries are currently available. "
            "You can use `/sound play` immediately while the rest continues loading."
        ),
        ephemeral=True,
    )


@sound_group.command(name="diagnose", description="Check voice/audio dependencies and local sound files.")
async def sound_diagnose(interaction: discord.Interaction):
    if interaction.guild is None:
        await routed_send(interaction, "Sound commands only work in servers.", ephemeral=True)
        return

    lines: list[str] = []
    lines.append(f"discord.py: {getattr(discord, '__version__', 'unknown')}")
    lines.append(f"Python: {platform.python_version()}")
    lines.append(f"PyNaCl: {'OK' if PYNACL_AVAILABLE else 'MISSING'}")
    lines.append(f"davey: {'OK' if DAVEY_AVAILABLE else 'MISSING'}")
    lines.append(f"Voice timeout: {VOICE_CONNECT_TIMEOUT}s")
    lines.append(f"Voice retries: {VOICE_CONNECT_RETRIES}")
    lines.append(f"Opus transcode bitrate: {SOUND_OPUS_BITRATE_KBPS} kbps")
    lines.append("Opus source mode: force libopus transcode (no stream-copy hint)")
    lines.append(f"Sound catalog refresh interval: {SOUND_CATALOG_TTL:.0f}s")

    try:
        opus_loaded = bool(discord.opus.is_loaded())
    except Exception:
        opus_loaded = False
    lines.append(
        f"discord.py Opus encoder: {'loaded' if opus_loaded else 'not loaded (OK for FFmpegOpusAudio)'}"
    )

    try:
        ffmpeg = await asyncio.to_thread(get_ffmpeg_executable)
        lines.append(f"FFmpeg: OK ({ffmpeg})")
    except Exception as exc:
        lines.append(f"FFmpeg: ERROR ({exc})")

    start_sound_scan()
    catalog = get_sound_catalog()
    scan_running, scan_complete, loaded_count = sound_scan_status()
    lines.append(f"Sound catalog entries currently loaded: {len(catalog)}")
    lines.append(f"Sound catalog limit: {MAX_SOUND_CATALOG_FILES}")
    lines.append(f"Shortcut limit: {MAX_SOUND_SHORTCUTS}")
    lines.append(f"Scan depth limit: {MAX_SOUND_SCAN_DEPTH}")
    with _SOUND_CATALOG_LOCK:
        shortcut_cache_size = len(_SOUND_SHORTCUT_CACHE)
    lines.append(f"Shortcut-resolution cache: {shortcut_cache_size}")
    lines.append(f"Sound scan: {'running' if scan_running else 'complete' if scan_complete else 'not started'}")
    lines.append("Catalog order: smallest file -> largest file")
    lines.append(f"mp3shortcuts: {'present' if SOUND_SHORTCUTS_DIRECTORY.is_dir() else 'not present'}")
    if catalog:
        preview = ", ".join(f"{entry.path.name} ({_human_sound_size(entry.size_bytes)})" for entry in catalog[:8])
        if len(catalog) > 8:
            preview += ", ..."
        lines.append(f"Smallest loaded: {preview}")
    else:
        lines.append("Detected: none yet")
    if _SOUND_SCAN_WARNINGS:
        lines.append(f"Shortcut/scan warnings: {len(_SOUND_SCAN_WARNINGS)}")
        for warning in _SOUND_SCAN_WARNINGS[:5]:
            lines.append(f"- {warning}")

    voice = interaction.guild.voice_client
    if voice is None:
        lines.append("Voice client: not connected")
    else:
        lines.append(f"Voice client: {'connected' if voice.is_connected() else 'disconnected'}")
        lines.append(f"Voice channel: {getattr(voice.channel, 'name', 'unknown')}")
        lines.append(f"Playing: {voice.is_playing()}")
        lines.append(f"Paused: {voice.is_paused()}")
        try:
            lines.append(f"Voice WS latency: {voice.latency * 1000:.1f} ms")
        except Exception:
            pass

    if interaction.guild.me is not None and isinstance(interaction.user, discord.Member):
        state = interaction.user.voice
        if state is not None and state.channel is not None:
            perms = state.channel.permissions_for(interaction.guild.me)
            lines.append(f"Connect permission: {perms.connect}")
            lines.append(f"Speak permission: {perms.speak}")
            lines.append(f"Channel user limit: {getattr(state.channel, 'user_limit', 0)}")

    last_error = LAST_VOICE_ERRORS.get(interaction.guild.id)
    if last_error:
        lines.append(f"Last voice error: {last_error}")
        lines.append("Network hint: allow python.exe through Windows Firewall; test without VPN/proxy.")
    else:
        lines.append("Last voice error: none recorded since startup")

    lines.append(
        "Network note: voice 1006 plus WinError 64 at the same time indicates a transient local/network disconnect, not an FFmpeg failure."
    )

    await routed_send(
        interaction,
        "```text\n" + "\n".join(lines) + "\n```",
        ephemeral=True,
    )


def _read_ffmpeg_log(handle, *, limit: int = 6000) -> str:
    if handle is None:
        return ""
    try:
        handle.flush()
        handle.seek(0)
        raw = handle.read(limit + 1)
        if isinstance(raw, str):
            text = raw
        else:
            text = bytes(raw).decode("utf-8", errors="replace")
        if len(text) > limit:
            text = text[:limit] + "\n...[truncated]"
        return text.strip()
    except Exception:
        return ""


@sound_group.command(name="play", description="Browse the complete sound library by folder and play one sound.")
@app_commands.describe(
    folder1="Top-level folder or alphabetical range",
    folder2="Next subfolder/range",
    folder3="Next subfolder/range",
    folder4="Next subfolder/range",
    folder5="Next subfolder/range",
    folder6="Next subfolder/range",
    folder7="Next subfolder/range",
    folder8="Next subfolder/range",
    folder9="Additional range/folder when needed",
    folder10="Additional range/folder when needed",
    folder11="Additional range/folder when needed",
    folder12="Additional range/folder when needed",
    sound="Final audio file; exact filenames can also be typed",
)
@app_commands.autocomplete(
    folder1=sound_folder1_autocomplete,
    folder2=sound_folder2_autocomplete,
    folder3=sound_folder3_autocomplete,
    folder4=sound_folder4_autocomplete,
    folder5=sound_folder5_autocomplete,
    folder6=sound_folder6_autocomplete,
    folder7=sound_folder7_autocomplete,
    folder8=sound_folder8_autocomplete,
    folder9=sound_folder9_autocomplete,
    folder10=sound_folder10_autocomplete,
    folder11=sound_folder11_autocomplete,
    folder12=sound_folder12_autocomplete,
    sound=sound_hierarchical_name_autocomplete,
)
async def sound_play(
    interaction: discord.Interaction,
    folder1: str = "",
    folder2: str = "",
    folder3: str = "",
    folder4: str = "",
    folder5: str = "",
    folder6: str = "",
    folder7: str = "",
    folder8: str = "",
    folder9: str = "",
    folder10: str = "",
    folder11: str = "",
    folder12: str = "",
    sound: str = "",
):
    if interaction.guild_id is None:
        await routed_send(interaction, "Sound commands only work in servers.", ephemeral=True)
        return

    start_sound_scan()
    folder_values = [
        value for value in (
            folder1, folder2, folder3, folder4, folder5, folder6,
            folder7, folder8, folder9, folder10, folder11, folder12,
        ) if value
    ]

    if not sound.strip():
        running, _, loaded = sound_scan_status()
        await routed_send(
            interaction,
            (
                f"Choose folders from left to right and then select `sound`. **{loaded}** sounds are currently loaded"
                + (" while the library continues scanning." if running else ".")
                + " If a folder contains more than Discord's autocomplete limit, the next folder field shows "
                  "alphabetical ranges such as `76-100`; select a range and continue in the following field. "
                  "When a folder itself contains more than 25 audio files, the next folder field directly shows "
                  "sound ranges such as `Sounds 76-100`; after choosing one, select the file in `sound`. "
                  "An exact filename may also be typed and can be found on demand before the full scan completes."
            ),
            ephemeral=True,
        )
        return

    await routed_defer(interaction, ephemeral=True, thinking=True)
    lock = get_voice_lock(interaction.guild_id)
    async with lock:
        source = None
        ffmpeg_log = None
        try:
            selected_folder, selected_entry = _sound_selected_folder_and_entry(sound, folder_values)
            if selected_entry is not None:
                path = selected_entry.path
            else:
                # Preserve on-demand playback: a manually typed exact filename
                # can be resolved while the background catalog is incomplete.
                try:
                    path = await asyncio.wait_for(
                        asyncio.to_thread(resolve_sound_file, sound, selected_folder),
                        timeout=15.0,
                    )
                except asyncio.TimeoutError as exc:
                    raise ValueError(
                        "Sound lookup timed out while resolving the shortcut/library path. "
                        "The target may be on an unavailable network drive."
                    ) from exc

            try:
                usable_path = await asyncio.wait_for(
                    asyncio.to_thread(_usable_sound_file, path),
                    timeout=8.0,
                )
            except asyncio.TimeoutError as exc:
                raise ValueError("The selected sound file could not be validated in time.") from exc
            if usable_path is None:
                raise ValueError("The selected sound file is missing, empty, too large, or has an unsupported extension.")
            path = usable_path
            try:
                selected_size = await asyncio.wait_for(
                    asyncio.to_thread(lambda: path.stat().st_size),
                    timeout=5.0,
                )
            except (asyncio.TimeoutError, OSError):
                selected_size = 0

            voice = await get_or_connect_voice(interaction)
            ffmpeg = await asyncio.to_thread(get_ffmpeg_executable)

            # Capture FFmpeg diagnostics. A return code of 1 by itself does not say
            # whether the file was missing, corrupt, unsupported, or inaccessible.
            ffmpeg_log = tempfile.TemporaryFile(mode="w+b")
            # Always transcode to a Discord-safe Opus bitrate.  IMPORTANT:
            # do not pass codec="libopus" to discord.FFmpegOpusAudio here.
            # discord.py treats codec values "opus"/"libopus"/"copy" as a
            # signal that the INPUT is already Opus and switches FFmpeg to
            # stream-copy mode.  MP3/M4A/FLAC inputs then fail with
            # "Unsupported codec id in stream 0".  Leaving codec=None makes
            # discord.py encode the input with libopus, which is what we want.
            source = discord.FFmpegOpusAudio(
                str(path),
                executable=ffmpeg,
                bitrate=SOUND_OPUS_BITRATE_KBPS,
                before_options="-nostdin",
                options="-map 0:a:0 -vn -sn -dn -loglevel error",
                stderr=ffmpeg_log,
            )

            # A voice WebSocket can reconnect while FFmpeg is being prepared. Do
            # one readiness check before handing the source to the audio player.
            if not voice.is_connected():
                try:
                    source.cleanup()
                finally:
                    source = None
                if ffmpeg_log is not None:
                    ffmpeg_log.close()
                    ffmpeg_log = None
                voice = await get_or_connect_voice(interaction)
                ffmpeg_log = tempfile.TemporaryFile(mode="w+b")
                source = discord.FFmpegOpusAudio(
                    str(path),
                    executable=ffmpeg,
                    bitrate=SOUND_OPUS_BITRATE_KBPS,
                        before_options="-nostdin",
                    options="-map 0:a:0 -vn -sn -dn -loglevel error",
                    stderr=ffmpeg_log,
                )

            if voice.is_playing() or voice.is_paused():
                voice.stop()

            loop = asyncio.get_running_loop()
            captured_log = ffmpeg_log

            def audio_finished(error):
                diagnostic = _read_ffmpeg_log(captured_log)
                try:
                    if captured_log is not None:
                        captured_log.close()
                except Exception:
                    pass

                if error or diagnostic:
                    level = logging.ERROR if error else logging.WARNING
                    logger.log(
                        level,
                        "Sound playback finished for %s%s%s",
                        path.name,
                        f" with {type(error).__name__}: {error}" if error else "",
                        f" | FFmpeg: {diagnostic}" if diagnostic else "",
                    )

                if error or diagnostic:
                    async def report_playback_error():
                        try:
                            message = (f"Playback stopped with an audio error: {type(error).__name__}: {error}"
                                       if error else "FFmpeg reported an audio decoding/encoding error.")
                            if diagnostic:
                                message += "\nFFmpeg: " + diagnostic[:1200]
                            if interaction.is_expired():
                                logger.warning("Could not send playback error to expired interaction: %s", message)
                            else:
                                await routed_send(
                                    interaction,
                                    message,
                                    force_private=True,
                                )
                        except Exception:
                            logger.debug("Could not report asynchronous audio error", exc_info=True)

                    try:
                        asyncio.run_coroutine_threadsafe(report_playback_error(), loop)
                    except Exception:
                        logger.debug("Could not schedule asynchronous audio error report", exc_info=True)

            voice.play(source, after=audio_finished)
            source = None
            ffmpeg_log = None  # owned by the after-callback now
        except Exception as exc:
            diagnostic = _read_ffmpeg_log(ffmpeg_log)
            if source is not None:
                try:
                    source.cleanup()
                except Exception:
                    pass
            if ffmpeg_log is not None:
                try:
                    ffmpeg_log.close()
                except Exception:
                    pass
            logger.error(
                "/sound play failed for %r: %s: %s%s",
                sound, type(exc).__name__, exc,
                f" | FFmpeg: {diagnostic}" if diagnostic else "",
                exc_info=(type(exc), exc, exc.__traceback__),
            )
            detail = f"Could not play sound: {type(exc).__name__}: {exc}"
            if diagnostic:
                detail += "\nFFmpeg: " + diagnostic[:1200]
            await routed_send(
                interaction,
                detail,
                force_private=True,
            )
            return

    running, _, loaded = sound_scan_status()
    scan_note = f" Library scan continues in the background ({loaded} loaded)." if running else ""
    await routed_send(
        interaction,
        f"Playing **{path.name}** ({_human_sound_size(selected_size) if selected_size else 'size unknown'}) in **{voice.channel.name}**.{scan_note}",
        ephemeral=True,
    )


@sound_group.command(name="search",description="Search the currently loaded sound library by filename or path.")
async def sound_search(interaction:discord.Interaction,query:str,limit:int=50):
    start_sound_scan();q=query.strip().casefold()
    if not q:await routed_send(interaction,"Enter part of a filename or folder path.",ephemeral=True);return
    limit=max(1,min(int(limit),100));catalog=await asyncio.to_thread(get_sound_catalog);matches=[e for e in catalog if q in e.label.casefold() or q in str(e.path).casefold()];matches.sort(key=lambda e:(e.size_bytes,e.label.casefold()));matches=matches[:limit];running,_,loaded=sound_scan_status()
    if not matches:await routed_send(interaction,f"No loaded sounds match `{query}`. {loaded} sounds are loaded"+(" and scanning is still running." if running else "."),ephemeral=True);return
    lines=[f"{_human_sound_size(e.size_bytes):>10}  {e.label}" for e in matches]
    if running:lines.append(f"\nLibrary is still scanning ({loaded} loaded).")
    await send_text_result(interaction,"\n".join(lines),filename="sound_search.txt")


@sound_group.command(name="pause", description="Pause the current sound.")
async def sound_pause(interaction: discord.Interaction):
    voice = interaction.guild.voice_client if interaction.guild else None
    if voice is None or not voice.is_playing():
        await routed_send(interaction, "Nothing is playing.", ephemeral=True); return
    try:
        require_voice_control(interaction, voice)
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    voice.pause(); await routed_send(interaction, "Paused.", ephemeral=True)


@sound_group.command(name="resume", description="Resume the paused sound.")
async def sound_resume(interaction: discord.Interaction):
    voice = interaction.guild.voice_client if interaction.guild else None
    if voice is None or not voice.is_paused():
        await routed_send(interaction, "Nothing is paused.", ephemeral=True); return
    try:
        require_voice_control(interaction, voice)
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    voice.resume(); await routed_send(interaction, "Resumed.", ephemeral=True)


@sound_group.command(name="stop", description="Stop the current sound.")
async def sound_stop(interaction: discord.Interaction):
    voice = interaction.guild.voice_client if interaction.guild else None
    if voice is None:
        await routed_send(interaction, "The bot is not in a voice channel.", ephemeral=True); return
    try:
        require_voice_control(interaction, voice)
    except ValueError as exc:
        await routed_send(interaction, str(exc), ephemeral=True); return
    if voice.is_playing() or voice.is_paused(): voice.stop(); text = "Playback stopped."
    else: text = "Nothing is playing."
    await routed_send(interaction, text, ephemeral=True)


@sound_group.command(name="leave", description="Leave the current voice channel.")
async def sound_leave(interaction: discord.Interaction):
    if interaction.guild_id is None:
        await routed_send(interaction, "Sound commands only work in servers.", ephemeral=True)
        return
    lock = get_voice_lock(interaction.guild_id)
    async with lock:
        voice = interaction.guild.voice_client if interaction.guild else None
        if voice is None:
            await routed_send(interaction, "The bot is not connected to voice.", ephemeral=True); return
        try:
            require_voice_control(interaction, voice)
        except ValueError as exc:
            await routed_send(interaction, str(exc), ephemeral=True); return
        if voice.is_playing() or voice.is_paused():
            voice.stop()
        await voice.disconnect(force=True)
    await routed_send(interaction, "Disconnected.", ephemeral=True)


bot.tree.add_command(sound_group)


# ============================================================
# CLASSICAL CIPHERS
# ============================================================

classical = app_commands.Group(name="classical", description="Classical and historical cryptography.")
classical_substitution = app_commands.Group(name="substitution", description="Substitution ciphers.", parent=classical)
classical_poly = app_commands.Group(name="polyalphabetic", description="Polyalphabetic ciphers.", parent=classical)
classical_polygraphic = app_commands.Group(name="polygraphic", description="Polygraphic and matrix ciphers.", parent=classical)
classical_fractionation = app_commands.Group(name="fractionation", description="Fractionation ciphers.", parent=classical)
classical_transposition = app_commands.Group(name="transposition", description="Transposition ciphers.", parent=classical)
classical_morse = app_commands.Group(name="morse", description="Morse-derived ciphers.", parent=classical)
classical_machines = app_commands.Group(name="machines", description="Historical cipher-machine simulations.", parent=classical)
classical_advanced = app_commands.Group(name="advanced", description="Other advanced classical ciphers.", parent=classical)


# ---------- substitution / polyalphabetic helpers ----------

def caesar_cipher(text: str, shift: int, decrypt: bool = False) -> str:
    if decrypt: shift = -shift
    return "".join(shift_char(c, shift) for c in text)


def atbash_cipher(text: str) -> str:
    out = []
    for c in text:
        if is_ascii_letter(c):
            value = chr(90 - (ord(c.upper()) - 65))
            out.append(value.lower() if c.islower() else value)
        else: out.append(c)
    return "".join(out)


def affine_cipher(text: str, a: int, b: int, decrypt: bool = False) -> str:
    inv = mod_inverse(a, 26)
    out = []
    for c in text:
        if not is_ascii_letter(c): out.append(c); continue
        x = ord(c.upper()) - 65
        y = (inv * (x - b)) % 26 if decrypt else (a * x + b) % 26
        value = chr(65 + y); out.append(value.lower() if c.islower() else value)
    return "".join(out)


def mono_substitution(text: str, cipher_alphabet: str, decrypt: bool = False) -> str:
    cipher_alphabet = cipher_alphabet.upper()
    if len(cipher_alphabet) != 26 or set(cipher_alphabet) != set(ALPHABET):
        raise ValueError("Cipher alphabet must contain A-Z exactly once.")
    source, target = (cipher_alphabet, ALPHABET) if decrypt else (ALPHABET, cipher_alphabet)
    out = []
    for c in text:
        if not is_ascii_letter(c): out.append(c); continue
        value = target[source.index(c.upper())]
        out.append(value.lower() if c.islower() else value)
    return "".join(out)


def vigenere_cipher(text: str, key: str, decrypt: bool = False) -> str:
    key = letters_only(key)
    if not key: raise ValueError("Key required.")
    out = []; ki = 0
    for c in text:
        if not is_ascii_letter(c): out.append(c); continue
        shift = ord(key[ki % len(key)]) - 65
        out.append(shift_char(c, -shift if decrypt else shift)); ki += 1
    return "".join(out)


def beaufort_cipher(text: str, key: str, variant: bool = False, decrypt: bool = False) -> str:
    key = letters_only(key)
    if not key: raise ValueError("Key required.")
    out = []; ki = 0
    for c in text:
        if not is_ascii_letter(c): out.append(c); continue
        p = ord(c.upper()) - 65; k = ord(key[ki % len(key)]) - 65
        if variant:
            value = (p - k) % 26 if not decrypt else (p + k) % 26
        else:
            value = (k - p) % 26  # reciprocal
        ch = chr(65 + value); out.append(ch.lower() if c.islower() else ch); ki += 1
    return "".join(out)


PORTA_ROWS = [
    "NOPQRSTUVWXYZABCDEFGHIJKLM", "NOPQRSTUVWXYZABCDEFGHIJKLM",
    "OPQRSTUVWXYZNMABCDEFGHIJKL", "OPQRSTUVWXYZNMABCDEFGHIJKL",
    "PQRSTUVWXYZNOLMABCDEFGHIJK", "PQRSTUVWXYZNOLMABCDEFGHIJK",
    "QRSTUVWXYZNOPKLMABCDEFGHIJ", "QRSTUVWXYZNOPKLMABCDEFGHIJ",
    "RSTUVWXYZNOPQJKLMABCDEFGHI", "RSTUVWXYZNOPQJKLMABCDEFGHI",
    "STUVWXYZNOPQRIJKLMABCDEFGH", "STUVWXYZNOPQRIJKLMABCDEFGH",
    "TUVWXYZNOPQRSHIJKLMABCDEFG", "TUVWXYZNOPQRSHIJKLMABCDEFG",
    "UVWXYZNOPQRSTGHIJKLMABCDEF", "UVWXYZNOPQRSTGHIJKLMABCDEF",
    "VWXYZNOPQRSTUFGHIJKLMABCDE", "VWXYZNOPQRSTUFGHIJKLMABCDE",
    "WXYZNOPQRSTUVEFGHIJKLMABCD", "WXYZNOPQRSTUVEFGHIJKLMABCD",
    "XYZNOPQRSTUVWDEFGHIJKLMABC", "XYZNOPQRSTUVWDEFGHIJKLMABC",
    "YZNOPQRSTUVWXCDEFGHIJKLMAB", "YZNOPQRSTUVWXCDEFGHIJKLMAB",
    "ZNOPQRSTUVWXYBCDEFGHIJKLMA", "ZNOPQRSTUVWXYBCDEFGHIJKLMA",
]


def porta_cipher(text: str, key: str) -> str:
    key = letters_only(key)
    if not key: raise ValueError("Key required.")
    out=[]; ki=0
    for c in text:
        if not is_ascii_letter(c): out.append(c); continue
        row = PORTA_ROWS[ord(key[ki % len(key)]) - 65]
        value = row[ord(c.upper()) - 65]
        out.append(value.lower() if c.islower() else value); ki += 1
    return "".join(out)


def autokey_cipher(text: str, key: str, decrypt: bool = False) -> str:
    key = letters_only(key)
    if not key: raise ValueError("Key required.")
    clean_positions = [i for i,c in enumerate(text) if is_ascii_letter(c)]
    source_letters = [text[i].upper() for i in clean_positions]
    out_letters=[]; stream=list(key)
    for i, c in enumerate(source_letters):
        k = ord(stream[i]) - 65
        x = ord(c) - 65
        if decrypt:
            p = (x - k) % 26; out_letters.append(chr(65+p)); stream.append(chr(65+p))
        else:
            out_letters.append(chr(65 + (x + k) % 26)); stream.append(c)
    result=list(text)
    for idx, value in zip(clean_positions, out_letters): result[idx] = value.lower() if text[idx].islower() else value
    return "".join(result)


def gronsfeld_cipher(text: str, numeric_key: str, decrypt: bool=False) -> str:
    digits = [int(c) for c in numeric_key if c.isdigit()]
    if not digits: raise ValueError("Numeric key required.")
    out=[]; ki=0
    for c in text:
        if not is_ascii_letter(c): out.append(c); continue
        shift=digits[ki%len(digits)]; out.append(shift_char(c, -shift if decrypt else shift)); ki+=1
    return "".join(out)


def running_key_cipher(text: str, key: str, decrypt: bool=False) -> str:
    key_letters=letters_only(key); required=sum(is_ascii_letter(c) for c in text)
    if len(key_letters)<required: raise ValueError(f"Running key too short: need at least {required} letters.")
    out=[]; i=0
    for c in text:
        if not is_ascii_letter(c): out.append(c); continue
        shift=ord(key_letters[i])-65; out.append(shift_char(c,-shift if decrypt else shift)); i+=1
    return "".join(out)


def interrupted_vigenere(text: str,key: str,decrypt: bool=False)->str:
    key=letters_only(key)
    if not key: raise ValueError("Key required.")
    out=[]; ki=0
    for c in text:
        if is_ascii_letter(c):
            shift=ord(key[ki%len(key)])-65; out.append(shift_char(c,-shift if decrypt else shift)); ki+=1
        else:
            out.append(c)
            if c.isspace(): ki=0
    return "".join(out)


def progressive_vigenere(text: str,key: str,progression:int=1,decrypt:bool=False)->str:
    key=letters_only(key)
    if not key: raise ValueError("Key required.")
    out=[]; i=0
    for c in text:
        if not is_ascii_letter(c): out.append(c); continue
        base=ord(key[i%len(key)])-65; cycle=i//len(key); shift=(base+cycle*progression)%26
        out.append(shift_char(c,-shift if decrypt else shift)); i+=1
    return "".join(out)


def progressive_caesar(text:str,initial_shift:int,progression:int,period:int,decrypt:bool=False)->str:
    if period<1: raise ValueError("Period must be >=1.")
    out=[]; i=0
    for c in text:
        if not is_ascii_letter(c): out.append(c); continue
        shift=(initial_shift+(i//period)*progression)%26; out.append(shift_char(c,-shift if decrypt else shift)); i+=1
    return "".join(out)


# ---------- transposition ----------

def rail_fence(text: str, rails: int, decrypt: bool=False) -> str:
    if rails < 2: raise ValueError("Rails must be >=2.")
    if len(text) <= 1: return text
    pattern=list(range(rails))+list(range(rails-2,0,-1))
    idx=[pattern[i%len(pattern)] for i in range(len(text))]
    if not decrypt:
        return "".join(text[i] for r in range(rails) for i,x in enumerate(idx) if x==r)
    counts=[idx.count(r) for r in range(rails)]; rails_data=[]; pos=0
    for count in counts: rails_data.append(list(text[pos:pos+count])); pos+=count
    return "".join(rails_data[r].pop(0) for r in idx)


def columnar_encrypt(text:str,key:str)->str:
    clean_key=letters_only(key)
    if not clean_key: raise ValueError("Key required.")
    width=len(clean_key); rows=[text[i:i+width] for i in range(0,len(text),width)]; order=column_order(clean_key)
    return "".join(row[col] for col in order for row in rows if col<len(row))


def columnar_decrypt(text:str,key:str)->str:
    clean_key=letters_only(key)
    if not clean_key: raise ValueError("Key required.")
    n=len(text); width=len(clean_key); full,extra=divmod(n,width); lengths=[full+(1 if c<extra else 0) for c in range(width)]; order=column_order(clean_key)
    columns={}; pos=0
    for c in order: columns[c]=list(text[pos:pos+lengths[c]]); pos+=lengths[c]
    out=[]
    for r in range(full+(1 if extra else 0)):
        for c in range(width):
            if r<len(columns[c]): out.append(columns[c][r])
    return "".join(out)


def myszkowski_groups(key:str)->list[int]:
    clean=letters_only(key)
    if not clean: raise ValueError("Key required.")
    uniq=sorted(set(clean)); mapping={ch:i for i,ch in enumerate(uniq)}
    return [mapping[ch] for ch in clean]


def myszkowski_cipher(text:str,key:str,decrypt:bool=False)->str:
    groups=myszkowski_groups(key); width=len(groups); n=len(text)
    coords=[(r,c) for r in range((n+width-1)//width) for c in range(width) if r*width+c<n]
    read=[]
    for g in sorted(set(groups)):
        cols=[c for c,x in enumerate(groups) if x==g]
        if len(cols)==1:
            c=cols[0]; read.extend((r,c) for r in range((n+width-1)//width) if r*width+c<n)
        else:
            read.extend((r,c) for r in range((n+width-1)//width) for c in cols if r*width+c<n)
    if not decrypt:
        return "".join(text[r*width+c] for r,c in read)
    grid={coord:ch for coord,ch in zip(read,text)}
    return "".join(grid[c] for c in coords)


def route_cipher(text:str,width:int,decrypt:bool=False,snake:bool=False)->str:
    if width<2: raise ValueError("Width must be >=2.")
    height=(len(text)+width-1)//width; padded=text.ljust(width*height,"X")
    coords=[]
    for c in range(width):
        rows=range(height) if not snake or c%2==0 else range(height-1,-1,-1)
        coords.extend((r,c) for r in rows)
    if not decrypt:
        return "".join(padded[r*width+c] for r,c in coords)
    grid={coord:ch for coord,ch in zip(coords,padded)}
    return "".join(grid[(r,c)] for r in range(height) for c in range(width))


# ---------- polygraphic ----------

def prepare_playfair(text:str)->list[tuple[str,str]]:
    clean=letters_only(text).replace("J","I"); pairs=[]; i=0
    while i<len(clean):
        a=clean[i]; b=clean[i+1] if i+1<len(clean) else "X"
        if a==b: pairs.append((a,"X")); i+=1
        else: pairs.append((a,b)); i+=2
    return pairs


def playfair_cipher(text:str,key:str,decrypt:bool=False)->str:
    square=keyed_square25(key); pos={ch:divmod(i,5) for i,ch in enumerate(square)}; out=[]
    clean=letters_only(text).replace("J","I")
    pairs=[(clean[i],clean[i+1]) for i in range(0,len(clean),2)] if decrypt else prepare_playfair(text)
    if decrypt and len(clean)%2: raise ValueError("Playfair ciphertext length must be even.")
    for a,b in pairs:
        ra,ca=pos[a]; rb,cb=pos[b]
        if ra==rb:
            d=-1 if decrypt else 1; out.extend((square[ra*5+(ca+d)%5],square[rb*5+(cb+d)%5]))
        elif ca==cb:
            d=-1 if decrypt else 1; out.extend((square[((ra+d)%5)*5+ca],square[((rb+d)%5)*5+cb]))
        else: out.extend((square[ra*5+cb],square[rb*5+ca]))
    return "".join(out)


def two_square_cipher(text:str,left_key:str,right_key:str,decrypt:bool=False)->str:
    left=keyed_square25(left_key); right=keyed_square25(right_key); lp={c:divmod(i,5) for i,c in enumerate(left)}; rp={c:divmod(i,5) for i,c in enumerate(right)}
    clean=letters_only(text).replace("J","I")
    if not decrypt and len(clean)%2: clean+="X"
    if decrypt and len(clean)%2: raise ValueError("Ciphertext must have even length.")
    out=[]
    for i in range(0,len(clean),2):
        a,b=clean[i],clean[i+1]
        if decrypt:
            r1,c2=rp[a]; r2,c1=lp[b]; out.extend((left[r1*5+c1],right[r2*5+c2]))
        else:
            r1,c1=lp[a]; r2,c2=rp[b]; out.extend((right[r1*5+c2],left[r2*5+c1]))
    return "".join(out)


def four_square_cipher(text:str,key1:str,key2:str,decrypt:bool=False)->str:
    plain=ALPHABET25; s1=keyed_square25(key1); s2=keyed_square25(key2); pp={c:divmod(i,5) for i,c in enumerate(plain)}; p1={c:divmod(i,5) for i,c in enumerate(s1)}; p2={c:divmod(i,5) for i,c in enumerate(s2)}
    clean=letters_only(text).replace("J","I")
    if len(clean)%2: clean += "X" if not decrypt else ""
    if len(clean)%2: raise ValueError("Ciphertext must have even length.")
    out=[]
    for i in range(0,len(clean),2):
        a,b=clean[i],clean[i+1]
        if decrypt:
            ra,cb=p1[a]; rb,ca=p2[b]; out.extend((plain[ra*5+ca], plain[rb*5+cb]))
        else:
            ra,ca=pp[a]; rb,cb=pp[b]; out.extend((s1[ra*5+cb],s2[rb*5+ca]))
    return "".join(out)


def hill2_cipher(text:str,a:int,b:int,c:int,d:int,decrypt:bool=False)->str:
    matrix=[[a%26,b%26],[c%26,d%26]]; det=(a*d-b*c)%26
    if math.gcd(det,26)!=1: raise ValueError("Hill matrix is not invertible modulo 26.")
    if decrypt:
        inv=mod_inverse(det,26); matrix=[[(d*inv)%26,(-b*inv)%26],[(-c*inv)%26,(a*inv)%26]]
    clean=letters_only(text)
    if len(clean)%2: clean+="X"
    out=[]
    for i in range(0,len(clean),2):
        x,y=ord(clean[i])-65,ord(clean[i+1])-65; out.extend((chr(65+(matrix[0][0]*x+matrix[0][1]*y)%26),chr(65+(matrix[1][0]*x+matrix[1][1]*y)%26)))
    return "".join(out)


def determinant3(m):
    return m[0][0]*(m[1][1]*m[2][2]-m[1][2]*m[2][1])-m[0][1]*(m[1][0]*m[2][2]-m[1][2]*m[2][0])+m[0][2]*(m[1][0]*m[2][1]-m[1][1]*m[2][0])


def inverse_matrix3_mod26(m):
    det=determinant3(m)%26; inv_det=mod_inverse(det,26); cof=[[0]*3 for _ in range(3)]
    for r in range(3):
        for c in range(3):
            vals=[[m[rr][cc] for cc in range(3) if cc!=c] for rr in range(3) if rr!=r]; val=vals[0][0]*vals[1][1]-vals[0][1]*vals[1][0]
            cof[r][c]=((-val if (r+c)%2 else val)%26)
    adj=[[cof[c][r] for c in range(3)] for r in range(3)]
    return [[adj[r][c]*inv_det%26 for c in range(3)] for r in range(3)]


def hill3_cipher(text:str,key:str,decrypt:bool=False)->str:
    nums=[int(x)%26 for x in re.findall(r"-?\d+",key)]
    if len(nums)!=9: raise ValueError("Hill 3x3 key requires exactly 9 integers.")
    m=[nums[i:i+3] for i in range(0,9,3)]
    if math.gcd(determinant3(m)%26,26)!=1: raise ValueError("Hill matrix is not invertible modulo 26.")
    if decrypt: m=inverse_matrix3_mod26(m)
    clean=letters_only(text)
    while len(clean)%3: clean+="X"
    out=[]
    for i in range(0,len(clean),3):
        v=[ord(clean[i+j])-65 for j in range(3)]
        out.extend(chr(65+sum(m[r][c]*v[c] for c in range(3))%26) for r in range(3))
    return "".join(out)


# ---------- fractionation ----------

def polybius_cipher(text:str,key:str="",decrypt:bool=False)->str:
    square=keyed_square25(key)
    if decrypt:
        tokens=re.findall(r"[1-5]{2}",text); return "".join(square[(int(t[0])-1)*5+int(t[1])-1] for t in tokens)
    out=[]
    for c in letters_only(text).replace("J","I"):
        r,cx=divmod(square.index(c),5); out.append(f"{r+1}{cx+1}")
    return " ".join(out)


BACON26={chr(65+i):format(i,"05b").replace("0","a").replace("1","b") for i in range(26)}
BACON26_REV={v:k for k,v in BACON26.items()}


def bacon_cipher(text:str,decrypt:bool=False)->str:
    if decrypt:
        clean="".join(c.lower() for c in text if c.lower() in "ab"); return "".join(BACON26_REV.get(clean[i:i+5],"?") for i in range(0,len(clean)-4,5))
    return " ".join(BACON26[c] for c in letters_only(text))


def bifid_cipher(text:str,key:str,period:int=5,decrypt:bool=False)->str:
    square=keyed_square25(key); clean=letters_only(text).replace("J","I"); pos={c:divmod(i,5) for i,c in enumerate(square)}; out=[]
    for start in range(0,len(clean),period):
        chunk=clean[start:start+period]
        if decrypt:
            nums=[]
            for c in chunk:
                r,col=pos[c]; nums.extend((r,col))
            half=len(nums)//2; rows,cols=nums[:half],nums[half:]
            out.extend(square[rows[i]*5+cols[i]] for i in range(len(chunk)))
        else:
            rows=[]; cols=[]
            for c in chunk:
                r,col=pos[c]; rows.append(r); cols.append(col)
            nums=rows+cols
            out.extend(square[nums[i]*5+nums[i+1]] for i in range(0,len(nums),2))
    return "".join(out)


def trifid_maps(key:str):
    alphabet=keyed_alphabet(TRIFID_ALPHABET,key); coords={}; reverse={}
    for i,ch in enumerate(alphabet):
        a=i//9; b=(i%9)//3; c=i%3; coords[ch]=(a,b,c); reverse[(a,b,c)]=ch
    return alphabet,coords,reverse


def trifid_cipher(text:str,key:str,period:int=5,decrypt:bool=False)->str:
    _,coords,rev=trifid_maps(key); clean="".join(c for c in text.upper() if c in TRIFID_ALPHABET); out=[]
    for start in range(0,len(clean),period):
        chunk=clean[start:start+period]
        if decrypt:
            nums=[]
            for c in chunk: nums.extend(coords[c])
            n=len(chunk); rows=[nums[0:n],nums[n:2*n],nums[2*n:3*n]]
            out.extend(rev[(rows[0][i],rows[1][i],rows[2][i])] for i in range(n))
        else:
            nums=[]
            for axis in range(3): nums.extend(coords[c][axis] for c in chunk)
            out.extend(rev[tuple(nums[i:i+3])] for i in range(0,len(nums),3))
    return "".join(out)


def adfgx_fractionate(text:str,key:str,labels:str)->str:
    size=len(labels); alphabet=ALPHABET25 if size==5 else ALPHABET36; square=keyed_alphabet(alphabet,key); clean="".join(c for c in text.upper().replace("J","I") if c in alphabet); out=[]
    for c in clean:
        r,col=divmod(square.index(c),size); out.extend((labels[r],labels[col]))
    return "".join(out)


def adfgx_defractionate(text:str,key:str,labels:str)->str:
    size=len(labels); alphabet=ALPHABET25 if size==5 else ALPHABET36; square=keyed_alphabet(alphabet,key); clean="".join(c for c in text.upper() if c in labels)
    if len(clean)%2: raise ValueError("Fractionated text must have even length.")
    out=[]
    for i in range(0,len(clean),2): out.append(square[labels.index(clean[i])*size+labels.index(clean[i+1])])
    return "".join(out)


def adfg_cipher(text:str,square_key:str,transposition_key:str,labels:str,decrypt:bool=False)->str:
    return adfgx_defractionate(columnar_decrypt(text,transposition_key),square_key,labels) if decrypt else columnar_encrypt(adfgx_fractionate(text,square_key,labels),transposition_key)


MORSE = {
    "A":".-","B":"-...","C":"-.-.","D":"-..","E":".","F":"..-.","G":"--.","H":"....","I":"..","J":".---","K":"-.-","L":".-..","M":"--","N":"-.","O":"---","P":".--.","Q":"--.-","R":".-.","S":"...","T":"-","U":"..-","V":"...-","W":".--","X":"-..-","Y":"-.--","Z":"--..",
    "0":"-----","1":".----","2":"..---","3":"...--","4":"....-","5":".....","6":"-....","7":"--...","8":"---..","9":"----.",
}
MORSE_REVERSE={v:k for k,v in MORSE.items()}


def plaintext_to_morse_stream(text:str)->str:
    words=[]
    for word in text.upper().split():
        enc=[MORSE[c] for c in word if c in MORSE]
        if enc: words.append("x".join(enc))
    return "xx".join(words)


def morse_stream_to_plaintext(stream:str)->str:
    words=[]
    for word in stream.strip("x").split("xx"):
        if not word: continue
        letters=[]
        for symbol in word.split("x"):
            if symbol not in MORSE_REVERSE: raise ValueError(f"Invalid Morse sequence: {symbol}")
            letters.append(MORSE_REVERSE[symbol])
        words.append("".join(letters))
    return " ".join(words)


def pollux_cipher(text:str,dots:str="0346",dashes:str="278",separators:str="159",decrypt:bool=False)->str:
    combined=dots+dashes+separators
    if not dots or not dashes or not separators or len(set(combined))!=len(combined): raise ValueError("Pollux pools must be non-empty and non-overlapping.")
    if decrypt:
        mapping={**{c:"." for c in dots},**{c:"-" for c in dashes},**{c:"x" for c in separators}}; stream=[]
        for c in text:
            if c.isspace(): continue
            if c not in mapping: raise ValueError(f"Unknown Pollux symbol: {c}")
            stream.append(mapping[c])
        return morse_stream_to_plaintext("".join(stream))
    pools={".":dots,"-":dashes,"x":separators}; return "".join(secrets.choice(pools[c]) for c in plaintext_to_morse_stream(text))


MORBIT_PAIRS=["..",".-",".x","-.","--","-x","x.","x-","xx"]

def stable_keyword_ranks(keyword:str)->list[int]:
    keyword=letters_only(keyword)
    if not keyword: raise ValueError("Keyword required.")
    order=sorted(range(len(keyword)),key=lambda i:(keyword[i],i)); ranks=[0]*len(keyword)
    for rank,index in enumerate(order,1): ranks[index]=rank
    return ranks


def morbit_cipher(text:str,key:str,decrypt:bool=False)->str:
    clean=key.strip(); perm=[int(c) for c in clean] if len(clean)==9 and set(clean)==set("123456789") else stable_keyword_ranks(clean)
    if len(perm)!=9 or sorted(perm)!=list(range(1,10)): raise ValueError("Morbit key must be 9 letters or permutation 123456789.")
    if decrypt:
        d2p={str(perm[i]):MORBIT_PAIRS[i] for i in range(9)}; digits=re.sub(r"\s+","",text)
        try: stream="".join(d2p[d] for d in digits)
        except KeyError as exc: raise ValueError(f"Invalid Morbit digit: {exc.args[0]}") from exc
        for candidate in ([stream[:-1],stream] if stream.endswith("x") else [stream]):
            try: return morse_stream_to_plaintext(candidate)
            except ValueError: pass
        raise ValueError("Ciphertext does not decode into valid Morse.")
    stream=plaintext_to_morse_stream(text)
    if len(stream)%2: stream+="x"
    p2d={MORBIT_PAIRS[i]:str(perm[i]) for i in range(9)}
    return "".join(p2d[stream[i:i+2]] for i in range(0,len(stream),2))


# ---------- advanced ----------

def quagmire_cipher(text:str,variant:str,indicator:str,key1:str="",key2:str="",decrypt:bool=False)->str:
    variant=variant.upper(); indicator=letters_only(indicator)
    if not indicator: raise ValueError("Indicator key required.")
    if variant=="I": plain=keyed_alphabet(ALPHABET,key1); cipher=ALPHABET
    elif variant=="II": plain=ALPHABET; cipher=keyed_alphabet(ALPHABET,key1)
    elif variant=="III": plain=cipher=keyed_alphabet(ALPHABET,key1)
    elif variant=="IV": plain=keyed_alphabet(ALPHABET,key1); cipher=keyed_alphabet(ALPHABET,key2)
    else: raise ValueError("Variant must be I, II, III or IV.")
    plain_a=plain.index("A"); out=[]; ki=0
    for ch in text:
        if not is_ascii_letter(ch): out.append(ch); continue
        anchor=cipher.index(indicator[ki%len(indicator)])
        if decrypt:
            relative=(cipher.index(ch.upper())-anchor)%26; value=plain[(plain_a+relative)%26]
        else:
            relative=(plain.index(ch.upper())-plain_a)%26; value=cipher[(anchor+relative)%26]
        out.append(value.lower() if ch.islower() else value); ki+=1
    return "".join(out)


def parse_homophonic_key(text:str):
    enc={}; dec={}
    for assignment in [x.strip() for x in text.split(";") if x.strip()]:
        if "=" not in assignment: raise ValueError(f"Invalid mapping: {assignment}")
        letter,values=assignment.split("=",1); letter=letter.strip().upper()
        if len(letter)!=1 or letter not in ALPHABET: raise ValueError(f"Invalid plaintext letter: {letter}")
        symbols=[x.strip() for x in values.split(",") if x.strip()]
        if not symbols: raise ValueError(f"{letter} has no homophones.")
        enc[letter]=symbols
        for symbol in symbols:
            if symbol in dec: raise ValueError(f"Duplicate homophone: {symbol}")
            dec[symbol]=letter
    return enc,dec


def homophonic_cipher(text:str,key:str,decrypt:bool=False)->str:
    enc,dec=parse_homophonic_key(key)
    if decrypt:
        out=[]
        for token in text.split():
            if token=="/": out.append(" "); continue
            if token not in dec: raise ValueError(f"Unknown homophone: {token}")
            out.append(dec[token])
        return "".join(out)
    out=[]
    for c in text.upper():
        if c in ALPHABET:
            if c not in enc: raise ValueError(f"No mapping for {c}.")
            out.append(secrets.choice(enc[c]))
        elif c.isspace(): out.append("/")
    return " ".join(out)


# ---------- commands ----------

@classical_substitution.command(name="caesar", description="Caesar shift cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_caesar(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,shift:app_commands.Range[int,0,25]=3): await send_text_result(i,caesar_cipher(text,shift,action=="decrypt"))

@classical_substitution.command(name="atbash", description="Atbash substitution cipher.")
async def c_atbash(i:discord.Interaction,text:str=DEFAULT_CIPHER_TEXT): await send_text_result(i,atbash_cipher(text))

@classical_substitution.command(name="affine", description="Affine substitution cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_affine(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,a:int=5,b:int=8):
    try: result=affine_cipher(text,a,b,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_substitution.command(name="keyword", description="Keyword monoalphabetic substitution.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_keyword(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="SECRET"): await send_text_result(i,mono_substitution(text,keyed_alphabet(ALPHABET,key or "SECRET"),action=="decrypt"))

@classical_substitution.command(name="custom", description="Custom 26-letter substitution alphabet.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_custom(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,alphabet:str=DEFAULT_SUBSTITUTION_ALPHABET):
    try: result=mono_substitution(text,alphabet,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_substitution.command(name="bacon", description="Bacon A/B encoding.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_bacon(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT): await send_text_result(i,bacon_cipher(text,action=="decrypt"))


@classical_poly.command(name="vigenere", description="Vigenere cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_vigenere(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="LEMON"):
    try: result=vigenere_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="beaufort", description="Reciprocal Beaufort cipher.")
async def c_beaufort(i:discord.Interaction,text:str=DEFAULT_CIPHER_TEXT,key:str="FORTIFICATION"):
    try: result=beaufort_cipher(text,key)
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="variant_beaufort", description="Variant Beaufort cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_variant_beaufort(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="LEMON"):
    try: result=beaufort_cipher(text,key,True,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="porta", description="Porta cipher (reciprocal).")
async def c_porta(i:discord.Interaction,text:str=DEFAULT_CIPHER_TEXT,key:str="KEY"):
    try: result=porta_cipher(text,key)
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="autokey", description="Plaintext-autokey Vigenere.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_autokey(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="QUEENLY"):
    try: result=autokey_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="gronsfeld", description="Gronsfeld numeric-key cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_gronsfeld(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="31415"):
    try: result=gronsfeld_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="running_key", description="Non-repeating running-key Vigenere.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_running(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="THERIVERFLOWSFOREVER"):
    try: result=running_key_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="interrupted_vigenere", description="Vigenere key restarts on whitespace.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_interrupt(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="LEMON"):
    try: result=interrupted_vigenere(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="progressive", description="Progressive-key Vigenere.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_prog(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="LEMON",progression:app_commands.Range[int,1,25]=1):
    try: result=progressive_vigenere(text,key,progression,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="progressive_caesar", description="Caesar shift changes periodically.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_prog_caesar(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,initial_shift:app_commands.Range[int,0,25]=3,progression:app_commands.Range[int,1,25]=1,period:app_commands.Range[int,1,100]=1): await send_text_result(i,progressive_caesar(text,initial_shift,progression,period,action=="decrypt"))


@classical_transposition.command(name="rail_fence", description="Rail Fence transposition.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_rail(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,rails:app_commands.Range[int,2,100]=3): await send_text_result(i,rail_fence(text,rails,action=="decrypt"))

@classical_transposition.command(name="columnar", description="Columnar transposition.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_columnar(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="ZEBRAS"):
    try: result=columnar_decrypt(text,key) if action=="decrypt" else columnar_encrypt(text,key)
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_transposition.command(name="double_columnar", description="Double columnar transposition using two keys.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_double_col(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key1:str="ZEBRAS",key2:str="STRIPE"):
    try: result=columnar_decrypt(columnar_decrypt(text,key2),key1) if action=="decrypt" else columnar_encrypt(columnar_encrypt(text,key1),key2)
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_transposition.command(name="myszkowski", description="Myszkowski transposition.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_mysz(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="BANANA"):
    try: result=myszkowski_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_transposition.command(name="route", description="Column route transposition.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_route(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,width:app_commands.Range[int,2,100]=5,snake:bool=False): await send_text_result(i,route_cipher(text,width,action=="decrypt",snake))


@classical_polygraphic.command(name="playfair", description="Playfair digraph cipher (I/J combined).")
@app_commands.choices(action=ACTION_CHOICES)
async def c_playfair(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="MONARCHY"):
    try: result=playfair_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_polygraphic.command(name="two_square", description="Two-Square digraph cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_twosquare(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,left_key:str="EXAMPLE",right_key:str="KEYWORD"):
    try: result=two_square_cipher(text,left_key,right_key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_polygraphic.command(name="four_square", description="Four-Square digraph cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_foursquare(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key1:str="EXAMPLE",key2:str="KEYWORD"): await send_text_result(i,four_square_cipher(text,key1,key2,action=="decrypt"))

@classical_polygraphic.command(name="hill2", description="2x2 Hill cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_hill2(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,a:int=3,b:int=3,c:int=2,d:int=5):
    try: result=hill2_cipher(text,a,b,c,d,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_polygraphic.command(name="hill3", description="3x3 Hill cipher. Key is 9 integers.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_hill3(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="6 24 1 13 16 10 20 17 15"):
    try: result=hill3_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


@classical_fractionation.command(name="polybius", description="Keyed 5x5 Polybius square.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_polybius(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str=""):
    try: result=polybius_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_fractionation.command(name="bifid", description="Bifid fractionation cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_bifid(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="FORTIFICATION",period:app_commands.Range[int,1,100]=5): await send_text_result(i,bifid_cipher(text,key,period,action=="decrypt"))

@classical_fractionation.command(name="trifid", description="Trifid fractionation cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_trifid(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="FORTIFICATION",period:app_commands.Range[int,1,100]=5): await send_text_result(i,trifid_cipher(text,key,period,action=="decrypt"))

@classical_fractionation.command(name="adfgx", description="ADFGX fractionation + columnar transposition.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_adfgx(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,square_key:str="BATTLE",transposition_key:str="CARGO"):
    try: result=adfg_cipher(text,square_key,transposition_key,"ADFGX",action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_fractionation.command(name="adfgvx", description="ADFGVX fractionation + columnar transposition.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_adfgvx(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,square_key:str="BATTLE",transposition_key:str="CARGO"):
    try: result=adfg_cipher(text,square_key,transposition_key,"ADFGVX",action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


@classical_morse.command(name="pollux", description="Homophonic Morse-based Pollux cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_pollux(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,dots:str="0346",dashes:str="278",separators:str="159"):
    try: result=pollux_cipher(text,dots,dashes,separators,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_morse.command(name="morbit", description="Paired-Morse Morbit cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_morbit(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="123456789"):
    try: result=morbit_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


QUAGMIRE_CHOICES=[app_commands.Choice(name=f"Quagmire {v}",value=v) for v in ("I","II","III","IV")]
@classical_advanced.command(name="quagmire", description="Quagmire I-IV.")
@app_commands.choices(action=ACTION_CHOICES,variant=QUAGMIRE_CHOICES)
async def c_quagmire(i:discord.Interaction,action:str="encrypt",variant:str="I",text:str=DEFAULT_CIPHER_TEXT,indicator:str="KEY",key1:str="SECRET",key2:str="CIPHER"):
    try: result=quagmire_cipher(text,variant,indicator,key1,key2,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_advanced.command(name="homophonic", description="Configurable homophonic substitution.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_homophonic(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str=DEFAULT_HOMOPHONIC_KEY):
    try: result=homophonic_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


bot.tree.add_command(classical)


# ============================================================
# HISTORICAL / MACHINE CIPHERS
# ============================================================

# ---------- Alberti / Jefferson / M-94 ----------

def alberti_cipher(text:str,inner_alphabet:str,offset:int=0,step_every:int=1,step_size:int=1,decrypt:bool=False)->str:
    inner=inner_alphabet.upper()
    if len(inner)!=26 or set(inner)!=set(ALPHABET): raise ValueError("Inner alphabet must be a permutation of A-Z.")
    if step_every<1: raise ValueError("step_every must be >=1.")
    out=[]; count=0; pos=offset%26
    for ch in text:
        if not is_ascii_letter(ch): out.append(ch); continue
        rotated=inner[pos:]+inner[:pos]
        source,target=(rotated,ALPHABET) if decrypt else (ALPHABET,rotated)
        value=target[source.index(ch.upper())]; out.append(value.lower() if ch.islower() else value)
        count+=1
        if count%step_every==0: pos=(pos+step_size)%26
    return "".join(out)


def parse_disks(text:str,required:Optional[int]=None)->list[str]:
    disks=[x.strip().upper() for x in text.split("|") if x.strip()]
    if required is not None and len(disks)!=required: raise ValueError(f"Exactly {required} disks are required.")
    if not disks: raise ValueError("At least one disk is required.")
    for disk in disks:
        if len(disk)!=26 or set(disk)!=set(ALPHABET): raise ValueError("Every disk must be a permutation of A-Z.")
    return disks


def jefferson_cipher(text:str,disks_text:str,row_offset:int,decrypt:bool=False,required:Optional[int]=None)->str:
    disks=parse_disks(disks_text,required); clean=letters_only(text)
    if len(clean)>len(disks): raise ValueError(f"Text may contain at most {len(disks)} letters for this cylinder setting.")
    offset=(-row_offset if decrypt else row_offset)%26; out=[]
    for i,ch in enumerate(clean):
        disk=disks[i]; index=disk.index(ch); out.append(disk[(index+offset)%26])
    return "".join(out)


@classical_machines.command(name="alberti", description="Configurable Alberti-style cipher disk.")
@app_commands.choices(action=ACTION_CHOICES)
async def m_alberti(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,inner_alphabet:str=DEFAULT_ALBERTI_ALPHABET,offset:app_commands.Range[int,0,25]=0,step_every:app_commands.Range[int,1,100]=1,step_size:app_commands.Range[int,1,25]=1):
    try: result=alberti_cipher(text,inner_alphabet,offset,step_every,step_size,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_machines.command(name="jefferson", description="Jefferson cylinder using user-supplied disk alphabets.")
@app_commands.choices(action=ACTION_CHOICES)
async def m_jefferson(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,disks:str=DEFAULT_DEMO_DISKS,row_offset:app_commands.Range[int,1,25]=6):
    try: result=jefferson_cipher(text,disks,row_offset,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_machines.command(name="m94", description="M-94 style 25-disk cylinder using supplied disk alphabets.")
@app_commands.choices(action=ACTION_CHOICES)
async def m_m94(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,disks:str=DEFAULT_DEMO_DISKS,row_offset:app_commands.Range[int,1,25]=6):
    try: result=jefferson_cipher(text,disks,row_offset,action=="decrypt",25)
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


# ---------- Enigma I / M3 / M4 ----------

ENIGMA_ROTORS = {
    "I": ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"),
    "II": ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
    "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"),
    "IV": ("ESOVPZJAYQUIRHXLNFTGKDCMWB", "J"),
    "V": ("VZBRGITYUPSDNHLXAWMJQOFECK", "Z"),
    "VI": ("JPGVOUMFYQBENHZRDKASXLICTW", "ZM"),
    "VII": ("NZJHGRCXMYSWBOUFAIVLPEKQDT", "ZM"),
    "VIII": ("FKQHTLXOCBJSPDZRAMEWNIUYGV", "ZM"),
    "BETA": ("LEYJVCNIXWPBQMDRTAKZGFUHOS", ""),
    "GAMMA": ("FSOKANUERHMBTIYCWLQPZXVGJD", ""),
}
ENIGMA_REFLECTORS = {
    "B": "YRUHQSLDPXNGOKMIEBFZCWVJAT",
    "C": "FVPJIAOYEDRZXWGCTKUQSBNMHL",
    "B_THIN": "ENKQAUYWJICOPBLMDXZVFTHRGS",
    "C_THIN": "RDOBJNTKVEHMLFCWZAXGYIPSUQ",
}

class EnigmaRotor:
    def __init__(self,name:str,position:str="A",ring:int=1):
        if name not in ENIGMA_ROTORS: raise ValueError(f"Unknown rotor {name}.")
        wiring,notches=ENIGMA_ROTORS[name]; self.name=name; self.wiring=wiring; self.inverse="".join(chr(65+wiring.index(chr(65+i))) for i in range(26)); self.notches=notches
        if len(position)!=1 or position.upper() not in ALPHABET: raise ValueError("Rotor position must be A-Z.")
        if not 1<=ring<=26: raise ValueError("Ring setting must be 1-26.")
        self.position=ord(position.upper())-65; self.ring=ring-1
    def at_notch(self): return chr(65+self.position) in self.notches
    def step(self): self.position=(self.position+1)%26
    def forward(self,x:int)->int:
        shifted=(x+self.position-self.ring)%26; mapped=ord(self.wiring[shifted])-65; return (mapped-self.position+self.ring)%26
    def reverse(self,x:int)->int:
        shifted=(x+self.position-self.ring)%26; mapped=ord(self.inverse[shifted])-65; return (mapped-self.position+self.ring)%26


def parse_plugboard(text:str)->dict[str,str]:
    mapping={c:c for c in ALPHABET}; used=set(); tokens=re.findall(r"[A-Za-z]{2}",text.upper())
    if len(tokens)>13: raise ValueError("Plugboard allows at most 13 pairs.")
    for pair in tokens:
        a,b=pair
        if a==b or a in used or b in used: raise ValueError("Plugboard pairs must use each letter at most once.")
        used.update((a,b)); mapping[a]=b; mapping[b]=a
    return mapping


def parse_int_list(text:str,count:int,default:int=1)->list[int]:
    values=[int(x) for x in re.findall(r"-?\d+",str(text or ""))]
    if not values:
        values=[default]*count
    elif len(values)==1 and count>1:
        values=values*count
    elif len(values)!=count:
        raise ValueError(
            f"This setup needs {count} ring values, but {len(values)} were supplied. "
            f"Use one number to apply it to every rotor, or provide exactly {count} numbers."
        )
    if any(not 1<=x<=26 for x in values):
        raise ValueError("Ring settings must be between 1 and 26.")
    return values


def normalize_enigma_defaults(model:str,rotors:str,reflector:str,rings:str,positions:str):
    model=(model or "M3").strip().upper()
    if model not in {"I","M3","M4"}:
        raise ValueError("Model must be I, M3 or M4.")

    raw_rotors=(rotors or "").strip()
    if not raw_rotors or raw_rotors.upper()=="AUTO":
        rotor_names=["BETA","I","II","III"] if model=="M4" else ["I","II","III"]
    else:
        rotor_names=[x.upper() for x in re.findall(r"[A-Za-z_]+",raw_rotors)]

    count=len(rotor_names)
    if count not in {3,4}:
        raise ValueError("Enigma needs 3 rotors for I/M3 or 4 rotors for M4.")

    raw_reflector=(reflector or "").strip().upper()
    if not raw_reflector or raw_reflector=="AUTO":
        reflector_name="B_THIN" if model=="M4" else "B"
    else:
        reflector_name=raw_reflector

    ring_values=parse_int_list(rings,count,1)

    pos=letters_only(positions or "")
    if not pos:
        pos="A"*count
    elif len(pos)==1 and count>1:
        pos=pos*count
    elif len(pos)!=count:
        raise ValueError(
            f"This setup needs {count} rotor positions. Use one letter for every rotor "
            f"or provide exactly {count} letters."
        )

    return model,rotor_names,reflector_name,ring_values,pos


class EnigmaMachine:
    def __init__(self,model:str,rotor_names:list[str],reflector:str,rings:list[int],positions:str,plugboard:str=""):
        model=model.upper(); rotor_names=[r.upper() for r in rotor_names]; positions=letters_only(positions)
        if model=="I":
            if len(rotor_names)!=3 or any(r not in {"I","II","III","IV","V"} for r in rotor_names): raise ValueError("Enigma I needs 3 rotors from I-V.")
            if reflector not in {"B","C"}: raise ValueError("Enigma I reflector must be B or C.")
        elif model=="M3":
            if len(rotor_names)!=3 or any(r not in {"I","II","III","IV","V","VI","VII","VIII"} for r in rotor_names): raise ValueError("M3 needs 3 rotors from I-VIII.")
            if reflector not in {"B","C"}: raise ValueError("M3 reflector must be B or C.")
        elif model=="M4":
            if len(rotor_names)!=4 or rotor_names[0] not in {"BETA","GAMMA"} or any(r not in {"I","II","III","IV","V","VI","VII","VIII"} for r in rotor_names[1:]): raise ValueError("M4 needs BETA/GAMMA plus 3 rotors I-VIII.")
            if reflector not in {"B_THIN","C_THIN"}: raise ValueError("M4 needs B_THIN or C_THIN reflector.")
        else: raise ValueError("Model must be I, M3 or M4.")
        if len(rings)!=len(rotor_names) or len(positions)!=len(rotor_names): raise ValueError("Rings/positions count must match rotor count.")
        self.model=model; self.rotors=[EnigmaRotor(n,p,r) for n,p,r in zip(rotor_names,positions,rings)]; self.reflector=ENIGMA_REFLECTORS[reflector]; self.plug=parse_plugboard(plugboard)
    def step_rotors(self):
        moving=self.rotors[-3:]; left,middle,right=moving
        middle_notch=middle.at_notch(); right_notch=right.at_notch()
        if middle_notch: left.step()
        if middle_notch or right_notch: middle.step()
        right.step()
    def transform(self,text:str)->str:
        out=[]
        for ch in text:
            if not is_ascii_letter(ch): out.append(ch); continue
            self.step_rotors(); x=ord(self.plug[ch.upper()])-65
            for rotor in reversed(self.rotors): x=rotor.forward(x)
            x=ord(self.reflector[x])-65
            for rotor in self.rotors: x=rotor.reverse(x)
            value=self.plug[chr(65+x)]; out.append(value.lower() if ch.islower() else value)
        return "".join(out)


@classical_machines.command(name="enigma", description="Enigma I/M3/M4 simulation; encryption and decryption are reciprocal.")
async def m_enigma(i:discord.Interaction,text:str=DEFAULT_CIPHER_TEXT,model:str="M3",rotors:str="AUTO",reflector:str="AUTO",rings:str="",positions:str="",plugboard:str=""):
    try:
        model_name,rotor_names,reflector_name,ring_values,pos=normalize_enigma_defaults(model,rotors,reflector,rings,positions)
        machine=EnigmaMachine(model_name,rotor_names,reflector_name,ring_values,pos,plugboard)
        result=machine.transform(text)
    except ValueError as e:
        await routed_send(i, str(e), ephemeral=True)
        return
    await send_text_result(i,result)


# ---------- M-209 ----------
M209_WHEELS=["ABCDEFGHIJKLMNOPQRSTUVWXYZ","ABCDEFGHIJKLMNOPQRSTUVXYZ","ABCDEFGHIJKLMNOPQRSTUVX","ABCDEFGHIJKLMNOPQRSTU","ABCDEFGHIJKLMNOPQRS","ABCDEFGHIJKLMNOPQ"]
M209_ACTIVE_OFFSETS=[15,14,13,12,11,10]


def parse_m209_pins(text:str)->list[set[str]]:
    groups=[g.strip().upper() for g in text.split("|")]
    if len(groups)!=6: raise ValueError("Pins must contain six groups separated by |.")
    result=[]
    for alpha,group in zip(M209_WHEELS,groups):
        active={c for c in group if c in alpha}; result.append(active)
    return result


def parse_m209_lugs(text:str)->list[tuple[int,int]]:
    bars=[]
    for token in re.split(r"[;,\s]+",text.strip()):
        if not token: continue
        m=re.fullmatch(r"([0-6])-([0-6])(?:\*(\d+))?",token)
        if not m: raise ValueError(f"Invalid lug token: {token}")
        pair=(int(m.group(1)),int(m.group(2))); bars.extend([pair]*int(m.group(3) or 1))
    if len(bars)!=27: raise ValueError(f"M-209 requires exactly 27 lug bars; got {len(bars)}.")
    return bars


class M209Machine:
    def __init__(self,pins_text:str,lugs_text:str,key:str):
        self.pins=parse_m209_pins(pins_text); self.lugs=parse_m209_lugs(lugs_text); key=letters_only(key)
        if len(key)!=6: raise ValueError("M-209 starting key must contain 6 letters.")
        self.pos=[]
        for alpha,ch in zip(M209_WHEELS,key):
            if ch not in alpha: raise ValueError(f"Starting letter {ch} is not present on its wheel.")
            self.pos.append(alpha.index(ch))
    def active(self,index:int)->bool:
        alpha=M209_WHEELS[index]; letter=alpha[(self.pos[index]+M209_ACTIVE_OFFSETS[index])%len(alpha)]; return letter in self.pins[index]
    def displacement(self)->int:
        active=[self.active(i) for i in range(6)]; total=0
        for a,b in self.lugs:
            engages=(a and active[a-1]) or (b and active[b-1])
            if engages: total+=1
        return total
    def step(self):
        for i,alpha in enumerate(M209_WHEELS): self.pos[i]=(self.pos[i]+1)%len(alpha)
    def transform(self,text:str,spaces_as_z:bool=False,group_five:bool=False)->str:
        clean=text.upper().replace(" ","Z") if spaces_as_z else text.upper(); out=[]
        for ch in clean:
            if ch not in ALPHABET:
                if not group_five: out.append(ch)
                continue
            p=ord(ch)-65; c=(25-p+self.displacement())%26; out.append(chr(65+c)); self.step()
        raw="".join(out)
        if group_five: return " ".join(raw[i:i+5] for i in range(0,len(raw),5))
        return raw


@classical_machines.command(name="m209", description="Hagelin M-209 reciprocal pin-and-lug simulation.")
async def m_m209(i:discord.Interaction,text:str=DEFAULT_CIPHER_TEXT,pins:str="A|B|C|D|E|F",lugs:str="1-2*5 2-3*5 3-4*5 4-5*4 5-6*4 1-6*4",key:str="AAAAAA",spaces_as_z:bool=False,group_five:bool=False):
    try: result=M209Machine(pins,lugs,key).transform(text,spaces_as_z,group_five)
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


# ---------- Chaocipher ----------
CHAOCIPHER_DEFAULT_LEFT="HXUCZVAMDSLKPEFJRIGTWOBNYQ"
CHAOCIPHER_DEFAULT_RIGHT="PTLNBQDEOYSFAVZKGJRIHWXUMC"


def chaocipher_permute(left:str,right:str,index:int)->tuple[str,str]:
    left=left[index:]+left[:index]; right=right[index:]+right[:index]
    ch=left[1]; left=left[:1]+left[2:14]+ch+left[14:]
    right=right[1:]+right[:1]; ch=right[2]; right=right[:2]+right[3:14]+ch+right[14:]
    return left,right


def chaocipher_cipher(text:str,left:str=CHAOCIPHER_DEFAULT_LEFT,right:str=CHAOCIPHER_DEFAULT_RIGHT,decrypt:bool=False)->str:
    left=left.upper(); right=right.upper()
    if len(left)!=26 or set(left)!=set(ALPHABET) or len(right)!=26 or set(right)!=set(ALPHABET): raise ValueError("Both Chaocipher alphabets must be A-Z permutations.")
    out=[]
    for ch in text:
        if not is_ascii_letter(ch): out.append(ch); continue
        index=(left if decrypt else right).index(ch.upper()); value=(right if decrypt else left)[index]; out.append(value.lower() if ch.islower() else value); left,right=chaocipher_permute(left,right,index)
    return "".join(out)


@classical_machines.command(name="chaocipher", description="Chaocipher with continuously permuted alphabets.")
@app_commands.choices(action=ACTION_CHOICES)
async def m_chaocipher(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,left:str=CHAOCIPHER_DEFAULT_LEFT,right:str=CHAOCIPHER_DEFAULT_RIGHT):
    try: result=chaocipher_cipher(text,left,right,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


# ---------- Lorenz SZ40 basic stepping ----------
LORENZ_LENGTHS=[43,47,51,53,59,37,61,41,31,29,26,23]
LORENZ_NAMES=["PSI1","PSI2","PSI3","PSI4","PSI5","MU37","MU61","CHI1","CHI2","CHI3","CHI4","CHI5"]
DEFAULT_LORENZ_PINS="|".join(
    "".join("1" if (index + wheel) % 3 == 0 else "0" for index in range(length))
    for wheel,length in enumerate(LORENZ_LENGTHS)
)
DEFAULT_LORENZ_POSITIONS=" ".join("1" for _ in LORENZ_LENGTHS)
ITA2_LETTERS={0:"",1:"E",2:"\n",3:"A",4:" ",5:"S",6:"I",7:"U",8:"\r",9:"D",10:"R",11:"J",12:"N",13:"F",14:"C",15:"K",16:"T",17:"Z",18:"L",19:"W",20:"H",21:"Y",22:"P",23:"Q",24:"O",25:"B",26:"G",27:"",28:"M",29:"X",30:"V",31:""}
ITA2_FIGURES={0:"",1:"3",2:"\n",3:"-",4:" ",5:"'",6:"8",7:"7",8:"\r",9:"$",10:"4",11:"\a",12:",",13:"!",14:":",15:"(",16:"5",17:'"',18:")",19:"2",20:"#",21:"6",22:"0",23:"1",24:"9",25:"?",26:"&",27:"",28:".",29:"/",30:";",31:""}
LTRS=31; FIGS=27
ITA2_ENCODE_LETTERS={v:k for k,v in ITA2_LETTERS.items() if v}; ITA2_ENCODE_FIGURES={v:k for k,v in ITA2_FIGURES.items() if v}


def ita2_encode(text:str)->list[int]:
    mode="L"; out=[]
    for ch in text.upper():
        if ch in ITA2_ENCODE_LETTERS:
            if mode!="L": out.append(LTRS); mode="L"
            out.append(ITA2_ENCODE_LETTERS[ch])
        elif ch in ITA2_ENCODE_FIGURES:
            if mode!="F": out.append(FIGS); mode="F"
            out.append(ITA2_ENCODE_FIGURES[ch])
    return out


def ita2_decode(values:list[int])->str:
    mode="L"; out=[]
    for v in values:
        if v==LTRS: mode="L"; continue
        if v==FIGS: mode="F"; continue
        out.append((ITA2_LETTERS if mode=="L" else ITA2_FIGURES).get(v,""))
    return "".join(out)


def parse_lorenz_pins(text:str)->list[list[int]]:
    groups=[g.strip() for g in text.split("|")]
    if len(groups)!=12: raise ValueError("Lorenz pins require 12 groups separated by |.")
    result=[]
    for name,length,group in zip(LORENZ_NAMES,LORENZ_LENGTHS,groups):
        filtered=[1 if c in "xX1" else 0 for c in group if c in "xX1.0"]
        if len(filtered)!=length: raise ValueError(f"{name} requires exactly {length} pin positions.")
        result.append(filtered)
    return result


class LorenzSZ40:
    def __init__(self,pins_text:str,positions:str):
        self.pins=parse_lorenz_pins(pins_text)
        vals=[int(x) for x in re.findall(r"\d+",str(positions or ""))]
        if not vals:
            vals=[1]*12
        elif len(vals)==1:
            vals=vals*12
        elif len(vals)!=12:
            raise ValueError(
                f"Lorenz uses 12 wheel positions; {len(vals)} were supplied. "
                "Use one number for every wheel or provide all 12 positions."
            )
        self.pos=[]
        for v,length in zip(vals,LORENZ_LENGTHS):
            if not 1<=v<=length: raise ValueError("Lorenz position outside wheel length.")
            self.pos.append(v-1)
    def key_value(self)->int:
        value=0
        for bit in range(5): value|=((self.pins[bit][self.pos[bit]]^self.pins[7+bit][self.pos[7+bit]])<<bit)
        return value
    def step(self):
        mu37_active=self.pins[5][self.pos[5]]; mu61_active=self.pins[6][self.pos[6]]
        for i in range(7,12): self.pos[i]=(self.pos[i]+1)%LORENZ_LENGTHS[i]
        self.pos[6]=(self.pos[6]+1)%LORENZ_LENGTHS[6]
        if mu61_active: self.pos[5]=(self.pos[5]+1)%LORENZ_LENGTHS[5]
        if mu37_active:
            for i in range(5): self.pos[i]=(self.pos[i]+1)%LORENZ_LENGTHS[i]
    def crypt_values(self,values:list[int])->list[int]:
        out=[]
        for value in values: out.append(value^self.key_value()); self.step()
        return out


def lorenz_encrypt(text:str,pins:str,positions:str)->str:
    values=LorenzSZ40(pins,positions).crypt_values(ita2_encode(text)); return " ".join(f"{v:02X}" for v in values)


def lorenz_decrypt(text:str,pins:str,positions:str)->str:
    tokens=re.findall(r"[0-9A-Fa-f]{2}",text); values=[int(t,16) for t in tokens]
    if any(v>31 for v in values): raise ValueError("Lorenz ciphertext values must be 00-1F.")
    return ita2_decode(LorenzSZ40(pins,positions).crypt_values(values))


@classical_machines.command(name="lorenz_encrypt", description="Lorenz SZ40 basic stepping: plaintext to 5-bit hex ciphertext.")
async def m_lorenz_enc(i:discord.Interaction,text:str=DEFAULT_CIPHER_TEXT,pins:str=DEFAULT_LORENZ_PINS,positions:str=DEFAULT_LORENZ_POSITIONS):
    try: result=lorenz_encrypt(text,pins,positions)
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_machines.command(name="lorenz_decrypt", description="Lorenz SZ40 basic stepping: 5-bit hex ciphertext to plaintext.")
async def m_lorenz_dec(i:discord.Interaction,text:str="00 00 00 00 00",pins:str=DEFAULT_LORENZ_PINS,positions:str=DEFAULT_LORENZ_POSITIONS):
    try: result=lorenz_decrypt(text,pins,positions)
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


# ---------- Typex configurable core ----------
class TypexRotor:
    def __init__(self,wiring:str,position:str="A",ring:str="A",notches:str="",reversed_insert:bool=False):
        wiring=wiring.upper()
        if len(wiring)!=26 or set(wiring)!=set(ALPHABET): raise ValueError("Typex rotor wiring must be an A-Z permutation.")
        if reversed_insert: wiring=wiring[::-1].translate(str.maketrans(ALPHABET,ALPHABET[::-1]))
        self.wiring=wiring; self.inverse="".join(chr(65+wiring.index(chr(65+i))) for i in range(26)); self.position=ALPHABET.index(position.upper()); self.ring=ALPHABET.index(ring.upper()); self.notches=set(letters_only(notches))
    def at_notch(self): return chr(65+self.position) in self.notches
    def step(self): self.position=(self.position+1)%26
    def forward(self,x): s=(x+self.position-self.ring)%26; m=ord(self.wiring[s])-65; return (m-self.position+self.ring)%26
    def reverse(self,x): s=(x+self.position-self.ring)%26; m=ord(self.inverse[s])-65; return (m-self.position+self.ring)%26


def parse_typex_rotors(text:str,positions:str,rings:str,reversed_mask:str)->list[TypexRotor]:
    specs=[x.strip() for x in text.split("|") if x.strip()]
    positions=letters_only(positions); rings=letters_only(rings)
    if len(specs)!=5 or len(positions)!=5 or len(rings)!=5 or len(reversed_mask)!=5 or set(reversed_mask)-{"0","1"}: raise ValueError("Typex requires five rotors, five positions/rings, and a 5-bit reversed mask.")
    rotors=[]
    for idx,spec in enumerate(specs):
        if "<" in spec: wiring,notches=spec.split("<",1)
        else: wiring,notches=spec,""
        rotors.append(TypexRotor(wiring.strip(),positions[idx],rings[idx],notches.strip(),reversed_mask[idx]=="1"))
    return rotors


def typex_reflector(pairs:str)->dict[str,str]:
    mapping=parse_plugboard(pairs)
    if any(mapping[c]==c for c in ALPHABET): raise ValueError("Typex reflector must contain exactly 13 pairs.")
    return mapping


class TypexMachine:
    def __init__(self,rotors_text:str,positions:str,rings:str,reversed_mask:str,reflector_pairs:str,plugboard_alphabet:str=ALPHABET):
        self.rotors=parse_typex_rotors(rotors_text,positions,rings,reversed_mask); self.reflector=typex_reflector(reflector_pairs); self.plug=plugboard_alphabet.upper()
        if len(self.plug)!=26 or set(self.plug)!=set(ALPHABET): raise ValueError("Typex plugboard must be a 26-letter permutation.")
        self.plug_inv="".join(chr(65+self.plug.index(chr(65+i))) for i in range(26))
    def step(self):
        # Configurable Mark-22-style core: rotors 0-2 moving, rotor 2 fast; 3-4 static.
        fast=self.rotors[2]; middle=self.rotors[1]; slow=self.rotors[0]; middle_turn=fast.at_notch(); slow_turn=middle.at_notch()
        fast.step()
        if middle_turn: middle.step()
        if slow_turn and middle_turn: slow.step()
    def transform(self,text:str)->str:
        out=[]
        for ch in text:
            if not is_ascii_letter(ch): out.append(ch); continue
            self.step(); x=ord(self.plug[ord(ch.upper())-65])-65
            for rotor in reversed(self.rotors): x=rotor.forward(x)
            x=ord(self.reflector[chr(65+x)])-65
            for rotor in self.rotors: x=rotor.reverse(x)
            value=self.plug_inv[x]; out.append(value.lower() if ch.islower() else value)
        return "".join(out)


@classical_machines.command(name="typex", description="Configurable Typex-style five-rotor reciprocal simulation.")
async def m_typex(i:discord.Interaction,text:str=DEFAULT_CIPHER_TEXT,rotors:str=DEFAULT_TYPEX_ROTORS,positions:str="AAAAA",rings:str="AAAAA",reversed_mask:str="00000",reflector:str="AZ BY CX DW EV FU GT HS IR JQ KP LO MN",plugboard:str=ALPHABET):
    try: result=TypexMachine(rotors,positions,rings,reversed_mask,reflector,plugboard).transform(text)
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


# ---------- PURPLE configurable structural model ----------

def purple_validate_split(sixes:str)->tuple[str,str]:
    sixes=letters_only(sixes)
    if len(sixes)!=6 or len(set(sixes))!=6: raise ValueError("PURPLE sixes alphabet must contain exactly six unique A-Z letters.")
    twenties="".join(c for c in ALPHABET if c not in sixes); return sixes,twenties


def purple_parse_switch_table(text:str,size:int,name:str)->list[list[int]]:
    base="ABCDEF" if size==6 else "ABCDEFGHIJKLMNOPQRST"; tables=[x.strip().upper() for x in text.split("/") if x.strip()]
    if len(tables)!=25: raise ValueError(f"{name} requires exactly 25 switch positions.")
    result=[]
    for n,w in enumerate(tables,1):
        if len(w)!=size or set(w)!=set(base): raise ValueError(f"{name} position {n} must be a permutation of {base}.")
        result.append([base.index(c) for c in w])
    return result


class PurpleSwitch:
    def __init__(self,table:list[list[int]],position:int=1):
        if not 1<=position<=25: raise ValueError("PURPLE positions must be 1-25.")
        self.table=table; self.position=position-1; self.inverse=[]
        for wiring in table:
            inv=[0]*len(wiring)
            for source,target in enumerate(wiring): inv[target]=source
            self.inverse.append(inv)
    def forward(self,value): return self.table[self.position][value]
    def reverse(self,value): return self.inverse[self.position][value]
    def step(self): old=self.position; self.position=(self.position+1)%25; return old==24


class PurpleMachine:
    def __init__(self,six_letters:str,six_table,twenty_tables,six_position:int,twenty_positions:tuple[int,int,int],step_order:str):
        self.sixes,self.twenties=purple_validate_split(six_letters); self.six=PurpleSwitch(six_table,six_position); self.twenty=[PurpleSwitch(twenty_tables[i],twenty_positions[i]) for i in range(3)]
        if sorted(step_order)!=["1","2","3"]: raise ValueError("step_order must be a permutation such as 123, 231, or 312.")
        self.fast,self.medium,self.slow=[int(c)-1 for c in step_order]
    def step(self):
        self.six.step(); wrapped=self.twenty[self.fast].step()
        if wrapped:
            wrapped2=self.twenty[self.medium].step()
            if wrapped2: self.twenty[self.slow].step()
    def transform(self,text:str,decrypt:bool=False)->str:
        out=[]
        for ch in text:
            upper=ch.upper()
            if upper not in ALPHABET: out.append(ch); continue
            if upper in self.sixes:
                idx=self.sixes.index(upper); mapped=self.six.reverse(idx) if decrypt else self.six.forward(idx); value=self.sixes[mapped]
            else:
                value_idx=self.twenties.index(upper)
                sequence=reversed(self.twenty) if decrypt else self.twenty
                for switch in sequence: value_idx=switch.reverse(value_idx) if decrypt else switch.forward(value_idx)
                value=self.twenties[value_idx]
            out.append(value.lower() if ch.islower() else value); self.step()
        return "".join(out)


@classical_machines.command(name="purple", description="Configurable structural PURPLE/Type-B 6/20 stepping-switch simulation.")
@app_commands.choices(action=ACTION_CHOICES)
async def m_purple(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,six_letters:str="AEIOUY",six_table:str=DEFAULT_PURPLE_SIX_TABLE,switch1:str=DEFAULT_PURPLE_TWENTY_1,switch2:str=DEFAULT_PURPLE_TWENTY_2,switch3:str=DEFAULT_PURPLE_TWENTY_3,six_position:app_commands.Range[int,1,25]=1,position1:app_commands.Range[int,1,25]=1,position2:app_commands.Range[int,1,25]=1,position3:app_commands.Range[int,1,25]=1,step_order:str="123"):
    try:
        st=purple_parse_switch_table(six_table,6,"Sixes switch"); t=[purple_parse_switch_table(switch1,20,"Twenties switch 1"),purple_parse_switch_table(switch2,20,"Twenties switch 2"),purple_parse_switch_table(switch3,20,"Twenties switch 3")]; result=PurpleMachine(six_letters,st,t,six_position,(position1,position2,position3),step_order).transform(text,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


@classical_machines.command(name="purple_random_table", description="Generate a valid random PURPLE-style test switch table (not historical wiring).")
@app_commands.choices(size=[app_commands.Choice(name="Sixes switch",value=6),app_commands.Choice(name="Twenties switch",value=20)])
async def m_purple_random(i:discord.Interaction,size:int=6):
    base=list("ABCDEF" if size==6 else "ABCDEFGHIJKLMNOPQRST"); rng=secrets.SystemRandom(); tables=[]
    for _ in range(25):
        w=base[:]; rng.shuffle(w); tables.append("".join(w))
    await send_text_result(i,"/".join(tables),filename="purple_test_table.txt")



# ---------- SIGABA / ECM Mark II configurable structural model ----------
class SigabaRotor26:
    def __init__(self,wiring:str,position:str="A",reversed_insert:bool=False):
        wiring=wiring.upper()
        if len(wiring)!=26 or set(wiring)!=set(ALPHABET): raise ValueError("SIGABA 26-contact rotor wiring must be an A-Z permutation.")
        if len(position)!=1 or position.upper() not in ALPHABET: raise ValueError("SIGABA rotor position must be A-Z.")
        if reversed_insert:
            # Effective reversed insertion: reverse both contact order and mapping orientation.
            transform=str.maketrans(ALPHABET,ALPHABET[::-1]); wiring=wiring[::-1].translate(transform)
        self.wiring=wiring; self.inverse="".join(chr(65+wiring.index(chr(65+i))) for i in range(26)); self.position=ALPHABET.index(position.upper())
    def step(self): self.position=(self.position+1)%26
    def forward(self,value:int)->int:
        shifted=(value+self.position)%26; mapped=ord(self.wiring[shifted])-65; return (mapped-self.position)%26
    def reverse(self,value:int)->int:
        shifted=(value+self.position)%26; mapped=ord(self.inverse[shifted])-65; return (mapped-self.position)%26


class SigabaIndexRotor:
    def __init__(self,wiring:str,position:int=0):
        if len(wiring)!=10 or set(wiring)!=set("0123456789"): raise ValueError("SIGABA index rotor wiring must be a permutation of 0123456789.")
        if not 0<=position<=9: raise ValueError("Index rotor position must be 0-9.")
        self.wiring=[int(c) for c in wiring]; self.position=position
    def forward(self,value:int)->int:
        shifted=(value+self.position)%10; mapped=self.wiring[shifted]; return (mapped-self.position)%10


def parse_sigaba_26_rotors(text:str,positions:str,reversed_mask:str="00000")->list[SigabaRotor26]:
    wirings=[x.strip().upper() for x in text.split("|") if x.strip()]; positions=letters_only(positions)
    if len(wirings)!=5 or len(positions)!=5 or len(reversed_mask)!=5 or set(reversed_mask)-{"0","1"}: raise ValueError("SIGABA requires 5 wirings, 5 positions, and a 5-bit reversed mask.")
    return [SigabaRotor26(wirings[i],positions[i],reversed_mask[i]=="1") for i in range(5)]


def parse_sigaba_index_rotors(text:str,positions:str="00000")->list[SigabaIndexRotor]:
    wirings=[x.strip() for x in text.split("|") if x.strip()]
    digits="".join(c for c in positions if c.isdigit())
    if len(wirings)!=5 or len(digits)!=5: raise ValueError("SIGABA requires 5 index wirings and 5 index positions.")
    return [SigabaIndexRotor(wirings[i],int(digits[i])) for i in range(5)]


def parse_sigaba_bundles(text:str)->list[int]:
    digits=[int(c) for c in text if c.isdigit()]
    if len(digits)!=26 or any(d>9 for d in digits): raise ValueError("control_bundles must contain exactly 26 digits 0-9, one for A-Z.")
    return digits


class SigabaMachine:
    def __init__(self,cipher_wirings:str,cipher_positions:str,control_wirings:str,control_positions:str,index_wirings:str,index_positions:str,control_bundles:str,control_inputs:str="FGHI",cipher_reverse:str="00000",control_reverse:str="00000"):
        self.cipher=parse_sigaba_26_rotors(cipher_wirings,cipher_positions,cipher_reverse); self.control=parse_sigaba_26_rotors(control_wirings,control_positions,control_reverse); self.index=parse_sigaba_index_rotors(index_wirings,index_positions); self.bundles=parse_sigaba_bundles(control_bundles); self.control_inputs=letters_only(control_inputs)
        if len(self.control_inputs)!=4: raise ValueError("control_inputs must contain exactly four A-Z letters.")
        self.counter=0
    def control_signal(self,letter:str)->int:
        value=ord(letter)-65
        for rotor in self.control: value=rotor.forward(value)
        return value
    def index_signal(self,value:int)->int:
        for rotor in self.index: value=rotor.forward(value)
        return value
    def cipher_step_mask(self)->set[int]:
        active=set()
        for letter in self.control_inputs:
            line=self.bundles[self.control_signal(letter)]; line=self.index_signal(line); active.add(line//2)
        return {x for x in active if 0<=x<5}
    def step_cipher(self):
        for idx in self.cipher_step_mask(): self.cipher[idx].step()
    def step_control(self):
        self.counter+=1; self.control[2].step()
        if self.counter%26==0: self.control[3].step()
        if self.counter%(26*26)==0: self.control[1].step()
    def transform(self,text:str,decrypt:bool=False)->str:
        out=[]
        for ch in text:
            if not is_ascii_letter(ch): out.append(ch); continue
            self.step_cipher(); value=ord(ch.upper())-65
            if decrypt:
                for rotor in self.cipher: value=rotor.reverse(value)
            else:
                for rotor in reversed(self.cipher): value=rotor.forward(value)
            result=chr(65+value); out.append(result.lower() if ch.islower() else result); self.step_control()
        return "".join(out)


@classical_machines.command(name="sigaba", description="Configurable structural SIGABA/ECM-II simulation; explicit rotor and bundle wiring required.")
@app_commands.choices(action=ACTION_CHOICES)
async def m_sigaba(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,cipher_wirings:str=DEFAULT_SIGABA_CIPHER_ROTORS,cipher_positions:str="AAAAA",control_wirings:str=DEFAULT_SIGABA_CONTROL_ROTORS,control_positions:str="AAAAA",index_wirings:str=DEFAULT_SIGABA_INDEX_ROTORS,index_positions:str="00000",control_bundles:str=DEFAULT_SIGABA_BUNDLES,control_inputs:str="FGHI"):
    try: result=SigabaMachine(cipher_wirings,cipher_positions,control_wirings,control_positions,index_wirings,index_positions,control_bundles,control_inputs).transform(text,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


# ---------- additional classical systems ----------

def gromark_running_key(primer:str,length:int)->list[int]:
    digits=[int(c) for c in primer if c.isdigit()]
    if len(digits)<2: raise ValueError("Primer must contain at least two digits.")
    idx=0
    while len(digits)<length:
        digits.append((digits[idx]+digits[idx+1])%10); idx+=1
    return digits[:length]


def gromark_mixed_alphabet(keyword:str)->str:
    key=""
    for c in letters_only(keyword):
        if c not in key: key+=c
    if not key: raise ValueError("Keyword required.")
    keyed=keyed_alphabet(ALPHABET,key); width=len(key); rows=[keyed[i:i+width] for i in range(0,26,width)]; order=sorted(range(width),key=lambda i:(key[i],i)); out=[]
    for col in order:
        for row in rows:
            if col<len(row): out.append(row[col])
    return "".join(out)


def gromark_cipher(text:str,keyword:str,primer:str,decrypt:bool=False)->str:
    mixed=gromark_mixed_alphabet(keyword); count=sum(is_ascii_letter(c) for c in text); running=gromark_running_key(primer,count); out=[]; idx=0
    for ch in text:
        if not is_ascii_letter(ch): out.append(ch); continue
        d=running[idx]
        if decrypt: value=ALPHABET[(mixed.index(ch.upper())-d)%26]
        else: value=mixed[(ord(ch.upper())-65+d)%26]
        out.append(value.lower() if ch.islower() else value); idx+=1
    return "".join(out)


def periodic_gromark_cipher(text:str,keyword:str,primer:str="",decrypt:bool=False)->str:
    key=letters_only(keyword)
    if not key: raise ValueError("Keyword required.")
    mixed=gromark_mixed_alphabet(key)
    if not primer:
        ranks=stable_keyword_ranks(key)
        if any(x>9 for x in ranks): raise ValueError("Automatic primer supports keywords up to 9 letters; provide an explicit numeric primer.")
        primer="".join(str(x) for x in ranks)
    running=gromark_running_key(primer,sum(is_ascii_letter(c) for c in text)); out=[]; idx=0
    for ch in text:
        if not is_ascii_letter(ch): out.append(ch); continue
        indicator=key[(idx//len(key))%len(key)]; shift=mixed.index(indicator); shifted=mixed[shift:]+mixed[:shift]; d=running[idx]
        if decrypt: value=ALPHABET[(shifted.index(ch.upper())-d)%26]
        else: value=shifted[(ord(ch.upper())-65+d)%26]
        out.append(value.lower() if ch.islower() else value); idx+=1
    return "".join(out)


@classical_poly.command(name="gromark", description="Gromark mixed-alphabet running-key cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_gromark(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,keyword:str="SECRET",primer:str="31415"):
    try: result=gromark_cipher(text,keyword,primer,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)

@classical_poly.command(name="periodic_gromark", description="Periodic Gromark cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_periodic_gromark(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,keyword:str="SECRET",primer:str=""):
    try: result=periodic_gromark_cipher(text,keyword,primer,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


def nihilist_cipher(text:str,square_key:str,numeric_key:str,decrypt:bool=False)->str:
    square=keyed_square25(square_key); key_letters=letters_only(numeric_key).replace("J","I")
    # Allow a word key; numeric keys are also accepted as two-digit coordinates separated by spaces.
    if re.search(r"\d",numeric_key):
        keynums=[int(x) for x in re.findall(r"[1-5]{2}",numeric_key)]
    else:
        keynums=[]
        for c in key_letters:
            r,col=divmod(square.index(c),5); keynums.append((r+1)*10+(col+1))
    if not keynums: raise ValueError("Nihilist key required.")
    if decrypt:
        nums=[int(x) for x in re.findall(r"\d+",text)]; out=[]
        for idx,num in enumerate(nums):
            coord=num-keynums[idx%len(keynums)]; r,c=divmod(coord,10)
            if not 1<=r<=5 or not 1<=c<=5: raise ValueError("Ciphertext/key combination produces an invalid Polybius coordinate.")
            out.append(square[(r-1)*5+c-1])
        return "".join(out)
    out=[]
    for idx,ch in enumerate(letters_only(text).replace("J","I")):
        r,c=divmod(square.index(ch),5); out.append(str((r+1)*10+(c+1)+keynums[idx%len(keynums)]))
    return " ".join(out)


@classical_fractionation.command(name="nihilist", description="Nihilist cipher using a keyed Polybius square and repeated key.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_nihilist(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,square_key:str="ZEBRAS",numeric_key:str="CIPHER"):
    try: result=nihilist_cipher(text,square_key,numeric_key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


def fractionated_morse_cipher(text:str,key:str,decrypt:bool=False)->str:
    alphabet=keyed_alphabet(ALPHABET,key); trigrams=[a+b+c for a in ".-x" for b in ".-x" for c in ".-x"][:26]; enc={tri:alphabet[i] for i,tri in enumerate(trigrams)}; dec={v:k for k,v in enc.items()}
    if decrypt:
        stream="".join(dec[c] for c in letters_only(text) if c in dec).rstrip("x")
        return morse_stream_to_plaintext(stream)
    stream=plaintext_to_morse_stream(text)
    while len(stream)%3: stream+="x"
    return "".join(enc[stream[i:i+3]] for i in range(0,len(stream),3))


@classical_fractionation.command(name="fractionated_morse", description="Fractionated Morse with a keyed alphabet.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_frac_morse(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="SECRET"):
    try: result=fractionated_morse_cipher(text,key,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


def straddling_board(key:str,row_digits:str="27"):
    keyalpha=keyed_alphabet(ALPHABET,key); digits="".join(c for c in row_digits if c.isdigit())
    if len(digits)!=2 or digits[0]==digits[1]: raise ValueError("row_digits must contain two distinct digits.")
    singles=[str(d) for d in range(10) if str(d) not in digits]; codes=singles+[digits[0]+str(d) for d in range(10)]+[digits[1]+str(d) for d in range(10)]
    enc={ch:codes[i] for i,ch in enumerate(keyalpha)}; return enc,{v:k for k,v in enc.items()}


def straddling_cipher(text:str,key:str,row_digits:str="27",decrypt:bool=False)->str:
    enc,dec=straddling_board(key,row_digits); digits=set(row_digits)
    if decrypt:
        clean="".join(c for c in text if c.isdigit()); out=[]; i=0
        while i<len(clean):
            code=clean[i:i+2] if clean[i] in digits else clean[i]; i+=len(code)
            if code not in dec: raise ValueError(f"Invalid checkerboard code: {code}")
            out.append(dec[code])
        return "".join(out)
    return "".join(enc[c] for c in letters_only(text))


@classical_fractionation.command(name="straddling", description="Straddling checkerboard substitution.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_straddling(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="SECRET",row_digits:str="27"):
    try: result=straddling_cipher(text,key,row_digits,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


def amsco_pattern(length:int,width:int,first_size:int=1):
    sizes=[]; remaining=length; size=first_size
    while remaining>0:
        row=[]
        for _ in range(width):
            take=min(size,remaining); row.append(take); remaining-=take; size=1 if size==2 else 2
            if remaining<=0: break
        sizes.append(row)
    return sizes


def amsco_cipher(text:str,key:str,first_size:int=1,decrypt:bool=False)->str:
    if first_size not in {1,2}: raise ValueError("first_size must be 1 or 2.")
    clean_key=letters_only(key); width=len(clean_key)
    if not width: raise ValueError("Key required.")
    pattern=amsco_pattern(len(text),width,first_size); order=column_order(clean_key)
    if not decrypt:
        cells=[]; pos=0
        for row in pattern:
            cr=[]
            for size in row: cr.append(text[pos:pos+size]); pos+=size
            cells.append(cr)
        return "".join(cells[r][c] for c in order for r,row in enumerate(cells) if c<len(row))
    col_sizes={c:sum(row[c] for row in pattern if c<len(row)) for c in range(width)}; columns={}; pos=0
    for c in order: columns[c]=text[pos:pos+col_sizes[c]]; pos+=col_sizes[c]
    offsets={c:0 for c in range(width)}; out=[]
    for row in pattern:
        for c,size in enumerate(row): out.append(columns[c][offsets[c]:offsets[c]+size]); offsets[c]+=size
    return "".join(out)


@classical_transposition.command(name="amsco", description="AMSCO alternating-cell transposition.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_amsco(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,key:str="CARGO",first_size:app_commands.Range[int,1,2]=1):
    try: result=amsco_cipher(text,key,first_size,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


def rotate_coordinate(row:int,col:int,size:int)->tuple[int,int]: return col,size-1-row

def parse_grille_holes(text:str,size:int)->list[tuple[int,int]]:
    if size<2 or size%2: raise ValueError("Grille size must be even.")
    holes=[(int(r)-1,int(c)-1) for r,c in re.findall(r"(\d+)\s*,\s*(\d+)",text)]
    if len(holes)!=size*size//4: raise ValueError(f"A {size}x{size} grille requires {size*size//4} holes.")
    if any(not(0<=r<size and 0<=c<size) for r,c in holes): raise ValueError("Grille coordinate outside square.")
    covered=set(); current=holes[:]
    for _ in range(4):
        for coord in current:
            if coord in covered: raise ValueError("Grille rotations overlap.")
            covered.add(coord)
        current=[rotate_coordinate(r,c,size) for r,c in current]
    if len(covered)!=size*size: raise ValueError("Grille does not cover the whole square.")
    return holes


def grille_cipher(text:str,size:int,holes_text:str,decrypt:bool=False)->str:
    holes=parse_grille_holes(holes_text,size); capacity=size*size
    if decrypt:
        if len(text)!=capacity: raise ValueError(f"Ciphertext must contain exactly {capacity} characters.")
        grid=[list(text[r*size:(r+1)*size]) for r in range(size)]; out=[]; current=holes[:]
        for _ in range(4):
            for r,c in sorted(current): out.append(grid[r][c])
            current=[rotate_coordinate(r,c,size) for r,c in current]
        return "".join(out)
    if len(text)>capacity: raise ValueError(f"Maximum plaintext length is {capacity}.")
    clean=text.ljust(capacity,"X"); grid=[[""]*size for _ in range(size)]; idx=0; current=holes[:]
    for _ in range(4):
        for r,c in sorted(current): grid[r][c]=clean[idx]; idx+=1
        current=[rotate_coordinate(r,c,size) for r,c in current]
    return "".join("".join(row) for row in grid)


@classical_transposition.command(name="grille", description="Rotating grille transposition.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_grille(i:discord.Interaction,action:str="encrypt",text:str="ATTACKATDAWN",size:app_commands.Range[int,2,10]=4,holes:str="1,1 1,2 1,3 2,2"):
    try: result=grille_cipher(text,size,holes,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


def grandpre_grid(text:str)->str:
    grid=letters_only(text)
    if len(grid)!=100: raise ValueError("Grandpre grid must contain exactly 100 letters.")
    missing=[c for c in ALPHABET if c not in grid]
    if missing: raise ValueError("Grid is missing letters: "+"".join(missing))
    return grid


def grandpre_cipher(text:str,grid_text:str,decrypt:bool=False)->str:
    grid=grandpre_grid(grid_text)
    if decrypt:
        out=[]
        for token in text.split():
            if token=="/": out.append(" "); continue
            if len(token)!=2 or not token.isdigit(): raise ValueError(f"Invalid coordinate: {token}")
            r,c=int(token[0]),int(token[1]); out.append(grid[r*10+c])
        return "".join(out)
    locations={c:[] for c in ALPHABET}
    for idx,ch in enumerate(grid): r,c=divmod(idx,10); locations[ch].append(f"{r}{c}")
    out=[]
    for ch in text.upper():
        if ch in ALPHABET: out.append(secrets.choice(locations[ch]))
        elif ch.isspace(): out.append("/")
    return " ".join(out)


@classical_advanced.command(name="grandpre", description="10x10 Grandpre-style homophonic coordinate cipher.")
@app_commands.choices(action=ACTION_CHOICES)
async def c_grandpre(i:discord.Interaction,action:str="encrypt",text:str=DEFAULT_CIPHER_TEXT,grid:str=DEFAULT_GRANDPRE_GRID):
    try: result=grandpre_cipher(text,grid,action=="decrypt")
    except ValueError as e: await routed_send(i, str(e), ephemeral=True); return
    await send_text_result(i,result)


# ============================================================
# MEMBER SEARCH / FUZZY MATCHING
# ============================================================

MEMBER_SEARCH_MAX_MEMBERS = max(50, min(int(os.getenv("MEMBER_SEARCH_MAX_MEMBERS", "2500")), 10000))
MEMBER_SEARCH_MAX_AVATAR_COMPARE = max(25, min(int(os.getenv("MEMBER_SEARCH_MAX_AVATAR_COMPARE", "250")), 1000))
MEMBER_SEARCH_AVATAR_BYTES = 5 * 1024 * 1024
MEMBER_SEARCH_AVATAR_CACHE_TTL = 15 * 60.0
MEMBER_SEARCH_AVATAR_CACHE_MAX = 4096
_MEMBER_AVATAR_SIGNATURE_CACHE: dict[str, tuple[float, tuple[int, int, tuple[int, int, int]]]] = {}
_MEMBER_AVATAR_FETCH_SEMAPHORE = asyncio.Semaphore(10)

member_tools = app_commands.Group(
    name="member",
    description="Search for possible member matches in a server.",
    allowed_contexts=app_commands.AppCommandContext(guild=True, dm_channel=True, private_channel=True),
    allowed_installs=app_commands.AppInstallationType(guild=True, user=True),
)


def _normalise_member_search_text(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).casefold().strip().split())


def _member_name_similarity(query: str, member: discord.User | discord.Member) -> tuple[float, str]:
    query_norm = _normalise_member_search_text(query)
    if not query_norm:
        return 0.0, ""

    values: list[tuple[str, str]] = [("username", member.name), ("display", member.display_name)]
    global_name = getattr(member, "global_name", None)
    if global_name:
        values.append(("global", global_name))

    best_score = 0.0
    best_field = ""
    for field, value in values:
        candidate = _normalise_member_search_text(value)
        if not candidate:
            continue
        ratio = difflib.SequenceMatcher(None, query_norm, candidate).ratio() * 100.0
        if query_norm == candidate:
            ratio = 100.0
        elif candidate.startswith(query_norm) or query_norm.startswith(candidate):
            ratio = max(ratio, 94.0)
        elif query_norm in candidate or candidate in query_norm:
            ratio = max(ratio, 88.0)
        if ratio > best_score:
            best_score = ratio
            best_field = field
    return min(best_score, 100.0), best_field


def _avatar_signature_from_bytes(raw: bytes) -> tuple[int, int, tuple[int, int, int]]:
    if not PIL_AVAILABLE:
        raise ValueError("Pillow is required for profile-picture matching.")
    if not raw or len(raw) > MEMBER_SEARCH_AVATAR_BYTES:
        raise ValueError("Profile picture is empty or too large.")

    with Image.open(io.BytesIO(raw)) as image:
        image.load()
        image = image.convert("RGB")
        width, height = image.size
        if width <= 0 or height <= 0:
            raise ValueError("Invalid profile picture dimensions.")

        # Centre-crop to a square so normal Discord avatar resizing does not
        # materially change the signature.
        side = min(width, height)
        left = (width - side) // 2
        top = (height - side) // 2
        image = image.crop((left, top, left + side, top + side))
        resampling = getattr(Image, "Resampling", Image)

        gray9 = image.convert("L").resize((9, 8), resampling.LANCZOS)
        pixels9 = list(gray9.getdata())
        dhash = 0
        bit = 0
        for y in range(8):
            row = y * 9
            for x in range(8):
                if pixels9[row + x] > pixels9[row + x + 1]:
                    dhash |= 1 << bit
                bit += 1

        gray8 = image.convert("L").resize((8, 8), resampling.LANCZOS)
        pixels8 = list(gray8.getdata())
        average = sum(pixels8) / 64.0
        ahash = 0
        for index, value in enumerate(pixels8):
            if value >= average:
                ahash |= 1 << index

        tiny = image.resize((4, 4), resampling.LANCZOS)
        rgb = list(tiny.getdata())
        mean_rgb = tuple(int(sum(pixel[channel] for pixel in rgb) / len(rgb)) for channel in range(3))
        return dhash, ahash, mean_rgb


def _avatar_similarity(
    first: tuple[int, int, tuple[int, int, int]],
    second: tuple[int, int, tuple[int, int, int]],
) -> float:
    d1, a1, rgb1 = first
    d2, a2, rgb2 = second
    dhash_score = 100.0 * (1.0 - ((d1 ^ d2).bit_count() / 64.0))
    ahash_score = 100.0 * (1.0 - ((a1 ^ a2).bit_count() / 64.0))
    max_colour_distance = math.sqrt(3.0 * (255.0 ** 2))
    colour_distance = math.sqrt(sum((x - y) ** 2 for x, y in zip(rgb1, rgb2)))
    colour_score = 100.0 * max(0.0, 1.0 - colour_distance / max_colour_distance)
    return max(0.0, min(100.0, 0.45 * dhash_score + 0.35 * ahash_score + 0.20 * colour_score))


def _prune_member_avatar_cache(now: float) -> None:
    if len(_MEMBER_AVATAR_SIGNATURE_CACHE) <= MEMBER_SEARCH_AVATAR_CACHE_MAX:
        return
    expired = [key for key, (expiry, _) in _MEMBER_AVATAR_SIGNATURE_CACHE.items() if expiry <= now]
    for key in expired:
        _MEMBER_AVATAR_SIGNATURE_CACHE.pop(key, None)
    if len(_MEMBER_AVATAR_SIGNATURE_CACHE) > MEMBER_SEARCH_AVATAR_CACHE_MAX:
        oldest = sorted(_MEMBER_AVATAR_SIGNATURE_CACHE.items(), key=lambda item: item[1][0])
        for key, _ in oldest[: len(_MEMBER_AVATAR_SIGNATURE_CACHE) - MEMBER_SEARCH_AVATAR_CACHE_MAX]:
            _MEMBER_AVATAR_SIGNATURE_CACHE.pop(key, None)


async def _member_avatar_signature(member: discord.User | discord.Member):
    asset = member.display_avatar.replace(size=128, static_format="png")
    cache_key = str(asset.url)
    now = time.monotonic()
    cached = _MEMBER_AVATAR_SIGNATURE_CACHE.get(cache_key)
    if cached and cached[0] > now:
        return cached[1]

    async with _MEMBER_AVATAR_FETCH_SEMAPHORE:
        cached = _MEMBER_AVATAR_SIGNATURE_CACHE.get(cache_key)
        if cached and cached[0] > time.monotonic():
            return cached[1]
        try:
            raw = await asyncio.wait_for(asset.read(), timeout=10.0)
        except (discord.HTTPException, asyncio.TimeoutError, OSError):
            return None
        if len(raw) > MEMBER_SEARCH_AVATAR_BYTES:
            return None
        try:
            signature = await asyncio.to_thread(_avatar_signature_from_bytes, raw)
        except Exception:
            return None
        _MEMBER_AVATAR_SIGNATURE_CACHE[cache_key] = (
            time.monotonic() + MEMBER_SEARCH_AVATAR_CACHE_TTL,
            signature,
        )
        _prune_member_avatar_cache(time.monotonic())
        return signature




MEMBER_PORTABLE_MAX_CANDIDATES = 25


def _parse_portable_candidate_ids(value: str) -> list[int]:
    """Extract unique Discord user IDs from mentions or raw IDs."""
    seen: set[int] = set()
    result: list[int] = []
    for raw in re.findall(r"(?<!\d)(\d{15,22})(?!\d)", value or ""):
        try:
            user_id = int(raw)
        except ValueError:
            continue
        if user_id in seen:
            continue
        seen.add(user_id)
        result.append(user_id)
        if len(result) >= MEMBER_PORTABLE_MAX_CANDIDATES:
            break
    return result


async def _fetch_portable_candidates(candidate_text: str) -> list[discord.User]:
    ids = _parse_portable_candidate_ids(candidate_text)
    if not ids:
        return []

    semaphore = asyncio.Semaphore(8)

    async def fetch_one(user_id: int):
        cached = bot.get_user(user_id)
        if cached is not None:
            return cached
        async with semaphore:
            try:
                return await asyncio.wait_for(bot.fetch_user(user_id), timeout=10.0)
            except (discord.NotFound, discord.Forbidden, discord.HTTPException, asyncio.TimeoutError):
                return None

    fetched = await asyncio.gather(*(fetch_one(user_id) for user_id in ids))
    return [user for user in fetched if user is not None]


async def _resolve_member_search_guild(interaction: discord.Interaction, server: str) -> discord.Guild:
    server = server.strip()
    if not server:
        if interaction.guild is None:
            raise ValueError("In DMs, provide the server ID or exact server name.")
        guild = interaction.guild
    else:
        guild = None
        if server.isdigit():
            guild = bot.get_guild(int(server))
        if guild is None:
            matches = [g for g in bot.guilds if g.name.casefold() == server.casefold()]
            if len(matches) == 1:
                guild = matches[0]
            elif len(matches) > 1:
                raise ValueError("More than one server has that name; use the server ID.")
        if guild is None:
            raise ValueError("CALAMITY is not installed in that server, or the server was not found.")

    if is_bot_developer(interaction.user.id):
        return guild

    if interaction.guild_id == guild.id:
        return guild

    member = guild.get_member(interaction.user.id)
    if member is None:
        try:
            member = await guild.fetch_member(interaction.user.id)
        except (discord.NotFound, discord.Forbidden, discord.HTTPException):
            member = None
    if member is None:
        raise ValueError("You can only search servers that you are a member of.")
    return guild


async def _enumerate_member_search_members(guild: discord.Guild) -> tuple[list[discord.Member], str]:
    cached = [member for member in guild.members]
    expected = guild.member_count or 0

    if bot.intents.members:
        try:
            fetched = [member async for member in guild.fetch_members(limit=MEMBER_SEARCH_MAX_MEMBERS)]
            if fetched:
                complete = not expected or len(fetched) >= expected
                coverage = "complete member list" if complete else f"first {len(fetched):,} members (scan cap)"
                return fetched, coverage
        except (discord.Forbidden, discord.HTTPException) as exc:
            logger.warning("Full member search failed for guild %s: %s", guild.id, exc)

    if not cached:
        raise ValueError(
            "No members are available to search. For reliable full-server searches, enable Server Members Intent "
            "in the Discord Developer Portal and set ENABLE_MEMBERS_INTENT=1 in .env."
        )

    if expected and len(cached) < expected:
        return cached[:MEMBER_SEARCH_MAX_MEMBERS], f"cached subset ({len(cached):,} of about {expected:,} members)"
    return cached[:MEMBER_SEARCH_MAX_MEMBERS], "cached member list"


async def member_server_autocomplete(interaction: discord.Interaction, current: str):
    current_norm = current.casefold().strip()
    choices: list[app_commands.Choice[str]] = []
    for guild in bot.guilds:
        if not is_bot_developer(interaction.user.id):
            if interaction.guild_id != guild.id and guild.get_member(interaction.user.id) is None:
                continue
        label = f"{guild.name} ({guild.id})"
        if current_norm and current_norm not in label.casefold():
            continue
        choices.append(app_commands.Choice(name=label[:100], value=str(guild.id)))
        if len(choices) >= 25:
            break
    return choices


@member_tools.command(name="search", description="Find possible member matches by name, optionally aided by avatar similarity.")
@app_commands.autocomplete(server=member_server_autocomplete)
async def member_search(
    interaction: discord.Interaction,
    server: str = "",
    name: str = "",
    profile_picture: Optional[discord.Attachment] = None,
    candidates: str = "",
    limit: app_commands.Range[int, 1, 10] = 5,
    minimum_similarity: app_commands.Range[int, 0, 100] = 40,
    include_bots: bool = False,
):
    if not name.strip():
        await routed_send(
            interaction,
            "Provide a username or display name. A profile picture can be added as a secondary ranking signal, but it cannot be used by itself to identify an account.",
            force_private=True,
        )
        return

    reference_signature = None
    if profile_picture is not None:
        if not PIL_AVAILABLE:
            await routed_send(interaction, "Profile-picture matching requires Pillow.", force_private=True)
            return
        if profile_picture.size > MEMBER_SEARCH_AVATAR_BYTES:
            await routed_send(interaction, "Profile-picture attachment is too large (maximum 5 MB).", force_private=True)
            return
        content_type = (profile_picture.content_type or "").lower()
        if content_type and not content_type.startswith("image/"):
            await routed_send(interaction, "The profile-picture attachment must be an image.", force_private=True)
            return
        try:
            raw = await profile_picture.read()
            reference_signature = await asyncio.to_thread(_avatar_signature_from_bytes, raw)
        except Exception as exc:
            await routed_send(interaction, f"Could not read that profile picture: {exc}", force_private=True)
            return

    await routed_defer(interaction, thinking=True)

    # User-installed commands can be invoked in guilds where CALAMITY is not a
    # guild member. Discord still delivers the interaction, but it does not give
    # the bot token access to enumerate that guild's member list. In that case,
    # use a portable candidate list supplied as mentions/IDs.
    current_guild_id = interaction.guild_id
    installed_guild = bot.get_guild(current_guild_id) if current_guild_id is not None else None
    portable_mode = current_guild_id is not None and installed_guild is None

    if portable_mode:
        if server.strip() and server.strip() not in {str(current_guild_id)}:
            await routed_send(
                interaction,
                "In a server where CALAMITY is only user-installed, the search is limited to the current server. Leave `server` empty.",
                force_private=True,
            )
            return
        members: list[discord.User | discord.Member] = await _fetch_portable_candidates(candidates)
        if not members:
            await routed_send(
                interaction,
                (
                    "This command is available here through your **User Install**, but CALAMITY is not installed in this server, so Discord does not expose the full member list to the bot.\n\n"
                    "Use the `candidates` option with up to 25 member mentions or user IDs, for example:\n"
                    "`/member search name:massi candidates:@user1 @user2 @user3`\n\n"
                    "If CALAMITY is installed to the server, the same command automatically searches the server member list instead."
                ),
                force_private=True,
            )
            return
        coverage = f"portable User-Install mode ({len(members):,} supplied candidate(s))"
        guild_name = f"this server ({current_guild_id})"
    else:
        try:
            guild = await _resolve_member_search_guild(interaction, server)
        except ValueError as exc:
            await routed_send(interaction, str(exc), force_private=True)
            return
        try:
            guild_members, coverage = await _enumerate_member_search_members(guild)
        except ValueError as exc:
            await routed_send(interaction, str(exc), force_private=True)
            return
        members = list(guild_members)
        guild_name = guild.name

    if not include_bots:
        members = [member for member in members if not member.bot]

    query = name.strip()
    name_scores: dict[int, tuple[float, str]] = {}
    for member in members:
        name_scores[member.id] = _member_name_similarity(query, member)

    avatar_scores: dict[int, float] = {}
    avatar_scan_note = ""
    if reference_signature is not None:
        avatar_candidates = [
            member for member in sorted(
                members,
                key=lambda member: name_scores.get(member.id, (0.0, ""))[0],
                reverse=True,
            )
            if name_scores.get(member.id, (0.0, ""))[0] >= 20.0
        ]

        if len(avatar_candidates) > MEMBER_SEARCH_MAX_AVATAR_COMPARE:
            avatar_candidates = avatar_candidates[:MEMBER_SEARCH_MAX_AVATAR_COMPARE]
            avatar_scan_note = f" Avatar comparison capped at {MEMBER_SEARCH_MAX_AVATAR_COMPARE:,} members."

        async def compare_avatar(member: discord.User | discord.Member):
            signature = await _member_avatar_signature(member)
            if signature is None:
                return member.id, None
            return member.id, _avatar_similarity(reference_signature, signature)

        comparisons = await asyncio.gather(*(compare_avatar(member) for member in avatar_candidates))
        avatar_scores = {member_id: score for member_id, score in comparisons if score is not None}

    results = []
    for member in members:
        name_score, name_field = name_scores.get(member.id, (0.0, ""))
        avatar_score = avatar_scores.get(member.id)
        if reference_signature is not None and avatar_score is not None:
            overall = 0.70 * name_score + 0.30 * avatar_score
        else:
            overall = name_score
        if overall >= minimum_similarity:
            results.append((overall, name_score, avatar_score, name_field, member))

    results.sort(key=lambda item: (-item[0], item[4].id))
    shown = results[:limit]

    if not shown:
        await routed_send(
            interaction,
            f"No candidates in **{guild_name}** reached {minimum_similarity}% similarity.\nCoverage: {coverage}.{avatar_scan_note}",
        )
        return

    embeds: list[discord.Embed] = []
    for rank, (overall, name_score, avatar_score, name_field, member) in enumerate(shown, 1):
        username = f"@{member.name}"
        display = member.display_name
        embed = discord.Embed(title=f"#{rank} — {display}", description=username)
        embed.add_field(name="Overall similarity", value=f"**{overall:.1f}%**", inline=True)
        field_label = f" ({name_field})" if name_field else ""
        embed.add_field(name=f"Name similarity{field_label}", value=f"{name_score:.1f}%", inline=True)
        if reference_signature is not None:
            avatar_text = f"{avatar_score:.1f}%" if avatar_score is not None else "not compared"
            embed.add_field(name="Avatar-image similarity", value=avatar_text, inline=True)
        embed.add_field(name="User ID", value=str(member.id), inline=False)
        embed.set_thumbnail(url=member.display_avatar.url)
        embeds.append(embed)

    summary = (
        f"Found **{len(results):,} candidate(s)** in **{guild_name}** at or above "
        f"{minimum_similarity}% similarity; showing the top {len(shown)}.\n"
        f"Coverage: {coverage}.{avatar_scan_note}\n"
        "Avatar-image similarity is only a secondary visual comparison between Discord avatar images; it is not face recognition and is not used to identify an account by itself."
    )
    await routed_send(interaction, summary, embeds=embeds)


bot.tree.add_command(member_tools)


# ============================================================
# SERVER / MODERATION UTILITIES
# ============================================================

server_tools = app_commands.Group(
    name="server",
    description="Server information and moderation utilities.",
    guild_only=True,
    allowed_contexts=app_commands.AppCommandContext(guild=True, dm_channel=False, private_channel=False),
    allowed_installs=app_commands.AppInstallationType(guild=True, user=False),
)


def require_guild_permission(**required):
    async def predicate(interaction: discord.Interaction):
        if interaction.guild is None:
            raise app_commands.NoPrivateMessage()
        missing=[name for name,wanted in required.items() if wanted and not getattr(interaction.permissions,name,False)]
        if missing: raise app_commands.MissingPermissions(missing)
        return True
    return app_commands.check(predicate)


def ensure_bot_permissions(interaction:discord.Interaction,*names:str)->None:
    missing=[name for name in names if not getattr(interaction.app_permissions,name,False)]
    if missing: raise app_commands.BotMissingPermissions(missing)


@server_tools.command(name="channelinfo", description="Show information about a channel.")
async def server_channelinfo(interaction:discord.Interaction,channel:Optional[discord.TextChannel]=None):
    channel=channel or (interaction.channel if isinstance(interaction.channel,discord.TextChannel) else None)
    if channel is None: await routed_send(interaction, "Select a text channel.",ephemeral=True); return
    embed=discord.Embed(title=f"#{channel.name}"); embed.add_field(name="ID",value=str(channel.id)); embed.add_field(name="Category",value=str(channel.category or "None")); embed.add_field(name="Position",value=str(channel.position)); embed.add_field(name="NSFW",value=str(channel.nsfw)); embed.add_field(name="Slowmode",value=f"{channel.slowmode_delay}s"); embed.add_field(name="Created",value=discord.utils.format_dt(channel.created_at,"F"),inline=False)
    await routed_send(interaction, embed=embed,ephemeral=True)


@server_tools.command(name="roleinfo", description="Show information about a role.")
async def server_roleinfo(interaction:discord.Interaction,role:discord.Role):
    embed=discord.Embed(title=role.name,color=role.color); embed.add_field(name="ID",value=str(role.id)); embed.add_field(name="Position",value=str(role.position)); embed.add_field(name="Members",value=str(len(role.members))); embed.add_field(name="Mentionable",value=str(role.mentionable)); embed.add_field(name="Hoisted",value=str(role.hoist)); embed.add_field(name="Created",value=discord.utils.format_dt(role.created_at,"F"),inline=False)
    await routed_send(interaction, embed=embed,ephemeral=True)


@server_tools.command(name="server_avatar", description="Show the server icon.")
async def server_avatar(interaction:discord.Interaction):
    guild=interaction.guild
    if guild is None or guild.icon is None: await routed_send(interaction, "This server has no icon.",ephemeral=True); return
    await routed_send(interaction, guild.icon.url,ephemeral=True)


@server_tools.command(name="random_user", description="Choose a random cached member from the server.")
async def server_random_user(interaction:discord.Interaction):
    guild=interaction.guild
    if guild is None: await routed_send(interaction, "Server only.",ephemeral=True); return
    members=[m for m in guild.members if not m.bot]
    if not members:
        await routed_send(interaction, "No cached non-bot members are available. Enable Server Members Intent for reliable results.",ephemeral=True); return
    await routed_send(interaction, secrets.choice(members).mention)


@server_tools.command(name="slowmode", description="Set slowmode for a text channel.")
@require_guild_permission(manage_channels=True)
async def server_slowmode(interaction:discord.Interaction,seconds:app_commands.Range[int,0,21600],channel:Optional[discord.TextChannel]=None):
    channel=channel or (interaction.channel if isinstance(interaction.channel,discord.TextChannel) else None)
    if channel is None: await routed_send(interaction, "Select a text channel.",ephemeral=True); return
    ensure_bot_permissions(interaction,"manage_channels"); await channel.edit(slowmode_delay=seconds,reason=f"Requested by {interaction.user}"); await routed_send(interaction, f"Slowmode set to {seconds}s in {channel.mention}.",ephemeral=True)


async def save_lock_state_if_absent(guild_id:int, channel_id:int, state:Optional[bool]) -> bool:
    """Save the original overwrite once so repeated locks cannot destroy it."""
    encoded = None if state is None else int(state)
    async with aiosqlite.connect(DATABASE) as db:
        cursor = await db.execute(
            "INSERT OR IGNORE INTO channel_lock_state(guild_id,channel_id,send_messages_state) VALUES (?,?,?)",
            (guild_id, channel_id, encoded),
        )
        await db.commit()
        return cursor.rowcount == 1


async def get_lock_state(guild_id:int, channel_id:int) -> tuple[bool, Optional[bool]]:
    async with aiosqlite.connect(DATABASE) as db:
        row = await (await db.execute(
            "SELECT send_messages_state FROM channel_lock_state WHERE guild_id=? AND channel_id=?",
            (guild_id, channel_id),
        )).fetchone()
    if row is None:
        return False, None
    return True, None if row[0] is None else bool(row[0])


async def delete_lock_state(guild_id:int, channel_id:int) -> None:
    async with aiosqlite.connect(DATABASE) as db:
        await db.execute(
            "DELETE FROM channel_lock_state WHERE guild_id=? AND channel_id=?",
            (guild_id, channel_id),
        )
        await db.commit()


@server_tools.command(name="lock", description="Prevent @everyone from sending messages in a text channel.")
@require_guild_permission(manage_channels=True)
async def server_lock(interaction:discord.Interaction,channel:Optional[discord.TextChannel]=None):
    guild=interaction.guild; channel=channel or (interaction.channel if isinstance(interaction.channel,discord.TextChannel) else None)
    if guild is None or channel is None: await routed_send(interaction, "Select a text channel.",ephemeral=True); return
    ensure_bot_permissions(interaction,"manage_channels")
    overwrite = channel.overwrites_for(guild.default_role)
    inserted = await save_lock_state_if_absent(guild.id, channel.id, overwrite.send_messages)
    try:
        overwrite.send_messages = False
        await channel.set_permissions(guild.default_role, overwrite=overwrite, reason=f"Locked by {interaction.user}")
    except Exception:
        if inserted:
            await delete_lock_state(guild.id, channel.id)
        raise
    await routed_send(interaction, f"Locked {channel.mention}.",ephemeral=True)


@server_tools.command(name="unlock", description="Restore @everyone's previous send-messages state.")
@require_guild_permission(manage_channels=True)
async def server_unlock(interaction:discord.Interaction,channel:Optional[discord.TextChannel]=None):
    guild=interaction.guild; channel=channel or (interaction.channel if isinstance(interaction.channel,discord.TextChannel) else None)
    if guild is None or channel is None: await routed_send(interaction, "Select a text channel.",ephemeral=True); return
    ensure_bot_permissions(interaction,"manage_channels")
    found, previous = await get_lock_state(guild.id, channel.id)
    if not found: await routed_send(interaction, "No saved lock state exists for that channel.",ephemeral=True); return
    overwrite = channel.overwrites_for(guild.default_role)
    overwrite.send_messages = previous
    await channel.set_permissions(guild.default_role, overwrite=overwrite, reason=f"Unlocked by {interaction.user}")
    await delete_lock_state(guild.id, channel.id)
    await routed_send(interaction, f"Restored {channel.mention}.",ephemeral=True)


@server_tools.command(name="nickname", description="Set a member's nickname.")
@require_guild_permission(manage_nicknames=True)
async def server_nickname(interaction:discord.Interaction,member:discord.Member,nickname:app_commands.Range[str,1,32]):
    ensure_bot_permissions(interaction,"manage_nicknames"); await member.edit(nick=nickname,reason=f"Requested by {interaction.user}"); await routed_send(interaction, "Nickname updated.",ephemeral=True)


@server_tools.command(name="clear_nickname", description="Clear a member's nickname.")
@require_guild_permission(manage_nicknames=True)
async def server_clear_nickname(interaction:discord.Interaction,member:discord.Member):
    ensure_bot_permissions(interaction,"manage_nicknames"); await member.edit(nick=None,reason=f"Requested by {interaction.user}"); await routed_send(interaction, "Nickname cleared.",ephemeral=True)


bot.tree.add_command(server_tools)


# ============================================================
# ADDITIONAL ROOT UTILITIES
# ============================================================

@bot.tree.command(name="snowflake", description="Decode a Discord snowflake ID's timestamp.")
async def snowflake_command(interaction:discord.Interaction,snowflake:str):
    try:
        value=int(snowflake); dt=discord.utils.snowflake_time(value)
    except Exception:
        await routed_send(interaction, "Invalid Discord snowflake.",ephemeral=True); return
    await routed_send(interaction, f"Created: {discord.utils.format_dt(dt,'F')} ({discord.utils.format_dt(dt,'R')})",ephemeral=True)


@bot.tree.command(name="poll", description="Create a simple reaction poll.")
async def poll_command(interaction:discord.Interaction,question:str,options:str):
    choices=[x.strip() for x in options.split(",") if x.strip()]
    if not 2<=len(choices)<=10:
        await routed_send(interaction, "Provide 2-10 comma-separated options.",ephemeral=True); return
    emojis=["1️⃣","2️⃣","3️⃣","4️⃣","5️⃣","6️⃣","7️⃣","8️⃣","9️⃣","🔟"]
    description="\n".join(f"{emojis[idx]} {choice}" for idx,choice in enumerate(choices))
    embed=discord.Embed(title=question,description=description)
    response = await routed_send(interaction, embed=embed)
    try:
        # Detached relay/anonymous modes return the actual Message. Normal
        # interaction responses return a callback object, so fetch the original.
        message = response if isinstance(response, discord.Message) else await interaction.original_response()
        for emoji in emojis[:len(choices)]:
            await message.add_reaction(emoji)
    except (discord.Forbidden, discord.HTTPException, discord.NotFound):
        # The poll itself is still useful even if the bot cannot add reactions.
        pass


@bot.tree.command(name="echo_private", description="Echo text back only to you.")
async def echo_private(interaction: discord.Interaction, text: str):
    # This command explicitly promises privacy, so it intentionally overrides
    # the user's global public/relay/anonymous response mode.
    await send_text_result(interaction, text, filename="private_echo.txt", force_private=True)


@bot.tree.command(name="commands", description="List application commands.")
async def commands_list(interaction:discord.Interaction):
    lines=sorted(cmd.qualified_name for cmd in bot.tree.walk_commands()); await send_text_result(interaction,"\n".join(lines),filename="commands.txt")


@bot.tree.command(name="countdown", description="Show a Discord relative countdown to a date/time.")
async def countdown(interaction:discord.Interaction,when:str):
    try: ts=parse_when_value(when,await get_effective_timezone(interaction.guild_id))
    except ValueError as e: await routed_send(interaction, str(e),ephemeral=True); return
    await routed_send(interaction, f"<t:{int(ts)}:F> — <t:{int(ts)}:R>",ephemeral=True)


@bot.tree.command(name="hash", description="Hash text using a modern hash function.")
@app_commands.choices(algorithm=[c for c in CHECKSUM_CHOICES if c.value not in {"md5","sha1"}])
async def hash_text_root(interaction:discord.Interaction,text:str,algorithm:app_commands.Choice[str]): await send_text_result(interaction,CHECKSUM_ALGORITHMS[algorithm.value](text.encode()).hexdigest())


# ============================================================
# CONTEXT MENUS
# ============================================================

async def context_remind_hour(interaction:discord.Interaction,message:discord.Message):
    run_at=time.time()+3600; reminder=f"Reminder for message from {message.author}: {message.content[:1500]}\n{message.jump_url if message.guild else ''}"
    job_id=await create_scheduled_job(user_id=interaction.user.id,channel_id=0,message=reminder,run_at=run_at,mode="long_dm",delivery_context="dm")
    await routed_send(interaction, f"Reminder `{job_id}` set for <t:{int(run_at)}:R>.",ephemeral=True)


async def context_quote_message(interaction:discord.Interaction,message:discord.Message):
    content=message.content or "[no text content]"; text=f"{message.author}: {content}"
    await send_text_result(interaction,text,filename="quote.txt")


bot.tree.add_command(app_commands.ContextMenu(name="Remind me in 1 hour",callback=context_remind_hour))
bot.tree.add_command(app_commands.ContextMenu(name="Quote message",callback=context_quote_message))


# ============================================================
# MULTIPLAYER CHAT GAMES
# ============================================================

# Games intentionally use public interaction responses, not the user's general
# response mode: everyone in the conversation needs to see the same game state.
# Private moves (rock/paper/scissors) and validation errors remain ephemeral.
GAME_IDLE_SECONDS = 20 * 60
GAME_FINISHED_SECONDS = 5 * 60
GAME_MAX_SESSIONS = 512
_GAME_REVISIONS = itertools.count(1)
GAME_RULES = {
    "tic_tac_toe": ("Tic-tac-toe", 2, "Take turns choosing a free square 1-9. Three in a row wins."),
    "connect_four": ("Connect Four", 2, "Drop a piece into column 1-7. Four in a row wins."),
    "rock_paper_scissors": ("Rock, Paper, Scissors", 2, "Submit rock, paper or scissors privately. First to two wins (maximum nine rounds)."),
    "trivia": ("Trivia", 8, "Race to answer each multiple-choice question. One answer per player per round."),
    "math_race": ("Math race", 8, "First correct integer wins the round. One answer per player per round."),
    "word_scramble": ("Word scramble", 8, "Unscramble the letters. One answer per player per round."),
    "hangman": ("Hangman", 8, "Cooperate in turns to guess a letter or the whole word before six mistakes."),
    "guess_number": ("Guess the number", 8, "Take turns guessing a secret number from 1 to 100. Follow the higher/lower hints."),
}
GAME_RULES.update({
    "gomoku": ("Gomoku", 2, "Place X or O on a 9x9 grid (e.g. E5). Five or more in a row wins."),
    "reversi": ("Reversi", 2, "Place a disc on the 8x8 board (e.g. D3) to flip opposing discs. Most discs wins."),
    "nim": ("Nim", 2, "Remove stones from one of three heaps: e.g. 2 3 means take 3 from heap 2. Last stone wins."),
    "take_21": ("Take 21", 8, "Add 1, 2 or 3 to the running total. Whoever reaches 21 wins."),
    "memory": ("Memory pairs", 8, "Choose two cards from 1–16, e.g. 3 12. Match pairs to earn points; a match gives another turn."),
    "dice_race": ("Dice race", 8, "Use roll to add a random d6 to your score. First to 30 or more wins. No wagers."),
    "mastermind": ("Mastermind", 8, "Cooperate to guess a four-digit code using digits 1–6 (repeats allowed), in 12 guesses. Feedback counts exact and misplaced digits."),
    "binary_race": ("Binary race", 8, "Convert a displayed binary number to decimal before the other players."),
    "caesar_race": ("Caesar challenge", 8, "Decode an English word using the displayed Caesar shift."),
    "capitals": ("Capital cities", 8, "Choose the correct capital from four options."),
    "sequence": ("Number sequences", 8, "Find the next integer in an arithmetic or geometric sequence."),
    "riddles": ("Riddle race", 8, "Solve a riddle by selecting one of four answers."),
})
GAME_RULES.update({
    "checkers": ("Checkers", 2, "English draughts: move A6 B5; captures are mandatory. Enter an entire jump chain, e.g. A6 C4 E2. Men move/capture forward; kings both ways."),
    "battleship": ("Battleship", 2, "Random fleets of lengths 3, 2, 2 on 6x6 boards. Fire at a square such as B4. First to sink all opposing ships wins. /game fleet shows your own fleet privately."),
    "hex": ("Hex", 2, "Place pieces on a 7x7 grid, e.g. D4. X connects top to bottom; O connects left to right. Adjacent hexagons share six possible directions."),
    "dots_boxes": ("Dots and Boxes", 2, "Connect adjacent dots on a 4x4 grid (e.g. A1 B1). Closing a box earns a point and another turn. Most of the nine boxes wins."),
    "pig": ("Pig dice", 8, "Roll or hold. Rolls 2–6 add to your unbanked points; rolling 1 loses those points and ends the turn. Hold to bank. First to 50 banked points wins. No wagers."),
    "fizzbuzz": ("FizzBuzz", 8, "Answer in turn for numbers 1–30: fizz for multiples of 3, buzz for multiples of 5, fizzbuzz for both, otherwise the number. Correct answers score one point."),
    "hex_race": ("Hexadecimal race", 8, "Convert a hexadecimal number to decimal before the other players."),
    "roman_race": ("Roman numeral race", 8, "Convert a Roman numeral to decimal before the other players."),
    "morse_race": ("Morse code race", 8, "Decode a Morse-code English word; spaces separate letters. First correct answer wins the round."),
    "science_quiz": ("Science quiz", 8, "Answer multiple-choice physics, chemistry and biology questions."),
    "geography_quiz": ("Geography quiz", 8, "Answer multiple-choice questions about geography."),
    "logic_quiz": ("Logic quiz", 8, "Solve multiple-choice logic and computing questions."),
})
# Cryptography activities use generated, self-contained educational puzzles.
# No real passwords, intercepted messages or external data are used.
GAME_CRYPTO_WORD_TYPES = {
    "atbash_race", "affine_race", "vigenere_race", "beaufort_race",
    "autokey_race", "gronsfeld_race", "rail_fence_race", "columnar_race",
    "hill_race", "polybius_race", "bacon_race", "adfgx_race",
    "enigma_race", "bifid_race",
}
GAME_CRYPTO_MATH_TYPES = {"rsa_race", "dh_race"}
GAME_CRYPTO_QUIZ_TYPES = {"hash_race", "crypto_quiz"}
GAME_CRYPTO_TYPES = GAME_CRYPTO_WORD_TYPES | GAME_CRYPTO_MATH_TYPES | GAME_CRYPTO_QUIZ_TYPES | {"caesar_race"}
GAME_RULES.update({
    "atbash_race": ("Atbash challenge", 8, "Decode a word using the reversed alphabet A↔Z, B↔Y, and so on."),
    "affine_race": ("Affine challenge", 8, "Decrypt an English word using the displayed invertible Affine key (a, b). A=0."),
    "vigenere_race": ("Vigenère challenge", 8, "Decrypt a word with the displayed repeating Vigenère keyword."),
    "beaufort_race": ("Beaufort challenge", 8, "Decrypt a word using the reciprocal Beaufort cipher C=K−P mod 26 and the displayed keyword."),
    "autokey_race": ("Autokey challenge", 8, "Decrypt a word with a primer followed by the recovered plaintext, using Vigenère shifts."),
    "gronsfeld_race": ("Gronsfeld challenge", 8, "Decrypt a word using the repeating numeric shift key."),
    "rail_fence_race": ("Rail Fence challenge", 8, "Undo a zigzag transposition using the displayed number of rails."),
    "columnar_race": ("Columnar transposition challenge", 8, "Recover a word from an unpadded row-wise grid read in alphabetical key-column order."),
    "hill_race": ("Hill cipher challenge", 8, "Decrypt pairs of letters with the displayed 2×2 matrix modulo 26. A=0; no padding."),
    "polybius_race": ("Polybius square challenge", 8, "Decode row/column coordinates in a displayed 5×5 square; I/J share a cell."),
    "bacon_race": ("Bacon cipher challenge", 8, "Decode five-character A/B groups using the 26-letter variant: AAAAA=A, AAAAB=B."),
    "adfgx_race": ("ADFGX challenge", 8, "Undo columnar transposition, then decode ADFGX coordinates in the supplied keyed square."),
    "enigma_race": ("Enigma M3 challenge", 8, "Decode a message with the provided rotor order, reflector, rings, starting positions and plugboard."),
    "bifid_race": ("Bifid challenge", 8, "Decrypt a word using a displayed keyed Polybius square and fractionation period."),
    "rsa_race": ("RSA arithmetic challenge", 8, "Calculate textbook RSA ciphertext m^e mod n for small toy integers. Not secure RSA padding."),
    "dh_race": ("Diffie-Hellman challenge", 8, "Calculate a toy shared secret B^a mod p using the provided public value and private exponent."),
    "hash_race": ("SHA-256 matching challenge", 8, "Match a SHA-256 digest to one of four generated sample words. Hashes are not reversible encryption."),
    "crypto_quiz": ("Cryptography quiz", 8, "Answer questions about historical ciphers, modern cryptography, hashes and signatures."),
})
GAME_QUIZ_TYPES = {"trivia", "capitals", "riddles", "science_quiz", "geography_quiz", "logic_quiz"} | GAME_CRYPTO_QUIZ_TYPES
GAME_INTEGER_TYPES = {"math_race", "binary_race", "sequence", "hex_race", "roman_race"} | GAME_CRYPTO_MATH_TYPES
GAME_RACE_TYPES = GAME_QUIZ_TYPES | GAME_INTEGER_TYPES | GAME_CRYPTO_WORD_TYPES | {"word_scramble", "caesar_race", "morse_race"}
GAME_COOPERATIVE_TYPES = {"hangman", "mastermind"}
GAME_CAPITALS = (
    ("Japan", "Tokyo"), ("Italy", "Rome"), ("Canada", "Ottawa"),
    ("France", "Paris"), ("Germany", "Berlin"), ("Poland", "Warsaw"),
    ("Spain", "Madrid"), ("Portugal", "Lisbon"), ("Austria", "Vienna"),
    ("Greece", "Athens"), ("Norway", "Oslo"), ("Finland", "Helsinki"),
    ("Sweden", "Stockholm"), ("Denmark", "Copenhagen"), ("Ireland", "Dublin"),
    ("Iceland", "Reykjavik"), ("Australia", "Canberra"), ("New Zealand", "Wellington"),
    ("Egypt", "Cairo"), ("Kenya", "Nairobi"), ("Brazil", "Brasilia"),
    ("Argentina", "Buenos Aires"), ("Peru", "Lima"), ("Chile", "Santiago"),
    ("Thailand", "Bangkok"), ("South Korea", "Seoul"), ("Vietnam", "Hanoi"),
    ("India", "New Delhi"), ("Nepal", "Kathmandu"), ("Mongolia", "Ulaanbaatar"),
    ("Czechia", "Prague"), ("Hungary", "Budapest"), ("Belgium", "Brussels"),
    ("Romania", "Bucharest"), ("Croatia", "Zagreb"), ("Slovenia", "Ljubljana"),
)
GAME_RIDDLES = (
    ("What has keys but cannot open a lock?", ("Piano", "Hammer", "Spoon", "Candle"), 0),
    ("What gets wetter as it dries you?", ("Towel", "Book", "Fire", "Clock"), 0),
    ("What has a face and hands but no arms?", ("Clock", "Tree", "Chair", "Bottle"), 0),
    ("What has teeth but cannot bite?", ("Comb", "Pillow", "Glass", "Coin"), 0),
    ("What has a neck but no head?", ("Bottle", "Pencil", "Cloud", "Ring"), 0),
    ("What can travel around the world while staying in a corner of an envelope?", ("Stamp", "Car", "Boat", "Compass"), 0),
    ("What has one eye but cannot see?", ("Needle", "Mirror", "Window", "Bell"), 0),
    ("What goes up but never comes down?", ("Age", "Rain", "Snow", "Ball"), 0),
    ("What can be broken without being touched?", ("Promise", "Stone", "Glass", "Pencil"), 0),
    ("What has many pages but no voice?", ("Book", "Drum", "Flute", "Radio"), 0),
    ("What has a head and a tail but no body?", ("Coin", "Horse", "Snake", "Fish"), 0),
    ("What has cities but no buildings, rivers but no water?", ("Map", "Forest", "Ocean", "Town"), 0),
    ("What can fill a room without taking up space?", ("Light", "Sand", "Water", "Wood"), 0),
    ("What is full of holes but still holds water?", ("Sponge", "Paper", "Stone", "Glass"), 0),
    ("What runs but never walks, with a bed but never sleeps?", ("River", "Train", "Horse", "Fan"), 0),
)
GAME_WORDS = tuple("""
anchor apple autumn bicycle blanket blossom bridge butterfly cabinet candle canyon
castle cherry circle cloud compass copper crystal dolphin dragon eagle elephant
engine feather firefly flower forest fountain galaxy garden glacier guitar harbor
horizon island jasmine jungle keyboard lantern lavender lemon lighthouse maple
meadow melody meteor mirror mountain mushroom necklace notebook ocean orange
orchid otter pancake parrot pebble penguin piano planet pumpkin quartz rainbow
rabbit raspberry river rocket sapphire satellite shadow silver snowflake sparrow
spider spring starfish strawberry sunflower thunder tiger telescope turtle valley
velvet violet volcano waterfall whale willow window winter woodland zebra zephyr
""".split())
# Stable questions rather than live news or ambiguous subjective questions.
GAME_TRIVIA = (
    ("Which planet is closest to the Sun?", ("Earth", "Venus", "Mercury", "Mars"), 2),
    ("What is the chemical symbol for gold?", ("Ag", "Au", "Gd", "Go"), 1),
    ("Which country contains Kyoto?", ("China", "Japan", "South Korea", "Vietnam"), 1),
    ("How many sides does a hexagon have?", ("Five", "Six", "Seven", "Eight"), 1),
    ("What is the largest ocean by area?", ("Atlantic", "Indian", "Arctic", "Pacific"), 3),
    ("Which gas has the chemical formula O2?", ("Oxygen", "Hydrogen", "Nitrogen", "Helium"), 0),
    ("Which instrument has keys, pedals and strings?", ("Flute", "Trumpet", "Acoustic piano", "Snare drum"), 2),
    ("What is the capital of Canada?", ("Toronto", "Vancouver", "Ottawa", "Montreal"), 2),
    ("Which number is prime?", ("21", "27", "29", "33"), 2),
    ("Which continent contains the Sahara?", ("Asia", "Africa", "Europe", "Australia"), 1),
    ("Which language uses the keyword 'def' to define a function?", ("Java", "HTML", "Python", "SQL"), 2),
    ("How many bits are in one byte?", ("Four", "Eight", "Sixteen", "Thirty-two"), 1),
    ("What is the freezing point of pure water in Celsius at standard pressure?", ("0", "32", "100", "-10"), 0),
    ("Which organ pumps blood?", ("Lungs", "Liver", "Heart", "Kidney"), 2),
    ("Which planet is known for its prominent rings?", ("Mars", "Saturn", "Venus", "Mercury"), 1),
    ("What is the capital of Italy?", ("Milan", "Rome", "Turin", "Florence"), 1),
    ("What does a seismograph measure?", ("Wind speed", "Seismic motion", "Humidity", "Light intensity"), 1),
    ("Which chess piece moves in an L shape?", ("Rook", "Bishop", "Knight", "King"), 2),
    ("Which element has atomic number 1?", ("Helium", "Hydrogen", "Carbon", "Oxygen"), 1),
    ("Which shape has no straight sides?", ("Circle", "Triangle", "Square", "Pentagon"), 0),
    ("What is the SI unit of electric current?", ("Volt", "Watt", "Ohm", "Ampere"), 3),
    ("Which animal is a mammal?", ("Shark", "Octopus", "Dolphin", "Trout"), 2),
    ("Which mountain is highest above sea level?", ("K2", "Everest", "Denali", "Kilimanjaro"), 1),
    ("What is the decimal value of binary 1010?", ("8", "10", "12", "14"), 1),
    ("Which country contains the city of Lisbon?", ("Spain", "Portugal", "Greece", "France"), 1),
    ("Which part of a plant typically absorbs water from soil?", ("Flowers", "Roots", "Fruit", "Leaves"), 1),
    ("How many degrees are in a right angle?", ("45", "90", "180", "360"), 1),
    ("Which metal is liquid at typical room temperature?", ("Iron", "Aluminium", "Mercury", "Copper"), 2),
    ("Which is Earth's natural satellite?", ("Moon", "Sun", "Mars", "Venus"), 0),
    ("Which ocean lies between Africa and Australia?", ("Arctic", "Atlantic", "Indian", "Pacific"), 2),
)


GAME_MORSE = dict(zip("abcdefghijklmnopqrstuvwxyz", ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --..".split()))
# Correct option is first; the existing quiz engine shuffles all four options.
GAME_EXTRA_QUIZZES = {
    "science_quiz": (
        ("Which particle carries a negative electric charge?", ("Electron", "Proton", "Neutron", "Photon"), 0),
        ("What is the chemical symbol of potassium?", ("K", "P", "Po", "Pt"), 0),
        ("Which organelle produces most ATP during aerobic respiration in typical eukaryotic cells?", ("Mitochondrion", "Ribosome", "Nucleolus", "Golgi apparatus"), 0),
        ("What is the SI unit of force?", ("Newton", "Joule", "Watt", "Pascal"), 0),
        ("What is the molecular formula of methane?", ("CH4", "CO2", "NH3", "H2O"), 0),
        ("Which blood cells primarily transport oxygen?", ("Red blood cells", "Platelets", "Neutrophils", "Lymphocytes"), 0),
        ("Which process turns a liquid into a gas at its surface?", ("Evaporation", "Freezing", "Condensation", "Deposition"), 0),
        ("Which element has atomic number 6?", ("Carbon", "Oxygen", "Nitrogen", "Boron"), 0),
        ("What is the SI unit of frequency?", ("Hertz", "Tesla", "Weber", "Ohm"), 0),
        ("What type of wave is sound in air?", ("Longitudinal", "Transverse electromagnetic", "Standing only", "Gravitational"), 0),
        ("Which molecule stores hereditary information in most living organisms?", ("DNA", "Starch", "Glucose", "Cholesterol"), 0),
        ("Which element has the symbol Fe?", ("Iron", "Fluorine", "Francium", "Fermium"), 0),
    ),
    "geography_quiz": (
        ("Which country contains the city of Osaka?", ("Japan", "China", "Thailand", "South Korea"), 0),
        ("Which continent contains the Atacama Desert?", ("South America", "Asia", "Africa", "Australia"), 0),
        ("Which river flows through Budapest?", ("Danube", "Rhine", "Thames", "Seine"), 0),
        ("Which country contains Mount Kilimanjaro?", ("Tanzania", "Kenya", "Ethiopia", "Uganda"), 0),
        ("Which sea lies between Italy and the Balkan Peninsula?", ("Adriatic", "Baltic", "Red Sea", "North Sea"), 0),
        ("Which country contains the city of Porto?", ("Portugal", "Spain", "Brazil", "Italy"), 0),
        ("Which island is part of Greece?", ("Crete", "Sicily", "Corsica", "Majorca"), 0),
        ("Which country contains the city of Cusco?", ("Peru", "Chile", "Mexico", "Ecuador"), 0),
        ("Which country lies immediately east of Portugal?", ("Spain", "France", "Italy", "Morocco"), 0),
        ("Which continent contains the Gobi Desert?", ("Asia", "Europe", "Africa", "South America"), 0),
        ("Which country contains the city of Krakow?", ("Poland", "Germany", "Austria", "Hungary"), 0),
        ("Which river flows through Paris?", ("Seine", "Rhine", "Danube", "Thames"), 0),
    ),
    "logic_quiz": (
        ("If all squares are rectangles, which statement must be true?", ("Every square is a rectangle", "Every rectangle is a square", "No square is a rectangle", "All rectangles have equal sides"), 0),
        ("What is true XOR true?", ("False", "True", "Both", "Undefined"), 0),
        ("How many possible values can a 4-bit unsigned integer represent?", ("16", "4", "8", "15"), 0),
        ("Which value follows 2, 4, 8, 16 if the pattern is doubling?", ("32", "24", "30", "64"), 0),
        ("If A is true and B is false, what is A AND B?", ("False", "True", "A only", "Undefined"), 0),
        ("How many different orderings are possible for three distinct objects?", ("6", "3", "8", "9"), 0),
        ("Which data structure normally uses first-in, first-out?", ("Queue", "Stack", "Set", "Tree"), 0),
        ("What is 17 modulo 5?", ("2", "3", "4", "5"), 0),
        ("If no mammals are reptiles, can a mammal be a reptile under this premise?", ("No", "Yes", "Always", "Only sometimes"), 0),
        ("Which is the negation of 'all lights are on'?", ("At least one light is off", "All lights are off", "At least one light is on", "No lights exist"), 0),
        ("How many edges does a triangle have?", ("3", "2", "4", "6"), 0),
        ("A fair coin is flipped twice. How many equally likely ordered outcomes exist?", ("4", "2", "3", "8"), 0),
    ),
}


# First answer in each tuple is correct; game_new_round shuffles all four.
GAME_CRYPTO_QUIZ = (
    ("Which cipher uses a reversed alphabet?", ("Atbash", "Vigenère", "Hill", "Rail Fence"), 0),
    ("What is the standard alphabet size for the usual Caesar cipher?", ("26", "16", "32", "64"), 0),
    ("Which cipher uses matrix multiplication modulo 26?", ("Hill", "Bacon", "Atbash", "Rail Fence"), 0),
    ("Which technique rearranges letters without substituting them?", ("Transposition", "Hashing", "Key exchange", "Digital signing"), 0),
    ("Which machine used stepping wired rotors and a reflector?", ("Enigma", "Caesar disk", "Scytale", "Polybius square"), 0),
    ("What was the Enigma plugboard used for?", ("Swapping pairs of letters", "Printing ciphertext", "Generating battery power", "Storing messages"), 0),
    ("Which cipher uses a repeated keyword to select Caesar shifts?", ("Vigenère", "Atbash", "Rail Fence", "Bacon"), 0),
    ("Which is an authenticated-encryption algorithm?", ("AES-GCM", "SHA-256", "Base64", "ROT13"), 0),
    ("What is the AES block size in bits?", ("128", "64", "192", "256"), 0),
    ("How many bits are in a SHA-256 digest?", ("256", "128", "160", "512"), 0),
    ("Which primitive is primarily intended for digital signatures?", ("Ed25519", "AES-CTR", "Base64", "SHA-256 alone"), 0),
    ("Which algorithm is intended for key agreement?", ("X25519", "CRC32", "Base32", "Atbash"), 0),
    ("Which is a memory-hard password-based key derivation function?", ("scrypt", "CRC32", "Base64", "ROT13"), 0),
    ("What is a public-key signature verified with?", ("The public verification key", "The private signing key only", "A random password", "The message length"), 0),
    ("What is the main purpose of a random salt in password hashing?", ("Make identical passwords produce different hashes", "Hide the algorithm name", "Shorten all passwords", "Remove the need for a KDF"), 0),
    ("Which property does authenticated encryption provide besides confidentiality?", ("Integrity/authenticity", "Guaranteed anonymity", "Data compression", "Faster internet"), 0),
    ("What is Base64?", ("An encoding", "A public-key cipher", "A password KDF", "A digital signature"), 0),
    ("What is the RSA modulus n in a basic two-prime RSA key?", ("The product p × q", "The sum p + q", "The difference p − q", "The public exponent e"), 0),
    ("Which condition makes an Affine multiplier a invertible modulo 26?", ("gcd(a,26)=1", "a is even", "a is divisible by 13", "a=0"), 0),
    ("What is a cryptographic hash collision?", ("Two different inputs with the same digest", "Two identical inputs", "A damaged key file", "A ciphertext with no padding"), 0),
    ("What is the main danger of reusing a one-time-pad key?", ("Relationships between plaintexts can be exposed", "The alphabet becomes longer", "The pad gains entropy", "The ciphertext becomes compressed"), 0),
    ("Which is a message authentication construction using a keyed hash?", ("HMAC", "ASCII", "Morse code", "Rail Fence"), 0),
    ("Which property is provided by a properly verified digital signature?", ("Message integrity and signer authenticity", "Message secrecy by itself", "Guaranteed delivery", "Automatic compression"), 0),
    ("What does a nonce mean in cryptographic protocols?", ("A value intended not to be reused in its required scope", "A secret password in every algorithm", "A hash collision", "A ciphertext block size"), 0),
)

GAME_CRYPTO_KEYS = ("LEMON", "CIPHER", "ROTOR", "ORBIT", "ZEBRA", "NAVAL", "SIGNAL", "QUARTZ")
GAME_CRYPTO_MATRICES = ((3, 3, 2, 5), (5, 8, 17, 3), (7, 8, 11, 11))


def game_crypto_square_text(key: str, labels: str = "12345") -> str:
    square = keyed_square25(key)
    return "```text\n  " + " ".join(labels) + "\n" + "\n".join(
        labels[r] + " " + " ".join(square[r * 5:(r + 1) * 5]) for r in range(5)
    ) + "\n```"


def game_crypto_word(game: ChatGame) -> str:
    # Avoid I/J ambiguity and Hill padding in puzzles where they matter.
    candidates = [w for w in GAME_WORDS if w not in game.used and len(w) >= 6]
    if game.kind in {"polybius_race", "adfgx_race", "bifid_race"}:
        candidates = [w for w in candidates if "j" not in w]
    if game.kind == "hill_race":
        candidates = [w for w in candidates if len(w) % 2 == 0]
    # The built-in bank contains enough eligible words for ten rounds.
    if not candidates:
        raise ValueError("Cryptography puzzle bank exhausted. Start a new game.")
    word = secrets.choice(candidates)
    game.used.add(word)
    return word


def game_crypto_word_puzzle(kind: str, word: str) -> str:
    text = word.upper()
    key = secrets.choice([k for k in GAME_CRYPTO_KEYS if k != text])
    # Display all settings needed for deterministic decryption. Keep plaintext
    # out of the public prompt, and use the same engines as /classical.
    if kind == "atbash_race":
        cipher = atbash_cipher(text)
        settings = "Atbash: reverse the alphabet (A↔Z)."
    elif kind == "affine_race":
        a, b = secrets.choice((3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)), secrets.randbelow(26)
        cipher = affine_cipher(text, a, b)
        settings = f"Affine: a={a}, b={b}; C=(aP+b) mod 26, A=0."
    elif kind == "vigenere_race":
        cipher = vigenere_cipher(text, key)
        settings = f"Vigenère keyword: `{key}` (repeating)."
    elif kind == "beaufort_race":
        cipher = beaufort_cipher(text, key)
        settings = f"Beaufort keyword: `{key}`; C=(K−P) mod 26, A=0."
    elif kind == "autokey_race":
        primer = key[:3]
        cipher = autokey_cipher(text, primer)
        settings = f"Plaintext Autokey primer: `{primer}`; extend with recovered plaintext."
    elif kind == "gronsfeld_race":
        digits = "".join(str(secrets.randbelow(9) + 1) for _ in range(3))
        cipher = gronsfeld_cipher(text, digits)
        settings = f"Gronsfeld repeating numeric key: `{digits}`."
    elif kind == "rail_fence_race":
        rails = secrets.choice((2, 3, 4))
        cipher = rail_fence(text, rails)
        settings = f"Rail Fence: {rails} rails, start at the top, no offset."
    elif kind == "columnar_race":
        # Distinct key letters remove ties in the column order.
        key = secrets.choice(("ZEBRA", "LEMON", "ORBIT", "ROCK", "STAR"))
        cipher = columnar_encrypt(text, key)
        settings = f"Columnar transposition key: `{key}`; rows filled left to right, read columns in alphabetical key order, no padding."
    elif kind == "hill_race":
        a, b, c, d = secrets.choice(GAME_CRYPTO_MATRICES)
        cipher = hill2_cipher(text, a, b, c, d)
        settings = f"Hill 2×2 matrix: `[{a} {b}; {c} {d}]`; column vectors, mod 26, A=0, no padding."
    elif kind == "polybius_race":
        cipher = polybius_cipher(text, key)
        settings = f"Polybius key: `{key}`; coordinates are row then column. I/J share a cell; answer contains no J.\n" + game_crypto_square_text(key)
    elif kind == "bacon_race":
        cipher = bacon_cipher(text).upper()
        settings = "Bacon 26-letter variant: A=0, B=1; each five-symbol group is a letter (AAAAA=A, AAAAB=B)."
    elif kind == "adfgx_race":
        trans = secrets.choice(("ZEBRA", "ORBIT", "LEMON", "STAR"))
        cipher = adfg_cipher(text, key, trans, "ADFGX")
        settings = f"ADFGX square key `{key}`, transposition key `{trans}`; no padding, I/J combined (answer contains no J).\n" + game_crypto_square_text(key, "ADFGX")
    elif kind == "enigma_race":
        rotors = random.SystemRandom().sample(["I", "II", "III", "IV", "V"], 3)
        positions = "".join(secrets.choice(ALPHABET) for _ in range(3))
        reflector = secrets.choice(("B", "C"))
        rings = [secrets.randbelow(26) + 1 for _ in range(3)]
        plugs = random.SystemRandom().sample(ALPHABET, 4)
        plugboard = " ".join("".join(plugs[n:n + 2]) for n in (0, 2))
        cipher = EnigmaMachine("M3", rotors, reflector, rings, positions, plugboard).transform(text)
        settings = f"Enigma M3: rotors (left→right) `{' '.join(rotors)}`, reflector `{reflector}`, rings `{' '.join(map(str, rings))}`, initial positions `{positions}`, plugboard `{plugboard}`."
    elif kind == "bifid_race":
        period = secrets.choice((3, 4, 5, 6))
        cipher = bifid_cipher(text, key, period)
        settings = f"Bifid key `{key}`, period {period}; I/J combined (answer contains no J).\n" + game_crypto_square_text(key)
    else:
        raise ValueError("Unknown cryptography word puzzle.")
    return f"Decrypt `{cipher}`.\n{settings}\nSubmit one English word."


@dataclass
class ChatGame:
    kind: str
    host: int
    players: list[int]
    rounds: int = 5
    phase: str = "lobby"
    touched: float = field(default_factory=time.monotonic)
    revision: int = field(default_factory=lambda: next(_GAME_REVISIONS))
    turn: int = 0
    round_no: int = 0
    scores: dict[int, int] = field(default_factory=dict)
    board: list[str] = field(default_factory=list)
    locked: dict[int, str] = field(default_factory=dict)
    attempted: set[int] = field(default_factory=set)
    used: set[str] = field(default_factory=set)
    prompt: str = ""
    secret: str = ""
    answer_options: tuple[str, ...] = ()
    wrong: int = 0
    guesses: set[str] = field(default_factory=set)
    low: int = 1
    high: int = 100
    result: str = ""
    heaps: list[int] = field(default_factory=list)
    total: int = 0
    matched: set[int] = field(default_factory=set)
    history: list[str] = field(default_factory=list)
    fleets: dict[int, list[set[int]]] = field(default_factory=dict)
    shots: dict[int, set[int]] = field(default_factory=dict)
    edges: set[tuple[int, int]] = field(default_factory=set)
    unbanked: int = 0
    quiet_moves: int = 0


CHAT_GAMES: dict[int, ChatGame] = {}


def game_touch(game: ChatGame) -> None:
    game.touched = time.monotonic()
    game.revision = next(_GAME_REVISIONS)


def game_user(uid: int) -> str:
    return f"<@{uid}>"


def game_scores(game: ChatGame) -> str:
    return " | ".join(f"{game_user(uid)}: {game.scores.get(uid, 0)}" for uid in game.players)


def game_finish(game: ChatGame, result: str) -> None:
    game.phase = "finished"
    game.result = result
    game.locked.clear()
    game.secret = ""
    game_touch(game)


def game_score_finish(game: ChatGame) -> None:
    best = max(game.scores.values(), default=0)
    winners = [uid for uid in game.players if game.scores.get(uid, 0) == best]
    if len(winners) == 1:
        result = f"Winner: {game_user(winners[0])} ({best} points)."
    else:
        result = f"Draw: {', '.join(map(game_user, winners))} ({best} points each)."
    game_finish(game, result)


def game_new_round(game: ChatGame) -> None:
    game.round_no += 1
    game.attempted.clear()
    game.answer_options = ()
    if game.kind in GAME_CRYPTO_WORD_TYPES:
        game.secret = game_crypto_word(game)
        game.prompt = game_crypto_word_puzzle(game.kind, game.secret)
    elif game.kind == "rsa_race":
        p, q = random.SystemRandom().sample((11, 13, 19, 23, 29, 31, 37, 41, 47, 53), 2)
        n = p * q
        e = 17
        m = secrets.randbelow(min(n - 3, 98)) + 2
        game.secret = str(pow(m, e, n))
        game.prompt = f"Toy textbook RSA: m={m}, public exponent e={e}, modulus n={n}. Compute m^e mod n (decimal). No padding; educational only."
    elif game.kind == "dh_race":
        p, g = secrets.choice(((23, 5), (47, 5), (59, 2)))
        a, b = random.SystemRandom().sample(range(2, p - 1), 2)
        public_b = pow(g, b, p)
        game.secret = str(pow(public_b, a, p))
        game.prompt = f"Toy Diffie-Hellman: prime p={p}, generator g={g}, Alice's private exponent a={a}, Bob's public value B={public_b}. Compute B^a mod p (decimal)."
    elif game.kind in GAME_QUIZ_TYPES:
        if game.kind == "hash_race":
            target = secrets.choice([w for w in GAME_WORDS if w not in game.used])
            game.used.add(target)
            distractors = random.SystemRandom().sample([w for w in GAME_WORDS if w != target], 3)
            digest = hashlib.sha256(target.encode("ascii")).hexdigest()
            question = f"Which lowercase ASCII word has SHA-256 digest\n`{digest}`\n(no newline or spaces)?"
            choices, correct = (target, *distractors), 0
        elif game.kind == "capitals":
            country, capital = secrets.choice([pair for pair in GAME_CAPITALS if pair[0] not in game.used])
            game.used.add(country)
            distractors = random.SystemRandom().sample([c for _, c in GAME_CAPITALS if c != capital], 3)
            question, choices, correct = f"What is the capital of {country}?", (capital, *distractors), 0
        else:
            bank = (GAME_TRIVIA if game.kind == "trivia" else GAME_RIDDLES if game.kind == "riddles"
                    else GAME_CRYPTO_QUIZ if game.kind == "crypto_quiz" else GAME_EXTRA_QUIZZES[game.kind])
            question, choices, correct = secrets.choice([q for q in bank if q[0] not in game.used])
            game.used.add(question)
        # Shuffle choices, retaining the actual correct answer.
        answer = choices[correct]
        shuffled = list(choices)
        random.SystemRandom().shuffle(shuffled)
        game.answer_options = tuple(shuffled)
        game.secret = str(shuffled.index(answer) + 1)
        game.prompt = question + "\n" + "\n".join(f"{i}. {choice}" for i, choice in enumerate(shuffled, 1))
    elif game.kind == "math_race":
        op = secrets.choice(("+", "-", "*"))
        a, b = secrets.randbelow(90) + 10, secrets.randbelow(90) + 10
        if op == "*":
            a, b = secrets.randbelow(19) + 2, secrets.randbelow(12) + 2
        answer = a + b if op == "+" else a - b if op == "-" else a * b
        game.prompt, game.secret = f"{a} {op} {b} = ?", str(answer)
    elif game.kind == "binary_race":
        n = secrets.randbelow(240) + 16
        game.prompt, game.secret = f"Convert binary `{n:b}` to decimal.", str(n)
    elif game.kind in {"hex_race", "roman_race"}:
        n = secrets.randbelow(990) + 10
        label = f"hexadecimal `{n:X}`" if game.kind == "hex_race" else f"Roman numeral `{game_roman(n)}`"
        game.prompt, game.secret = f"Convert {label} to decimal.", str(n)
    elif game.kind == "morse_race":
        word = secrets.choice([w for w in GAME_WORDS if w not in game.used])
        game.used.add(word)
        game.secret = word
        game.prompt = "Decode Morse: `" + " ".join(GAME_MORSE[c] for c in word) + "`"
    elif game.kind == "sequence":
        start = secrets.randbelow(19) + 1
        if secrets.randbelow(2):
            step = secrets.choice((-7, -5, -3, -2, 2, 3, 5, 7))
            nums = [start + i * step for i in range(5)]
            label = "Arithmetic sequence"
        else:
            ratio = secrets.choice((2, 3, 4))
            nums = [start * ratio ** i for i in range(5)]
            label = "Geometric sequence"
        game.prompt = label + ": " + ", ".join(map(str, nums[:4])) + ", ?"
        game.secret = str(nums[-1])
    elif game.kind == "caesar_race":
        word = secrets.choice([w for w in GAME_WORDS if w not in game.used])
        game.used.add(word)
        shift = secrets.randbelow(25) + 1
        cipher = "".join(chr((ord(c) - 97 + shift) % 26 + 65) for c in word)
        game.secret, game.prompt = word, f"Decrypt `{cipher}` (Caesar encryption shift +{shift})."
    else:
        word = secrets.choice([w for w in GAME_WORDS if w not in game.used])
        game.used.add(word)
        shuffled = list(word)
        for _ in range(20):
            random.SystemRandom().shuffle(shuffled)
            if "".join(shuffled) != word:
                break
        if "".join(shuffled) == word:
            shuffled = list(word[1:] + word[0])
        game.secret, game.prompt = word, "Unscramble: **" + "".join(shuffled).upper() + "**"


def game_begin_state(game: ChatGame) -> None:
    if game.phase != "lobby" or len(game.players) < 2:
        raise ValueError("At least two players must join the lobby before beginning.")
    if (game.kind not in GAME_RULES or len(game.players) > GAME_RULES[game.kind][1]
            or len(set(game.players)) != len(game.players) or game.host not in game.players
            or not 3 <= game.rounds <= 10):
        raise ValueError("The lobby settings are invalid. Create a new lobby.")
    game.phase = "playing"
    game.scores = dict.fromkeys(game.players, 0)
    game.turn = 0
    if game.kind == "tic_tac_toe":
        game.board = ["."] * 9
    elif game.kind == "connect_four":
        game.board = ["."] * 42
    elif game.kind == "rock_paper_scissors":
        game.round_no = 1
    elif game.kind in GAME_RACE_TYPES:
        game_new_round(game)
    elif game.kind == "hangman":
        game.secret = secrets.choice(GAME_WORDS)
    elif game.kind == "guess_number":
        game.secret = str(secrets.randbelow(100) + 1)
    elif game.kind == "gomoku":
        game.board = ["."] * 81
    elif game.kind == "reversi":
        game.board = ["."] * 64
        game.board[27] = game.board[36] = "O"
        game.board[28] = game.board[35] = "X"
    elif game.kind == "nim":
        game.heaps = [3, 5, 7]
    elif game.kind == "take_21":
        game.total = 0
    elif game.kind == "memory":
        game.board = list("ABCDEFGH" * 2)
        random.SystemRandom().shuffle(game.board)
    elif game.kind == "mastermind":
        game.secret = "".join(str(secrets.randbelow(6) + 1) for _ in range(4))
    elif game.kind == "checkers":
        game.board = ["o" if r < 3 and (r+c)%2 else "x" if r >= 5 and (r+c)%2 else "." for r in range(8) for c in range(8)]
    elif game.kind == "hex":
        game.board = ["."] * 49
    elif game.kind == "battleship":
        game.fleets = {uid: game_make_fleet() for uid in game.players}
        game.shots = {uid: set() for uid in game.players}
    elif game.kind == "dots_boxes":
        game.board = ["."] * 9
    elif game.kind == "fizzbuzz":
        game.total = 1
    elif game.kind == "pig":
        game.unbanked = 0
    game_touch(game)


def game_line_won(board: list[str], rows: int, columns: int, needed: int, mark: str) -> bool:
    for r in range(rows):
        for c in range(columns):
            for dr, dc in ((0, 1), (1, 0), (1, 1), (1, -1)):
                er, ec = r + (needed - 1) * dr, c + (needed - 1) * dc
                if 0 <= er < rows and 0 <= ec < columns and all(
                    board[(r + n * dr) * columns + c + n * dc] == mark for n in range(needed)
                ):
                    return True
    return False


def game_grid_index(value: str, size: int) -> int:
    if not re.fullmatch(r"[a-i][1-9]", value):
        raise ValueError(f"Use a square such as A1–{chr(64 + size)}{size}.")
    c, r = ord(value[0]) - 97, int(value[1]) - 1
    if not (0 <= r < size and 0 <= c < size):
        raise ValueError("Square is outside the board.")
    return r * size + c


def game_grid_label(index: int, size: int) -> str:
    return chr(65 + index % size) + str(index // size + 1)


def game_grid_render(board: list[str], size: int) -> str:
    rows = ["  " + " ".join(chr(65 + c) for c in range(size))]
    rows += [f"{r + 1} " + " ".join(board[r * size:(r + 1) * size]) for r in range(size)]
    return "```text\n" + "\n".join(rows) + "\n```"


def game_reversi_flips(board: list[str], index: int, mark: str) -> list[int]:
    if board[index] != ".":
        return []
    other = "O" if mark == "X" else "X"
    row, col = divmod(index, 8)
    flips = []
    for dr in (-1, 0, 1):
        for dc in (-1, 0, 1):
            if not (dr or dc):
                continue
            r, c = row + dr, col + dc
            line = []
            while 0 <= r < 8 and 0 <= c < 8 and board[r * 8 + c] == other:
                line.append(r * 8 + c)
                r, c = r + dr, c + dc
            if line and 0 <= r < 8 and 0 <= c < 8 and board[r * 8 + c] == mark:
                flips.extend(line)
    return flips


def game_reversi_moves(board: list[str], mark: str) -> list[int]:
    return [i for i in range(64) if game_reversi_flips(board, i, mark)]


def game_mastermind_feedback(secret: str, guess: str) -> tuple[int, int]:
    exact = sum(a == b for a, b in zip(secret, guess))
    shared = sum((collections.Counter(secret) & collections.Counter(guess)).values())
    return exact, shared - exact


def game_roman(n: int) -> str:
    parts = []
    for value, label in ((1000, 'M'), (900, 'CM'), (500, 'D'), (400, 'CD'), (100, 'C'), (90, 'XC'), (50, 'L'), (40, 'XL'), (10, 'X'), (9, 'IX'), (5, 'V'), (4, 'IV'), (1, 'I')):
        count, n = divmod(n, value)
        parts.append(label * count)
    return ''.join(parts)


def game_hex_won(board: list[str], mark: str, size: int = 7) -> bool:
    start = [i for i in (range(size) if mark == 'X' else range(0, size * size, size)) if board[i] == mark]
    seen = set(start)
    while start:
        i = start.pop()
        r, c = divmod(i, size)
        if (mark == 'X' and r == size - 1) or (mark == 'O' and c == size - 1):
            return True
        for dr, dc in ((-1, 0), (1, 0), (0, -1), (0, 1), (-1, 1), (1, -1)):
            nr, nc = r + dr, c + dc
            j = nr * size + nc
            if 0 <= nr < size and 0 <= nc < size and j not in seen and board[j] == mark:
                seen.add(j)
                start.append(j)
    return False


def game_checker_steps(board: list[str], index: int, capture: bool) -> list[tuple[int, int | None]]:
    piece = board[index]
    if piece == '.':
        return []
    r, c = divmod(index, 8)
    direction = -1 if piece.lower() == 'x' else 1
    dirs = (-1, 1) if piece.isupper() else (direction,)
    moves = []
    for dr in dirs:
        for dc in (-1, 1):
            distance = 2 if capture else 1
            nr, nc = r + dr * distance, c + dc * distance
            if not (0 <= nr < 8 and 0 <= nc < 8):
                continue
            dest = nr * 8 + nc
            if board[dest] != '.':
                continue
            mid = (r + dr) * 8 + c + dc
            if capture and (board[mid] == '.' or board[mid].lower() == piece.lower()):
                continue
            moves.append((dest, mid if capture else None))
    return moves


def game_checker_has_move(board: list[str], mark: str) -> bool:
    return any(game_checker_steps(board, i, True) or game_checker_steps(board, i, False)
               for i, p in enumerate(board) if p.lower() == mark)


def game_checkers_move(game: ChatGame, uid: int, value: str) -> str:
    squares = re.split(r'[\s,>\-]+', value)
    if not 2 <= len(squares) <= 13:
        raise ValueError('Enter start and destination, or a full jump chain (e.g. A6 C4 E2).')
    path = [game_grid_index(s, 8) for s in squares]
    board = game.board.copy()  # do not mutate the actual board until all jumps are validated
    mark = 'x' if game.turn == 0 else 'o'
    current = path[0]
    piece = board[current]
    if piece.lower() != mark:
        raise ValueError('Select one of your own pieces.')
    capture = any(game_checker_steps(board, i, True) for i, p in enumerate(board) if p.lower() == mark)
    if not capture and len(path) != 2:
        raise ValueError('A normal move has exactly two squares.')
    promoted = False
    captured = 0
    for step, dest in enumerate(path[1:], 1):
        moves = dict(game_checker_steps(board, current, capture))
        if dest not in moves:
            raise ValueError('Illegal move. A capture is mandatory if one is available.')
        mid = moves[dest]
        board[current] = '.'
        if mid is not None:
            board[mid] = '.'
            captured += 1
        board[dest] = piece
        current = dest
        if piece.islower() and dest // 8 == (0 if mark == 'x' else 7):
            board[dest] = piece.upper()
            promoted = True
            if step != len(path) - 1:
                raise ValueError('Promotion ends the turn under English draughts rules.')
            break
    if capture and not promoted and game_checker_steps(board, current, True):
        raise ValueError('Continue the capture chain in the same move.')
    game.board = board
    game.quiet_moves = 0 if captured or piece.islower() else game.quiet_moves + 1
    if not game_checker_has_move(board, 'o' if mark == 'x' else 'x'):
        game_finish(game, f'{game_user(uid)} wins: the opponent has no legal moves.')
    elif game.quiet_moves >= 80:
        game_finish(game, 'Draw: 40 moves per player without a capture or man move.')
    return f'{game_user(uid)} played {value.upper()}' + (f' and captured {captured}.' if captured else '.') + (' Promoted to king.' if promoted else '')


def game_make_fleet() -> list[set[int]]:
    # Enumerate placements instead of using an unbounded random retry loop.
    fleet = []
    occupied = set()
    for length in (3, 2, 2):
        options = []
        for r in range(6):
            for c in range(6):
                for dr, dc in ((1, 0), (0, 1)):
                    if r + dr * (length - 1) >= 6 or c + dc * (length - 1) >= 6:
                        continue
                    cells = {(r + k * dr) * 6 + c + k * dc for k in range(length)}
                    if not cells & occupied:
                        options.append(cells)
        cells = secrets.choice(options)
        fleet.append(cells)
        occupied.update(cells)
    return fleet


def game_fleet_board(game: ChatGame, defender: int, *, own: bool = False) -> str:
    occupied = set().union(*game.fleets[defender])
    shots = game.shots[defender]
    cells = [('X' if i in occupied else 'o') if i in shots else ('S' if own and i in occupied else '.') for i in range(36)]
    return game_grid_render(cells, 6)


def game_box_edges(row: int, col: int) -> set[tuple[int, int]]:
    a = row * 4 + col
    return {(a, a + 1), (a + 4, a + 5), (a, a + 4), (a + 1, a + 5)}


def game_boxes_render(game: ChatGame) -> str:
    lines = ['  A   B   C   D']
    for r in range(4):
        base = r * 4
        lines.append(str(r + 1) + ' ' + ''.join('+' + ('---' if (base+c, base+c+1) in game.edges else '   ') for c in range(3)) + '+')
        if r < 3:
            lines.append('  ' + ''.join(('|' if (base+c, base+c+4) in game.edges else ' ') + f' {game.board[r*3+c] if game.board[r*3+c] != "." else " "} ' for c in range(3)) + ('|' if (base+3, base+7) in game.edges else ' '))
    return '```text\n' + '\n'.join(lines) + '\n```'


def game_fizz_answer(number: int) -> str:
    return ('fizz' if number % 3 == 0 else '') + ('buzz' if number % 5 == 0 else '') or str(number)


def game_key(value: str) -> str:
    return re.sub(r'[^a-z0-9]+', '', value.casefold())


def game_resolve_kind(value: str) -> str:
    key = game_key(value)
    for kind, (title, _, _) in GAME_RULES.items():
        if key and key in (game_key(kind), game_key(title)):
            return kind
    aliases = {'othello': 'reversi', 'draughts': 'checkers', 'battleships': 'battleship', 'dotsandboxes': 'dots_boxes', 'pig': 'pig'}
    if key in aliases:
        return aliases[key]
    raise ValueError('Unknown game. Use /game list or type a game name in the autocomplete field.')


def game_match_kinds(value: str) -> list[str]:
    key = game_key(value)
    if key in {"crypto", "cryptography", "cipher", "ciphers", "cryptogames"}:
        return [kind for kind in GAME_RULES if kind in GAME_CRYPTO_TYPES][:25]
    kinds = [kind for kind, (title, _, _) in GAME_RULES.items() if not key or key in game_key(kind) or key in game_key(title)]
    if key:
        try:
            exact = game_resolve_kind(value)
        except ValueError:
            pass
        else:
            kinds = [exact] + [kind for kind in kinds if kind != exact]
    return kinds[:25]



def game_render(game: ChatGame) -> str:
    title = GAME_RULES[game.kind][0]
    lines = [f"**{title}** · update {game.revision}"]
    if game.phase == "lobby":
        lines += [f"Host: {game_user(game.host)}", "Players: " + ", ".join(map(game_user, game.players)),
                  f"Capacity: {len(game.players)}/{GAME_RULES[game.kind][1]}", GAME_RULES[game.kind][2],
                  "Use `/game join` to join, then the host uses `/game begin`."]
        return "\n".join(lines)
    if game.phase == "finished":
        lines.append(game.result)
    if game.kind in {"tic_tac_toe", "connect_four"} and game.board:
        cols = 3 if game.kind == "tic_tac_toe" else 7
        if cols == 3:
            cells = [str(n + 1) if mark == "." else mark for n, mark in enumerate(game.board)]
            board = "\n".join(" | ".join(cells[i:i + 3]) for i in range(0, 9, 3))
        else:
            board = "1 2 3 4 5 6 7\n" + "\n".join(" ".join(game.board[i:i + 7]) for i in range(0, 42, 7))
        lines += [f"X: {game_user(game.players[0])}  O: {game_user(game.players[1])}", f"```text\n{board}\n```"]
    if game.kind in {"gomoku", "reversi"} and game.board:
        size = 9 if game.kind == "gomoku" else 8
        lines += [f"X: {game_user(game.players[0])}  O: {game_user(game.players[1])}", game_grid_render(game.board, size)]
        if game.kind == "reversi":
            lines.append(f"Discs: X={game.board.count('X')} | O={game.board.count('O')}")
            if game.phase == "playing":
                legal = game_reversi_moves(game.board, "X" if game.turn == 0 else "O")
                lines.append("Legal moves: " + ", ".join(game_grid_label(i, 8) for i in legal))
    elif game.kind == "nim":
        lines.append("Heaps: " + " | ".join(f"{i}: {n}" for i, n in enumerate(game.heaps, 1)))
    elif game.kind == "take_21":
        lines.append(f"Total: **{game.total}/21**")
    elif game.kind == "memory" and game.board:
        cells = [f" {mark}" if i in game.matched else f"{i + 1:2}" for i, mark in enumerate(game.board)]
        lines.append("```text\n" + "\n".join(" ".join(cells[i:i+4]) for i in range(0, 16, 4)) + "\n```")
        lines.append(f"Matched pairs: {len(game.matched)//2}/8")
    elif game.kind == "mastermind":
        lines += [f"Guesses: {len(game.history)}/12", "\n".join(game.history) or "No guesses yet."]
    if game.kind in {"checkers", "hex"} and game.board:
        lines.append(f"X: {game_user(game.players[0])} | O: {game_user(game.players[1])}")
        if game.kind == "checkers":
            lines += [game_grid_render(game.board, 8), "Lowercase = men; uppercase = kings. X moves toward row 1; O toward row 8."]
        else:
            rows = ["  A B C D E F G"] + [" " * r + f"{r+1} " + " ".join(game.board[r*7:(r+1)*7]) for r in range(7)]
            lines += ["```text\n" + "\n".join(rows) + "\n```", "X: top to bottom | O: left to right"]
    elif game.kind == "battleship" and game.fleets:
        for uid in game.players:
            hits = len(set().union(*game.fleets[uid]) & game.shots[uid])
            lines += [f"Target board of {game_user(uid)} · {hits}/7 cells hit", game_fleet_board(game, uid)]
        lines.append("X = hit, o = miss, . = unknown. Use /game fleet privately to view your ships.")
    elif game.kind == "dots_boxes" and game.board:
        lines += [f"X: {game_user(game.players[0])} | O: {game_user(game.players[1])}", game_boxes_render(game)]
    elif game.kind == "pig" and game.phase == "playing":
        lines.append(f"Unbanked points this turn: **{game.unbanked}**. Enter roll or hold.")
    elif game.kind == "fizzbuzz" and game.phase == "playing":
        lines.append(f"Current number: **{game.total}**/30")
    if game.kind in GAME_RACE_TYPES | {"rock_paper_scissors", "memory", "dice_race", "dots_boxes", "pig", "fizzbuzz"}:
        lines.append("Scores: " + game_scores(game))
    if game.phase != "playing":
        return "\n".join(lines + ["Use `/game start` for a new game."])
    if game.kind in GAME_RACE_TYPES:
        lines += [f"Round {game.round_no}/{game.rounds}", game.prompt,
                  f"Answers received: {len(game.attempted)}/{len(game.players)}. Use `/game move`."]
    elif game.kind == "rock_paper_scissors":
        lines += [f"Round {game.round_no}/9 · first to 2 wins", f"Choices locked: {len(game.locked)}/2",
                  "Use `/game move` with rock, paper or scissors. First choice stays private."]
    else:
        if game.kind == "hangman":
            hidden = " ".join(c.upper() if c in game.guesses else "_" for c in game.secret)
            lines += [f"Word: `{hidden}`", f"Mistakes: {game.wrong}/6", "Letters tried: " + (", ".join(sorted(g for g in game.guesses if len(g) == 1)) or "none")]
        elif game.kind == "guess_number":
            lines.append(f"Possible range: **{game.low}–{game.high}**")
        lines += [f"Turn: {game_user(game.players[game.turn])}", "Use `/game move` to play."]
    return "\n".join(lines)


def game_advance_race(game: ChatGame) -> None:
    if game.round_no >= game.rounds:
        game_score_finish(game)
    else:
        game_new_round(game)


def game_answer_label(game: ChatGame) -> str:
    return game.answer_options[int(game.secret) - 1] if game.kind in GAME_QUIZ_TYPES else game.secret


def game_apply_move(game: ChatGame, uid: int, move: str, expected_round: int | None = None,
                    expected_revision: int | None = None) -> tuple[str, bool]:
    """Return (event, private). No await in a state transition: concurrent callbacks cannot interleave."""
    if game.phase != "playing" or uid not in game.players:
        raise ValueError("Join a game and wait for it to begin before playing.")
    if expected_round is not None and expected_round != game.round_no:
        raise ValueError("That round is no longer active. Check `/game status`.")
    if expected_revision is not None and expected_revision != game.revision:
        raise ValueError("The board changed. Check `/game status` and use its current update number.")
    value = move.strip().casefold()
    if not value or len(value) > 100:
        raise ValueError("Enter a move of 1–100 characters.")
    if game.kind == "rock_paper_scissors":
        if value not in {"rock", "paper", "scissors"}:
            raise ValueError("Choose rock, paper or scissors.")
        if uid in game.locked:
            raise ValueError("Your choice is already locked for this round.")
        game.locked[uid] = value
        game_touch(game)
        if len(game.locked) < 2:
            return "Choice locked privately. Waiting for the other player.", True
        a, b = game.players
        av, bv = game.locked[a], game.locked[b]
        event = f"{game_user(a)}: **{av}** · {game_user(b)}: **{bv}**."
        if av == bv:
            event += " Round drawn."
        else:
            winner = a if (av, bv) in {("rock", "scissors"), ("paper", "rock"), ("scissors", "paper")} else b
            game.scores[winner] += 1
            event += f" Round winner: {game_user(winner)}."
        game.locked.clear()
        if max(game.scores.values()) >= 2 or game.round_no >= 9:
            game_score_finish(game)
        else:
            game.round_no += 1
        return event, False
    if game.kind in GAME_RACE_TYPES:
        if uid in game.attempted:
            raise ValueError("You have already answered this round.")
        if game.kind in GAME_QUIZ_TYPES:
            if value not in {"1", "2", "3", "4"}:
                matches = [str(i) for i, option in enumerate(game.answer_options, 1) if option.casefold() == value]
                if not matches:
                    raise ValueError("Enter an option from 1 to 4, or its exact text.")
                value = matches[0]
        elif game.kind in GAME_INTEGER_TYPES:
            if not re.fullmatch(r"[+-]?[0-9]{1,8}", value):
                raise ValueError("Enter an integer.")
            value = str(int(value))
        elif not re.fullmatch(r"[a-z]+", value):
            raise ValueError("Enter a single English word.")
        game.attempted.add(uid)
        game_touch(game)
        if value == game.secret:
            answer = game_answer_label(game)
            game.scores[uid] += 1
            game_advance_race(game)
            return f"Correct! {game_user(uid)} earns 1 point. Answer: **{answer}**.", False
        if len(game.attempted) == len(game.players):
            answer = game_answer_label(game)
            game_advance_race(game)
            return f"Nobody answered correctly. Answer: **{answer}**.", False
        return "Incorrect; your answer is locked for this round. Other players may still answer.", True
    if game.players[game.turn] != uid:
        raise ValueError("It is not your turn.")
    if game.kind in {"tic_tac_toe", "connect_four"}:
        limit = 9 if game.kind == "tic_tac_toe" else 7
        if value not in {str(n) for n in range(1, limit + 1)}:
            raise ValueError(f"Choose a number from 1 to {limit}.")
        col = int(value) - 1
        if game.kind == "tic_tac_toe":
            rows, cols, needed, index = 3, 3, 3, col
            if game.board[index] != ".":
                raise ValueError("That square is occupied.")
        else:
            rows, cols, needed = 6, 7, 4
            index = next((r * 7 + col for r in range(5, -1, -1) if game.board[r * 7 + col] == "."), -1)
            if index < 0:
                raise ValueError("That column is full.")
        mark = "X" if game.turn == 0 else "O"
        game.board[index] = mark
        if game_line_won(game.board, rows, cols, needed, mark):
            game_finish(game, f"Winner: {game_user(uid)} ({mark})!")
        elif "." not in game.board:
            game_finish(game, "Draw: the board is full.")
        event = f"{game_user(uid)} played {value}."
    elif game.kind == "gomoku":
        index = game_grid_index(value, 9)
        if game.board[index] != ".":
            raise ValueError("That square is occupied.")
        mark = "X" if game.turn == 0 else "O"
        game.board[index] = mark
        if game_line_won(game.board, 9, 9, 5, mark):
            game_finish(game, f"Winner: {game_user(uid)} ({mark})!")
        elif "." not in game.board:
            game_finish(game, "Draw: the board is full.")
        event = f"{game_user(uid)} placed {mark} at {value.upper()}."
    elif game.kind == "reversi":
        index = game_grid_index(value, 8)
        mark = "X" if game.turn == 0 else "O"
        other = "O" if mark == "X" else "X"
        flips = game_reversi_flips(game.board, index, mark)
        if not flips:
            raise ValueError("That move does not capture an opposing disc. Choose a legal move.")
        for i in [index, *flips]:
            game.board[i] = mark
        event = f"{game_user(uid)} played {value.upper()} and flipped {len(flips)} disc(s)."
        if game_reversi_moves(game.board, other):
            game.turn = 1 - game.turn
        elif game_reversi_moves(game.board, mark):
            event += " Opponent has no legal move; play again."
        else:
            x, o = game.board.count("X"), game.board.count("O")
            if x == o:
                game_finish(game, f"Draw: {x} discs each.")
            else:
                game_finish(game, f"Winner: {game_user(game.players[0 if x > o else 1])} ({max(x,o)} discs).")
        game_touch(game)
        return event, False
    elif game.kind == "nim":
        match = re.fullmatch(r"([1-3])[ ,]+([1-9][0-9]?)", value)
        if not match:
            raise ValueError("Enter heap and amount, e.g. 2 3.")
        heap, amount = int(match[1]) - 1, int(match[2])
        if amount > game.heaps[heap]:
            raise ValueError("That heap does not contain enough stones.")
        game.heaps[heap] -= amount
        event = f"{game_user(uid)} removed {amount} from heap {heap + 1}."
        if not any(game.heaps):
            game_finish(game, f"{game_user(uid)} wins by taking the last stone!")
    elif game.kind == "take_21":
        if value not in {"1", "2", "3"} or game.total + int(value) > 21:
            raise ValueError("Add 1, 2 or 3 without exceeding 21.")
        game.total += int(value)
        event = f"{game_user(uid)} added {value}: total {game.total}."
        if game.total == 21:
            game_finish(game, f"{game_user(uid)} reached 21 and wins!")
    elif game.kind == "memory":
        match = re.fullmatch(r"([0-9]{1,2})[ ,]+([0-9]{1,2})", value)
        if not match:
            raise ValueError("Enter two card numbers, e.g. 3 12.")
        a, b = int(match[1]) - 1, int(match[2]) - 1
        if not (0 <= a < 16 and 0 <= b < 16) or a == b or a in game.matched or b in game.matched:
            raise ValueError("Choose two different unmatched cards from 1 to 16.")
        event = f"{game_user(uid)} revealed {a+1}: **{game.board[a]}**, {b+1}: **{game.board[b]}**."
        if game.board[a] == game.board[b]:
            game.matched.update((a, b))
            game.scores[uid] += 1
            if len(game.matched) == 16:
                game_score_finish(game)
            else:
                event += " Match! Play again."
            game_touch(game)
            return event, False
        event += " No match; cards are hidden again."
    elif game.kind == "dice_race":
        if value != "roll":
            raise ValueError("Enter roll to roll a six-sided die.")
        roll = secrets.randbelow(6) + 1
        game.scores[uid] += roll
        event = f"{game_user(uid)} rolled {roll}. Total: {game.scores[uid]}."
        if game.scores[uid] >= 30:
            game_finish(game, f"{game_user(uid)} wins with {game.scores[uid]} points!")
    elif game.kind == "mastermind":
        if not re.fullmatch(r"[1-6]{4}", value):
            raise ValueError("Enter exactly four digits from 1 to 6, e.g. 1126.")
        if value in game.guesses:
            raise ValueError("That code has already been tried.")
        game.guesses.add(value)
        exact, misplaced = game_mastermind_feedback(game.secret, value)
        game.history.append(f"`{value}` — {exact} exact, {misplaced} misplaced")
        event = f"{game_user(uid)} guessed `{value}`: {exact} exact, {misplaced} misplaced."
        if exact == 4:
            game_finish(game, f"Everyone wins! Code: `{game.secret}`.")
        elif len(game.history) >= 12:
            game_finish(game, f"Out of guesses! Code: `{game.secret}`.")
    elif game.kind == "hangman":
        if not re.fullmatch(r"[a-z]+", value):
            raise ValueError("Enter one English letter or a whole word.")
        if value in game.guesses:
            raise ValueError("That letter or word has already been guessed.")
        game.guesses.add(value)
        answer = game.secret
        correct = value == answer or (len(value) == 1 and value in answer)
        if not correct:
            game.wrong += 1
        if value == answer or all(c in game.guesses for c in answer):
            game_finish(game, f"Everyone wins! {game_user(uid)} completed **{answer}**.")
        elif game.wrong >= 6:
            game_finish(game, f"Out of guesses! The word was **{answer}**.")
        event = f"{game_user(uid)} made a {'correct' if correct else 'wrong'} guess."
    elif game.kind == "checkers":
        event = game_checkers_move(game, uid, value)
    elif game.kind == "hex":
        i = game_grid_index(value, 7)
        if game.board[i] != ".":
            raise ValueError("That hex is occupied.")
        mark = "X" if game.turn == 0 else "O"
        game.board[i] = mark
        event = f"{game_user(uid)} placed {mark} at {value.upper()}."
        if game_hex_won(game.board, mark):
            game_finish(game, f"{game_user(uid)} wins by connecting both sides!")
    elif game.kind == "battleship":
        i = game_grid_index(value, 6)
        opponent = game.players[1 - game.turn]
        shots = game.shots[opponent]
        if i in shots:
            raise ValueError("That square has already been targeted.")
        shots.add(i)
        hit = next((ship for ship in game.fleets[opponent] if i in ship), None)
        event = f"{game_user(uid)} fired at {value.upper()}: " + ("miss." if hit is None else "hit!")
        if hit is not None and hit <= shots:
            event += f" Sunk a ship of length {len(hit)}!"
        if all(ship <= shots for ship in game.fleets[opponent]):
            game_finish(game, f"{game_user(uid)} wins: all opposing ships sunk!")
    elif game.kind == "dots_boxes":
        squares = re.split(r"[\s,>\-]+", value)
        if len(squares) != 2:
            raise ValueError("Choose two adjacent dots, e.g. A1 B1.")
        a, b = sorted(game_grid_index(s, 4) for s in squares)
        if abs(a//4 - b//4) + abs(a%4 - b%4) != 1:
            raise ValueError("Dots must be horizontally or vertically adjacent.")
        if (a,b) in game.edges:
            raise ValueError("That edge is already drawn.")
        game.edges.add((a,b))
        gained = 0
        for r in range(3):
            for c in range(3):
                i = r*3+c
                if game.board[i] == "." and game_box_edges(r,c) <= game.edges:
                    game.board[i] = "X" if game.turn == 0 else "O"
                    gained += 1
        game.scores[uid] += gained
        event = f"{game_user(uid)} drew {value.upper()}."
        if gained:
            event += f" Closed {gained} box(es)!"
            if "." not in game.board:
                game_score_finish(game)
            else:
                event += " Play again."
                game_touch(game)
            return event, False
    elif game.kind == "pig":
        if value == "roll":
            roll = secrets.randbelow(6) + 1
            if roll == 1:
                game.unbanked = 0
                event = f"{game_user(uid)} rolled 1 and lost unbanked points."
            else:
                game.unbanked += roll
                game_touch(game)
                return f"{game_user(uid)} rolled {roll}. Roll again or hold.", False
        elif value == "hold" and game.unbanked:
            game.scores[uid] += game.unbanked
            event = f"{game_user(uid)} banked {game.unbanked} points."
            game.unbanked = 0
            if game.scores[uid] >= 50:
                game_finish(game, f"{game_user(uid)} wins with {game.scores[uid]} points!")
        else:
            raise ValueError("Enter roll, or hold when you have unbanked points.")
    elif game.kind == "fizzbuzz":
        if not re.fullmatch(r"(?:fizz|buzz|fizzbuzz|[0-9]{1,2})", value.replace(" ", "")):
            raise ValueError("Enter fizz, buzz, fizzbuzz, or a number.")
        correct = game_fizz_answer(game.total)
        if value.replace(" ", "") == correct:
            game.scores[uid] += 1
            event = f"Correct! {game_user(uid)} earns 1 point."
        else:
            event = f"Incorrect! The answer was **{correct}**."
        game.total += 1
        if game.total > 30:
            game_score_finish(game)
    elif game.kind == "guess_number":
        if not re.fullmatch(r"[0-9]{1,3}", value):
            raise ValueError("Enter an integer from 1 to 100.")
        guess, target = int(value), int(game.secret)
        if not game.low <= guess <= game.high:
            raise ValueError(f"Choose a number from {game.low} to {game.high}.")
        if guess == target:
            game_finish(game, f"{game_user(uid)} wins! The number was **{target}**.")
            event = "Correct guess!"
        elif guess < target:
            game.low = guess + 1
            event = f"{game_user(uid)} guessed {guess}. Higher!"
        else:
            game.high = guess - 1
            event = f"{game_user(uid)} guessed {guess}. Lower!"
    else:
        raise ValueError("Unsupported game type.")
    if game.phase == "playing":
        game.turn = (game.turn + 1) % len(game.players)
        game_touch(game)
    return event, False


def game_prune() -> None:
    now = time.monotonic()
    for key, game in list(CHAT_GAMES.items()):
        ttl = GAME_FINISHED_SECONDS if game.phase == "finished" else GAME_IDLE_SECONDS
        if now - game.touched >= ttl:
            CHAT_GAMES.pop(key, None)


def game_channel(interaction: discord.Interaction) -> int:
    if interaction.channel_id is None or (interaction.guild_id is None and not _is_private_channel_interaction(interaction)):
        raise ValueError("Multiplayer games need a server channel or a DM/group DM with other people.")
    # Discord can force external-app responses to be ephemeral in servers.
    # Refuse a shared game there rather than silently starting an invisible lobby.
    if interaction.guild_id is not None and getattr(interaction.permissions, "use_external_apps", True) is False:
        guild_installed = getattr(interaction, "is_guild_integration", lambda: False)()
        if not guild_installed:
            raise ValueError("This server restricts public external-app responses. Use a guild-installed CALAMITY or another chat.")
    game_prune()
    return interaction.channel_id


def game_current(interaction: discord.Interaction) -> ChatGame:
    game = CHAT_GAMES.get(game_channel(interaction))
    if game is None:
        raise ValueError("No active game here. Use `/game start`.")
    return game


async def game_reply(interaction: discord.Interaction, text: str, *, private: bool = False) -> None:
    # Never route a game to a different DM or relay/anonymous response mode.
    kwargs = {"ephemeral": private, "allowed_mentions": discord.AllowedMentions.none()}
    if interaction.response.is_done():
        await interaction.followup.send(text, **kwargs)
    else:
        await interaction.response.send_message(text, **kwargs)


game_tools = app_commands.Group(
    name="game", description="Play multiplayer games in this conversation.",
    allowed_contexts=app_commands.AppCommandContext(guild=True, dm_channel=False, private_channel=True),
    allowed_installs=app_commands.AppInstallationType(guild=True, user=True),
)
async def game_kind_autocomplete(interaction: discord.Interaction, current: str):
    return [app_commands.Choice(name=GAME_RULES[kind][0], value=kind) for kind in game_match_kinds(current)]


@game_tools.command(name="list", description="List multiplayer games and their rules.")
@app_commands.choices(category=[app_commands.Choice(name="All games", value="all"), app_commands.Choice(name="Cryptography", value="crypto")])
async def game_list_command(interaction: discord.Interaction, page: app_commands.Range[int, 1, 100] = 1, category: str = "all"):
    if category not in {"all", "crypto"}:
        raise ValueError("Choose all or crypto.")
    entries = [rules for kind, rules in GAME_RULES.items() if category == "all" or kind in GAME_CRYPTO_TYPES]
    per_page = 7
    total = (len(entries) + per_page - 1) // per_page
    if page > total:
        raise ValueError(f"Choose a page from 1 to {total}.")
    title_prefix = "cryptography games" if category == "crypto" else "multiplayer games"
    text = f"**{len(entries)} {title_prefix} ({page}/{total})**\n" + "\n".join(
        f"**{title}** (2–{capacity} players): {rules}" if capacity > 2 else f"**{title}** (2 players): {rules}"
        for title, capacity, rules in entries[(page - 1) * per_page:page * per_page]
    )
    await game_reply(interaction, text + "\nStart with `/game start`. Game state is public regardless of /response mode.", private=True)


@game_tools.command(name="start", description="Open a public game lobby in this chat.")
@app_commands.autocomplete(game=game_kind_autocomplete)
@app_commands.describe(game="Choose a game", rounds="Rounds for quiz and race games (3–10)")
async def game_start_command(interaction: discord.Interaction, game: str = "tic_tac_toe", rounds: app_commands.Range[int, 3, 10] = 5):
    channel = game_channel(interaction)
    game = game_resolve_kind(game)
    old = CHAT_GAMES.get(channel)
    if old is not None and old.phase != "finished":
        raise ValueError("A game already exists in this chat. Join it or ask its host to end it.")
    if old is None and len(CHAT_GAMES) >= GAME_MAX_SESSIONS:
        raise ValueError("Too many active games. Try again after an inactive game expires.")
    state = ChatGame(game, interaction.user.id, [interaction.user.id], rounds=rounds)
    CHAT_GAMES[channel] = state
    await game_reply(interaction, game_render(state))


@game_tools.command(name="join", description="Join the multiplayer lobby in this chat.")
async def game_join_command(interaction: discord.Interaction):
    state = game_current(interaction)
    uid = interaction.user.id
    if state.phase != "lobby":
        raise ValueError("This game has already started or ended.")
    if uid in state.players:
        raise ValueError("You have already joined.")
    if len(state.players) >= GAME_RULES[state.kind][1]:
        raise ValueError("The lobby is full.")
    state.players.append(uid)
    game_touch(state)
    await game_reply(interaction, game_render(state))


@game_tools.command(name="begin", description="Start the game once at least two players have joined.")
async def game_begin_command(interaction: discord.Interaction):
    state = game_current(interaction)
    if interaction.user.id != state.host:
        raise ValueError("Only the host can begin the game.")
    game_begin_state(state)
    await game_reply(interaction, game_render(state))


@game_tools.command(name="move", description="Play a move, answer a question, or make a guess.")
@app_commands.describe(value="Square, column, answer, guess, or rock/paper/scissors", round_number="Optional round number to reject stale answers", update="Optional board update number to reject stale moves")
async def game_move_command(interaction: discord.Interaction, value: app_commands.Range[str, 1, 100], round_number: Optional[int] = None, update: Optional[int] = None):
    if round_number is not None and not 1 <= round_number <= 10:
        raise ValueError("Round number must be from 1 to 10.")
    state = game_current(interaction)
    event, private = game_apply_move(state, interaction.user.id, value, round_number, update)
    await game_reply(interaction, event if private else event + "\n\n" + game_render(state), private=private)


@game_tools.command(name="status", description="Show the current board, lobby or scores in this chat.")
async def game_status_command(interaction: discord.Interaction):
    state = game_current(interaction)
    await game_reply(interaction, game_render(state), private=True)


@game_tools.command(name="skip", description="Host: skip a stalled quiz or race round.")
async def game_skip_command(interaction: discord.Interaction):
    state = game_current(interaction)
    if state.host != interaction.user.id or state.phase != "playing" or state.kind not in GAME_RACE_TYPES:
        raise ValueError("Only the host can skip an active quiz or race round.")
    answer = game_answer_label(state)
    game_advance_race(state)
    game_touch(state)
    await game_reply(interaction, f"Round skipped. Answer: **{answer}**.\n\n" + game_render(state))


@game_tools.command(name="leave", description="Leave a lobby, or forfeit an ongoing game.")
async def game_leave_command(interaction: discord.Interaction):
    channel = game_channel(interaction)
    state = game_current(interaction)
    uid = interaction.user.id
    if state.phase == "finished" or uid not in state.players:
        raise ValueError("You are not in an active game.")
    if state.phase == "playing" and len(state.players) == 2:
        other = next(p for p in state.players if p != uid)
        game_finish(state, f"{game_user(uid)} left. {game_user(other)} wins by forfeit." if state.kind not in GAME_COOPERATIVE_TYPES else "Game ended: not enough players.")
        await game_reply(interaction, game_render(state))
        return
    old_turn = state.players[state.turn] if state.phase == "playing" else None
    if state.kind == "pig" and uid == old_turn:
        state.unbanked = 0
    old_index = state.players.index(uid)
    state.players.remove(uid)
    if not state.players:
        CHAT_GAMES.pop(channel, None)
        await game_reply(interaction, "Lobby closed: all players left.")
        return
    if state.host == uid:
        state.host = state.players[0]
    state.scores.pop(uid, None)
    state.attempted.discard(uid)
    state.locked.pop(uid, None)
    state.turn = state.players.index(old_turn) if old_turn in state.players else old_index % len(state.players)
    event = f"{game_user(uid)} left the game."
    if state.phase == "playing" and state.kind in GAME_RACE_TYPES and len(state.attempted) == len(state.players):
        event += f" Round ended. Answer: **{game_answer_label(state)}**."
        game_advance_race(state)
    game_touch(state)
    await game_reply(interaction, event + "\n\n" + game_render(state))


@game_tools.command(name="end", description="Close the game. Only the host or channel moderators can do this.")
async def game_end_command(interaction: discord.Interaction):
    channel = game_channel(interaction)
    state = game_current(interaction)
    moderator = interaction.guild_id is not None and interaction.permissions.manage_messages
    if state.host != interaction.user.id and not moderator:
        raise ValueError("Only the host or a channel moderator can close the game.")
    CHAT_GAMES.pop(channel, None)
    await game_reply(interaction, "Game closed.")


def game_rematch_state(state: ChatGame, uid: int) -> ChatGame:
    if state.phase != "finished" or state.host != uid:
        raise ValueError("Only the host can open a rematch after the game ends.")
    # Other players opt in again rather than being enrolled automatically.
    return ChatGame(state.kind, uid, [uid], rounds=state.rounds)


def game_remove_lobby_player(state: ChatGame, host: int, player: int) -> None:
    if state.phase != "lobby" or state.host != host:
        raise ValueError("Only the lobby host can remove a player before the game begins.")
    if player == host or player not in state.players:
        raise ValueError("Choose a different player who is currently in the lobby.")
    state.players.remove(player)
    game_touch(state)


@game_tools.command(name="rematch", description="Host: open a new lobby for the last completed game.")
async def game_rematch_command(interaction: discord.Interaction):
    channel = game_channel(interaction)
    state = game_current(interaction)
    fresh = game_rematch_state(state, interaction.user.id)
    CHAT_GAMES[channel] = fresh
    await game_reply(interaction, "Rematch lobby opened. Join again to play.\n\n" + game_render(fresh))


@game_tools.command(name="kick", description="Host: remove a player from the lobby before starting.")
async def game_kick_command(interaction: discord.Interaction, player: discord.User):
    state = game_current(interaction)
    game_remove_lobby_player(state, interaction.user.id, player.id)
    await game_reply(interaction, game_user(player.id) + " was removed from the lobby.\n\n" + game_render(state))


@game_tools.command(name="rules", description="Show the rules for a multiplayer game.")
@app_commands.autocomplete(game=game_kind_autocomplete)
async def game_rules_command(interaction: discord.Interaction, game: str = "tic_tac_toe"):
    game = game_resolve_kind(game)
    title, capacity, rules = GAME_RULES[game]
    await game_reply(interaction, f"**{title}** · 2–{capacity} players\n{rules}\nUse `/game start`, `/game join`, `/game begin` and `/game move`.", private=True)


@game_tools.command(name="transfer", description="Host: transfer ownership of the lobby or game to another player.")
async def game_transfer_command(interaction: discord.Interaction, player: discord.User):
    state = game_current(interaction)
    if state.host != interaction.user.id or state.phase == "finished":
        raise ValueError("Only the host of an active game can transfer ownership.")
    if player.id not in state.players or player.id == state.host:
        raise ValueError("Choose another player in this game.")
    state.host = player.id
    game_touch(state)
    await game_reply(interaction, f"New host: {game_user(player.id)}.\n\n" + game_render(state))


@game_tools.command(name="fleet", description="Show your own Battleship fleet privately.")
async def game_fleet_command(interaction: discord.Interaction):
    state = game_current(interaction)
    uid = interaction.user.id
    if state.kind != "battleship" or state.phase == "lobby" or uid not in state.fleets:
        raise ValueError("You need to be a player in a started Battleship game.")
    await game_reply(interaction, "Your fleet (private):\n" + game_fleet_board(state, uid, own=True) + "\nS = ship, X = hit, o = miss.", private=True)


def game_engine_selftest() -> None:
    def new(kind: str) -> ChatGame:
        state = ChatGame(kind, 1, [1, 2], rounds=3)
        game_begin_state(state)
        return state

    def reject(state: ChatGame, uid: int, value: str, round_no=None) -> None:
        try:
            game_apply_move(state, uid, value, round_no)
        except ValueError:
            return
        raise AssertionError(f"Invalid move accepted in {state.kind}")

    state = new("tic_tac_toe")
    reject(state, 2, "1")
    reject(state, 3, "1")
    for uid, move in ((1, "1"), (2, "4"), (1, "2"), (2, "5"), (1, "3")):
        game_apply_move(state, uid, move)
    assert state.phase == "finished" and "<@1>" in state.result
    state = new("tic_tac_toe")
    for uid, move in zip((1,2,1,2,1,2,1,2,1), "123546879"):
        game_apply_move(state, uid, move)
    assert state.phase == "finished" and state.result.startswith("Draw")
    state = new("connect_four")
    for uid, move in ((1, "1"), (2, "2"), (1, "1"), (2, "2"), (1, "1"), (2, "2"), (1, "1")):
        game_apply_move(state, uid, move)
    assert state.phase == "finished" and "<@1>" in state.result
    board = ["."] * 42
    for r, c in ((5, 0), (4, 1), (3, 2), (2, 3)):
        board[r * 7 + c] = "X"
    assert game_line_won(board, 6, 7, 4, "X")
    assert not game_line_won(board, 6, 7, 4, "O")
    state = new("rock_paper_scissors")
    for _ in range(2):
        event, private = game_apply_move(state, 1, "rock")
        assert private and "rock" not in event.lower() and "**rock**" not in game_render(state)
        reject(state, 1, "paper")
        event, private = game_apply_move(state, 2, "scissors")
        assert not private and "rock" in event and "scissors" in event
    assert state.phase == "finished" and state.scores[1] == 2
    for kind in sorted(GAME_RACE_TYPES):
        state = new(kind)
        reject(state, 1, state.secret, 2)
        for rnd in range(1, 4):
            answer = state.secret
            game_apply_move(state, 1, answer, rnd)
        assert state.phase == "finished" and state.scores[1] == 3
    state = new("trivia")
    wrong = next(str(n) for n in range(1, 5) if str(n) != state.secret)
    assert game_apply_move(state, 1, wrong)[1]
    reject(state, 1, state.secret)
    game_apply_move(state, 2, wrong)
    assert state.round_no == 2 and not state.attempted
    state = new("hangman")
    state.secret = "apple"
    for uid, value in ((1, "a"), (2, "p"), (1, "l"), (2, "e")):
        game_apply_move(state, uid, value)
    assert state.phase == "finished" and "Everyone wins" in state.result
    state = new("hangman")
    state.secret = "apple"
    for uid, value in zip((1, 2, 1, 2, 1, 2), "bcdfgh"):
        game_apply_move(state, uid, value)
    assert state.phase == "finished" and "Out of guesses" in state.result
    state = new("guess_number")
    state.secret = "42"
    game_apply_move(state, 1, "50")
    game_apply_move(state, 2, "20")
    assert (state.low, state.high) == (21, 49)
    reject(state, 1, "50")
    game_apply_move(state, 1, "42")
    assert state.phase == "finished" and "42" in state.result

    state = new("gomoku")
    reject(state, 1, "J1")
    for i in range(1, 6):
        game_apply_move(state, 1, f"A{i}")
        if i < 5:
            game_apply_move(state, 2, f"B{i}")
    assert state.phase == "finished" and "<@1>" in state.result
    state = new("reversi")
    assert len(game_reversi_moves(state.board, "X")) == 4
    reject(state, 1, "A1")
    move = game_reversi_moves(state.board, "X")[0]
    game_apply_move(state, 1, game_grid_label(move, 8))
    assert state.board.count("X") == 4 and state.board.count("O") == 1
    while state.phase == "playing":
        legal = game_reversi_moves(state.board, "X" if state.turn == 0 else "O")
        assert legal
        game_apply_move(state, state.players[state.turn], game_grid_label(secrets.choice(legal), 8))
    state = new("nim")
    reject(state, 1, "1 4")
    for uid, value in ((1, "1 3"), (2, "2 5"), (1, "3 7")):
        game_apply_move(state, uid, value)
    assert state.phase == "finished" and "<@1>" in state.result
    state = new("take_21")
    for _ in range(7):
        game_apply_move(state, state.players[state.turn], "3")
    assert state.total == 21 and state.phase == "finished"
    state = new("memory")
    assert collections.Counter(state.board) == collections.Counter("ABCDEFGH" * 2)
    reject(state, 1, "1 1")
    a, b = next((a, b) for a in range(16) for b in range(a+1, 16) if state.board[a] != state.board[b])
    game_apply_move(state, 1, f"{a+1} {b+1}")
    assert state.turn == 1 and not state.matched
    for mark in "ABCDEFGH":
        a, b = [i+1 for i, c in enumerate(state.board) if c == mark]
        game_apply_move(state, 2, f"{a} {b}")
    assert state.phase == "finished" and state.scores[2] == 8
    state = new("dice_race")
    reject(state, 1, "6")
    for _ in range(60):
        if state.phase != "playing":
            break
        uid = state.players[state.turn]
        before = state.scores[uid]
        game_apply_move(state, uid, "roll")
        assert 1 <= state.scores[uid] - before <= 6
    assert state.phase == "finished" and max(state.scores.values()) >= 30
    assert game_mastermind_feedback("1122", "2211") == (0, 4)
    assert game_mastermind_feedback("1122", "1111") == (2, 0)
    state = new("mastermind")
    state.secret = "1122"
    reject(state, 1, "1237")
    game_apply_move(state, 1, "2211")
    assert "0 exact, 4 misplaced" in game_render(state)
    game_apply_move(state, 2, "1122")
    assert state.phase == "finished" and "Everyone wins" in state.result
    assert len(GAME_RULES) == 50
    assert len(GAME_CRYPTO_TYPES) == 19
    assert set(game_match_kinds("crypto")) == GAME_CRYPTO_TYPES
    assert len(GAME_CRYPTO_QUIZ) >= 10
    for a, b, c, d in GAME_CRYPTO_MATRICES:
        assert math.gcd(a * d - b * c, 26) == 1
    # Each new game supports a full ten-round match, including stale moves
    # and failed answers. Correct answers never depend on an external API.
    for kind in sorted(GAME_CRYPTO_TYPES):
        state = ChatGame(kind, 1, [1, 2, 3], rounds=10)
        game_begin_state(state)
        for rnd in range(1, 11):
            assert state.round_no == rnd and state.secret and state.prompt
            assert len(game_render(state)) <= 2000
            reject(state, 1, state.secret, rnd + 1)
            if kind in GAME_QUIZ_TYPES:
                wrong = next(str(n) for n in range(1, 5) if str(n) != state.secret)
            elif kind in GAME_INTEGER_TYPES:
                wrong = str(int(state.secret) + 1)
            else:
                wrong = "notaword"
            assert game_apply_move(state, 2, wrong, rnd)[1]
            reject(state, 2, state.secret, rnd)
            game_apply_move(state, 3, state.secret.upper(), rnd)
        assert state.phase == "finished" and state.scores[3] == 10
    assert len(game_match_kinds("")) == 25
    assert all(kind in game_match_kinds(GAME_RULES[kind][0]) for kind in GAME_RULES)
    assert game_resolve_kind("Othello") == "reversi"
    assert game_roman(944) == "CMXLIV"
    state = new("checkers")
    assert state.board.count("x") == state.board.count("o") == 12
    reject(state, 1, "A1 B2")
    state.board = ["."] * 64
    for square, piece in (("a6", "x"), ("b5", "o"), ("d3", "o")):
        state.board[game_grid_index(square, 8)] = piece
    before = state.board.copy()
    reject(state, 1, "A6 C4")
    assert state.board == before
    game_apply_move(state, 1, "A6 C4 E2")
    assert state.phase == "finished" and "<@1>" in state.result
    state = new("checkers")
    game_apply_move(state, 1, "A6 B5")
    game_apply_move(state, 2, "B3 A4")
    assert state.turn == 0
    state.board = ["."] * 64
    for square, piece in (("c2", "x"), ("h7", "o")):
        state.board[game_grid_index(square, 8)] = piece
    game_apply_move(state, 1, "C2 B1")
    assert state.board[game_grid_index("b1", 8)] == "X"
    state = new("hex")
    for r in range(1, 8):
        game_apply_move(state, 1, f"A{r}")
        if r < 7:
            game_apply_move(state, 2, f"G{r}")
    assert state.phase == "finished" and "<@1>" in state.result
    state = new("battleship")
    assert all(len(set().union(*fleet)) == 7 for fleet in state.fleets.values())
    assert "S" not in game_fleet_board(state, 1)
    assert game_fleet_board(state, 1, own=True).count("S") == 7
    targets = sorted(set().union(*state.fleets[2]))
    misses = sorted(set(range(36)) - set().union(*state.fleets[1]))
    for n, i in enumerate(targets):
        game_apply_move(state, 1, game_grid_label(i, 6))
        if n < 6:
            game_apply_move(state, 2, game_grid_label(misses[n], 6))
    assert state.phase == "finished" and "<@1>" in state.result
    state = new("dots_boxes")
    for move in ("A1 B1", "A1 A2", "A2 B2", "B1 B2"):
        game_apply_move(state, state.players[state.turn], move)
    assert state.scores[2] == 1 and state.turn == 1
    reject(state, 2, "A1 B1")
    for r in range(4):
        for c in range(4):
            a = r*4+c
            for b in ([a+1] if c < 3 else []) + ([a+4] if r < 3 else []):
                if (a,b) not in state.edges:
                    game_apply_move(state, state.players[state.turn], game_grid_label(a,4)+" "+game_grid_label(b,4))
    assert state.phase == "finished" and sum(state.scores.values()) == 9
    state = new("pig")
    reject(state, 1, "hold")
    game_apply_move(state, 1, "roll")
    assert (state.turn == 1 and state.unbanked == 0) or (state.turn == 0 and 2 <= state.unbanked <= 6)
    state = new("pig")
    state.scores[1] = 49
    state.unbanked = 2
    game_apply_move(state, 1, "hold")
    assert state.phase == "finished" and state.scores[1] == 51
    state = new("fizzbuzz")
    for n in range(1,31):
        game_apply_move(state, state.players[state.turn], game_fizz_answer(n))
    assert state.phase == "finished" and sum(state.scores.values()) == 30
    # Regression: stale moves cannot change a board; rematches have fresh IDs.
    state = new("tic_tac_toe")
    revision = state.revision
    game_apply_move(state, 1, "1", expected_revision=revision)
    try:
        game_apply_move(state, 2, "2", expected_revision=revision)
    except ValueError:
        pass
    else:
        raise AssertionError("Stale board revision accepted")
    assert state.board[1] == "."
    game_finish(state, "Test finished")
    fresh = game_rematch_state(state, 1)
    assert fresh.phase == "lobby" and fresh.players == [1] and fresh.revision > state.revision
    fresh.players.append(2)
    game_remove_lobby_player(fresh, 1, 2)
    assert fresh.players == [1]


@game_tools.command(name="activity", description="Launch the CALAMITY multiplayer Activity inside Discord.")
async def launch_game_activity(interaction: discord.Interaction):
    if bot.activity_service is None:
        await interaction.response.send_message("The Activity server is not running. Ask the developer to configure it.", ephemeral=True)
        return
    await interaction.response.launch_activity()


bot.tree.add_command(game_tools)


# ============================================================
# INTERNAL SELF-TESTS
# ============================================================

def run_internal_selftests() -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []

    def test(name: str, fn) -> None:
        try:
            fn()
        except Exception as exc:
            results.append((name, False, f"{type(exc).__name__}: {exc}"))
        else:
            results.append((name, True, "OK"))

    sample = b"CALAMITY-self-test\x00\xff"
    test("base64url round-trip", lambda: (_ for _ in ()).throw(AssertionError()) if b64d(b64e(sample)) != sample else None)
    test("zlib bounded round-trip", lambda: (_ for _ in ()).throw(AssertionError()) if safe_zlib_decompress(zlib.compress(sample), 1024) != sample else None)
    test("gzip bounded round-trip", lambda: (_ for _ in ()).throw(AssertionError()) if safe_gzip_decompress(gzip.compress(sample), 1024) != sample else None)
    test("Caesar round-trip", lambda: (_ for _ in ()).throw(AssertionError()) if caesar_cipher(caesar_cipher("Attack at dawn!", 11), 11, True) != "Attack at dawn!" else None)
    test("Vigenere round-trip", lambda: (_ for _ in ()).throw(AssertionError()) if vigenere_cipher(vigenere_cipher("ATTACKATDAWN", "LEMON"), "LEMON", True) != "ATTACKATDAWN" else None)
    test("Atbash reciprocal", lambda: (_ for _ in ()).throw(AssertionError()) if atbash_cipher(atbash_cipher("Abc XYZ")) != "Abc XYZ" else None)
    test("Rail Fence round-trip", lambda: (_ for _ in ()).throw(AssertionError()) if rail_fence(rail_fence("WEAREDISCOVERED", 3), 3, True) != "WEAREDISCOVERED" else None)
    test("Columnar round-trip", lambda: (_ for _ in ()).throw(AssertionError()) if columnar_decrypt(columnar_encrypt("WEAREDISCOVERED", "ZEBRA"), "ZEBRA") != "WEAREDISCOVERED" else None)
    test("Playfair round-trip", lambda: (_ for _ in ()).throw(AssertionError()) if playfair_cipher(playfair_cipher("ABCDEFGH", "MONARCHY"), "MONARCHY", True) != "ABCDEFGH" else None)
    test("Hill 2x2 round-trip", lambda: (_ for _ in ()).throw(AssertionError()) if hill2_cipher(hill2_cipher("TEST", 3, 3, 2, 5), 3, 3, 2, 5, True) != "TEST" else None)

    def enigma_round_trip() -> None:
        first = EnigmaMachine("M3", ["I", "II", "III"], "B", [1, 1, 1], "AAA", "")
        encrypted = first.transform("AAAAA")
        second = EnigmaMachine("M3", ["I", "II", "III"], "B", [1, 1, 1], "AAA", "")
        if second.transform(encrypted) != "AAAAA":
            raise AssertionError("Enigma reciprocal transform failed")

    def m209_round_trip() -> None:
        pins = "A|B|C|D|E|F"
        lugs = "1-2*5 2-3*5 3-4*5 4-5*4 5-6*4 1-6*4"
        encrypted = M209Machine(pins, lugs, "AAAAAA").transform("HELLOWORLD")
        if M209Machine(pins, lugs, "AAAAAA").transform(encrypted) != "HELLOWORLD":
            raise AssertionError("M-209 reciprocal transform failed")

    def chaocipher_round_trip() -> None:
        encrypted = chaocipher_cipher("HELLOWORLD")
        if chaocipher_cipher(encrypted, decrypt=True) != "HELLOWORLD":
            raise AssertionError("Chaocipher round-trip failed")

    def modified_utf8_validation() -> None:
        if decode_modified_utf8(b"A\xC0\x80B") != "A\x00B":
            raise AssertionError("Modified UTF-8 NUL decoding failed")
        try:
            decode_modified_utf8(b"\xC2A")
        except ValueError:
            return
        raise AssertionError("Invalid modified UTF-8 continuation byte was accepted")

    test("Enigma reciprocal", enigma_round_trip)
    test("M-209 reciprocal", m209_round_trip)
    test("Chaocipher round-trip", chaocipher_round_trip)
    test("Java modified UTF-8 validation", modified_utf8_validation)
    test("word pool unique", lambda: (_ for _ in ()).throw(AssertionError()) if len({w.casefold() for w in RANDOM_WORDS}) != len(RANDOM_WORDS) else None)
    test("crypto package parser", lambda: (_ for _ in ()).throw(AssertionError()) if parse_crypto_package("TEST.a.b", "TEST", 2) != ["a", "b"] else None)
    test("sound file boundaries", lambda: (_ for _ in ()).throw(AssertionError()) if any(p.is_symlink() or p.stat().st_size > MAX_SOUND_FILE_BYTES for p in get_sound_files()) else None)
    test("command tree limits", lambda: validate_command_tree(bot.tree))
    test("sound scan depth supports navigator", lambda: (_ for _ in ()).throw(AssertionError("scan depth < 12")) if MAX_SOUND_SCAN_DEPTH < SOUND_NAV_FOLDER_SLOTS else None)
    test("sound navigator slot count", lambda: (_ for _ in ()).throw(AssertionError("navigator must expose 12 folder slots")) if SOUND_NAV_FOLDER_SLOTS != 12 else None)
    test("sound folder token", lambda: (_ for _ in ()).throw(AssertionError("invalid folder token")) if not _sound_folder_token("selftest").startswith(_SOUND_FOLDER_TOKEN_PREFIX) else None)
    test("sound folder selector", lambda: (_ for _ in ()).throw(AssertionError("folder selector helper missing")) if not callable(_resolve_folder_selector) else None)
    test("voice helper availability", lambda: (_ for _ in ()).throw(AssertionError("voice helpers missing")) if not all(callable(fn) for fn in (get_ffmpeg_executable, get_voice_lock, require_voice_control, get_or_connect_voice)) else None)
    test("sound catalog limit sane", lambda: (_ for _ in ()).throw(AssertionError("catalog limit too small")) if MAX_SOUND_CATALOG_FILES < 1000 else None)
    test("sound Opus bitrate safe", lambda: (_ for _ in ()).throw(AssertionError("Opus bitrate outside 16-512 kbps")) if not 16 <= SOUND_OPUS_BITRATE_KBPS <= 512 else None)
    test("multiplayer game engines (50 games)", game_engine_selftest)
    test("cipher action defaults are primitives", lambda: (_ for _ in ()).throw(AssertionError("legacy Choice default constant present")) if any(name in globals() for name in ("DEFAULT_ENCRYPT_ACTION", "DEFAULT_QUAGMIRE_VARIANT", "DEFAULT_PURPLE_SIZE")) else None)
    return results


@dev.command(name="selftest", hidden=True)
@developer_only()
async def dev_selftest(ctx: commands.Context):
    results = await run_blocking(run_internal_selftests)
    passed = sum(1 for _, ok, _ in results if ok)
    lines = [f"{'PASS' if ok else 'FAIL'}  {name}: {detail}" for name, ok, detail in results]
    await ctx.send(f"```text\nSelf-test: {passed}/{len(results)} passed\n" + "\n".join(lines)[:1750] + "\n```")


# ============================================================
# VALIDATION / DEPENDENCY STATUS / EVENTS
# ============================================================

def _ffmpeg_available() -> bool:
    try:
        get_ffmpeg_executable()
        return True
    except Exception:
        return False


def dependency_status() -> dict[str, bool]:
    return {
        "ffmpeg": _ffmpeg_available(),
        "cryptography": CRYPTOGRAPHY_AVAILABLE,
        "qrcode": QR_ENCODE_AVAILABLE,
        "opencv": QR_DECODE_AVAILABLE,
        "pillow": PIL_AVAILABLE,
        "pypdf": PYPDF_AVAILABLE,
        "python-docx": DOCX_AVAILABLE,
        "openpyxl": OPENPYXL_AVAILABLE,
        "python-pptx": PPTX_AVAILABLE,
        "pefile": PEFILE_AVAILABLE,
        "pyelftools": ELFTOOLS_AVAILABLE,
        "mutagen": MUTAGEN_AVAILABLE,
        "fonttools": FONTTOOLS_AVAILABLE,
        "scapy": SCAPY_AVAILABLE,
        "androguard": ANDROGUARD_AVAILABLE,
        "voice_support": hasattr(discord, "VoiceClient") and PYNACL_AVAILABLE and DAVEY_AVAILABLE,
        "pynacl": PYNACL_AVAILABLE,
        "davey": DAVEY_AVAILABLE,
    }


def validate_command_group(group: app_commands.Group, depth: int = 0) -> None:
    if len(group.commands) > 25:
        raise RuntimeError(f"/{group.qualified_name} has {len(group.commands)} children; Discord permits at most 25.")
    names = set()
    for command in group.commands:
        if command.name in names:
            raise RuntimeError(f"Duplicate command under /{group.qualified_name}: {command.name}")
        names.add(command.name)
        if isinstance(command, app_commands.Group):
            if depth >= 1:
                raise RuntimeError(f"Application-command groups are nested too deeply: {command.qualified_name}")
            validate_command_group(command, depth + 1)


def validate_command_tree(tree: app_commands.CommandTree) -> None:
    roots = tree.get_commands()
    slash = []
    user_context = []
    message_context = []
    root_names = set()
    for command in roots:
        identity = (getattr(command, "type", None), command.name)
        if identity in root_names:
            raise RuntimeError(f"Duplicate root application command: {command.name}")
        root_names.add(identity)
        if isinstance(command, (app_commands.Command, app_commands.Group)):
            slash.append(command)
        elif isinstance(command, app_commands.ContextMenu):
            if command.type == discord.AppCommandType.user:
                user_context.append(command)
            elif command.type == discord.AppCommandType.message:
                message_context.append(command)
    if len(slash) > 100:
        raise RuntimeError(f"More than 100 global slash-command roots: {len(slash)}")
    if len(user_context) > 5:
        raise RuntimeError("More than 5 global user context menus.")
    if len(message_context) > 5:
        raise RuntimeError("More than 5 global message context menus.")
    for command in slash:
        if isinstance(command, app_commands.Group):
            validate_command_group(command)

    # Discord permits at most 25 options on an application command.  Validate
    # every concrete command locally so a future edit produces a readable
    # startup error rather than an opaque sync failure.
    for command in tree.walk_commands():
        if not isinstance(command, app_commands.Command):
            continue
        parameters = command.parameters
        if len(parameters) > 25:
            raise RuntimeError(
                f"/{command.qualified_name} has {len(parameters)} parameters; Discord permits at most 25."
            )
        for parameter in parameters:
            description = str(parameter.description or "")
            if not 1 <= len(description) <= 100:
                raise RuntimeError(
                    f"/{command.qualified_name} parameter {parameter.name!r} has an invalid description length."
                )


def startup_self_check(tree: app_commands.CommandTree) -> None:
    problems = []
    if not RANDOM_WORDS or len(RANDOM_WORDS) < 100:
        problems.append("Word pool is unexpectedly small.")
    if len({w.casefold() for w in RANDOM_WORDS}) != len(RANDOM_WORDS):
        problems.append("Word pool contains case-insensitive duplicates.")
    if not SCRIPT_DIRECTORY.is_dir():
        problems.append("Script directory is invalid.")
    if not DISCORD_TOKEN:
        problems.append("DISCORD_TOKEN is missing from environment/.env.")
    if DEV_IDS and not BOT_DEV_PIN:
        logger.warning("BOT_DEV_PIN is not configured; developer mutation commands that require unlock will remain unavailable")
    try:
        if SOUND_NAV_FOLDER_SLOTS != 12:
            problems.append(f"Sound navigator has {SOUND_NAV_FOLDER_SLOTS} folder slots; expected 12.")
        token = _sound_folder_token("startup-check")
        if not token.startswith(_SOUND_FOLDER_TOKEN_PREFIX):
            problems.append("Sound folder token configuration is inconsistent.")
    except Exception as exc:
        problems.append(f"Sound navigator: {type(exc).__name__}: {exc}")
    try:
        validate_command_tree(tree)
    except Exception as exc:
        problems.append(f"Command tree: {exc}")
    prefix_names = [command.qualified_name for command in bot.walk_commands()]
    duplicates = {name for name, count in collections.Counter(prefix_names).items() if count > 1}
    if duplicates:
        problems.append("Duplicate prefix commands: " + ", ".join(sorted(duplicates)))
    if problems:
        raise RuntimeError("Startup self-check failed:\n- " + "\n- ".join(problems))


@bot.tree.error
async def global_app_command_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    original = error.original if isinstance(error, app_commands.CommandInvokeError) else error

    if isinstance(error, FeatureDisabled):
        message = error.message
    elif isinstance(error, app_commands.CommandOnCooldown):
        message = f"Command is on cooldown. Try again in {error.retry_after:.1f}s."
    elif isinstance(error, app_commands.MissingPermissions):
        message = "You do not have permission to use this command."
    elif isinstance(error, app_commands.BotMissingPermissions):
        message = "The bot is missing required permissions: " + ", ".join(error.missing_permissions)
    elif isinstance(error, app_commands.TransformerError):
        message = "One of the command parameters was invalid."
    elif isinstance(error, app_commands.NoPrivateMessage):
        message = "This command only works in servers."
    elif isinstance(error, app_commands.CommandSignatureMismatch):
        message = "This command is out of sync with Discord. Restart the bot so its commands can resync."
    elif isinstance(original, discord.Forbidden):
        message = "Discord denied access for this operation. Check the bot's channel/server permissions."
    elif isinstance(original, discord.NotFound):
        message = "The Discord object this command was using no longer exists."
    elif isinstance(original, ValueError):
        message = str(original)[:1500] or "The command input was invalid."
    else:
        logger.error(
            "Application command failed: %s",
            getattr(interaction.command, "qualified_name", "unknown"),
            exc_info=(type(original), original, original.__traceback__),
        )
        message = "The command failed unexpectedly."
    try:
        await routed_send(interaction, message, force_private=True)
    except (discord.HTTPException, aiohttp.ClientError, OSError, asyncio.TimeoutError):
        logger.debug("Could not send application-command error response", exc_info=True)


@bot.event
async def on_command_error(ctx: commands.Context, error: commands.CommandError):
    if isinstance(error, DevSessionRequired):
        if is_bot_developer(ctx.author.id):
            await ctx.send("Developer console is locked. Use `!dev unlock <PIN>`.")
        return
    if isinstance(error, commands.CheckFailure):
        if ctx.command and ctx.command.qualified_name.startswith("dev"):
            return
    if isinstance(error, commands.CommandNotFound):
        return
    if isinstance(error, commands.MissingRequiredArgument):
        await ctx.send(f"Missing argument: `{error.param.name}`")
        return
    if isinstance(error, commands.BadArgument):
        await ctx.send("One of the arguments is invalid.")
        return
    if ctx.command and ctx.command.qualified_name.startswith("dev") and is_bot_developer(ctx.author.id):
        try:
            await audit_dev_action(
                ctx.author.id,
                "command_error",
                target=ctx.command.qualified_name,
                details=type(error).__name__,
                success=False,
            )
        except Exception:
            logger.exception("Could not write developer audit error")
    logger.error(
        "Prefix command failed: %s",
        ctx.command.qualified_name if ctx.command else "unknown",
        exc_info=(type(error), error, error.__traceback__),
    )


@bot.listen("on_command_completion")
async def audit_completed_dev_command(ctx: commands.Context):
    if ctx.command and ctx.command.qualified_name.startswith("dev") and is_bot_developer(ctx.author.id):
        # Deliberately log only the command name, never raw arguments/PINs/tokens.
        try:
            await audit_dev_action(ctx.author.id, "command_completed", target=ctx.command.qualified_name, success=True)
        except Exception:
            logger.exception("Could not write developer audit completion")


@bot.event
async def on_ready():
    logger.info("Logged in as %s (%s) | guilds=%d | words=%d", bot.user, bot.user.id if bot.user else "?", len(bot.guilds), len(RANDOM_WORDS))

    # Start the sound index only after the bot is online.  on_ready can run more
    # than once after reconnects, while start_sound_scan itself prevents an
    # unnecessary second concurrent scan.
    try:
        started = start_sound_scan()
        if started:
            logger.info("Background sound-library scan started")
    except Exception:
        logger.exception("Sound-library scan could not start; bot will continue without the preloaded catalog")


@bot.event
async def on_guild_remove(guild: discord.Guild):
    VOICE_LOCKS.pop(guild.id, None)
    LAST_VOICE_ERRORS.pop(guild.id, None)
    _SERVER_ANON_CACHE.pop(guild.id, None)
    # Only clear in-memory cache entries. Persistent server settings remain in
    # SQLite in case the bot is intentionally reinstalled later.
    for cache_key in [key for key in _SERVER_SETTING_CACHE if key[0] == guild.id]:
        _SERVER_SETTING_CACHE.pop(cache_key, None)


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    if not DISCORD_TOKEN:
        raise SystemExit(
            "DISCORD_TOKEN is missing. Create a .env beside this script containing DISCORD_TOKEN=..."
        )
    bot.run(DISCORD_TOKEN, log_handler=None)
