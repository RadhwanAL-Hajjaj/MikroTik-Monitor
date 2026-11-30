#!/usr/bin/env python3
"""
MikroTik Monitor v7 - live device and traffic monitor for RouterOS v7.

Runs as a standalone Windows desktop app (its own window, no console) or as a
LAN web server. Python 3.10+ standard library only; build an .exe with build.ps1.

Features
  * Internet usage counter: download/upload today, this month and since reset,
    kept on disk and carried across app restarts (router reboots are detected)
  * Top 5 devices by current speed or by data used today
  * Background collector: the router is polled continuously while the app runs
  * Router discovery over MNDP (UDP 5678), passive listening plus active probes
  * Live per-interface Rx/Tx rates with sparkline history
  * Per-device speed (Kid Control, Simple Queues, connection tracking)
  * Merged DHCP + ARP + bridge-host inventory with offline MAC vendor (OUI) lookup
  * Sortable, filterable, resizable device table, CSV export, light and dark themes
  * Optional "remember me" sign-in, encrypted with Windows DPAPI for this user
  * Per-device app blocking (YouTube, Instagram, Spotify, Snapchat, TikTok and more)
    by HTTPS server name, with QUIC dropped so apps fall back to TCP
  * Internet provider card: ISP, AS network and location of the router's public
    address from ip-api.com, cached for six hours (as in the netmon project)
  * Alerts (interface up/down, ping loss, high CPU, router offline) sent to Telegram,
    ntfy, Discord, Slack, Gotify, Pushover or a JSON webhook
  * WAN status with a ping latency monitor, router log viewer, read-only firewall
    view, and ping/traceroute run from the router
    (these follow MikroDash, https://github.com/SecOps-7/MikroDash, MIT; see THIRD_PARTY_NOTICES.md)

Usage
  MikroTikMonitor.exe                     desktop window (default)
  python mikrotik_monitor-v7.py --serve   LAN web server on port 8080, as in v6
  python mikrotik_monitor-v7.py --help

The router user needs a group with the "read" and "rest-api" policies, and the
www-ssl (HTTPS) or www (HTTP) service must be enabled on the router.
"""

from __future__ import annotations

import argparse
import base64
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import shutil
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_NAME = "MikroTik Monitor"
APP_VERSION = "7.6.2"
IS_WINDOWS = os.name == "nt"
IS_FROZEN = getattr(sys, "frozen", False)  # running from a PyInstaller .exe

# =====================================================================
# Configuration (defaults; override on the command line, see --help)
# =====================================================================
# The listen host is a hardcoded default (not read from the environment) so a
# stale LISTEN_HOST variable can never cause WinError 10049 on startup.
DEFAULT_LISTEN_HOST = "0.0.0.0"
DEFAULT_LISTEN_PORT = 8080
DEFAULT_ROUTER_HOST = "192.168.88.1"
DEFAULT_ROUTER_USER = "dashboard"

MNDP_PORT = 5678
SESSION_COOKIE = "mt_session"
SESSION_TTL_SEC = 12 * 3600
ROS_TIMEOUT_SEC = 6
DISCOVERY_MAX_AGE_SEC = 600
MAX_BODY_BYTES = 64 * 1024
FIRST_SAMPLE_GAP_SEC = 0.6
DEFAULT_POLL_SEC = 5
USAGE_SAVE_EVERY_SEC = 60
IFACE_HISTORY_DAYS = 400
DEVICE_HISTORY_DAYS = 35
APP_IDLE_EXIT_SEC = 90  # browser-fallback mode: quit when no window has polled for this long

CONFIG = {
    "router_host": DEFAULT_ROUTER_HOST,
    "router_user": DEFAULT_ROUTER_USER,
    "app_mode": False,
    "poll_sec": DEFAULT_POLL_SEC,
}


def data_dir() -> str:
    """Per-user folder for usage history, saved sign-in, window profile and logs."""
    if IS_WINDOWS:
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        path = os.path.join(base, APP_NAME)
    else:
        path = os.path.join(os.path.expanduser("~"), ".mikrotik-monitor")
    os.makedirs(path, exist_ok=True)
    return path


def local_day(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def day_shares(start: float, end: float) -> dict[str, float]:
    """Split a period over the local days it covers: {day: share of the time}, adding up to 1."""
    if end - start < 1:
        return {local_day(end): 1.0}
    out, t = {}, start
    while t < end:
        lt = time.localtime(t)
        midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday + 1, 0, 0, 0, 0, 0, -1))
        stop = min(end, midnight)
        out[local_day(t)] = out.get(local_day(t), 0.0) + (stop - t) / (end - start)
        t = stop
    return out


log = logging.getLogger("mtmon")

# RouterOS www-ssl ships with self-signed certificates, so verification is off.
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

# Shared worker pool for concurrent RouterOS REST calls.
ROS_POOL = ThreadPoolExecutor(max_workers=24, thread_name_prefix="ros")

# --- Thread-safe shared state ---
DISCOVERY_LOCK = threading.Lock()
DISCOVERED_ROUTERS: dict[str, dict] = {}
DISCOVERY_STATUS = {"listening": False, "error": None}

SESSIONS_LOCK = threading.Lock()
SESSIONS: dict[str, dict] = {}


# =====================================================================
# 1. Offline MAC OUI vendor database and lookup
# =====================================================================
BUILTIN_OUI_DB = {
    # MikroTik
    "085531": "MikroTik", "18FD74": "MikroTik", "2CC81B": "MikroTik",
    "488F5A": "MikroTik", "4C5E0C": "MikroTik", "64D154": "MikroTik",
    "6C3B6B": "MikroTik", "744D28": "MikroTik", "789A18": "MikroTik",
    "B869F4": "MikroTik", "C4AD34": "MikroTik", "CC2DE0": "MikroTik",
    "D401C3": "MikroTik", "D4CA6D": "MikroTik", "DC2C6E": "MikroTik",
    "E48D8C": "MikroTik",
    # Ubiquiti
    "00156D": "Ubiquiti", "002722": "Ubiquiti", "0418D6": "Ubiquiti",
    "18E829": "Ubiquiti", "245A4C": "Ubiquiti", "24A43C": "Ubiquiti",
    "44D9E7": "Ubiquiti", "602232": "Ubiquiti", "687251": "Ubiquiti",
    "70A741": "Ubiquiti", "7483C2": "Ubiquiti", "74ACB9": "Ubiquiti",
    "784558": "Ubiquiti", "788A20": "Ubiquiti", "802AA8": "Ubiquiti",
    "B4FBE4": "Ubiquiti", "D021F9": "Ubiquiti", "DC9FDB": "Ubiquiti",
    "E063DA": "Ubiquiti", "F09FC2": "Ubiquiti", "FCECDA": "Ubiquiti",
    # Espressif (ESP32 / ESP8266)
    "083AF2": "Espressif", "08B61F": "Espressif", "10521C": "Espressif",
    "18FE34": "Espressif", "240AC4": "Espressif", "2462AB": "Espressif",
    "246F28": "Espressif", "24D7EB": "Espressif", "2CF432": "Espressif",
    "30AEA4": "Espressif", "348518": "Espressif", "349454": "Espressif",
    "3C6105": "Espressif", "3C71BF": "Espressif", "4022D8": "Espressif",
    "409151": "Espressif", "483FDA": "Espressif", "48E729": "Espressif",
    "4C11AE": "Espressif", "4C7525": "Espressif", "543204": "Espressif",
    "58BF25": "Espressif", "5CCF7F": "Espressif", "600194": "Espressif",
    "64B708": "Espressif", "68C63A": "Espressif", "70039F": "Espressif",
    "70B8F6": "Espressif", "7C87CE": "Espressif", "7C9EBD": "Espressif",
    "807D3A": "Espressif", "840D8E": "Espressif", "84CCA8": "Espressif",
    "84F3EB": "Espressif", "8CAAB5": "Espressif", "94B555": "Espressif",
    "94B97E": "Espressif", "98CDAC": "Espressif", "9C9C1F": "Espressif",
    "A020A6": "Espressif", "A4CF12": "Espressif", "A4E57C": "Espressif",
    "AC0BFB": "Espressif", "AC67B2": "Espressif", "B4E62D": "Espressif",
    "BCDDC2": "Espressif", "C44F33": "Espressif", "C45BBE": "Espressif",
    "C82B96": "Espressif", "C8C9A3": "Espressif", "CC50E3": "Espressif",
    "CCDBA7": "Espressif", "D4D4DA": "Espressif", "D8A01D": "Espressif",
    "D8BFC0": "Espressif", "DC4F22": "Espressif", "E09806": "Espressif",
    "E8DB84": "Espressif", "EC6260": "Espressif", "ECFABC": "Espressif",
    "F008D1": "Espressif", "F412FA": "Espressif", "F4CFA2": "Espressif",
    "FCF5C4": "Espressif",
    # Raspberry Pi
    "28CDC1": "Raspberry Pi", "2CCF67": "Raspberry Pi", "B827EB": "Raspberry Pi",
    "D83ADD": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
    # Apple
    "001CB3": "Apple", "040CCE": "Apple", "147DDA": "Apple", "28CFE9": "Apple",
    "3C0630": "Apple", "40B395": "Apple", "5855CA": "Apple", "60F81D": "Apple",
    "705681": "Apple", "7831C1": "Apple", "88665A": "Apple", "9801A7": "Apple",
    "A483E7": "Apple", "ACBC32": "Apple", "BC52B7": "Apple", "C869CD": "Apple",
    "D0034B": "Apple", "DC2B2A": "Apple", "E0B9BA": "Apple", "F01898": "Apple",
    "F45C89": "Apple",
    # Samsung
    "001247": "Samsung", "001599": "Samsung", "002119": "Samsung", "101DC0": "Samsung",
    "183A2D": "Samsung", "244B81": "Samsung", "3423BA": "Samsung", "4844F7": "Samsung",
    "5001BB": "Samsung", "5CF6DC": "Samsung", "684898": "Samsung", "78471D": "Samsung",
    "8425DB": "Samsung", "94350A": "Samsung", "A80600": "Samsung", "BC1485": "Samsung",
    "C4731E": "Samsung", "D022BE": "Samsung", "E47CF9": "Samsung", "F4428F": "Samsung",
    # Intel
    "001B21": "Intel", "001E64": "Intel", "00216A": "Intel", "04D3B0": "Intel",
    "08D40C": "Intel", "185E0F": "Intel", "247703": "Intel", "340286": "Intel",
    "3CA9F4": "Intel", "4851B7": "Intel", "5891CF": "Intel", "64D4DA": "Intel",
    "6805CA": "Intel", "7C7A91": "Intel", "8086F2": "Intel", "8CEC4B": "Intel",
    "94659C": "Intel", "A434D9": "Intel", "B4B676": "Intel", "C8F750": "Intel",
    "D8FC93": "Intel", "E8B1FC": "Intel", "F48C50": "Intel",
    # Dahua & Hikvision
    "14A78B": "Dahua", "38AF29": "Dahua", "3CEF8C": "Dahua", "4C11BF": "Dahua",
    "6C1C71": "Dahua", "9002A9": "Dahua", "A0BD1D": "Dahua", "BC325F": "Dahua",
    "E0508B": "Dahua", "F8CE07": "Dahua",
    "1868CB": "Hikvision", "2857BE": "Hikvision", "4419B6": "Hikvision",
    "4CBD8F": "Hikvision", "54C415": "Hikvision", "64DB8B": "Hikvision",
    "807C62": "Hikvision", "A41437": "Hikvision", "BCAD28": "Hikvision",
    "C056E3": "Hikvision", "D4E853": "Hikvision", "E0BAAD": "Hikvision",
    # TP-Link
    "002719": "TP-Link", "14CC20": "TP-Link", "18A6F7": "TP-Link", "30B5C2": "TP-Link",
    "50C7BF": "TP-Link", "54AF97": "TP-Link", "60E327": "TP-Link", "647002": "TP-Link",
    "704F57": "TP-Link", "8416F9": "TP-Link", "98DAC4": "TP-Link", "AC84C6": "TP-Link",
    "B04E26": "TP-Link", "C025E9": "TP-Link", "D807B6": "TP-Link", "E894F6": "TP-Link",
    "F4F26D": "TP-Link",
    # QNAP, Synology & Teltonika
    "00089B": "QNAP", "245EBE": "QNAP",
    "001132": "Synology", "9009D0": "Synology",
    "001E42": "Teltonika", "209727": "Teltonika",
    # Dell, Lenovo, HP, Asus
    "001422": "Dell", "141877": "Dell", "180373": "Dell", "246E96": "Dell",
    "3417EB": "Dell", "44A842": "Dell", "549F35": "Dell", "74867A": "Dell",
    "847BEB": "Dell", "989096": "Dell", "B083FE": "Dell", "C81F66": "Dell",
    "D4BED9": "Dell", "E4B97A": "Dell", "F01FAF": "Dell", "F8BC12": "Dell",
    "00061B": "Lenovo", "28D244": "Lenovo", "507B9D": "Lenovo", "54E1AD": "Lenovo",
    "60D9C7": "Lenovo", "68F728": "Lenovo", "705A0F": "Lenovo", "8C1645": "Lenovo",
    "98FA9B": "Lenovo", "C85B76": "Lenovo", "E86A64": "Lenovo", "F875A4": "Lenovo",
    "0017A4": "HP", "00215A": "HP", "10604B": "HP", "1CC1DE": "HP",
    "2C44FD": "HP", "3CD92B": "HP", "480FCF": "HP", "5CB901": "HP",
    "6CC217": "HP", "80C16E": "HP", "9457A5": "HP", "A0D3C1": "HP",
    "B499BA": "HP", "C8CBB8": "HP", "D89D67": "HP", "ECB1D7": "HP",
    "049226": "Asus", "08606E": "Asus", "10BF48": "Asus", "1C872C": "Asus",
    "2C56DC": "Asus", "3085A9": "Asus", "38D547": "Asus", "40B076": "Asus",
    "50465D": "Asus", "6045CB": "Asus", "74D02B": "Asus", "88D7F6": "Asus",
    "9C5C8E": "Asus", "AC220B": "Asus", "B06EBF": "Asus", "C86000": "Asus",
    "D45D64": "Asus", "E03F49": "Asus", "F07959": "Asus",
    # Cisco, Realtek, Google, Amazon, Xiaomi, Huawei, Virtualization
    "001AA1": "Cisco", "002497": "Cisco", "58BC27": "Cisco", "70DB98": "Cisco",
    "88F031": "Cisco", "D48CB5": "Cisco",
    "00E04C": "Realtek", "485D60": "Realtek", "803F5D": "Realtek", "98DED0": "Realtek",
    "B025AA": "Realtek", "E0D55E": "Realtek",
    "001A11": "Google", "3C5AB4": "Google", "546009": "Google", "94EB2C": "Google",
    "A47733": "Google", "F4F5D8": "Google",
    "0C47C9": "Amazon", "34D270": "Amazon", "44650D": "Amazon", "6837E9": "Amazon",
    "74C246": "Amazon", "84D6D0": "Amazon", "A002DC": "Amazon", "F0272D": "Amazon",
    "04CF8C": "Xiaomi", "14F65A": "Xiaomi", "286C07": "Xiaomi", "34CE00": "Xiaomi",
    "50642B": "Xiaomi", "640980": "Xiaomi", "7811DC": "Xiaomi", "8CBEBE": "Xiaomi",
    "9C99A0": "Xiaomi", "B0E235": "Xiaomi", "C40BCB": "Xiaomi", "D4970B": "Xiaomi",
    "F8A45F": "Xiaomi",
    "00E0FC": "Huawei", "04F938": "Huawei", "104780": "Huawei", "20F3A3": "Huawei",
    "286ED4": "Huawei", "346BD3": "Huawei", "4846FB": "Huawei", "54A51B": "Huawei",
    "70723C": "Huawei", "88CEFA": "Huawei", "ACE215": "Huawei", "C8D15E": "Huawei",
    "E0247F": "Huawei", "F4559C": "Huawei",
    "000C29": "VMware", "005056": "VMware", "525400": "QEMU / KVM",
    "00155D": "Microsoft Hyper-V", "080027": "VirtualBox",
}


def load_external_oui_files() -> dict:
    """Merge an optional IEEE oui.txt or Wireshark manuf file found next to the script."""
    db = dict(BUILTIN_OUI_DB)
    # Next to the script, inside a bundled .exe, and next to the .exe itself.
    dirs = [os.path.dirname(os.path.abspath(__file__))]
    if IS_FROZEN:
        dirs.append(os.path.dirname(sys.executable))
    pattern = re.compile(
        r"^([0-9A-Fa-f]{2}[:\-]?[0-9A-Fa-f]{2}[:\-]?[0-9A-Fa-f]{2})\s+(?:\(hex\)\s+)?(.+)$"
    )
    for fpath in [os.path.join(d, f) for d in dirs for f in ("oui.txt", "manuf")]:
        fname = os.path.basename(fpath)
        if not os.path.isfile(fpath):
            continue
        added = 0
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    m = pattern.match(line)
                    if not m:
                        continue
                    prefix = re.sub(r"[^0-9A-Fa-f]", "", m.group(1)).upper()
                    vendor = m.group(2).split("#")[0].strip()
                    if len(prefix) == 6 and vendor:
                        db[prefix] = vendor
                        added += 1
            log.info("Loaded %d OUI entries from %s", added, fname)
        except OSError as exc:
            log.warning("Could not read %s: %s", fpath, exc)
    return db


OUI_DB: dict[str, str] = {}

VENDOR_RANDOMIZED = "Private (randomized) MAC"
VENDOR_UNKNOWN = "Unknown vendor"


def lookup_mac_vendor(mac: str) -> str:
    """Resolve a MAC's vendor offline; flag locally administered (randomized) MACs."""
    if not mac or mac == "—":
        return "—"
    clean = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(clean) < 6:
        return VENDOR_UNKNOWN
    prefix = clean[:6]
    if prefix in OUI_DB:
        return OUI_DB[prefix]
    if int(clean[:2], 16) & 0x02:
        return VENDOR_RANDOMIZED
    return VENDOR_UNKNOWN


# =====================================================================
# 2. MikroTik Neighbor Discovery Protocol (MNDP, UDP 5678)
# =====================================================================
MNDP_TEXT_FIELDS = {
    5: "identity",
    7: "version",
    8: "platform",
    11: "software_id",
    12: "board",
    16: "interface",
}


def format_uptime(seconds: int) -> str:
    if seconds <= 0:
        return "0s"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if secs or not parts:
        parts.append(f"{secs}s")
    return "".join(parts)


def parse_mndp_packet(data: bytes, src_ip: str) -> dict | None:
    """Decode an MNDP announcement (4-byte header followed by type/length/value records)."""
    if len(data) < 4:
        return None
    info = {
        "ip": src_ip, "mac": "", "identity": "", "version": "", "platform": "",
        "uptime": "", "software_id": "", "board": "", "interface": "",
        "last_seen": time.time(),
    }
    offset = 4
    while offset + 4 <= len(data):
        tlv_type, tlv_len = struct.unpack("!HH", data[offset:offset + 4])
        offset += 4
        if offset + tlv_len > len(data):
            break
        val = data[offset:offset + tlv_len]
        offset += tlv_len

        if tlv_type == 1 and len(val) == 6:
            info["mac"] = ":".join(f"{b:02X}" for b in val)
        elif tlv_type == 10 and len(val) == 4:
            info["uptime"] = format_uptime(struct.unpack("<I", val)[0])
        elif tlv_type in MNDP_TEXT_FIELDS:
            info[MNDP_TEXT_FIELDS[tlv_type]] = val.decode("utf-8", errors="replace").strip("\x00")

    if not (info["mac"] or info["identity"] or info["board"]):
        return None
    return info


def send_mndp_probe() -> None:
    """Broadcast an empty MNDP request; RouterOS devices answer with an announcement."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.sendto(b"\x00\x00\x00\x00", ("255.255.255.255", MNDP_PORT))
    except OSError as exc:
        log.debug("MNDP probe failed: %s", exc)


def mndp_listener_worker() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    try:
        sock.bind(("0.0.0.0", MNDP_PORT))
    except OSError as exc:
        msg = (
            f"Router discovery is off: UDP port {MNDP_PORT} is in use ({exc}). "
            "Close WinBox or other MikroTik tools and restart, or enter the router address manually."
        )
        log.warning(msg)
        with DISCOVERY_LOCK:
            DISCOVERY_STATUS.update(listening=False, error=msg)
        return

    with DISCOVERY_LOCK:
        DISCOVERY_STATUS.update(listening=True, error=None)
    log.info("Listening for MNDP announcements on UDP %d", MNDP_PORT)
    send_mndp_probe()

    while True:
        try:
            packet, addr = sock.recvfrom(4096)
        except OSError:
            time.sleep(0.2)
            continue
        parsed = parse_mndp_packet(packet, addr[0])
        if not parsed:
            continue
        key = parsed["mac"] or addr[0]
        with DISCOVERY_LOCK:
            existing = DISCOVERED_ROUTERS.get(key, {})
            merged = {**existing, **{k: v for k, v in parsed.items() if v}}
            merged["last_seen"] = time.time()
            DISCOVERED_ROUTERS[key] = merged


def get_discovered_routers() -> dict:
    now = time.time()
    with DISCOVERY_LOCK:
        routers = []
        for key, entry in list(DISCOVERED_ROUTERS.items()):
            age = max(0, int(now - entry.get("last_seen", now)))
            if age > DISCOVERY_MAX_AGE_SEC:
                del DISCOVERED_ROUTERS[key]
                continue
            routers.append({**entry, "age_sec": age})
        status = dict(DISCOVERY_STATUS)
    routers.sort(key=lambda r: (r.get("identity") or r.get("ip") or "").lower())
    if routers:
        info = local_network_info()
        routers = [{**r, **resolve_router_address(r, routers, info)} for r in routers]
    return {**status, "routers": routers}


# --- Which address of a discovered router to use from this PC -----------------
# MNDP announces only the first address of an interface. A router with several
# subnets on one bridge (192.168.1.1, 192.168.10.1, ...) announces the same one to
# all of them, which may not be on this PC's subnet. When the router is this
# PC's gateway, the gateway address is the one to use; the ARP table proves it
# (the gateway's MAC equals the MAC the router announces).
LOCAL_NET_CACHE: dict = {"at": 0.0, "info": None}
LOCAL_NET_TTL_SEC = 30


def _ip_int(ip: str) -> int | None:
    try:
        return int(ipaddress.IPv4Address(ip))
    except ValueError:
        return None


def _norm_mac(mac: str) -> str:
    return re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()


def local_network_info() -> dict:
    """This machine's IPv4 subnets, default gateways and ARP table (cached 30 s)."""
    now = time.monotonic()
    cached = LOCAL_NET_CACHE["info"]
    if cached is not None and now - LOCAL_NET_CACHE["at"] < LOCAL_NET_TTL_SEC:
        return cached
    subnets: list[tuple[int, int]] = []   # (network, mask)
    gateways: list[str] = []
    arp: dict[str, str] = {}
    try:
        if IS_WINDOWS:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            routes = subprocess.run(["route", "print", "-4"], capture_output=True, text=True,
                                    timeout=5, creationflags=flags).stdout
            for line in routes.splitlines():
                cols = line.split()
                if len(cols) < 5 or _ip_int(cols[0]) is None or _ip_int(cols[1]) is None:
                    continue
                dest, mask, gw = cols[0], cols[1], cols[2]
                if dest == "0.0.0.0" and mask == "0.0.0.0" and _ip_int(gw) is not None:
                    gateways.append(gw)
                elif gw.lower() == "on-link" and mask not in ("255.255.255.255", "0.0.0.0") \
                        and not dest.startswith("127.") and not dest.startswith("224."):
                    subnets.append((_ip_int(dest), _ip_int(mask)))
            table = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                                   timeout=5, creationflags=flags).stdout
            for line in table.splitlines():
                cols = line.split()
                if len(cols) >= 2 and _ip_int(cols[0]) is not None and re.fullmatch(r"[0-9a-fA-F-]{17}", cols[1]):
                    arp[cols[0]] = _norm_mac(cols[1])
        else:
            with open("/proc/net/route", encoding="ascii") as fh:
                for line in fh.read().splitlines()[1:]:
                    cols = line.split()
                    dest, gw, mask = (int(cols[i], 16) for i in (1, 2, 7))
                    to_ip = lambda v: socket.inet_ntoa(struct.pack("<I", v))
                    if dest == 0 and mask == 0 and gw:
                        gateways.append(to_ip(gw))
                    elif gw == 0 and mask:
                        subnets.append((_ip_int(to_ip(dest)), _ip_int(to_ip(mask))))
            with open("/proc/net/arp", encoding="ascii") as fh:
                for line in fh.read().splitlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 4 and cols[3] != "00:00:00:00:00:00":
                        arp[cols[0]] = _norm_mac(cols[3])
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        log.debug("Could not read the local routes/ARP table: %s", exc)
    info = {"subnets": subnets, "gateways": gateways, "arp": arp}
    LOCAL_NET_CACHE.update(at=now, info=info)
    return info


def _on_local_subnet(ip: str, info: dict) -> bool:
    n = _ip_int(ip)
    return n is not None and any((n & mask) == (net & mask) for net, mask in info["subnets"])


def resolve_router_address(router: dict, all_routers: list, info: dict) -> dict:
    """{"connect_ip", "via": direct|gateway|routed, "verified"} for one discovered router."""
    ip = router.get("ip") or ""
    if not info["subnets"] or _on_local_subnet(ip, info):
        return {"connect_ip": ip, "via": "direct", "verified": False}
    local_gws = [g for g in info["gateways"] if _on_local_subnet(g, info)]
    mac = _norm_mac(router.get("mac", ""))
    for gw in local_gws:
        if mac and info["arp"].get(gw) == mac:
            return {"connect_ip": gw, "via": "gateway", "verified": True}
    outside = sum(1 for r in all_routers if r.get("ip") and not _on_local_subnet(r["ip"], info))
    if outside == 1 and len(local_gws) == 1:
        return {"connect_ip": local_gws[0], "via": "gateway", "verified": False}
    return {"connect_ip": ip, "via": "routed", "verified": False}


# =====================================================================
# 3. Session management
# =====================================================================
def basic_auth_header(username: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")


def create_session(router_url: str, username: str, password: str, identity: str, board: str) -> str:
    """Create a browser session bound to the (shared) collector for this router."""
    token = secrets.token_urlsafe(32)
    collector = acquire_collector(router_url, basic_auth_header(username, password), identity, board)
    with SESSIONS_LOCK:
        SESSIONS[token] = {
            "router_url": router_url,
            "username": username,
            "collector": collector,
            "expires_at": time.time() + SESSION_TTL_SEC,
        }
    return token


def get_session(cookie_header: str | None) -> tuple[str | None, dict | None]:
    if not cookie_header:
        return None, None
    cookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
    except Exception:
        return None, None
    morsel = cookie.get(SESSION_COOKIE)
    if not morsel:
        return None, None
    token = morsel.value
    with SESSIONS_LOCK:
        sess = SESSIONS.get(token)
        if not sess:
            return None, None
        if sess["expires_at"] < time.time() or sess["collector"].auth_failed:
            expired = SESSIONS.pop(token)
        else:
            sess["expires_at"] = time.time() + SESSION_TTL_SEC
            return token, sess
    release_collector(expired["collector"])
    return None, None


def delete_session(token: str | None) -> None:
    if not token:
        return
    with SESSIONS_LOCK:
        sess = SESSIONS.pop(token, None)
    if sess:
        release_collector(sess["collector"])


def session_janitor() -> None:
    """Drop expired sessions every few minutes so abandoned logins don't accumulate."""
    while True:
        time.sleep(300)
        now = time.time()
        with SESSIONS_LOCK:
            expired = [SESSIONS.pop(t) for t, s in list(SESSIONS.items()) if s["expires_at"] < now]
        for sess in expired:
            release_collector(sess["collector"])


# =====================================================================
# 3b. Saved sign-in (Windows DPAPI; the password is encrypted for this Windows user)
# =====================================================================
def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(blob_in), None, None, None, None, 0x1, ctypes.byref(blob_out))  # UI_FORBIDDEN
    if not ok:
        raise OSError("Windows could not encrypt or decrypt the saved sign-in.")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def credentials_path() -> str:
    return os.path.join(data_dir(), "signin.dat")


def save_credentials(proto: str, host: str, port: int, username: str, password: str) -> bool:
    if not IS_WINDOWS:
        return False
    try:
        raw = json.dumps({"protocol": proto, "host": host, "port": port,
                          "username": username, "password": password}).encode("utf-8")
        with open(credentials_path(), "wb") as fh:
            fh.write(_dpapi(raw, protect=True))
        return True
    except OSError as exc:
        log.warning("Could not save sign-in: %s", exc)
        return False


def load_credentials() -> dict | None:
    if not IS_WINDOWS or not os.path.isfile(credentials_path()):
        return None
    try:
        with open(credentials_path(), "rb") as fh:
            return json.loads(_dpapi(fh.read(), protect=False).decode("utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("Ignoring unreadable saved sign-in: %s", exc)
        return None


def forget_credentials() -> None:
    try:
        os.remove(credentials_path())
    except FileNotFoundError:
        pass
    except OSError as exc:
        log.warning("Could not remove saved sign-in: %s", exc)


# =====================================================================
# 4. RouterOS v7 REST client
# =====================================================================
class RouterError(Exception):
    """A router problem described in words the user can act on."""

    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


def ros_get(router_url: str, auth_header: str, path: str):
    req = urllib.request.Request(
        f"{router_url}/rest{path}",
        headers={"Authorization": auth_header, "Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=ROS_TIMEOUT_SEC, context=SSL_CTX) as resp:
        return json.loads(resp.read().decode("utf-8"))


def describe_router_error(exc: Exception, router_url: str) -> RouterError:
    """Translate low-level exceptions into a clear message and an HTTP status."""
    if isinstance(exc, RouterError):
        return exc
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 401:
            return RouterError("The router rejected the username or password.", 401)
        if exc.code == 403:
            return RouterError(
                "This router user is not allowed to use the REST API. "
                "Give its group the \"read\" and \"rest-api\" policies.", 403)
        if exc.code == 404:
            return RouterError(
                "The router has no REST API at this address. RouterOS v7.1 or newer is required.")
        return RouterError(f"The router answered with HTTP {exc.code} {exc.reason}.")
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, ssl.SSLError):
            return RouterError(
                f"Secure connection to {router_url} failed. Check that www-ssl has a "
                "certificate, or switch to HTTP on port 80.")
        if isinstance(reason, ConnectionRefusedError):
            return RouterError(
                f"{router_url} refused the connection. Enable the www-ssl (HTTPS) or "
                "www (HTTP) service on that port under IP > Services.")
        if isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in str(reason):
            return RouterError(f"{router_url} did not respond within {ROS_TIMEOUT_SEC} seconds.", 504)
        if isinstance(reason, socket.gaierror):
            return RouterError(f"The router name in {router_url} could not be resolved.")
        return RouterError(f"Could not reach {router_url}: {reason}.")
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return RouterError(f"{router_url} did not respond within {ROS_TIMEOUT_SEC} seconds.", 504)
    if isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError)):
        return RouterError("The router sent a response that is not REST API JSON.")
    return RouterError(f"Unexpected error talking to the router: {exc}")


def ros_fetch_many(router_url: str, auth: str, required: dict[str, str],
                   optional: dict[str, str] | None = None) -> dict:
    """Run several REST GETs concurrently. Optional menus fall back to [] on any error."""
    optional = optional or {}
    futures = {
        key: ROS_POOL.submit(ros_get, router_url, auth, path)
        for key, path in {**required, **optional}.items()
    }
    out: dict = {}
    first_error: Exception | None = None
    for key, fut in futures.items():
        try:
            out[key] = fut.result()
        except Exception as exc:
            if key in optional:
                out[key] = []
            elif first_error is None:
                first_error = exc
    if first_error is not None:
        raise first_error
    return out


def as_list(data) -> list:
    if isinstance(data, list):
        return data
    return [data] if isinstance(data, dict) else []


def first_record(data) -> dict:
    items = as_list(data)
    return items[0] if items else {}


def parse_ros_int(val) -> int:
    if val is None:
        return 0
    try:
        return int(str(val).strip())
    except ValueError:
        return 0


def parse_pair_slash(val) -> tuple[int, int]:
    """Parse RouterOS 'upload/download' strings such as '12500/480000'."""
    if not val or "/" not in str(val):
        return 0, 0
    left, right = str(val).split("/", 1)
    return parse_ros_int(left), parse_ros_int(right)


def strip_port(addr: str) -> str:
    """'192.168.1.5:443' -> '192.168.1.5' (IPv4 connection-tracking addresses)."""
    return addr.rsplit(":", 1)[0] if addr.count(":") == 1 else addr


def test_router_credentials(router_url: str, username: str, password: str) -> dict:
    data = ros_fetch_many(router_url, basic_auth_header(username, password), {
        "res": "/system/resource?.proplist=board-name,version,uptime",
        "id": "/system/identity?.proplist=name",
    })
    res_info, id_info = first_record(data["res"]), first_record(data["id"])
    return {
        "board": res_info.get("board-name", "MikroTik"),
        "version": res_info.get("version", ""),
        "identity": id_info.get("name", "MikroTik"),
    }


# =====================================================================
# 5. Traffic calculations and device merge
# =====================================================================
IFACE_PROPLIST = "/interface?.proplist=name,type,running,disabled,rx-byte,tx-byte,comment"
IFACE_TYPES = {
    "ether", "bridge", "vlan", "wlan", "wifi", "wifiwave2", "wireguard",
    "pppoe-out", "lte", "bonding", "sfp", "l2tp-out", "ovpn-out", "sstp-out",
}


def snapshot_counters(raw_ifaces: list) -> dict[str, tuple[int, int]]:
    return {
        item["name"]: (parse_ros_int(item.get("rx-byte")), parse_ros_int(item.get("tx-byte")))
        for item in raw_ifaces if item.get("name")
    }


def compute_interface_rates(prev_map: dict, dt: float, raw_ifaces: list) -> list:
    """Compute Rx/Tx bits per second from successive interface byte-counter readings."""
    dt = max(0.1, dt)
    out = []
    for item in raw_ifaces:
        name = item.get("name") or ""
        itype = (item.get("type") or "").lower()
        if not name or item.get("disabled") == "true" or itype not in IFACE_TYPES:
            continue
        rx_bytes = parse_ros_int(item.get("rx-byte"))
        tx_bytes = parse_ros_int(item.get("tx-byte"))
        rx_bps = tx_bps = 0
        if name in prev_map:
            old_rx, old_tx = prev_map[name]
            # A counter that went backwards means it was reset; report 0 for this sample.
            if rx_bytes >= old_rx:
                rx_bps = int((rx_bytes - old_rx) * 8 / dt)
            if tx_bytes >= old_tx:
                tx_bps = int((tx_bytes - old_tx) * 8 / dt)
        out.append({
            "name": name,
            "type": itype,
            "running": item.get("running") == "true",
            "comment": item.get("comment") or "",
            "rx_bps": rx_bps,
            "tx_bps": tx_bps,
        })
    return out


def counter_deltas(prev_map: dict, cur_map: dict) -> dict[str, tuple[int, int]]:
    """Bytes transferred per interface between two readings. A lower counter means it restarted from 0."""
    out = {}
    for name, (rx, tx) in cur_map.items():
        if name in prev_map:
            old_rx, old_tx = prev_map[name]
            out[name] = (rx - old_rx, tx - old_tx) if rx >= old_rx and tx >= old_tx else (rx, tx)
    return out


def parse_ros_duration(text: str) -> int:
    """'2w3d04:05:06' or '1d2h3m4s' -> seconds."""
    if not text:
        return 0
    total = 0
    m = re.search(r"(\d+):(\d{2}):(\d{2})$", text)
    if m:
        total += int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
        text = text[:m.start()]
    mult = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    for num, unit in re.findall(r"(\d+)([wdhms])", text):
        total += int(num) * mult[unit]
    return total


def pick_wan_interface(interfaces: list, saved: str | None) -> str:
    names = [i["name"] for i in interfaces]
    if saved in names:
        return saved
    for i in interfaces:
        if "wan" in i["name"].lower() or "wan" in i["comment"].lower() or "isp" in i["comment"].lower():
            return i["name"]
    for i in interfaces:
        if i["type"] in ("pppoe-out", "lte"):
            return i["name"]
    if "ether1" in names:
        return "ether1"
    return names[0] if names else ""


def collect_per_device_traffic(kid_devs: list, queues: list, conns: list,
                               known_ips: set[str]) -> tuple[dict, dict, str]:
    """
    Build per-device speed (bps) and data usage (bytes), most precise source first:
      1) /ip/kid-control/device  exact per-MAC rates and byte counters
      2) /queue/simple           per-IP /32 queues
      3) /ip/firewall/connection works with no router setup (counts live connections only)
    Returns (by_mac, by_ip, source_label).
    """
    by_mac: dict[str, dict] = {}
    by_ip: dict[str, dict] = {}
    sources = []

    def add(target: dict, key: str, rx_bps: int, tx_bps: int, rx_bytes: int, tx_bytes: int):
        if not key:
            return
        cur = target.setdefault(key, {"rx_bps": 0, "tx_bps": 0, "rx_bytes": 0, "tx_bytes": 0})
        cur["rx_bps"] += max(0, rx_bps)
        cur["tx_bps"] += max(0, tx_bps)
        cur["rx_bytes"] += max(0, rx_bytes)
        cur["tx_bytes"] += max(0, tx_bytes)

    # 1. Kid Control
    used = False
    for kd in as_list(kid_devs):
        if kd.get("disabled") == "true":
            continue
        mac = (kd.get("mac-address") or "").upper()
        ip = (kd.get("ip-address") or "").strip()
        stats = (parse_ros_int(kd.get("rate-down")), parse_ros_int(kd.get("rate-up")),
                 parse_ros_int(kd.get("bytes-down")), parse_ros_int(kd.get("bytes-up")))
        if mac:
            add(by_mac, mac, *stats)
            used = True
        elif ip:
            add(by_ip, ip, *stats)
            used = True
    if used:
        sources.append("Kid Control")

    # 2. Simple Queues (RouterOS reports "upload/download")
    used = False
    for q in as_list(queues):
        if q.get("disabled") == "true":
            continue
        up_bps, down_bps = parse_pair_slash(q.get("rate"))
        up_bytes, down_bytes = parse_pair_slash(q.get("bytes"))
        for target in (q.get("target") or "").split(","):
            target = target.strip()
            if target.endswith("/32"):
                ip = target[:-3]
                if ip not in by_ip:
                    add(by_ip, ip, down_bps, up_bps, down_bytes, up_bytes)
                    used = True
    if used:
        sources.append("Simple Queues")

    # 3. Connection tracking
    ct: dict[str, dict] = {}
    for c in as_list(conns):
        src_ip = strip_port(c.get("src-address") or "")
        dst_ip = strip_port(c.get("dst-address") or "")
        orig_rate = parse_ros_int(c.get("orig-rate"))
        repl_rate = parse_ros_int(c.get("repl-rate"))
        orig_bytes = parse_ros_int(c.get("orig-bytes")) + parse_ros_int(c.get("orig-fasttrack-bytes"))
        repl_bytes = parse_ros_int(c.get("repl-bytes")) + parse_ros_int(c.get("repl-fasttrack-bytes"))
        src_local, dst_local = src_ip in known_ips, dst_ip in known_ips

        if src_local and not dst_local:
            # LAN client opened the connection: original = upload, reply = download.
            add(ct, src_ip, repl_rate, orig_rate, repl_bytes, orig_bytes)
        elif dst_local and not src_local:
            # Inbound to a LAN client (port forward): original = download.
            add(ct, dst_ip, orig_rate, repl_rate, orig_bytes, repl_bytes)
        elif src_local and dst_local and src_ip != dst_ip:
            add(ct, src_ip, repl_rate, orig_rate, repl_bytes, orig_bytes)
            add(ct, dst_ip, orig_rate, repl_rate, orig_bytes, repl_bytes)

    filled = False
    for ip, stats in ct.items():
        if ip not in by_ip:
            by_ip[ip] = stats
            filled = True
    if filled or not sources:
        sources.append("Connection tracking")

    return by_mac, by_ip, " + ".join(sources)


# ---------------------------------------------------------------------
# Device controls: speed limits and internet blocking (needs a write user)
# ---------------------------------------------------------------------
MT_TAG = "MikroTik Monitor"
QUEUE_PREFIX = "mtmon-"
BLOCK_LIST = "mtmon-blocked"
LIMIT_LIST = "mtmon-limited"
WRITE_TTL_SEC = 30 * 60
MAX_LIMIT_MBPS = 100_000

APPS_LIST = "mtmon-apps"          # devices with at least one blocked app
VPN_LIST = "mtmon-vpn"            # devices using the VPN (kept off FastTrack)
VPN_TABLE = "vpn"                 # routing table whose default route is the VPN tunnel
VPN_LAN_NET = "192.168.0.0/16"    # LAN traffic of VPN devices stays local
APP_LIST_PREFIX = "mtmon-app-"     # devices blocking one app, e.g. mtmon-app-youtube
APP_DST_PREFIX = "mtmon-dst-"      # addresses the router learned for one app, e.g. mtmon-dst-youtube

# Apps that can be blocked per device. Blocking works through the router's DNS:
# a forward entry per domain (and all its subdomains) puts every address the
# router resolves for it on mtmon-dst-<app>, and one firewall rule keeps the
# blocked devices away from those addresses. (Matching the TLS server name with
# tls-host was tried first, but modern phones split their TLS hello over two
# packets, which tls-host can't read.) "hosts" are resolved ahead of time so the
# list isn't empty before the first lookup.
APP_CATALOG = [
    {"key": "youtube", "name": "YouTube", "domains": ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be",
     "youtube-nocookie.com", "youtubei.googleapis.com", "youtubekids.com", "yt.be"],
     "hosts": ["youtube.com", "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "i.ytimg.com",
               "youtu.be", "redirector.googlevideo.com"]},
    {"key": "instagram", "name": "Instagram", "domains": ["instagram.com", "cdninstagram.com", "ig.me"],
     "hosts": ["instagram.com", "www.instagram.com", "i.instagram.com", "graph.instagram.com",
               "edge-chat.instagram.com", "b.i.instagram.com", "scontent.cdninstagram.com", "static.cdninstagram.com"]},
    {"key": "spotify", "name": "Spotify", "domains": ["spotify.com", "scdn.co", "spotifycdn.com", "spotifycdn.net",
     "pscdn.co", "audio-ak-spotify-com.akamaized.net", "spotify.map.fastly.net"],
     "hosts": ["spotify.com", "open.spotify.com", "api.spotify.com", "apresolve.spotify.com",
               "spclient.wg.spotify.com", "accounts.spotify.com"]},
    {"key": "snapchat", "name": "Snapchat", "domains": ["snapchat.com", "sc-cdn.net", "sc-static.net", "snapkit.com",
     "snap-dev.net", "snapads.com", "feelinsonice-hrd.appspot.com"],
     "hosts": ["snapchat.com", "app.snapchat.com", "accounts.snapchat.com", "gcp.api.snapchat.com",
               "aws.api.snapchat.com"]},
    {"key": "tiktok", "name": "TikTok", "domains": ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com",
     "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "muscdn.com", "musical.ly", "ttwstatic.com"],
     "hosts": ["tiktok.com", "www.tiktok.com", "m.tiktok.com", "api.tiktokv.com", "log.tiktokv.com"]},
    {"key": "facebook", "name": "Facebook", "domains": ["facebook.com", "fbcdn.net", "facebook.net", "fb.com",
     "fbsbx.com", "messenger.com"],
     "note": "Also stops Instagram and WhatsApp pictures, which use the same servers."},
    {"key": "netflix", "name": "Netflix", "domains": ["netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net",
     "nflxext.com", "nflxso.net"]},
    {"key": "twitch", "name": "Twitch", "domains": ["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net"]},
    {"key": "x", "name": "X (Twitter)", "domains": ["x.com", "twitter.com", "twimg.com", "t.co"]},
    {"key": "roblox", "name": "Roblox", "domains": ["roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com"],
     "note": "Stops sign-in and downloads; a game already running may keep playing until it reconnects."},
    {"key": "discord", "name": "Discord", "domains": ["discord.com", "discord.gg", "discordapp.com", "discordapp.net",
     "discord.media"]},
    {"key": "reddit", "name": "Reddit", "domains": ["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com",
     "reddituploads.com"]},
]
APP_KEYS = [a["key"] for a in APP_CATALOG]


def app_hosts(key: str) -> list[str]:
    """Host names resolved ahead of time for an app (its listed hosts, or its domains)."""
    app = next(a for a in APP_CATALOG if a["key"] == key)
    return app.get("hosts") or app["domains"]


# Encrypted DNS would let a device skip the router's DNS, and with it the block.
# Devices with blocked apps are kept from these resolvers and from iCloud Private Relay.
DOH_LIST = APP_DST_PREFIX + "doh"
DOH_DOMAINS = ["dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "doh.opendns.com",
               "dns.adguard-dns.com", "dns.nextdns.io", "doh.cleanbrowsing.org", "mask.icloud.com",
               "mask-h2.icloud.com"]
DOH_IPS = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "94.140.14.14",
           "94.140.15.15", "208.67.222.222", "208.67.220.220"]


# Firewall rules the app keeps at the top of /ip firewall filter, in this order.
#  * block-*: drop forwarded traffic to/from disconnected devices.
#  * apps-quic: drop QUIC (UDP 443) from devices with blocked apps.
#  * apps-dot-*, apps-doh: keep those devices off encrypted DNS (DoT, DoH, Private Relay).
#  * (app-<key> rules go here: reject traffic to the addresses learned for a blocked app)
#  * vpn-quic: refuse QUIC (UDP 443) from VPN devices at once, so they use TCP. VPN
#    providers often don't carry it, and apps then wait for an answer that never comes.
#  * limit-* / apps-* / vpn-out / vpn-in: accept established traffic of limited, app-filtered or
#    VPN devices *before* any FastTrack rule, so their connections are never
#    FastTracked (FastTrack bypasses queues and can bypass policy routing).
MANAGED_RULES = [
    ("block-out", {"chain": "forward", "action": "drop", "src-address-list": BLOCK_LIST}),
    ("block-in", {"chain": "forward", "action": "drop", "dst-address-list": BLOCK_LIST}),
    ("apps-quic", {"chain": "forward", "action": "drop", "protocol": "udp", "dst-port": "443",
                   "src-address-list": APPS_LIST}),
    ("apps-dot-tcp", {"chain": "forward", "action": "drop", "protocol": "tcp", "dst-port": "853",
                      "src-address-list": APPS_LIST}),
    ("apps-dot-udp", {"chain": "forward", "action": "drop", "protocol": "udp", "dst-port": "853",
                      "src-address-list": APPS_LIST}),
    ("apps-doh", {"chain": "forward", "action": "reject", "reject-with": "icmp-admin-prohibited",
                  "src-address-list": APPS_LIST, "dst-address-list": DOH_LIST}),
    ("vpn-quic", {"chain": "forward", "action": "reject", "reject-with": "icmp-port-unreachable", "protocol": "udp",
                  "dst-port": "443", "src-address-list": VPN_LIST}),
    ("limit-out", {"chain": "forward", "action": "accept", "connection-state": "established,related",
                   "src-address-list": LIMIT_LIST}),
    ("limit-in", {"chain": "forward", "action": "accept", "connection-state": "established,related",
                  "dst-address-list": LIMIT_LIST}),
    ("apps-out", {"chain": "forward", "action": "accept", "connection-state": "established,related",
                  "src-address-list": APPS_LIST}),
    ("apps-in", {"chain": "forward", "action": "accept", "connection-state": "established,related",
                 "dst-address-list": APPS_LIST}),
    ("vpn-out", {"chain": "forward", "action": "accept", "connection-state": "established,related",
                 "src-address-list": VPN_LIST}),
    ("vpn-in", {"chain": "forward", "action": "accept", "connection-state": "established,related",
                "dst-address-list": VPN_LIST}),
]


def managed_comment(what: str) -> str:
    return f"{MT_TAG}: {what}"


def ros_request(router_url: str, auth: str, method: str, path: str, body: dict | None = None,
                timeout: float = ROS_TIMEOUT_SEC):
    """Send a change to the RouterOS REST API. Command errors become a readable RouterError."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": auth, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{router_url}/rest{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err = json.loads(exc.read().decode("utf-8"))
            detail = err.get("detail") or err.get("message") or ""
        except Exception:
            pass
        if exc.code == 403:
            raise RouterError("This router user isn't allowed to make changes. Give its group the "
                              "\"write\" policy.", 403)
        if exc.code in (400, 500) and detail:
            raise RouterError(f"The router refused the change: {detail}", 409)
        log.warning("%s %s answered HTTP %s %s", method, path, exc.code, detail)
        if method == "PUT" and exc.code == 404 and body:
            added = _find_added(router_url, auth, path, body)
            if added:
                log.info("The router added it anyway (%s).", added.get(".id"))
                return added
        raise
    return json.loads(raw) if raw.strip() else None


ADDED_KEYS = ("comment", "list", "address", "name", "dst-address")


def _find_added(router_url: str, auth: str, path: str, body: dict) -> dict | None:
    """RouterOS sometimes adds an item yet answers the PUT with 404. Look for that item, so
    the change isn't reported as failed, or added twice."""
    if not body.get("comment"):
        return None
    try:
        rows = as_list(ros_get(router_url, auth, path))
    except Exception as exc:
        log.warning("Checking %s after a 404 failed: %s", path, exc)
        return None
    keys = [k for k in ADDED_KEYS if body.get(k)]
    return next((r for r in reversed(rows) if all(r.get(k) == body[k] for k in keys)), None)


def ros_query(router_url: str, auth: str, path: str, **filters) -> list:
    """GET with equality filters, e.g. ros_query(url, auth, '/ip/firewall/address-list', list='x')."""
    qs = urllib.parse.urlencode(filters, safe=".,")
    return as_list(ros_get(router_url, auth, f"{path}?{qs}" if qs else path))


def check_write_user(router_url: str, username: str, password: str) -> str:
    """Verify the credentials and that the user's group may write. Returns the auth header."""
    auth = basic_auth_header(username, password)
    try:
        users = ros_query(router_url, auth, "/user", name=username, **{".proplist": "group"})
        group = users[0].get("group", "") if users else ""
        policy = ""
        if group:
            groups = ros_query(router_url, auth, "/user/group", name=group, **{".proplist": "policy"})
            policy = groups[0].get("policy", "") if groups else ""
    except Exception as exc:
        raise describe_router_error(exc, router_url)
    if policy:
        granted = {p.strip() for p in policy.split(",") if p.strip() and not p.strip().startswith("!")}
        missing = [p for p in ("read", "write", "rest-api") if p not in granted]
        if missing:
            noun = "policy" if len(missing) == 1 else "policies"
            raise RouterError(
                f"\"{username}\" can sign in but can't make changes. Its group \"{group}\" "
                f"is missing the {', '.join(missing)} {noun}.", 403)
    return auth


def rule_kind(comment: str) -> str:
    """'MikroTik Monitor: block-out (added ...)' -> 'block-out'; '' for anyone else's rule."""
    prefix = MT_TAG + ": "
    return comment[len(prefix):].split(" ", 1)[0] if comment.startswith(prefix) else ""


def filter_rules(router_url: str, auth: str) -> list:
    return ros_query(router_url, auth, "/ip/firewall/filter", **{".proplist": ".id,comment,tls-host,dynamic"})


def ensure_managed_rules(router_url: str, auth: str) -> dict:
    """Create the app's fixed rules in MANAGED_RULES order, above every rule of yours.
    Rules added by an older version keep their place; new ones slot in around them.
    Returns {kind: rule id}."""
    existing = filter_rules(router_url, auth)
    present = {}
    first_user = next_user = None
    for r in existing:
        kind = rule_kind(r.get("comment") or "")
        if kind:
            present.setdefault(kind, r[".id"])
            next_user = None
        elif r.get("dynamic") != "true":  # RouterOS adds dynamic rules itself; they can't be placed against
            first_user = first_user or r[".id"]
            next_user = next_user or r[".id"]
    # Right below our own rules when there are any, so a new accept rule never
    # lands above a block; otherwise above every rule of yours.
    if present:
        first_user = next_user or first_user
    order = [k for k, _ in MANAGED_RULES]
    for i, (kind, spec) in enumerate(MANAGED_RULES):
        if kind in present:
            continue
        # Before the next rule of ours that should follow it, otherwise just above
        # your first rule. app-<key> rules always sit right above limit-out, so the
        # accept rules (limit-*, apps-*) always end up below them.
        later = [present[k] for k in order[i + 1:] if k in present]
        before = later[0] if later else first_user
        comment = managed_comment(f"{kind} (added automatically; delete to undo)")
        body = {**spec, "comment": comment}
        if before:
            body["place-before"] = before
        created = ros_request(router_url, auth, "PUT", "/ip/firewall/filter", body)
        if isinstance(created, dict) and created.get(".id"):
            present[kind] = created[".id"]
        log.info("Added firewall rule: %s", comment)
    return present


def drop_connections(router_url: str, auth: str, ip: str) -> int:
    """Remove a device's tracked connections so a new block, limit or path applies immediately.
    Best effort: connections close by themselves all the time, and one that is already gone
    makes the router refuse the whole batch, so what is left is retried in smaller batches.
    Only connections open at the start are removed, not new ones made meanwhile."""
    targets: set | None = None
    total = 0
    for size in (50, 10, 1):
        try:
            conns = ros_query(router_url, auth, "/ip/firewall/connection",
                              **{".proplist": ".id,src-address,dst-address"})
        except Exception as exc:
            log.warning("Listing connections of %s failed (GET /ip/firewall/connection): %s", ip, exc)
            continue
        ids = {c[".id"] for c in conns if c.get(".id") and ip in (
            strip_port(c.get("src-address") or ""), strip_port(c.get("dst-address") or ""))}
        if targets is None:
            targets, total = ids, len(ids)
        targets &= ids
        todo = sorted(targets)[:40 if size == 1 else None]
        if not todo:
            break
        for i in range(0, len(todo), size):
            try:
                ros_request(router_url, auth, "POST", "/ip/firewall/connection/remove",
                            {".id": ",".join(todo[i:i + size])})
            except Exception as exc:
                log.debug("Removing connections failed: %s", exc)
    return total


def _list_entries(router_url: str, auth: str, list_name: str, ip: str) -> list:
    return ros_query(router_url, auth, "/ip/firewall/address-list", list=list_name, address=ip,
                     **{".proplist": ".id"})


def set_device_limit(router_url: str, auth: str, ip: str, label: str, down_bps: int, up_bps: int) -> None:
    """Create, update or (with 0/0) remove the device's speed limit."""
    name = f"{QUEUE_PREFIX}{ip}"
    queues = ros_query(router_url, auth, "/queue/simple", name=name, **{".proplist": ".id"})
    entries = _list_entries(router_url, auth, LIMIT_LIST, ip)

    if not down_bps and not up_bps:
        for q in queues:
            ros_request(router_url, auth, "DELETE", f"/queue/simple/{q['.id']}")
        for e in entries:
            ros_request(router_url, auth, "DELETE", f"/ip/firewall/address-list/{e['.id']}")
        return

    ensure_managed_rules(router_url, auth)
    max_limit = f"{up_bps}/{down_bps}"  # RouterOS order is upload/download from the device's side
    if queues:
        ros_request(router_url, auth, "PATCH", f"/queue/simple/{queues[0]['.id']}",
                    {"max-limit": max_limit, "disabled": "false"})
    else:
        body = {"name": name, "target": f"{ip}/32", "max-limit": max_limit,
                "comment": managed_comment(label)}
        first = ros_query(router_url, auth, "/queue/simple", **{".proplist": ".id"})
        if first:
            body["place-before"] = first[0][".id"]  # first matching queue wins
        ros_request(router_url, auth, "PUT", "/queue/simple", body)
    if not entries:
        ros_request(router_url, auth, "PUT", "/ip/firewall/address-list",
                    {"list": LIMIT_LIST, "address": ip, "comment": managed_comment(label)})
    drop_connections(router_url, auth, ip)  # FastTracked connections restart and get limited


def set_device_blocked(router_url: str, auth: str, ip: str, label: str, blocked: bool) -> None:
    entries = _list_entries(router_url, auth, BLOCK_LIST, ip)
    if blocked:
        ensure_managed_rules(router_url, auth)
        if not entries:
            ros_request(router_url, auth, "PUT", "/ip/firewall/address-list",
                        {"list": BLOCK_LIST, "address": ip, "comment": managed_comment(label)})
        drop_connections(router_url, auth, ip)
    else:
        for e in entries:
            ros_request(router_url, auth, "DELETE", f"/ip/firewall/address-list/{e['.id']}")


def vpn_rules(router_url: str, auth: str, ip: str) -> list:
    """Routing rules that send this device's traffic to the VPN table."""
    rules = ros_query(router_url, auth, "/routing/rule", table=VPN_TABLE,
                      **{".proplist": ".id,src-address,disabled"})
    return [r for r in rules if (r.get("src-address") or "").removesuffix("/32") == ip]


def ensure_vpn_ready(router_url: str, auth: str) -> None:
    """The router needs a "vpn" routing table (default route = the tunnel), and a rule
    that keeps LAN traffic of VPN devices in the main table, ahead of the device rules."""
    tables = ros_query(router_url, auth, "/routing/table", name=VPN_TABLE, **{".proplist": ".id"})
    if not tables:
        raise RouterError(f"The router has no \"{VPN_TABLE}\" routing table. Set up the VPN tunnel "
                          f"on the router first (a routing table named {VPN_TABLE} whose default "
                          "route goes through the tunnel).", 409)
    rules = ros_query(router_url, auth, "/routing/rule", **{".proplist": ".id,dst-address,table"})
    if not any(r.get("dst-address") == VPN_LAN_NET and r.get("table") == "main" for r in rules):
        body = {"dst-address": VPN_LAN_NET, "action": "lookup-only-in-table", "table": "main",
                "comment": managed_comment("vpn-lan (added automatically; delete to undo)")}
        if rules:
            body["place-before"] = rules[0][".id"]
        ros_request(router_url, auth, "PUT", "/routing/rule", body)


def set_device_vpn(router_url: str, auth: str, ip: str, label: str, on: bool) -> None:
    """Route the device's internet traffic through the VPN table, or back to normal."""
    existing = vpn_rules(router_url, auth, ip)
    entries = _list_entries(router_url, auth, VPN_LIST, ip)
    if on:
        ensure_vpn_ready(router_url, auth)
        ensure_managed_rules(router_url, auth)
        ensure_nat_rules(router_url, auth, "vpn")
        if not entries:
            ros_request(router_url, auth, "PUT", "/ip/firewall/address-list",
                        {"list": VPN_LIST, "address": ip, "comment": managed_comment(label)})
        if not existing:
            ros_request(router_url, auth, "PUT", "/routing/rule",
                        {"src-address": f"{ip}/32", "action": "lookup", "table": VPN_TABLE,
                         "comment": managed_comment(f"vpn {label}")})
        else:
            for r in existing:
                if r.get("disabled") == "true":
                    ros_request(router_url, auth, "PATCH", f"/routing/rule/{r['.id']}", {"disabled": "false"})
    else:
        for r in existing:
            ros_request(router_url, auth, "DELETE", f"/routing/rule/{r['.id']}")
        for e in entries:
            ros_request(router_url, auth, "DELETE", f"/ip/firewall/address-list/{e['.id']}")
    drop_connections(router_url, auth, ip)  # open connections restart on the new path


def vpn_direct_targets(target: str) -> tuple[str, list[str]]:
    """What the user typed (an address, a range or a site) -> (label, IPv4 ranges)."""
    text = re.sub(r"^[a-z]+://", "", target.strip().lower()).strip()
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.version != 4 or net.prefixlen < 8:
            raise RouterError("Enter an IPv4 address or a range no larger than /8.", 400)
        nets = [net]
    else:
        text = text.split("/")[0].split(":")[0]
        if not re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}", text):
            raise RouterError("Enter a site such as example.com, an IP address, or a range such as 203.0.113.0/24.", 400)
        try:
            found = {a[4][0] for a in socket.getaddrinfo(text, 443, socket.AF_INET, socket.SOCK_STREAM)}
        except OSError:
            raise RouterError(f"The name {text} could not be found.", 400)
        nets = sorted({ipaddress.ip_network(f"{ip}/24", strict=False) for ip in found})
    if any(n.is_private or n.is_loopback or n.is_multicast for n in nets):
        raise RouterError("Local network addresses never go through the VPN, so they don't need an exception.", 400)
    return text, [n.with_prefixlen for n in nets]


def add_vpn_direct(router_url: str, auth: str, target: str) -> str:
    """Send a site or range outside the VPN, for every device: a routing rule ahead of the device rules."""
    label, nets = vpn_direct_targets(target)
    rules = ros_query(router_url, auth, "/routing/rule", **{".proplist": ".id,dst-address,table"})
    have = {r.get("dst-address") for r in rules if r.get("table") == "main"}
    first_vpn = next((r[".id"] for r in rules if r.get("table") == VPN_TABLE), None)
    for net in nets:
        if net in have:
            continue
        body = {"dst-address": net, "action": "lookup", "table": "main", "comment": managed_comment(f"vpn-direct {label}")}
        if first_vpn:
            body["place-before"] = first_vpn
        ros_request(router_url, auth, "PUT", "/routing/rule", body)
    return label


def remove_vpn_direct(router_url: str, auth: str, rule_id: str) -> None:
    rules = ros_query(router_url, auth, "/routing/rule", **{".proplist": ".id,comment"})
    if any(r[".id"] == rule_id and rule_kind(r.get("comment") or "") == "vpn-direct" for r in rules):
        ros_request(router_url, auth, "DELETE", f"/routing/rule/{rule_id}")


def build_vpn_status(data: dict) -> dict:
    """Tunnel status for the dashboard: the interface the vpn table's default route uses."""
    has_table = bool(as_list(data.get("vpntable")))
    gateways = [r.get("gateway", "") for r in as_list(data.get("vpnroutes"))
                if r.get("dst-address") == "0.0.0.0/0"]
    tunnels = []
    for kind, key in (("OpenVPN", "vpnovpn"), ("WireGuard", "vpnwg")):
        for t in as_list(data.get(key)):
            tunnels.append({"name": t.get("name", ""), "kind": kind, "server": t.get("connect-to", ""),
                            "running": t.get("running") == "true", "disabled": t.get("disabled") == "true",
                            "comment": t.get("comment", "")})
    tunnel = next((t for g in gateways for t in tunnels if t["name"] == g), None)
    direct = [{"id": r.get(".id", ""), "dst": r.get("dst-address", ""), "name": (r.get("comment") or "").split("vpn-direct ", 1)[-1]}
              for r in as_list(data.get("vpndirect")) if rule_kind(r.get("comment") or "") == "vpn-direct"]
    return {
        "direct": direct,
        # 0.0.0.0/1 in the main table is how a VPN server takes over all traffic
        "all_devices": any(r.get("active") == "true" for r in as_list(data.get("vpnall"))),
        "available": has_table,
        "table": VPN_TABLE,
        "name": tunnel["name"] if tunnel else (gateways[0] if gateways else ""),
        "kind": tunnel["kind"] if tunnel else "",
        "server": tunnel["server"] if tunnel else "",
        "label": (tunnel["comment"] or tunnel["name"]) if tunnel else "",
        "running": bool(tunnel and tunnel["running"]),
        "disabled": bool(tunnel and tunnel["disabled"]),
    }


# NAT rules for DNS, in this order (the first match wins):
#  * apps-dns-*: every DNS query of a device with blocked apps goes to the router, even
#    one aimed at another server (8.8.8.8:53), so the block can't be skipped.
#  * vpn-dns-*: other VPN devices look names up through the tunnel. Through the router
#    they would get the provider's answers, which may be filtered or far from the VPN exit.
VPN_DNS = "1.1.1.1"
MANAGED_NAT = [
    ("apps-dns-udp", {"chain": "dstnat", "action": "redirect", "protocol": "udp", "dst-port": "53",
                      "to-ports": "53", "src-address-list": APPS_LIST}),
    ("apps-dns-tcp", {"chain": "dstnat", "action": "redirect", "protocol": "tcp", "dst-port": "53",
                      "to-ports": "53", "src-address-list": APPS_LIST}),
    ("vpn-dns-udp", {"chain": "dstnat", "action": "dst-nat", "to-addresses": VPN_DNS, "protocol": "udp",
                     "dst-port": "53", "to-ports": "53", "src-address-list": VPN_LIST}),
    ("vpn-dns-tcp", {"chain": "dstnat", "action": "dst-nat", "to-addresses": VPN_DNS, "protocol": "tcp",
                     "dst-port": "53", "to-ports": "53", "src-address-list": VPN_LIST}),
]


def ensure_nat_rules(router_url: str, auth: str, group: str = "apps") -> None:
    """Create the group's rules, above your own rules and in MANAGED_NAT order."""
    rows = [{"id": r[".id"], "kind": rule_kind(r.get("comment") or ""), "dynamic": r.get("dynamic") == "true"}
            for r in ros_query(router_url, auth, "/ip/firewall/nat", **{".proplist": ".id,comment,dynamic"})]
    order = [k for k, _ in MANAGED_NAT]
    for i, (kind, spec) in enumerate(MANAGED_NAT):
        if not kind.startswith(group + "-") or any(r["kind"] == kind for r in rows):
            continue
        at = next((n for n, r in enumerate(rows) if not r["dynamic"] and r["kind"] not in order[:i]), None)
        body = {**spec, "comment": managed_comment(f"{kind} (added automatically; delete to undo)")}
        if at is not None:
            body["place-before"] = rows[at]["id"]
        created = ros_request(router_url, auth, "PUT", "/ip/firewall/nat", body)
        if isinstance(created, dict) and created.get(".id"):
            rows.insert(len(rows) if at is None else at, {"id": created[".id"], "kind": kind, "dynamic": False})


def dns_upstream(router_url: str, auth: str) -> str:
    """The server the app's DNS forward entries use: the router's own first DNS server."""
    cfg = first_record(ros_get(router_url, auth, "/ip/dns"))
    for field in ("servers", "dynamic-servers"):
        for s in (cfg.get(field) or "").split(","):
            s = s.strip()
            try:
                if s and ipaddress.ip_address(s).version == 4:
                    return s
            except ValueError:
                continue
    return "1.1.1.1"


def _dns_static(router_url: str, auth: str) -> list:
    return ros_query(router_url, auth, "/ip/dns/static", **{".proplist": ".id,name,comment"})


def ensure_dns_list(router_url: str, auth: str, kind: str, list_name: str, domains: list[str],
                    hosts: list[str], upstream: str) -> bool:
    """DNS forward entries that fill `list_name`, plus host names resolved ahead of time.
    Returns True if anything was added."""
    added = False
    have = {e.get("name") for e in _dns_static(router_url, auth) if rule_kind(e.get("comment") or "") == kind}
    for d in domains:
        if d in have:
            continue
        ros_request(router_url, auth, "PUT", "/ip/dns/static", {
            "name": d, "type": "FWD", "forward-to": upstream, "match-subdomain": "yes",
            "address-list": list_name,
            "comment": managed_comment(f"{kind} {d} (added automatically; delete to undo)")})
        added = True
    listed = {e.get("address") for e in ros_query(router_url, auth, "/ip/firewall/address-list",
                                                   list=list_name, **{".proplist": ".id,address"})}
    for h in hosts:
        if h not in listed:
            ros_request(router_url, auth, "PUT", "/ip/firewall/address-list",
                        {"list": list_name, "address": h, "comment": managed_comment(f"{kind} host")})
            added = True
    return added


def remove_dns_list(router_url: str, auth: str, kind: str, list_name: str) -> None:
    for e in _dns_static(router_url, auth):
        if rule_kind(e.get("comment") or "") == kind:
            ros_request(router_url, auth, "DELETE", f"/ip/dns/static/{e['.id']}")
    for e in ros_query(router_url, auth, "/ip/firewall/address-list", list=list_name,
                       **{".proplist": ".id,comment,dynamic"}):
        if e.get("dynamic") != "true":
            ros_request(router_url, auth, "DELETE", f"/ip/firewall/address-list/{e['.id']}")


def ensure_doh_guard(router_url: str, auth: str, upstream: str) -> bool:
    added = ensure_dns_list(router_url, auth, "doh", DOH_LIST, DOH_DOMAINS, [], upstream)
    listed = {e.get("address") for e in ros_query(router_url, auth, "/ip/firewall/address-list",
                                                   list=DOH_LIST, **{".proplist": ".id,address"})}
    for ip in DOH_IPS:
        if ip not in listed:
            ros_request(router_url, auth, "PUT", "/ip/firewall/address-list",
                        {"list": DOH_LIST, "address": ip, "comment": managed_comment("doh resolver")})
            added = True
    return added


def ensure_app_rules(router_url: str, auth: str, key: str) -> None:
    """One reject rule for the app, placed above limit-out. Rules from the older
    server-name (tls-host) method are removed."""
    present = ensure_managed_rules(router_url, auth)
    ours = [r for r in filter_rules(router_url, auth) if rule_kind(r.get("comment") or "") == f"app-{key}"]
    for r in ours:
        if r.get("tls-host"):
            ros_request(router_url, auth, "DELETE", f"/ip/firewall/filter/{r['.id']}")
    if not any(not r.get("tls-host") for r in ours):
        ros_request(router_url, auth, "PUT", "/ip/firewall/filter", {
            "chain": "forward", "action": "reject", "reject-with": "icmp-admin-prohibited",
            "src-address-list": APP_LIST_PREFIX + key, "dst-address-list": APP_DST_PREFIX + key,
            "comment": managed_comment(f"app-{key} (added automatically; delete to undo)"),
            "place-before": present["limit-out"]})


def remove_app_rules(router_url: str, auth: str, key: str) -> None:
    for r in filter_rules(router_url, auth):
        if rule_kind(r.get("comment") or "") == f"app-{key}":
            ros_request(router_url, auth, "DELETE", f"/ip/firewall/filter/{r['.id']}")
    remove_dns_list(router_url, auth, f"app-{key}", APP_DST_PREFIX + key)


def set_device_apps(router_url: str, auth: str, ip: str, label: str, apps: list[str]) -> None:
    """Make the device's blocked apps exactly `apps`."""
    want = [k for k in APP_KEYS if k in apps]
    current = {}
    for key in APP_KEYS:
        for e in _list_entries(router_url, auth, APP_LIST_PREFIX + key, ip):
            current.setdefault(key, []).append(e[".id"])

    if want:
        ensure_managed_rules(router_url, auth)
        ensure_nat_rules(router_url, auth)
        upstream = dns_upstream(router_url, auth)
        ensure_doh_guard(router_url, auth, upstream)
    for key in want:
        ensure_app_rules(router_url, auth, key)
        app = next(a for a in APP_CATALOG if a["key"] == key)
        ensure_dns_list(router_url, auth, f"app-{key}", APP_DST_PREFIX + key, app["domains"],
                        app_hosts(key), upstream)
        if key not in current:
            ros_request(router_url, auth, "PUT", "/ip/firewall/address-list",
                        {"list": APP_LIST_PREFIX + key, "address": ip, "comment": managed_comment(label)})
    for key, ids in current.items():
        if key in want:
            continue
        for eid in ids:
            ros_request(router_url, auth, "DELETE", f"/ip/firewall/address-list/{eid}")
    # Remove the rules of every app no device blocks any more (also tidies up
    # rules left behind by an interrupted change).
    ruled = {rule_kind(r.get("comment") or "")[4:] for r in filter_rules(router_url, auth)
             if rule_kind(r.get("comment") or "").startswith("app-")}
    ruled |= {rule_kind(e.get("comment") or "")[4:] for e in _dns_static(router_url, auth)
              if rule_kind(e.get("comment") or "").startswith("app-")}
    for key in ruled - set(want):
        if not ros_query(router_url, auth, "/ip/firewall/address-list", list=APP_LIST_PREFIX + key,
                         **{".proplist": ".id"}):
            remove_app_rules(router_url, auth, key)

    # The combined list (QUIC drop, no FastTrack) records which apps, so one small
    # query per poll can show them on the dashboard.
    summary = _list_entries(router_url, auth, APPS_LIST, ip)
    for e in summary:
        ros_request(router_url, auth, "DELETE", f"/ip/firewall/address-list/{e['.id']}")
    if want:
        ros_request(router_url, auth, "PUT", "/ip/firewall/address-list",
                    {"list": APPS_LIST, "address": ip,
                     "comment": managed_comment(f"{label} | apps={','.join(want)}")})
        # Answers cached before the forward entries existed never reached the lists.
        try:
            ros_request(router_url, auth, "POST", "/ip/dns/cache/flush", {})
        except Exception as exc:
            log.debug("DNS cache flush failed: %s", exc)
    drop_connections(router_url, auth, ip)  # open connections restart and meet the new rules


def apps_from_comment(comment: str) -> list[str]:
    if "apps=" not in (comment or ""):
        return []
    return [k for k in comment.rsplit("apps=", 1)[1].strip().split(",") if k in APP_KEYS]


# ---------------------------------------------------------------------
# Usage store: daily download/upload totals per interface and per device
# ---------------------------------------------------------------------
def summarize_usage(iface: str, days: dict, est, since: float, today: str) -> dict:
    """Totals for one interface: today, this month, all days, plus the last 14 days."""
    est = set(est)
    t, m, total = days.get(today, [0, 0]), [0, 0], [0, 0]
    for day, (rx, tx) in days.items():
        total[0] += rx
        total[1] += tx
        if day.startswith(today[:7]):
            m[0] += rx
            m[1] += tx
    daily = []
    base = time.mktime(time.strptime(today, "%Y-%m-%d"))
    for back in range(13, -1, -1):
        day = local_day(base - back * 86400 + 3600)  # +1h keeps DST shifts on the right day
        rx, tx = days.get(day, (0, 0))
        daily.append({"day": day, "rx": int(rx), "tx": int(tx), "est": day in est})
    return {"iface": iface, "since": since, "today": [int(t[0]), int(t[1])], "month": [int(m[0]), int(m[1])],
            "total": [int(total[0]), int(total[1])], "daily": daily, "source": "app"}


# ---------------------------------------------------------------------
# Daily usage recorded by the router itself (optional, RouterOS 7.10+)
# An hourly schedule runs USAGE_SCRIPT, which adds the interface's traffic to the day it
# belongs to. The data sits on a second script entry that is never run:
#   comment  "MikroTik Monitor: usage <iface>|<day>|<rx>|<tx>|<uptime>"  counters at the last run
#   source   ";2026-11-30 <rx> <tx>;2026-11-29 <rx> <tx>;~2026-11-29;"   bytes per day, ~ = estimated
# ---------------------------------------------------------------------
USAGE_SCRIPT = "mtmon-usage"
USAGE_DATA = "mtmon-usage-data"
USAGE_QUERY = f"/system/script?name={USAGE_DATA}&.proplist=.id,source,comment"
USAGE_RECORDER = " ".join([
    f':local n "{USAGE_DATA}";',
    ':local day [:tostr [/system clock get date]];',
    ':if ([:len $day] = 10 and [:tonum [:pick $day 0 4]] > 2024) do={',  # skip until the clock is set
    ':local id [/system script find name=$n];',
    ':local c [/system script get $id comment];',
    ':local src [/system script get $id source];',
    ':local a [:find $c "|"]; :local b [:find $c "|" ($a + 1)]; :local d [:find $c "|" ($b + 1)]; '
    ':local e [:find $c "|" ($d + 1)];',
    ':local w [:pick $c 24 $a];',
    ':local key [:pick $c ($a + 1) $b];',  # traffic since the last run belongs to that run's day
    ':local lrx [:tonum [:pick $c ($b + 1) $d]];',
    ':local ltx [:tonum [:pick $c ($d + 1) $e]];',
    ':local lup [:totime [:pick $c ($e + 1) [:len $c]]];',
    ':local rx [/interface get $w rx-byte];',
    ':local tx [/interface get $w tx-byte];',
    ':local up [/system resource get uptime];',
    ':local drx ($rx - $lrx); :local dtx ($tx - $ltx);',
    ':if ($up < $lup or $drx < 0 or $dtx < 0) do={ :set drx $rx; :set dtx $tx; :set key $day };',  # restarted
    ':local q (";" . $key . " ");',
    ':local i [:find $src $q];',
    ':if ([:typeof $i] = "num") do={',
    ':local s ($i + [:len $q]); :local m [:find $src " " $s]; :local z [:find $src ";" $m];',
    ':set drx ($drx + [:tonum [:pick $src $s $m]]);',
    ':set dtx ($dtx + [:tonum [:pick $src ($m + 1) $z]]);',
    ':set src ([:pick $src 0 $i] . [:pick $src $z [:len $src]])',
    '};',
    ':if ([:len $src] > 16000) do={ :set src ([:pick $src 0 [:find $src ";" 15000]] . ";") };',
    '/system script set $id source=($q . $drx . " " . $dtx . $src) comment=("MikroTik Monitor: usage " . $w '
    '. "|" . $day . "|" . $rx . "|" . $tx . "|" . $up)',
    '}',
])


def usage_comment(iface: str, day: str, rx: int, tx: int, uptime: str) -> str:
    return f"{MT_TAG}: usage {iface}|{day}|{rx}|{tx}|{uptime}"


def usage_source(days: dict, est) -> str:
    parts = [f"{d} {int(days[d][0])} {int(days[d][1])}" for d in sorted(days, reverse=True)]
    return ";" + "".join(p + ";" for p in parts) + "".join(f"~{d};" for d in sorted(est, reverse=True))


def parse_router_usage(record: dict) -> dict | None:
    """The router's own usage history, or None if it doesn't keep one."""
    prefix = f"{MT_TAG}: usage "
    comment = record.get("comment") or ""
    if not comment.startswith(prefix):
        return None
    parts = comment[len(prefix):].rsplit("|", 4)
    if len(parts) != 5:
        return None
    days, est = {}, []
    for item in (record.get("source") or "").split(";"):
        item = item.strip()
        if re.fullmatch(r"~\d{4}-\d\d-\d\d", item):
            est.append(item[1:])
        m = re.fullmatch(r"(\d{4}-\d\d-\d\d) (\d+) (\d+)", item)
        if m:
            days[m.group(1)] = [int(m.group(2)), int(m.group(3))]
    return {"iface": parts[0], "day": parts[1], "rx": parse_ros_int(parts[2]), "tx": parse_ros_int(parts[3]),
            "uptime": parse_ros_duration(parts[4]), "days": days, "est": est}


def router_usage_now(rec: dict, counters: dict, uptime: int) -> dict:
    """Daily totals including the traffic since the router's last hourly run."""
    days = {d: list(v) for d, v in rec["days"].items()}
    cur = counters.get(rec["iface"])
    if cur:
        restarted = uptime < rec["uptime"] or cur[0] < rec["rx"] or cur[1] < rec["tx"]
        day = local_day() if restarted else rec["day"]
        base = (0, 0) if restarted else (rec["rx"], rec["tx"])
        total = days.setdefault(day, [0, 0])
        total[0] += cur[0] - base[0]
        total[1] += cur[1] - base[1]
    return days


def start_router_usage(router_url: str, auth: str, iface: str, days: dict, est, today: str) -> None:
    """Let the router record the interface's daily usage, starting from the history in `days`."""
    now = ros_fetch_many(router_url, auth, {"ifaces": IFACE_PROPLIST, "res": "/system/resource?.proplist=uptime"})
    cur = snapshot_counters(as_list(now["ifaces"])).get(iface)
    if not cur:
        raise RouterError(f"The router has no interface named {iface}.", 409)
    stop_router_usage(router_url, auth)
    ros_request(router_url, auth, "PUT", "/system/script", {
        "name": USAGE_DATA, "policy": "read,write", "source": usage_source(days, est),
        "comment": usage_comment(iface, today, cur[0], cur[1], first_record(now["res"]).get("uptime", "00:00:00"))})
    ros_request(router_url, auth, "PUT", "/system/script", {
        "name": USAGE_SCRIPT, "policy": "read,write", "source": USAGE_RECORDER,
        "comment": managed_comment("usage recorder (added automatically; delete to undo)")})
    ros_request(router_url, auth, "PUT", "/system/scheduler", {
        "name": USAGE_SCRIPT, "start-time": "00:00:00", "interval": "1h", "on-event": USAGE_SCRIPT,
        "policy": "read,write", "comment": managed_comment("usage schedule (added automatically; delete to undo)")})


def stop_router_usage(router_url: str, auth: str) -> None:
    for path, names in (("/system/scheduler", (USAGE_SCRIPT,)), ("/system/script", (USAGE_SCRIPT, USAGE_DATA))):
        for name in names:
            for r in ros_query(router_url, auth, path, name=name, **{".proplist": ".id"}):
                ros_request(router_url, auth, "DELETE", f"{path}/{r['.id']}")


class UsageStore:
    """Thread-safe usage history persisted as JSON in the user's data folder."""

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.dirty = False
        self.data = {"version": 1, "routers": {}}
        try:
            with open(path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict) and isinstance(loaded.get("routers"), dict):
                self.data = loaded
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            log.warning("Usage history %s is unreadable (%s); starting fresh.", path, exc)
            try:
                os.replace(path, path + ".bad")
            except OSError:
                pass

    def router(self, key: str) -> dict:
        r = self.data["routers"].setdefault(key, {})
        r.setdefault("since", time.time())
        r.setdefault("ifaces", {})
        r.setdefault("devices", {})
        r.setdefault("last", {})
        return r

    @staticmethod
    def _bump(days: dict, day: str, rx: float, tx: float) -> None:
        cur = days.setdefault(day, [0, 0])
        cur[0] += rx
        cur[1] += tx

    def add_interfaces(self, key: str, deltas: dict, day: str) -> None:
        with self.lock:
            ifaces = self.router(key)["ifaces"]
            for name, (rx, tx) in deltas.items():
                if rx or tx:
                    self._bump(ifaces.setdefault(name, {}), day, rx, tx)
            self.dirty = True

    def add_gap(self, key: str, deltas: dict, start: float, end: float) -> None:
        """Add traffic whose exact time isn't known. Spread over the days it covers, and
        mark those days as estimated when there are several."""
        shares = day_shares(start, end)
        with self.lock:
            r = self.router(key)
            for name, (rx, tx) in deltas.items():
                if rx or tx:
                    days = r["ifaces"].setdefault(name, {})
                    for day, share in shares.items():
                        self._bump(days, day, round(rx * share), round(tx * share))
            if len(shares) > 1:
                r["est"] = sorted(set(r.get("est", [])) | set(shares))
            self.dirty = True

    def history(self, key: str, iface: str) -> tuple[dict, list]:
        """Daily totals of one interface, and which of those days are estimates."""
        with self.lock:
            r = self.router(key)
            days = {d: [int(v[0]), int(v[1])] for d, v in r["ifaces"].get(iface, {}).items()}
            return days, [d for d in r.get("est", []) if d in days]

    def add_devices(self, key: str, usage: dict, day: str) -> None:
        with self.lock:
            devices = self.router(key)["devices"]
            for dev_key, (label, rx, tx) in usage.items():
                entry = devices.setdefault(dev_key, {"days": {}})
                entry["label"] = label
                self._bump(entry["days"], day, rx, tx)
            self.dirty = True

    def set_last(self, key: str, counters: dict, boot_ts: float) -> None:
        with self.lock:
            self.router(key)["last"] = {"counters": counters, "boot": boot_ts, "ts": time.time()}
            self.dirty = True

    def get_last(self, key: str) -> dict:
        with self.lock:
            return dict(self.router(key)["last"])

    def get_wan(self, key: str) -> str | None:
        with self.lock:
            return self.router(key).get("wan")

    def set_wan(self, key: str, name: str) -> None:
        with self.lock:
            self.router(key)["wan"] = name
            self.dirty = True

    def reset(self, key: str) -> None:
        with self.lock:
            r = self.router(key)
            r.update(since=time.time(), ifaces={}, devices={}, est=[])
            self.dirty = True

    def device_today(self, key: str, day: str) -> dict[str, tuple[int, int]]:
        with self.lock:
            out = {}
            for dev_key, entry in self.router(key)["devices"].items():
                rx, tx = entry["days"].get(day, (0, 0))
                out[dev_key] = (int(rx), int(tx))
            return out

    def summary(self, key: str, iface: str, today: str) -> dict:
        """Totals for one interface: today, this month, since reset, plus the last 14 days."""
        days, est = self.history(key, iface)
        with self.lock:
            since = self.router(key)["since"]
        return summarize_usage(iface, days, est, since, today)

    def prune(self) -> None:
        cutoff_iface = local_day(time.time() - IFACE_HISTORY_DAYS * 86400)
        cutoff_dev = local_day(time.time() - DEVICE_HISTORY_DAYS * 86400)
        with self.lock:
            for r in self.data["routers"].values():
                for entry in r.get("ifaces", {}).values():
                    for day in [d for d in entry if d < cutoff_iface]:
                        del entry[day]
                devices = r.get("devices", {})
                for dev_key in list(devices):
                    days = devices[dev_key]["days"]
                    for day in [d for d in days if d < cutoff_dev]:
                        del days[day]
                    if not days:
                        del devices[dev_key]

    def save(self, force: bool = False) -> None:
        with self.lock:
            if not (self.dirty or force):
                return
            payload = json.dumps(self.data, separators=(",", ":"))
            self.dirty = False
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning("Could not save usage history: %s", exc)
            with self.lock:
                self.dirty = True


USAGE: UsageStore | None = None


def usage_saver() -> None:
    while True:
        time.sleep(USAGE_SAVE_EVERY_SEC)
        USAGE.prune()
        USAGE.save()


# ---------------------------------------------------------------------
# Collector: one background poller per router, shared by all sessions
# ---------------------------------------------------------------------
COLLECTORS_LOCK = threading.Lock()
COLLECTORS: dict[str, "Collector"] = {}


class Collector(threading.Thread):
    """Polls one router on a fixed interval and keeps the latest snapshot and usage."""

    def __init__(self, router_url: str, auth_header: str, identity: str, board: str):
        super().__init__(name=f"collector:{router_url}", daemon=True)
        self.router_url = router_url
        self.auth_header = auth_header
        self.identity = identity
        self.board = board
        self.refs = 0
        self.stop_event = threading.Event()
        self.first_result = threading.Event()
        self.wake = threading.Event()
        self.snapshot: dict | None = None
        self.error: RouterError | None = None
        self.auth_failed = False
        self.router_usage: dict | None = None  # the router's own daily history, if it keeps one
        self.prev_counters: dict | None = None
        self.prev_ts: float | None = None
        self.last_seen_poll = time.monotonic()
        self.alerts = AlertEngine(self)
        self.pinger = Pinger(self)
        self.control_lock = threading.Lock()  # one router change at a time

    @property
    def usage_key(self) -> str:
        return self.router_url

    def stop(self) -> None:
        self.stop_event.set()
        self.wake.set()

    def refresh_now(self) -> None:
        """Poll again immediately (after the user changed something on the router)."""
        self.wake.set()

    def run(self) -> None:
        log.info("Collector started for %s (every %ss)", self.router_url, CONFIG["poll_sec"])
        self.pinger.start()
        while not self.stop_event.is_set():
            started = time.monotonic()
            try:
                self.snapshot = self.poll()
                self.error = None
                self.alerts.on_poll_ok(self.snapshot)
            except Exception as exc:
                self.error = describe_router_error(exc, self.router_url)
                if self.error.status in (401, 403):
                    self.auth_failed = True
                    log.warning("Router %s rejected the saved credentials; stopping.", self.router_url)
                    self.first_result.set()
                    break
                log.warning("Poll of %s failed: %s", self.router_url, self.error)
                self.alerts.on_poll_failed(self.error)
            self.first_result.set()
            elapsed = time.monotonic() - started
            self.wake.wait(max(1.0, CONFIG["poll_sec"] - elapsed))
            self.wake.clear()
        USAGE.save()
        log.info("Collector stopped for %s", self.router_url)

    def _account_first_sample(self, counters: dict, uptime_sec: int) -> None:
        """Count traffic that happened while the app was closed. After a router restart
        that is everything since the restart (the counters began again at 0)."""
        now = time.time()
        boot_ts = now - uptime_sec
        last = USAGE.get_last(self.usage_key)
        if last.get("counters"):
            same_boot = abs(boot_ts - last.get("boot", 0)) < 120
            gap = counter_deltas(last["counters"] if same_boot else {n: (0, 0) for n in counters}, counters)
            since = last.get("ts", now) if same_boot else max(boot_ts, last.get("ts", boot_ts))
            if gap:
                USAGE.add_gap(self.usage_key, gap, since, now)
                log.info("Added traffic counted by the router while the monitor was closed%s.",
                         "" if same_boot else " and since the router restarted")
        USAGE.set_last(self.usage_key, counters, boot_ts)

    def poll(self) -> dict:
        r_url, auth = self.router_url, self.auth_header

        if self.prev_counters is None:
            base = ros_fetch_many(r_url, auth, {
                "ifaces": IFACE_PROPLIST,
                "res": "/system/resource?.proplist=uptime",
            })
            self.prev_counters = snapshot_counters(as_list(base["ifaces"]))
            self.prev_ts = time.monotonic()
            self._account_first_sample(self.prev_counters,
                                       parse_ros_duration(first_record(base["res"]).get("uptime", "")))
            time.sleep(FIRST_SAMPLE_GAP_SEC)

        data = ros_fetch_many(
            r_url, auth,
            required={
                "ifaces": IFACE_PROPLIST,
                "leases": "/ip/dhcp-server/lease?.proplist=address,active-address,mac-address,"
                          "host-name,comment,status,dynamic,last-seen,expires-after,disabled",
                "arp": "/ip/arp?.proplist=address,mac-address,interface,status,dynamic,comment,disabled",
                "res": "/system/resource?.proplist=board-name,version,uptime,cpu-load,"
                       "free-memory,total-memory,architecture-name,cpu-count",
                "id": "/system/identity?.proplist=name",
            },
            optional={
                "bridge": "/interface/bridge/host?.proplist=mac-address,on-interface,vid,local",
                "kid": "/ip/kid-control/device?.proplist=mac-address,ip-address,rate-down,"
                       "rate-up,bytes-down,bytes-up,disabled",
                "queues": "/queue/simple?.proplist=name,target,rate,bytes,disabled,max-limit",
                "blocked": f"/ip/firewall/address-list?list={BLOCK_LIST}&.proplist=address,disabled",
                "apps": f"/ip/firewall/address-list?list={APPS_LIST}&.proplist=address,comment,disabled",
                "vpnrules": f"/routing/rule?table={VPN_TABLE}&.proplist=src-address,disabled",
                "vpntable": f"/routing/table?name={VPN_TABLE}&.proplist=name",
                "vpnroutes": f"/ip/route?routing-table={VPN_TABLE}&.proplist=dst-address,gateway,active",
                "vpnovpn": "/interface/ovpn-client?.proplist=name,connect-to,running,disabled,comment",
                "vpnwg": "/interface/wireguard?.proplist=name,running,disabled,comment",
                "usagerec": USAGE_QUERY,
                "vpndirect": "/routing/rule?table=main&.proplist=.id,dst-address,comment",
                "vpnall": "/ip/route?dst-address=0.0.0.0/1&routing-table=main&.proplist=gateway,active",
                "fasttrack": "/ip/firewall/filter?action=fasttrack-connection&.proplist=disabled",
                "conns": "/ip/firewall/connection?.proplist=src-address,dst-address,orig-rate,"
                         "repl-rate,orig-bytes,repl-bytes,orig-fasttrack-bytes,repl-fasttrack-bytes",
                **WAN_QUERIES,
            },
        )
        now = time.monotonic()
        dt = now - (self.prev_ts or now)
        raw_ifaces = as_list(data["ifaces"])
        counters = snapshot_counters(raw_ifaces)
        interfaces = compute_interface_rates(self.prev_counters or {}, dt, raw_ifaces)

        day = local_day()
        deltas = counter_deltas(self.prev_counters or {}, counters)
        if dt > 900:  # the PC slept: the traffic may belong to earlier days
            USAGE.add_gap(self.usage_key, deltas, time.time() - dt, time.time())
        else:
            USAGE.add_interfaces(self.usage_key, deltas, day)
        info = first_record(data["res"])
        rec = parse_router_usage(first_record(data["usagerec"]))
        if rec:
            rec["days"] = router_usage_now(rec, counters, parse_ros_duration(info.get("uptime", "")))
        self.router_usage = rec
        USAGE.set_last(self.usage_key, counters,
                       time.time() - parse_ros_duration(info.get("uptime", "")))
        self.prev_counters, self.prev_ts = counters, now

        snapshot = build_snapshot(self, data, interfaces)
        snapshot["wan"] = build_wan(data, interfaces, pick_wan_interface(interfaces, USAGE.get_wan(self.usage_key)))

        # Per-device data used: integrate live speed over the poll interval.
        # Long gaps (sleep, network loss) are capped so they don't inflate totals.
        integ = min(dt, CONFIG["poll_sec"] * 3)
        dev_usage = {}
        for d in snapshot["devices"]:
            if d["rx_bps"] or d["tx_bps"]:
                dev_usage[d["key"]] = (d["name"] or d["ip"], d["rx_bps"] * integ / 8, d["tx_bps"] * integ / 8)
        if dev_usage:
            USAGE.add_devices(self.usage_key, dev_usage, day)
        return snapshot


def acquire_collector(router_url: str, auth_header: str, identity: str, board: str) -> Collector:
    with COLLECTORS_LOCK:
        col = COLLECTORS.get(router_url)
        if col is None or not col.is_alive() or col.auth_failed:
            col = Collector(router_url, auth_header, identity, board)
            COLLECTORS[router_url] = col
            col.start()
        else:
            col.auth_header = auth_header  # newest successful sign-in wins
        col.refs += 1
        return col


def release_collector(col: Collector) -> None:
    with COLLECTORS_LOCK:
        col.refs -= 1
        if col.refs <= 0:
            col.stop()
            if COLLECTORS.get(col.router_url) is col:
                del COLLECTORS[col.router_url]


def stop_all_collectors() -> None:
    with COLLECTORS_LOCK:
        for col in COLLECTORS.values():
            col.stop()
        COLLECTORS.clear()


def build_snapshot(collector: Collector, data: dict, interfaces: list) -> dict:
    """Merge one round of router data into the dashboard payload."""
    # MAC -> physical bridge port and VLAN (skip the router's own MACs)
    port_by_mac = {}
    for host in as_list(data["bridge"]):
        if host.get("local") == "true":
            continue
        mac = (host.get("mac-address") or "").upper()
        if mac:
            port_by_mac[mac] = {"port": host.get("on-interface") or "", "vid": host.get("vid") or ""}

    devices: dict[str, dict] = {}
    known_ips: set[str] = set()

    def get_or_create(mac: str, ip: str) -> dict:
        key = mac or f"IP:{ip}"
        dev = devices.setdefault(key, {
            "mac": mac or "—", "ips": [], "hostname": "", "comment": "", "port": "",
            "vid": "", "type": "Static", "status": "Idle", "last_seen": "",
        })
        if ip:
            known_ips.add(ip)
            if ip not in dev["ips"]:
                dev["ips"].append(ip)
        return dev

    # 1. DHCP leases
    for lease in as_list(data["leases"]):
        if lease.get("disabled") == "true":
            continue
        dev = get_or_create((lease.get("mac-address") or "").upper(),
                            lease.get("active-address") or lease.get("address") or "")
        if lease.get("host-name"):
            dev["hostname"] = lease["host-name"]
        if lease.get("comment"):
            dev["comment"] = lease["comment"]
        dev["type"] = "DHCP" if lease.get("dynamic") == "true" else "Static DHCP"
        dev["last_seen"] = lease.get("last-seen") or lease.get("expires-after") or ""
        if lease.get("status") == "bound":
            dev["status"] = "Online"

    # 2. ARP (catches static-IP devices and live reachability)
    for arp in as_list(data["arp"]):
        if arp.get("disabled") == "true":
            continue
        mac = (arp.get("mac-address") or "").upper()
        ip = arp.get("address") or ""
        if not mac and not ip:
            continue
        dev = get_or_create(mac, ip)
        if not dev["comment"] and arp.get("comment"):
            dev["comment"] = arp["comment"]
        if not dev["port"] and arp.get("interface"):
            dev["port"] = arp["interface"]
        arp_status = (arp.get("status") or "").lower()
        if arp_status in ("reachable", "complete", "delay", "probe"):
            dev["status"] = "Online"
        elif arp_status == "stale" and dev["status"] != "Online":
            dev["status"] = "Stale"

    # 2b. Limits and blocks this app manages
    limits_by_ip = {}
    for q in as_list(data["queues"]):
        if (q.get("name") or "").startswith(QUEUE_PREFIX) and q.get("disabled") != "true":
            up, down = parse_pair_slash(q.get("max-limit"))
            ip = (q.get("target") or "").split(",")[0].strip().removesuffix("/32")
            if ip and (up or down):
                limits_by_ip[ip] = {"down": down, "up": up}
    blocked_ips = {e.get("address") for e in as_list(data["blocked"]) if e.get("disabled") != "true"}
    apps_by_ip = {e.get("address"): apps_from_comment(e.get("comment", "")) for e in as_list(data["apps"])
                  if e.get("disabled") != "true"}
    vpn_ips = {(r.get("src-address") or "").removesuffix("/32") for r in as_list(data.get("vpnrules"))
               if r.get("disabled") != "true" and r.get("src-address")}

    # 3. Per-device traffic
    traffic_by_mac, traffic_by_ip, traffic_source = collect_per_device_traffic(
        data["kid"], data["queues"], data["conns"], known_ips)

    # 4. Enrich with switch port, vendor and traffic
    result = []
    for key, dev in devices.items():
        if key in port_by_mac:
            dev["port"] = port_by_mac[key]["port"] or dev["port"]
            dev["vid"] = port_by_mac[key]["vid"]
            dev["status"] = "Online"

        totals = {"rx_bps": 0, "tx_bps": 0}
        if dev["mac"] in traffic_by_mac:
            t = traffic_by_mac[dev["mac"]]
            totals.update(rx_bps=t["rx_bps"], tx_bps=t["tx_bps"])
        else:
            for ip in dev["ips"]:
                t = traffic_by_ip.get(ip)
                if t:
                    totals["rx_bps"] += t["rx_bps"]
                    totals["tx_bps"] += t["tx_bps"]
        if totals["rx_bps"] + totals["tx_bps"] > 0:
            dev["status"] = "Online"

        name = dev["hostname"] or dev["comment"] or ""
        if dev["hostname"] and dev["comment"] and dev["hostname"] != dev["comment"]:
            name = f"{dev['hostname']} ({dev['comment']})"

        port_label = dev["port"] or "—"
        if dev["port"] and dev["vid"]:
            port_label = f"{dev['port']} · VLAN {dev['vid']}"

        result.append({
            "key": key,
            "status": "Blocked" if any(ip in blocked_ips for ip in dev["ips"]) else dev["status"],
            "name": name,
            "ip": ", ".join(dev["ips"]) or "—",
            "primary_ip": dev["ips"][0] if dev["ips"] else "",
            "mac": dev["mac"],
            "vendor": lookup_mac_vendor(dev["mac"]),
            "port": port_label,
            "raw_port": dev["port"],
            "type": dev["type"],
            "last_seen": dev["last_seen"] or "—",
            "blocked": any(ip in blocked_ips for ip in dev["ips"]),
            "limit": next((limits_by_ip[ip] for ip in dev["ips"] if ip in limits_by_ip), None),
            "apps": next((apps_by_ip[ip] for ip in dev["ips"] if ip in apps_by_ip), []),
            "vpn": any(ip in vpn_ips for ip in dev["ips"]),
            **totals,
        })

    info, id_info = first_record(data["res"]), first_record(data["id"])
    total_mem = parse_ros_int(info.get("total-memory"))
    free_mem = parse_ros_int(info.get("free-memory"))
    mem_pct = round((total_mem - free_mem) / total_mem * 100) if total_mem else 0
    collector.identity = id_info.get("name", collector.identity)

    return {
        "router": {
            "identity": collector.identity or "MikroTik",
            "board": info.get("board-name", collector.board or "MikroTik"),
            "version": info.get("version", ""),
            "uptime": info.get("uptime", ""),
            "cpu": parse_ros_int(info.get("cpu-load")),
            "cpu_count": parse_ros_int(info.get("cpu-count")),
            "arch": info.get("architecture-name", ""),
            "mem_pct": mem_pct,
            "mem_total": total_mem,
            "mem_used": max(0, total_mem - free_mem),
            "url": collector.router_url,
            "traffic_source": traffic_source,
            "fasttrack": any(r.get("disabled") != "true" for r in as_list(data["fasttrack"])),
            "vpn": build_vpn_status(data),
        },
        "interfaces": interfaces,
        "devices": result,
        "generated_at": time.time(),
    }


def dashboard_payload(collector: Collector) -> dict:
    """Latest snapshot plus usage figures computed from the on-disk history."""
    snap = collector.snapshot or {}
    interfaces = snap.get("interfaces", [])
    key, today = collector.usage_key, local_day()
    wan = pick_wan_interface(interfaces, USAGE.get_wan(key))
    today_by_dev = USAGE.device_today(key, today)
    devices = []
    for d in snap.get("devices", []):
        rx, tx = today_by_dev.get(d["key"], (0, 0))
        devices.append({**d, "today_rx": rx, "today_tx": tx})
    rec = collector.router_usage
    if rec and rec["iface"] == wan:
        first = min(rec["days"] or [today])
        usage = summarize_usage(wan, rec["days"], rec["est"], time.mktime(time.strptime(first, "%Y-%m-%d")), today)
        usage["source"] = "router"
    else:
        usage = USAGE.summary(key, wan, today)
    usage["recorder"] = rec["iface"] if rec else ""
    return {
        **snap,
        "devices": devices,
        "usage": {**usage, "candidates": [i["name"] for i in interfaces]},
        "poll_sec": CONFIG["poll_sec"],
        "stale": collector.error is not None,
        "alerts_active": len(ALERTS.view(collector.router_url)["active"]),
        "app_catalog": [{"key": a["key"], "name": a["name"], "note": a.get("note", "")} for a in APP_CATALOG],
        "ping": {k: v for k, v in collector.pinger.view().items() if k != "samples"},
    }

# =====================================================================
# 5c. Monitoring: WAN status, ping monitor, alerts and notifications
#     Alert types, hold-time behaviour and notification URL formats follow
#     MikroDash (https://github.com/SecOps-7/MikroDash, MIT License).
# =====================================================================
ALERT_TYPES = [
    {"key": "interface_down", "down": "Interface down", "up": "Interface up",
     "label": "Interface up/down", "desc": "A watched interface lost or regained its link"},
    {"key": "ping_loss", "down": "Ping loss", "up": "Ping restored",
     "label": "Ping loss", "desc": "Packet loss to the ping target stayed above the threshold"},
    {"key": "high_cpu", "down": "High CPU", "up": "CPU normal",
     "label": "High CPU", "desc": "CPU load stayed above the threshold"},
    {"key": "router_offline", "down": "Router offline", "up": "Router online",
     "label": "Router reachability", "desc": "The monitor lost or regained its connection to the router"},
]
ALERT_KEYS = [t["key"] for t in ALERT_TYPES]
DEFAULT_MONITOR_SETTINGS = {
    "ping_enabled": True,
    "ping_target": "1.1.1.1",
    "cpu_threshold": 90,
    "loss_threshold": 30,
    "hold_sec": 60,
    "watch_ifaces": None,   # None = automatic: physical/WAN-type ports that have been up
    "channels": [],
}
PING_EVERY_SEC = 10
PING_HISTORY = 360          # 1 hour of 10-second samples
NOTIFY_COOLDOWN_SEC = 300   # don't repeat the same "down" message within 5 minutes
AUTO_WATCH_TYPES = {"ether", "sfp", "pppoe-out", "lte", "wireguard", "l2tp-out", "ovpn-out", "sstp-out", "bonding"}
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def valid_target(addr: str) -> bool:
    addr = (addr or "").strip()
    try:
        ipaddress.ip_address(addr)
        return True
    except ValueError:
        return bool(HOST_RE.match(addr))


class SettingsStore:
    """Alert thresholds and notification channels. Encrypted with DPAPI on Windows,
    because channel URLs contain bot tokens and webhook secrets."""

    def __init__(self, folder: str):
        self.lock = threading.Lock()
        self.path = os.path.join(folder, "settings.dat" if IS_WINDOWS else "settings.json")
        self.data = json.loads(json.dumps(DEFAULT_MONITOR_SETTINGS))
        try:
            with open(self.path, "rb") as fh:
                raw = fh.read()
            if IS_WINDOWS:
                raw = _dpapi(raw, protect=False)
            loaded = json.loads(raw.decode("utf-8"))
            if isinstance(loaded, dict):
                self.data.update({k: v for k, v in loaded.items() if k in DEFAULT_MONITOR_SETTINGS})
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            log.warning("Monitor settings unreadable (%s); using defaults.", exc)

    def get(self) -> dict:
        with self.lock:
            return json.loads(json.dumps(self.data))

    def update(self, changes: dict) -> dict:
        with self.lock:
            self.data.update(changes)
            raw = json.dumps(self.data).encode("utf-8")
            snapshot = json.loads(raw)
        try:
            payload = _dpapi(raw, protect=True) if IS_WINDOWS else raw
            tmp = self.path + ".tmp"
            with open(tmp, "wb") as fh:
                fh.write(payload)
            os.replace(tmp, self.path)
            if not IS_WINDOWS:
                os.chmod(self.path, 0o600)
        except OSError as exc:
            log.warning("Could not save monitor settings: %s", exc)
        return snapshot


SETTINGS: SettingsStore | None = None


# --- Notification channels (Apprise-style URLs, as in MikroDash) -----------------
NOTIFY_SCHEMES = {
    "tgram": "tgram://<bot_token>/<chat_id>",
    "ntfy": "ntfy://<host>/<topic>  (ntfys:// for HTTPS, ?token= for a bearer token)",
    "discord": "discord://<webhook_id>/<webhook_token>",
    "slack": "slack://<token_a>/<token_b>/<token_c>",
    "gotify": "gotify://<host>/<app_token>  (gotifys:// for HTTPS)",
    "pover": "pover://<user_key>/<api_token>",
    "json": "json://<host>/<path>  (jsons:// for HTTPS)",
}


def build_notify_request(raw_url: str, title: str, body: str) -> tuple[str, dict, bytes]:
    """Turn a channel URL into (https url, headers, body). Raises ValueError with usage help."""
    raw_url = (raw_url or "").strip()
    if "://" not in raw_url:
        raise ValueError("A channel URL looks like " + NOTIFY_SCHEMES["ntfy"] + ".")
    scheme, rest = raw_url.split("://", 1)
    scheme = scheme.lower()
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    seg = [s for s in rest.split("/") if s]
    params = urllib.parse.parse_qs(query)
    secure = scheme.endswith("s") and scheme in ("ntfys", "gotifys", "jsons")
    web = "https" if secure else "http"
    text = f"{title}\n{body}" if body else title

    def need(n: int, usage: str):
        if len(seg) < n:
            raise ValueError("Expected " + usage)

    jh = {"Content-Type": "application/json"}
    if scheme == "tgram":
        need(2, NOTIFY_SCHEMES["tgram"])
        return (f"https://api.telegram.org/bot{seg[0]}/sendMessage", jh,
                json.dumps({"chat_id": seg[1], "text": text, "disable_web_page_preview": True}).encode())
    if scheme in ("ntfy", "ntfys"):
        need(2, NOTIFY_SCHEMES["ntfy"])
        headers = {"Title": title.encode("ascii", "replace").decode(), "Content-Type": "text/plain; charset=utf-8"}
        if params.get("token"):
            headers["Authorization"] = "Bearer " + params["token"][0]
        return f"{web}://{seg[0]}/{'/'.join(seg[1:])}", headers, body.encode("utf-8")
    if scheme == "discord":
        need(2, NOTIFY_SCHEMES["discord"])
        return (f"https://discord.com/api/webhooks/{seg[0]}/{seg[1]}", jh,
                json.dumps({"content": text}).encode())
    if scheme == "slack":
        need(3, NOTIFY_SCHEMES["slack"])
        return (f"https://hooks.slack.com/services/{seg[0]}/{seg[1]}/{seg[2]}", jh,
                json.dumps({"text": text}).encode())
    if scheme in ("gotify", "gotifys"):
        need(2, NOTIFY_SCHEMES["gotify"])
        return (f"{web}://{seg[0]}/message?token={urllib.parse.quote(seg[1])}", jh,
                json.dumps({"title": title, "message": body}).encode())
    if scheme == "pover":
        need(2, NOTIFY_SCHEMES["pover"])
        form = urllib.parse.urlencode({"user": seg[0], "token": seg[1], "title": title, "message": body})
        return ("https://api.pushover.net/1/messages.json",
                {"Content-Type": "application/x-www-form-urlencoded"}, form.encode())
    if scheme in ("json", "jsons"):
        need(1, NOTIFY_SCHEMES["json"])
        path = "/" + "/".join(seg[1:]) + (("?" + query) if query else "")
        return f"{web}://{seg[0]}{path}", jh, json.dumps({"title": title, "message": body}).encode()
    raise ValueError(f"Unsupported channel type \"{scheme}://\". Use one of: "
                     + ", ".join(s + "://" for s in NOTIFY_SCHEMES) + ".")


def send_notification(raw_url: str, title: str, body: str) -> None:
    url, headers, payload = build_notify_request(raw_url, title, body)
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    # Uses the system's certificate checks (unlike router connections).
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()


def mask_channel_url(raw_url: str) -> str:
    """Show the channel type and host but never its tokens."""
    if "://" not in raw_url:
        return "•••"
    scheme, rest = raw_url.split("://", 1)
    seg = [s for s in rest.split("?")[0].split("/") if s]
    if scheme.lower() in ("ntfy", "ntfys", "gotify", "gotifys", "json", "jsons") and seg:
        return f"{scheme}://{seg[0]}/" + "/".join("•••" for _ in seg[1:])
    return f"{scheme}://" + "/".join("•••" for _ in seg)


NOTIFY_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="notify")
CHANNEL_STATUS: dict[str, dict] = {}  # channel id -> {"ok": bool, "at": ts, "error": str}


def dispatch_alert(alert_type: str, title: str, body: str) -> None:
    for ch in SETTINGS.get()["channels"]:
        if not ch.get("enabled", True) or alert_type not in ch.get("types", ALERT_KEYS):
            continue

        def deliver(ch=ch):
            try:
                send_notification(ch["url"], title, body)
                CHANNEL_STATUS[ch["id"]] = {"ok": True, "at": time.time(), "error": ""}
            except Exception as exc:  # never log the URL: it holds the channel's secret
                msg = f"HTTP {exc.code}" if isinstance(exc, urllib.error.HTTPError) else str(getattr(exc, "reason", exc))
                CHANNEL_STATUS[ch["id"]] = {"ok": False, "at": time.time(), "error": msg}
                log.warning("Notification to channel \"%s\" failed: %s", ch.get("name"), msg)

        NOTIFY_POOL.submit(deliver)


# --- Alert store and evaluation --------------------------------------------------
class AlertStore:
    """Active alerts and the last 300 events, kept in alerts.json."""

    def __init__(self, folder: str):
        self.lock = threading.Lock()
        self.path = os.path.join(folder, "alerts.json")
        self.active: dict[str, dict] = {}
        self.history: list[dict] = []
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.history = data.get("history", [])[-300:]
            # Alerts that were open when the app last stopped can't be followed any more.
            for a in data.get("active", []):
                a["resolved"] = a.get("resolved") or time.time()
                a["resolution"] = "Closed when the monitor restarted"
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            log.warning("Alert history unreadable (%s); starting fresh.", exc)

    def _save(self) -> None:
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"active": list(self.active.values()), "history": self.history[-300:]}, fh)
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning("Could not save alerts: %s", exc)

    def open(self, router: str, atype: str, target: str, title: str, detail: str) -> dict | None:
        key = f"{router}|{atype}|{target}"
        with self.lock:
            if key in self.active:
                return None
            alert = {"id": secrets.token_hex(6), "key": key, "router": router, "type": atype,
                     "target": target, "title": title, "detail": detail,
                     "started": time.time(), "resolved": None, "ack": False}
            self.active[key] = alert
            self.history.append(alert)
            self.history = self.history[-300:]
            self._save()
            return alert

    def close(self, router: str, atype: str, target: str, resolution: str) -> dict | None:
        key = f"{router}|{atype}|{target}"
        with self.lock:
            alert = self.active.pop(key, None)
            if alert:
                alert["resolved"] = time.time()
                alert["resolution"] = resolution
                self._save()
            return alert

    def is_open(self, router: str, atype: str, target: str) -> bool:
        with self.lock:
            return f"{router}|{atype}|{target}" in self.active

    def ack(self, alert_id: str) -> bool:
        with self.lock:
            for a in self.active.values():
                if a["id"] == alert_id:
                    a["ack"] = True
                    self._save()
                    return True
        return False

    def clear_history(self) -> None:
        with self.lock:
            self.history = [a for a in self.history if a["key"] in self.active]
            self._save()

    def view(self, router: str) -> dict:
        with self.lock:
            active = [dict(a) for a in self.active.values() if a["router"] == router]
            history = [dict(a) for a in self.history if a["router"] == router][::-1][:200]
        return {"active": sorted(active, key=lambda a: -a["started"]), "history": history}


ALERTS: AlertStore | None = None


class Sustained:
    """A reading must stay at/above the threshold for the hold time to fire, and
    below it for the hold time to recover (MikroDash's hold-time rule)."""

    def __init__(self):
        self.above_since: float | None = None
        self.below_since: float | None = None
        self.fired = False

    def observe(self, now: float, value: float, threshold: float, hold: float) -> str | None:
        if value >= threshold:
            self.below_since = None
            if self.above_since is None:
                self.above_since = now
            if not self.fired and now - self.above_since >= hold:
                self.fired = True
                return "breach"
        else:
            self.above_since = None
            if self.below_since is None:
                self.below_since = now
            if self.fired and now - self.below_since >= hold:
                self.fired = False
                return "recovered"
        return None


class AlertEngine:
    """Turns each poll and ping result into alerts for one router."""

    def __init__(self, collector: "Collector"):
        self.col = collector
        self.cpu = Sustained()
        self.loss = Sustained()
        self.iface_seen_up: set[str] = set()
        self.iface_down_since: dict[str, float] = {}
        self.fail_since: float | None = None
        self.last_notified: dict[str, float] = {}

    @property
    def router(self) -> str:
        return self.col.router_url

    def _name(self) -> str:
        return self.col.identity or self.col.router_url

    def _raise(self, atype: str, target: str, detail: str) -> None:
        t = next(x for x in ALERT_TYPES if x["key"] == atype)
        alert = ALERTS.open(self.router, atype, target, t["down"], detail)
        if not alert:
            return
        log.warning("Alert: %s on %s: %s", t["down"], self._name(), detail)
        key = f"{atype}|{target}"
        if time.time() - self.last_notified.get(key, 0) >= NOTIFY_COOLDOWN_SEC:
            self.last_notified[key] = time.time()
            dispatch_alert(atype, f"{self._name()}: {t['down']}", detail)

    def _resolve(self, atype: str, target: str, detail: str) -> None:
        t = next(x for x in ALERT_TYPES if x["key"] == atype)
        if ALERTS.close(self.router, atype, target, detail):
            log.info("Recovered: %s on %s: %s", t["up"], self._name(), detail)
            dispatch_alert(atype, f"{self._name()}: {t['up']}", detail)

    def on_poll_ok(self, snapshot: dict) -> None:
        s = SETTINGS.get()
        now = time.time()
        hold = max(0, int(s["hold_sec"]))
        if self.fail_since is not None:
            self.fail_since = None
            self._resolve("router_offline", "", "The monitor can reach the router again.")

        cpu = float(snapshot["router"].get("cpu") or 0)
        verdict = self.cpu.observe(now, cpu, float(s["cpu_threshold"]), hold)
        if verdict == "breach":
            self._raise("high_cpu", "", f"CPU at {cpu:.0f}% (at or above {s['cpu_threshold']}% for {hold} s).")
        elif verdict == "recovered":
            self._resolve("high_cpu", "", f"CPU back to {cpu:.0f}%.")

        watch = s.get("watch_ifaces")
        for iface in snapshot["interfaces"]:
            name = iface["name"]
            if iface["running"]:
                self.iface_seen_up.add(name)
            watched = (name in watch) if watch is not None else (
                iface["type"] in AUTO_WATCH_TYPES and name in self.iface_seen_up)
            if not watched:
                self.iface_down_since.pop(name, None)
                if ALERTS.is_open(self.router, "interface_down", name):
                    ALERTS.close(self.router, "interface_down", name, "No longer watched")
                continue
            if iface["running"]:
                self.iface_down_since.pop(name, None)
                self._resolve("interface_down", name, f"{name} has its link back.")
            else:
                since = self.iface_down_since.setdefault(name, now)
                if now - since >= min(hold, 30):
                    label = f"{name} ({iface['comment']})" if iface.get("comment") else name
                    self._raise("interface_down", name, f"{label} lost its link.")

    def on_poll_failed(self, err: Exception) -> None:
        s = SETTINGS.get()
        now = time.time()
        self.fail_since = self.fail_since or now
        if now - self.fail_since >= max(30, int(s["hold_sec"])):
            self._raise("router_offline", "", f"No answer from the router since "
                        f"{time.strftime('%H:%M', time.localtime(self.fail_since))}: {err}")

    def on_ping(self, loss: float | None, target: str) -> None:
        s = SETTINGS.get()
        if loss is None:
            return
        verdict = self.loss.observe(time.time(), loss, float(s["loss_threshold"]), max(0, int(s["hold_sec"])))
        if verdict == "breach":
            self._raise("ping_loss", "", f"{loss:.0f}% packet loss to {target} (at or above "
                                         f"{s['loss_threshold']}% for {s['hold_sec']} s).")
        elif verdict == "recovered":
            self._resolve("ping_loss", "", f"Packet loss to {target} back to {loss:.0f}%.")


# --- Ping monitor (runs on the router, like MikroDash's ping target) -------------
def parse_rtt_ms(text: str | None) -> float | None:
    """'12ms345us' / '1s2ms' / '850us' -> milliseconds."""
    if not text:
        return None
    total, found = 0.0, False
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)(ms|us|s)", text):
        found = True
        total += float(num) * {"s": 1000.0, "ms": 1.0, "us": 0.001}[unit]
    return round(total, 2) if found else None


def router_ping(router_url: str, auth: str, address: str, count: int, interval: str = "1") -> dict:
    """Run /ping on the router and summarise it."""
    rows = as_list(ros_request(router_url, auth, "POST", "/ping",
                               {"address": address, "count": str(count), "interval": interval},
                               timeout=count * float(interval) + 8))
    replies, summary = [], {}
    for r in rows:
        if "sent" in r:
            summary = r
        if r.get("seq") is not None or r.get("status") or r.get("time"):
            replies.append({"seq": parse_ros_int(r.get("seq")), "host": r.get("host", address),
                            "time_ms": parse_rtt_ms(r.get("time")), "ttl": r.get("ttl", ""),
                            "size": r.get("size", ""), "status": r.get("status", "")})
    sent = parse_ros_int(summary.get("sent")) or len(replies)
    received = parse_ros_int(summary.get("received")) if summary else sum(1 for x in replies if x["time_ms"] is not None)
    loss = round(100.0 * (sent - received) / sent, 1) if sent else 100.0
    return {"address": address, "sent": sent, "received": received, "loss": loss,
            "min_ms": parse_rtt_ms(summary.get("min-rtt")), "avg_ms": parse_rtt_ms(summary.get("avg-rtt")),
            "max_ms": parse_rtt_ms(summary.get("max-rtt")), "replies": replies}


def tool_error(exc: Exception, router_url: str) -> RouterError:
    err = describe_router_error(exc, router_url)
    if "permission" in str(err).lower() or err.status == 403:
        return RouterError("The router user needs the \"test\" policy to run ping and traceroute. "
                           "Add it to the user's group under System > Users > Groups.", 403)
    return err


class Pinger(threading.Thread):
    """Pings the target from the router every 10 seconds and keeps an hour of results."""

    def __init__(self, collector: "Collector"):
        super().__init__(name=f"pinger:{collector.router_url}", daemon=True)
        self.col = collector
        self.samples: list[dict] = []
        self.error = ""
        self.lock = threading.Lock()

    def run(self) -> None:
        while not self.col.stop_event.wait(PING_EVERY_SEC):
            s = SETTINGS.get()
            if not s.get("ping_enabled") or self.col.auth_failed:
                continue
            target = s.get("ping_target") or "1.1.1.1"
            try:
                result = router_ping(self.col.router_url, self.col.auth_header, target, 4, "1")  # slower replies than the interval count as lost
                sample = {"t": time.time(), "rtt": result["avg_ms"], "loss": result["loss"], "target": target}
                self.error = ""
            except Exception as exc:
                self.error = str(tool_error(exc, self.col.router_url))
                continue
            with self.lock:
                self.samples.append(sample)
                del self.samples[:-PING_HISTORY]
            self.col.alerts.on_ping(sample["loss"], target)

    def view(self) -> dict:
        with self.lock:
            samples = list(self.samples)
        rtts = [x["rtt"] for x in samples if x["rtt"] is not None]
        return {
            "target": SETTINGS.get().get("ping_target"),
            "enabled": SETTINGS.get().get("ping_enabled"),
            "error": self.error,
            "samples": samples,
            "current": samples[-1] if samples else None,
            "avg_ms": round(sum(rtts) / len(rtts), 1) if rtts else None,
            "loss_avg": round(sum(x["loss"] for x in samples) / len(samples), 1) if samples else None,
        }


# --- WAN status -------------------------------------------------------------------
WAN_QUERIES = {
    "routes": "/ip/route?dst-address=0.0.0.0/0&.proplist=gateway,immediate-gw,distance,active,disabled",
    "dhcp_client": "/ip/dhcp-client?.proplist=interface,status,address,gateway,expires-after,disabled",
    "addresses": "/ip/address?.proplist=address,interface,disabled",
    "cloud": "/ip/cloud?.proplist=public-address,ddns-enabled,dns-name",
    "pppoe": "/interface/pppoe-client?.proplist=name,running,disabled,user,interface",
}


def build_wan(data: dict, interfaces: list, wan_name: str) -> dict:
    iface = next((i for i in interfaces if i["name"] == wan_name), {})
    addrs = [a.get("address", "") for a in as_list(data.get("addresses"))
             if a.get("interface") == wan_name and a.get("disabled") != "true"]
    routes = [r for r in as_list(data.get("routes")) if r.get("disabled") != "true"]
    active = next((r for r in routes if r.get("active") == "true"), routes[0] if routes else {})
    dhcp = next((d for d in as_list(data.get("dhcp_client"))
                 if d.get("interface") == wan_name and d.get("disabled") != "true"), None)
    pppoe = next((p for p in as_list(data.get("pppoe")) if p.get("name") == wan_name), None)
    cloud = first_record(data.get("cloud"))
    public_ip = cloud.get("public-address", "")
    if not public_ip:
        for a in addrs:
            try:
                ip = ipaddress.ip_interface(a).ip
                if ip.is_global:
                    public_ip = str(ip)
                    break
            except ValueError:
                pass
    return {
        "iface": wan_name,
        "running": iface.get("running", False),
        "comment": iface.get("comment", ""),
        "type": iface.get("type", ""),
        "rx_bps": iface.get("rx_bps", 0),
        "tx_bps": iface.get("tx_bps", 0),
        "addresses": addrs,
        "gateway": (active.get("gateway") or active.get("immediate-gw") or "").split("%")[0],
        "route_active": active.get("active") == "true",
        "public_ip": public_ip,
        "dns_name": cloud.get("dns-name", "") if cloud.get("ddns-enabled") == "true" else "",
        "dhcp": {"status": dhcp.get("status", ""), "address": dhcp.get("address", ""),
                 "gateway": dhcp.get("gateway", ""), "expires": dhcp.get("expires-after", "")} if dhcp else None,
        "pppoe": {"running": pppoe.get("running") == "true", "user": pppoe.get("user", "")} if pppoe else None,
    }


# --- Logs and firewall (read-only) ---------------------------------------------
FIREWALL_PROPS = (".id,chain,action,src-address,dst-address,protocol,src-port,dst-port,in-interface,"
                  "out-interface,in-interface-list,out-interface-list,connection-state,src-address-list,"
                  "dst-address-list,to-addresses,to-ports,comment,disabled,dynamic,invalid,bytes,packets,log")


def fetch_logs(col: "Collector") -> dict:
    rows = as_list(ros_get(col.router_url, col.auth_header, "/log?.proplist=.id,time,topics,message"))
    lines = [{"time": r.get("time", ""), "topics": r.get("topics", ""), "message": r.get("message", "")}
             for r in rows]
    return {"lines": lines[::-1]}


def fetch_firewall(col: "Collector") -> dict:
    data = ros_fetch_many(col.router_url, col.auth_header, required={
        "filter": f"/ip/firewall/filter?.proplist={FIREWALL_PROPS}",
        "nat": f"/ip/firewall/nat?.proplist={FIREWALL_PROPS}",
    }, optional={
        "lists": "/ip/firewall/address-list?.proplist=list,address,comment,timeout,dynamic,disabled,creation-time",
    })

    def rule(r: dict, n: int) -> dict:
        return {
            "n": n, "chain": r.get("chain", ""), "action": r.get("action", ""),
            "src": r.get("src-address", "") or (("list " + r["src-address-list"]) if r.get("src-address-list") else ""),
            "dst": r.get("dst-address", "") or (("list " + r["dst-address-list"]) if r.get("dst-address-list") else ""),
            "protocol": r.get("protocol", ""), "src_port": r.get("src-port", ""), "dst_port": r.get("dst-port", ""),
            "in": r.get("in-interface", "") or r.get("in-interface-list", ""),
            "out": r.get("out-interface", "") or r.get("out-interface-list", ""),
            "state": r.get("connection-state", ""),
            "to": ":".join(x for x in (r.get("to-addresses", ""), r.get("to-ports", "")) if x),
            "comment": r.get("comment", ""),
            "disabled": r.get("disabled") == "true", "dynamic": r.get("dynamic") == "true",
            "invalid": r.get("invalid") == "true",
            "managed": (r.get("comment") or "").startswith(MT_TAG + ":"),
            "bytes": parse_ros_int(r.get("bytes")), "packets": parse_ros_int(r.get("packets")),
        }

    return {
        "filter": [rule(r, i) for i, r in enumerate(as_list(data["filter"]))],
        "nat": [rule(r, i) for i, r in enumerate(as_list(data["nat"]))],
        "lists": [{"list": e.get("list", ""), "address": e.get("address", ""), "comment": e.get("comment", ""),
                   "timeout": e.get("timeout", ""), "dynamic": e.get("dynamic") == "true",
                   "disabled": e.get("disabled") == "true", "created": e.get("creation-time", "")}
                  for e in as_list(data["lists"])],
    }


def run_traceroute(col: "Collector", address: str) -> dict:
    rows = as_list(ros_request(col.router_url, col.auth_header, "POST", "/tool/traceroute",
                               {"address": address, "count": "1", "max-hops": "20", "timeout": "1s"},
                               timeout=60))
    hops = []
    for i, r in enumerate(rows):
        hops.append({"hop": i + 1, "address": r.get("address", ""), "loss": r.get("loss", ""),
                     "last_ms": parse_rtt_ms(r.get("last")), "avg_ms": parse_rtt_ms(r.get("avg")),
                     "best_ms": parse_rtt_ms(r.get("best")), "worst_ms": parse_rtt_ms(r.get("worst")),
                     "status": r.get("status", "")})
    return {"address": address, "hops": hops}


# --- Internet provider lookup (as in the netmon project) --------------------------
# Plain HTTP because ip-api.com's free tier has no HTTPS. The router's public
# address is what the service must be told in order to answer; the page says so.
ISP_FIELDS = "status,message,query,isp,org,as,asname,city,regionName,country,countryCode,timezone,mobile,proxy,hosting"
ISP_TTL_SEC = 6 * 3600
ISP_CACHE: dict[str, dict] = {}
ISP_LOCK = threading.Lock()


def isp_lookup(public_ip: str) -> dict:
    """Ask ip-api.com who an address belongs to ('' = this device's own connection)."""
    url = f"http://ip-api.com/json/{urllib.parse.quote(public_ip)}?fields={ISP_FIELDS}"
    req = urllib.request.Request(url, headers={"User-Agent": "MikroTik-Monitor", "Accept": "application/json"})
    started = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        msg = "The lookup service is busy. Try again in a minute." if exc.code == 429 else f"The lookup service answered HTTP {exc.code}."
        return {"valid": False, "error": msg}
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError):
        return {"valid": False, "error": "Could not reach the lookup service. Is the internet up?"}
    except ValueError:
        return {"valid": False, "error": "Could not read the lookup service's reply."}
    rtt = int((time.monotonic() - started) * 1000)
    if data.get("status") != "success":
        reason = data.get("message") or "the request was refused"
        return {"valid": False, "error": f"The lookup service couldn't answer ({reason})."}
    return {
        "valid": True, "ip": data.get("query", ""), "isp": data.get("isp", ""), "org": data.get("org", ""),
        "asn": data.get("as", ""), "as_name": data.get("asname", ""), "city": data.get("city", ""),
        "region": data.get("regionName", ""), "country": data.get("country", ""),
        "country_code": data.get("countryCode", ""), "timezone": data.get("timezone", ""),
        "mobile": bool(data.get("mobile")), "proxy": bool(data.get("proxy")), "hosting": bool(data.get("hosting")),
        "rtt_ms": rtt,
    }


def isp_info(col: "Collector", force: bool) -> dict:
    """Cached lookup of the router's public address, refreshed every six hours or when it changes."""
    wan = (col.snapshot or {}).get("wan") or {}
    public_ip = wan.get("public_ip") or ""
    key = f"{col.router_url}|{public_ip}"
    with ISP_LOCK:
        cached = ISP_CACHE.get(key)
        if cached and not force and time.time() - cached["checked_at"] < ISP_TTL_SEC:
            return {**cached, "checked_age_s": int(time.time() - cached["checked_at"]), "cached": True}
    result = isp_lookup(public_ip)
    result.update(checked_at=time.time(), source="router" if public_ip else "device")
    if result["valid"] or not cached:
        with ISP_LOCK:
            ISP_CACHE[key] = result
    elif cached:  # keep showing the last good answer, with the error beside it
        result = {**cached, "error": result["error"]}
    return {**result, "checked_age_s": int(time.time() - result["checked_at"]), "cached": False}



def monitor_settings_view() -> dict:
    s = SETTINGS.get()
    channels = []
    for ch in s["channels"]:
        st = CHANNEL_STATUS.get(ch["id"], {})
        channels.append({"id": ch["id"], "name": ch.get("name", ""), "enabled": ch.get("enabled", True),
                         "types": ch.get("types", ALERT_KEYS), "url_hint": mask_channel_url(ch["url"]),
                         "scheme": ch["url"].split("://", 1)[0].lower(),
                         "last_ok": st.get("ok"), "last_at": st.get("at"), "last_error": st.get("error", "")})
    return {"ping_enabled": s["ping_enabled"], "ping_target": s["ping_target"],
            "cpu_threshold": s["cpu_threshold"], "loss_threshold": s["loss_threshold"],
            "hold_sec": s["hold_sec"], "watch_ifaces": s["watch_ifaces"],
            "channels": channels, "types": ALERT_TYPES, "schemes": NOTIFY_SCHEMES}


# =====================================================================
# 6. Embedded single-file web UI
# =====================================================================
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<meta name="color-scheme" content="light dark" />
<title>MikroTik Monitor</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%2318212B'/%3E%3Cpath d='M7 20h4l3-9 4 13 3-8h4' fill='none' stroke='%233CCB9F' stroke-width='2.6' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E" />
<script>
  (function () {
    try {
      var t = localStorage.getItem("mtmon-theme");
      if (!t) t = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
      document.documentElement.dataset.theme = t;
    } catch (e) { document.documentElement.dataset.theme = "light"; }
  })();
</script>
<style>
  :root {
    --bg: #EDF0F3;
    --surface: #FFFFFF;
    --surface-2: #F5F7F9;
    --surface-3: #E9EDF1;
    --ink: #18212B;
    --ink-2: #3D4753;
    --muted: #677382;
    --line: #D8DEE5;
    --line-soft: #E7EBEF;
    --rx: #0B8466;
    --rx-soft: rgba(11, 132, 102, 0.14);
    --tx: #5A45DB;
    --tx-soft: rgba(90, 69, 219, 0.12);
    --ok: #1D8F50;
    --ok-soft: rgba(29, 143, 80, 0.12);
    --warn: #A86A12;
    --warn-soft: rgba(196, 128, 26, 0.14);
    --bad: #BE3A34;
    --bad-soft: rgba(190, 58, 52, 0.10);
    --idle: #8A94A0;
    --focus: #5A45DB;
    --btn-ink: #18212B;
    --btn-ink-text: #FFFFFF;
    --shadow: 0 1px 2px rgba(24, 33, 43, 0.06), 0 1px 1px rgba(24, 33, 43, 0.04);
    --radius-lg: 12px;
    --radius: 8px;
    --radius-sm: 6px;
    --font: "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif;
    --font-display: "Segoe UI Variable Display", "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif;
    --mono: "Cascadia Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  }
  :root[data-theme="dark"] {
    --bg: #1A212B;
    --surface: #222B36;
    --surface-2: #1E2630;
    --surface-3: #2A3440;
    --ink: #E6EBF0;
    --ink-2: #C3CCD6;
    --muted: #93A0AE;
    --line: #34404D;
    --line-soft: #2C3743;
    --rx: #3CCB9F;
    --rx-soft: rgba(60, 203, 159, 0.16);
    --tx: #A495FF;
    --tx-soft: rgba(164, 149, 255, 0.16);
    --ok: #43C47E;
    --ok-soft: rgba(67, 196, 126, 0.14);
    --warn: #E3A548;
    --warn-soft: rgba(227, 165, 72, 0.15);
    --bad: #F07A72;
    --bad-soft: rgba(240, 122, 114, 0.13);
    --idle: #7B8794;
    --focus: #A495FF;
    --btn-ink: #E6EBF0;
    --btn-ink-text: #18212B;
    --shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
  }

  * { box-sizing: border-box; }
  html, body { margin: 0; }
  body {
    font-family: var(--font);
    font-size: 14px;
    line-height: 1.45;
    background: var(--bg);
    color: var(--ink);
    -webkit-font-smoothing: antialiased;
  }
  .hidden { display: none !important; }
  .num { font-variant-numeric: tabular-nums; }
  .mono { font-family: var(--mono); font-size: 12.5px; letter-spacing: -0.01em; }
  .muted { color: var(--muted); }
  .sr-only {
    position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
  }
  :focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; border-radius: 4px; }
  a { color: inherit; }

  /* ---------- Buttons & inputs ---------- */
  .btn {
    display: inline-flex; align-items: center; gap: 7px;
    height: 34px; padding: 0 13px;
    font: inherit; font-size: 13px; font-weight: 600;
    color: var(--ink); background: var(--surface);
    border: 1px solid var(--line); border-radius: var(--radius);
    cursor: pointer; white-space: nowrap;
  }
  .btn:hover { border-color: var(--muted); }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn svg { width: 15px; height: 15px; flex: none; }
  .btn-primary { background: var(--btn-ink); color: var(--btn-ink-text); border-color: var(--btn-ink); }
  .btn-primary:hover { border-color: var(--btn-ink); opacity: 0.92; }
  .btn-quiet { background: transparent; border-color: transparent; color: var(--muted); }
  .btn-quiet:hover { color: var(--ink); border-color: var(--line); background: var(--surface); }
  .btn-icon { width: 34px; padding: 0; justify-content: center; }
  .btn-block { width: 100%; justify-content: center; height: 40px; font-size: 14px; }

  .field { margin-bottom: 16px; }
  .field label { display: block; font-size: 13px; font-weight: 600; color: var(--ink-2); margin-bottom: 6px; }
  .input, .select {
    width: 100%; height: 38px; padding: 0 11px;
    font: inherit; font-size: 14px; color: var(--ink);
    background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius);
  }
  .input:focus, .select:focus { outline: none; border-color: var(--focus); box-shadow: 0 0 0 3px var(--tx-soft); }
  .select { padding-right: 6px; }
  .address-row { display: grid; grid-template-columns: 100px 1fr 84px; gap: 8px; }
  .password-wrap { position: relative; }
  .password-wrap .input { padding-right: 64px; }
  .password-wrap .btn { position: absolute; right: 3px; top: 2px; height: 32px; }

  .alert {
    display: flex; gap: 10px; align-items: flex-start;
    padding: 10px 12px; border-radius: var(--radius);
    font-size: 13px; line-height: 1.45; margin-bottom: 16px;
    border: 1px solid transparent;
  }
  .alert svg { width: 16px; height: 16px; flex: none; margin-top: 1px; }
  .alert-error { background: var(--bad-soft); color: var(--bad); border-color: color-mix(in srgb, var(--bad) 30%, transparent); }
  .alert-warn { background: var(--warn-soft); color: var(--warn); border-color: color-mix(in srgb, var(--warn) 30%, transparent); }
  .alert strong { font-weight: 650; }

  /* ---------- Brand ---------- */
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand-mark { width: 30px; height: 30px; flex: none; }
  .brand-name { font-family: var(--font-display); font-weight: 650; font-size: 15px; letter-spacing: -0.01em; }
  .brand-version { color: var(--muted); font-size: 12px; }

  /* ---------- Sign-in view ---------- */
  .signin {
    min-height: 100vh;
    display: flex; flex-direction: column; align-items: center;
    padding: 40px 20px;
  }
  .signin-top { width: 100%; max-width: 980px; display: flex; justify-content: space-between; align-items: center; margin-bottom: 36px; }
  .signin-grid {
    width: 100%; max-width: 980px;
    display: grid; grid-template-columns: 1fr 400px; gap: 20px; align-items: start;
  }
  @media (max-width: 860px) { .signin-grid { grid-template-columns: 1fr; } .signin-form-panel { order: -1; } }
  .panel {
    background: var(--surface); border: 1px solid var(--line);
    border-radius: var(--radius-lg); box-shadow: var(--shadow);
  }
  .panel-pad { padding: 24px; }
  .panel h2 { font-family: var(--font-display); font-size: 20px; font-weight: 650; letter-spacing: -0.015em; margin: 0 0 6px; }
  .panel .lede { color: var(--muted); margin: 0 0 22px; max-width: 60ch; }
  .panel-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; }
  .form-note { margin: 16px 0 0; font-size: 12.5px; color: var(--muted); display: flex; gap: 8px; }
  .form-note svg { width: 14px; height: 14px; flex: none; margin-top: 2px; }

  .router-list { display: flex; flex-direction: column; gap: 8px; max-height: 440px; overflow-y: auto; }
  .router-item {
    display: grid; grid-template-columns: auto 1fr auto; gap: 4px 12px; align-items: center;
    width: 100%; text-align: left; font: inherit; color: inherit;
    padding: 12px 14px; background: var(--surface-2);
    border: 1px solid var(--line-soft); border-radius: var(--radius); cursor: pointer;
  }
  .router-item:hover { border-color: var(--muted); }
  .router-item[aria-pressed="true"] { border-color: var(--focus); box-shadow: 0 0 0 1px var(--focus); background: var(--surface); }
  .router-glyph {
    grid-row: span 2; width: 34px; height: 34px; border-radius: 8px;
    display: grid; place-items: center; background: var(--surface-3); color: var(--ink-2);
  }
  .router-glyph svg { width: 18px; height: 18px; }
  .router-title { font-weight: 650; }
  .router-board { font-size: 12px; color: var(--muted); justify-self: end; }
  .router-note { grid-column: 2 / 4; font-size: 12px; color: var(--tx); }
  .router-meta strong { color: var(--ink); font-weight: 650; }
  .router-meta { grid-column: 2 / 4; display: flex; flex-wrap: wrap; gap: 4px 14px; color: var(--muted); font-size: 12.5px; }
  .empty {
    padding: 28px 18px; text-align: center; color: var(--muted);
    border: 1px dashed var(--line); border-radius: var(--radius);
  }
  .empty strong { display: block; color: var(--ink-2); margin-bottom: 4px; }
  .scan-pulse { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: var(--rx); margin-right: 8px; animation: pulse 1.6s ease-in-out infinite; }

  /* ---------- Dashboard ---------- */
  .appbar {
    position: sticky; top: 0; z-index: 20;
    background: color-mix(in srgb, var(--bg) 88%, transparent);
    backdrop-filter: saturate(1.4) blur(10px);
    border-bottom: 1px solid var(--line);
  }
  .appbar-inner {
    max-width: 1600px; margin: 0 auto; padding: 10px 24px;
    display: flex; align-items: center; gap: 16px;
  }
  .appbar-spacer { flex: 1; }
  .live { display: inline-flex; align-items: center; gap: 8px; font-size: 12.5px; color: var(--muted); }
  .live-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--idle); }
  .live[data-state="ok"] .live-dot { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-soft); }
  .live[data-state="busy"] .live-dot { background: var(--ok); animation: pulse 1s ease-in-out infinite; }
  .live[data-state="error"] .live-dot { background: var(--bad); box-shadow: 0 0 0 3px var(--bad-soft); }
  .live[data-state="error"] { color: var(--bad); }

  .page { max-width: 1600px; margin: 0 auto; padding: 24px; }

  .router-head {
    display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 24px; align-items: end;
    margin-bottom: 24px;
  }
  .router-name { font-family: var(--font-display); font-size: 30px; line-height: 1.1; font-weight: 650; letter-spacing: -0.025em; margin: 0; overflow-wrap: anywhere; }
  .router-sub { margin-top: 8px; display: flex; flex-wrap: wrap; gap: 6px 18px; color: var(--muted); font-size: 13px; }
  .router-sub b { color: var(--ink-2); font-weight: 600; }
  .vitals { display: flex; gap: 28px; align-items: flex-end; }
  .vital { min-width: 120px; }
  .vital-label { font-size: 12.5px; color: var(--muted); display: flex; justify-content: space-between; gap: 10px; }
  .vital-value { font-size: 20px; font-weight: 650; letter-spacing: -0.01em; }
  .meter { height: 4px; border-radius: 4px; background: var(--surface-3); margin-top: 6px; overflow: hidden; }
  .meter > i { display: block; height: 100%; width: 0; background: var(--ink-2); border-radius: 4px; transition: width 0.4s ease; }
  .meter[data-level="warn"] > i { background: var(--warn); }
  .meter[data-level="bad"] > i { background: var(--bad); }
  @media (max-width: 980px) { .router-head { grid-template-columns: 1fr; } .vitals { flex-wrap: wrap; gap: 18px 28px; } }

  .section { margin-bottom: 28px; }
  .section-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 8px 16px; margin-bottom: 12px; }
  .section-title { font-family: var(--font-display); font-size: 17px; font-weight: 650; letter-spacing: -0.01em; margin: 0; }
  .section-title .count { color: var(--muted); font-weight: 500; margin-left: 6px; }
  .section-hint { font-size: 12.5px; color: var(--muted); }
  .legend { display: inline-flex; gap: 14px; font-size: 12.5px; color: var(--muted); }
  .legend span { display: inline-flex; align-items: center; gap: 6px; }
  .legend i { width: 10px; height: 3px; border-radius: 2px; }
  .legend .l-rx { background: var(--rx); }
  .legend .l-tx { background: var(--tx); }

  /* Port cards: the one bold element, a live trace per interface */
  .ports { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 10px; }
  .port {
    position: relative; display: block; width: 100%; text-align: left;
    font: inherit; color: inherit; cursor: pointer;
    background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg);
    padding: 12px 14px 0; overflow: hidden; box-shadow: var(--shadow);
  }
  .port:hover { border-color: var(--muted); }
  .port[aria-pressed="true"] { border-color: var(--focus); box-shadow: 0 0 0 1px var(--focus); }
  .port.down { background: var(--surface-2); box-shadow: none; }
  .port.down .port-rates, .port.down .spark { opacity: 0.45; }
  .port-top { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .port-name { font-weight: 650; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .port-type { margin-left: auto; font-size: 11.5px; color: var(--muted); background: var(--surface-3); border-radius: 4px; padding: 1px 6px; flex: none; }
  .port-comment { font-size: 12px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; min-height: 17px; }
  .port-rates { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 8px; }
  .rate { display: flex; flex-direction: column; }
  .rate small { font-size: 11.5px; color: var(--muted); }
  .rate b { font-size: 15px; font-weight: 650; letter-spacing: -0.01em; }
  .rate-rx b { color: var(--rx); }
  .rate-tx b { color: var(--tx); }
  .spark { display: block; width: calc(100% + 28px); height: 42px; margin: 6px -14px 0; }
  .spark .a-rx { fill: var(--rx-soft); }
  .spark .l-rx { fill: none; stroke: var(--rx); stroke-width: 1.6; vector-effect: non-scaling-stroke; }
  .spark .l-tx { fill: none; stroke: var(--tx); stroke-width: 1.6; vector-effect: non-scaling-stroke; stroke-dasharray: 3 2; }
  .dot { width: 8px; height: 8px; border-radius: 50%; flex: none; background: var(--idle); }
  .dot-up { background: var(--ok); }

  /* Toolbar */
  .toolbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 12px; }
  .search { position: relative; flex: 1 1 280px; max-width: 440px; }
  .search svg { position: absolute; left: 11px; top: 50%; width: 15px; height: 15px; transform: translateY(-50%); color: var(--muted); pointer-events: none; }
  .search .input { padding-left: 34px; padding-right: 34px; height: 36px; }
  .kbd {
    position: absolute; right: 9px; top: 50%; transform: translateY(-50%);
    font-family: var(--mono); font-size: 11px; color: var(--muted);
    border: 1px solid var(--line); border-radius: 4px; padding: 0 5px; line-height: 17px;
  }
  .segmented { display: inline-flex; background: var(--surface-3); border-radius: var(--radius); padding: 3px; gap: 2px; }
  .segmented button {
    font: inherit; font-size: 13px; font-weight: 600; color: var(--muted);
    border: 0; background: transparent; border-radius: 6px; padding: 5px 11px; cursor: pointer;
    display: inline-flex; gap: 6px; align-items: center;
  }
  .segmented button:hover { color: var(--ink); }
  .segmented button[aria-pressed="true"] { background: var(--surface); color: var(--ink); box-shadow: var(--shadow); }
  .segmented .n { font-weight: 500; color: var(--muted); font-variant-numeric: tabular-nums; }
  .toolbar-end { margin-left: auto; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .select-compact { height: 34px; width: auto; font-size: 13px; padding: 0 8px; }
  .chip {
    display: inline-flex; align-items: center; gap: 6px; height: 28px; padding: 0 6px 0 10px;
    border-radius: 999px; background: var(--tx-soft); color: var(--tx); font-size: 12.5px; font-weight: 600;
  }
  .chip button { border: 0; background: transparent; color: inherit; cursor: pointer; width: 20px; height: 20px; border-radius: 50%; display: grid; place-items: center; }
  .chip button:hover { background: var(--tx-soft); }
  .chip svg { width: 12px; height: 12px; }

  /* Table */
  .table-wrap {
    background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg);
    overflow: auto; max-height: calc(100vh - 150px); box-shadow: var(--shadow);
  }
  table { width: 100%; min-width: 1320px; table-layout: fixed; border-collapse: separate; border-spacing: 0; }
  thead th {
    position: sticky; top: 0; z-index: 2;
    background: var(--surface-2); color: var(--muted);
    font-size: 12.5px; font-weight: 600; text-align: left;
    padding: 0 12px; height: 38px;
    border-bottom: 1px solid var(--line);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    user-select: none; cursor: pointer;
  }
  thead th:hover, thead th[aria-sort="ascending"], thead th[aria-sort="descending"] { color: var(--ink); }
  thead th:focus-visible { outline-offset: -2px; }
  .sort-icon { display: inline-block; width: 12px; margin-left: 4px; color: var(--focus); }
  .col-resizer { position: absolute; top: 8px; right: 0; width: 8px; height: calc(100% - 16px); cursor: col-resize; z-index: 3; border-right: 1px solid var(--line); }
  .col-resizer:hover, .col-resizer.resizing { border-right: 2px solid var(--focus); }
  body.col-resizing { cursor: col-resize !important; user-select: none !important; }
  tbody td {
    padding: 0 12px; height: 46px;
    border-bottom: 1px solid var(--line-soft);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    color: var(--ink-2);
  }
  tbody tr:last-child td { border-bottom: 0; }
  tbody tr:hover td { background: var(--surface-2); }
  td.cell-name { color: var(--ink); font-weight: 600; }
  td.cell-name .unnamed { color: var(--muted); font-weight: 500; font-style: italic; }
  .status { display: inline-flex; align-items: center; gap: 7px; font-size: 13px; font-weight: 600; }
  .status .dot { width: 7px; height: 7px; }
  .status-Online { color: var(--ok); }
  .status-Online .dot { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-soft); }
  .status-Stale { color: var(--warn); }
  .status-Stale .dot { background: var(--warn); }
  .status-Idle { color: var(--muted); }
  .port-tag { font-family: var(--mono); font-size: 12px; background: var(--surface-3); color: var(--ink-2); padding: 2px 7px; border-radius: 5px; }
  .vendor-private { color: var(--tx); }
  .vendor-unknown { color: var(--muted); }
  .traffic { display: grid; grid-template-columns: 1fr 1fr; gap: 2px 10px; font-size: 12.5px; align-items: center; }
  .traffic .rx { color: var(--rx); }
  .traffic .tx { color: var(--tx); }
  .traffic .bar { grid-column: 1 / -1; height: 3px; border-radius: 3px; background: var(--surface-3); overflow: hidden; display: flex; }
  .traffic .bar i { display: block; height: 100%; }
  .traffic .bar .b-rx { background: var(--rx); }
  .traffic .bar .b-tx { background: var(--tx); }
  .idle-val { color: var(--idle); }
  .table-empty td { height: 140px; text-align: center; color: var(--muted); white-space: normal; }
  .table-empty strong { display: block; color: var(--ink-2); margin-bottom: 4px; font-size: 14px; }
  .skeleton { display: block; height: 10px; border-radius: 4px; background: var(--surface-3); width: 70%; animation: pulse 1.4s ease-in-out infinite; }

  .footnote { margin-top: 14px; font-size: 12.5px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 6px 20px; }

  /* Internet usage + top devices */
  .overview { display: grid; grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr); gap: 14px; margin-bottom: 28px; }
  @media (max-width: 1100px) { .overview { grid-template-columns: 1fr; } }
  .card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); box-shadow: var(--shadow); padding: 18px 20px; min-width: 0; }
  .card-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 12px; margin-bottom: 16px; }
  .card-tools { display: flex; gap: 6px; align-items: center; }
  .usage-stats { display: grid; grid-template-columns: 1.4fr 1fr 1fr; gap: 18px; align-items: end; }
  @media (max-width: 640px) { .usage-stats { grid-template-columns: 1fr 1fr; } .ustat-main { grid-column: 1 / -1; } }
  .ustat-label { font-size: 12.5px; color: var(--muted); margin-bottom: 2px; }
  .ustat-down { display: flex; align-items: baseline; gap: 6px; color: var(--rx); }
  .ustat-down b { font-family: var(--font-display); font-size: 22px; font-weight: 650; letter-spacing: -0.02em; }
  .ustat-main .ustat-down b { font-size: 44px; line-height: 1; letter-spacing: -0.035em; }
  .ustat-down .arrow { font-weight: 600; }
  .ustat-down .unit-note { font-size: 12.5px; color: var(--muted); font-weight: 500; }
  .ustat-up { margin-top: 4px; font-size: 13px; color: var(--tx); font-weight: 600; }
  .ustat-up span { color: var(--muted); font-weight: 500; }
  .usage-chart { margin-top: 18px; }
  .usage-chart svg { display: block; width: 100%; height: 96px; overflow: visible; }
  .usage-chart .bar-rx { fill: var(--rx); }
  .usage-chart .bar-tx { fill: var(--tx); opacity: 0.75; }
  .usage-chart .est .bar-rx, .usage-chart .est .bar-tx { opacity: 0.4; }
  .usage-note { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px 12px; margin-top: 10px; font-size: 12.5px; color: var(--muted); }
  .usage-chart .bar-bg { fill: transparent; }
  .usage-chart .bar-bg:hover { fill: var(--surface-3); }
  .usage-chart .baseline { stroke: var(--line); }
  .chart-axis { display: flex; justify-content: space-between; font-size: 11.5px; color: var(--muted); margin-top: 6px; }

  .top-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px; }
  .top-item {
    display: grid; grid-template-columns: 26px minmax(0, 1fr); gap: 12px; align-items: start;
    width: 100%; text-align: left; font: inherit; color: inherit;
    padding: 9px 10px; border: 0; border-radius: var(--radius); background: transparent; cursor: pointer;
  }
  .top-item:hover { background: var(--surface-2); }
  .top-rank {
    width: 26px; height: 26px; border-radius: 50%; display: grid; place-items: center;
    font-size: 12.5px; font-weight: 700; color: var(--ink-2); background: var(--surface-3);
    font-variant-numeric: tabular-nums;
  }
  .top-item:first-child .top-rank { background: var(--btn-ink); color: var(--btn-ink-text); }
  .top-line { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }
  .top-name { font-weight: 650; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .top-name .unnamed { color: var(--muted); font-style: italic; font-weight: 500; }
  .top-total { font-weight: 650; white-space: nowrap; font-variant-numeric: tabular-nums; }
  .top-bar { height: 6px; border-radius: 6px; background: var(--surface-3); margin: 6px 0 5px; display: flex; overflow: hidden; }
  .top-bar i { display: block; height: 100%; }
  .top-bar .b-rx { background: var(--rx); }
  .top-bar .b-tx { background: var(--tx); }
  .top-sub { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 2px 12px; font-size: 12.5px; color: var(--muted); }
  .top-sub .vals { display: flex; gap: 12px; font-variant-numeric: tabular-nums; }
  .top-sub .rx { color: var(--rx); font-weight: 600; }
  .top-sub .tx { color: var(--tx); font-weight: 600; }
  .top-sub .ident { display: flex; gap: 10px; min-width: 0; }
  .segmented.small button { font-size: 12.5px; padding: 4px 9px; }

  .check { display: flex; align-items: center; gap: 9px; font-size: 13.5px; color: var(--ink-2); margin: -2px 0 16px; cursor: pointer; }
  .check input { width: 16px; height: 16px; accent-color: var(--tx); margin: 0; }
  .check small { display: block; color: var(--muted); font-size: 12px; }


  /* Device controls */
  .status-Blocked { color: var(--bad); }
  .status-Blocked .dot { background: var(--bad); box-shadow: 0 0 0 3px var(--bad-soft); }
  .limit-tag {
    display: inline-flex; align-items: center; gap: 4px; margin-top: 2px;
    font-size: 11.5px; font-weight: 600; color: var(--warn);
  }
  .limit-tag svg { width: 12px; height: 12px; }
  .btn-sm { height: 28px; padding: 0 9px; font-size: 12.5px; gap: 5px; }
  .btn-sm svg { width: 13px; height: 13px; }
  .btn-vpn { color: var(--muted); }
  .btn-vpn[aria-pressed="true"] { color: var(--ok); background: var(--ok-soft); border-color: color-mix(in srgb, var(--ok) 40%, var(--line)); }
  @media (min-width: 641px) { /* keep the VPN and Manage buttons in view while the table scrolls sideways */
    td.cell-actions, thead th.th-actions { position: sticky; right: 0; box-shadow: -1px 0 0 var(--line); }
    td.cell-actions { background: var(--surface); }
    thead th.th-actions { z-index: 4; }
  }
  .vpn-card { margin-bottom: 18px; }
  .vpn-sub { margin: 16px 0 4px; font-size: 14px; }
  .vpn-form { display: flex; gap: 8px; margin-top: 12px; max-width: 520px; }
  .vpn-form .input { flex: 1; min-width: 0; }
  .vpn-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 8px 0; border-top: 1px solid var(--line-soft); max-width: 520px; }
  .vpn-row:first-child { border-top: 0; }
  .vpn-row small { display: block; font-family: var(--mono); font-size: 12px; color: var(--muted); }
  .row-actions { display: inline-flex; gap: 6px; align-items: center; }
  .btn-danger { color: var(--bad); border-color: color-mix(in srgb, var(--bad) 40%, var(--line)); }
  .btn-danger:hover { border-color: var(--bad); background: var(--bad-soft); }
  .control-state {
    display: inline-flex; align-items: center; gap: 6px; height: 34px; padding: 0 4px 0 11px;
    border-radius: var(--radius); background: var(--warn-soft); color: var(--warn);
    font-size: 12.5px; font-weight: 600; white-space: nowrap;
  }
  .control-state svg { width: 14px; height: 14px; }
  .control-state .btn { height: 26px; color: var(--warn); }
  td.cell-actions { padding: 0 8px; text-overflow: clip; }

  .top-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 6px; }
  .top-row .manage { opacity: 0.7; }
  .top-row:hover .manage, .top-row .manage:focus-visible { opacity: 1; }
  .top-flags { display: inline-flex; gap: 6px; margin-left: 8px; vertical-align: 1px; }
  .flag { font-size: 11px; font-weight: 700; padding: 1px 6px; border-radius: 4px; }
  .flag-limit { color: var(--warn); background: var(--warn-soft); }
  .flag-vpn { color: var(--ok); background: var(--ok-soft); }
  .vpn-tag { display: inline-flex; align-items: center; gap: 4px; margin-top: 2px; font-size: 11.5px; font-weight: 600; color: var(--ok); }
  .m-vpn-state { font-weight: 600; }
  .m-vpn-state.up { color: var(--ok); }
  .m-vpn-state.down { color: var(--warn); }
  .flag-block { color: var(--bad); background: var(--bad-soft); }

  dialog.dialog {
    width: min(460px, calc(100vw - 32px)); padding: 0; border: 1px solid var(--line);
    border-radius: 14px; background: var(--surface); color: var(--ink);
    box-shadow: 0 24px 60px rgba(10, 16, 24, 0.28);
  }
  dialog.dialog-wide { width: min(560px, calc(100vw - 32px)); }
  dialog.dialog::backdrop { background: rgba(14, 20, 28, 0.45); backdrop-filter: blur(2px); }
  .dialog-body { padding: 22px 24px 20px; }
  .dialog-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 14px; }
  .dialog h2 { font-family: var(--font-display); font-size: 19px; font-weight: 650; letter-spacing: -0.015em; margin: 0; }
  .dialog-sub { margin-top: 4px; color: var(--muted); font-size: 12.5px; display: flex; flex-wrap: wrap; gap: 4px 14px; }
  .dialog .lede { color: var(--muted); margin: 6px 0 18px; }
  .dialog-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 6px; }
  .m-block { border-top: 1px solid var(--line-soft); padding: 16px 0; }
  .m-block:first-of-type { border-top: 0; padding-top: 4px; }
  .m-block h3 { margin: 0 0 3px; font-size: 14px; font-weight: 650; }
  .m-block p { margin: 0; font-size: 13px; color: var(--muted); }
  .m-row { display: flex; justify-content: space-between; align-items: center; gap: 16px; }
  .m-state-off { color: var(--bad) !important; font-weight: 600; }
  .limit-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 14px; }
  .limit-grid .field { margin-bottom: 10px; }
  .presets { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-bottom: 14px; font-size: 12.5px; color: var(--muted); }
  .presets button {
    font: inherit; font-size: 12.5px; font-weight: 600; color: var(--ink-2);
    background: var(--surface-2); border: 1px solid var(--line); border-radius: 999px; padding: 3px 10px; cursor: pointer;
  }
  .presets button:hover { border-color: var(--muted); }
  .m-note { font-size: 12.5px; color: var(--muted); display: flex; gap: 8px; margin: 0; padding-top: 14px; border-top: 1px solid var(--line-soft); }
  .m-note svg { width: 14px; height: 14px; flex: none; margin-top: 2px; }
  .toast {
    position: fixed; left: 50%; bottom: 24px; transform: translateX(-50%); z-index: 50;
    background: var(--btn-ink); color: var(--btn-ink-text); padding: 10px 16px; border-radius: 10px;
    font-size: 13.5px; font-weight: 600; box-shadow: 0 12px 30px rgba(10, 16, 24, 0.3);
    max-width: calc(100vw - 32px);
  }


  /* Section tabs */
  .tabs { display: flex; gap: 2px; border-bottom: 1px solid var(--line); margin: 0 0 22px; overflow-x: auto; scrollbar-width: none; }
  .tabs button {
    font: inherit; font-size: 14px; font-weight: 600; color: var(--muted); background: none; border: 0;
    padding: 10px 14px; border-bottom: 2px solid transparent; margin-bottom: -1px; cursor: pointer;
    white-space: nowrap; display: inline-flex; align-items: center; gap: 7px;
  }
  .tabs button:hover { color: var(--ink); }
  .tabs button[aria-selected="true"] { color: var(--ink); border-bottom-color: var(--ink); }
  .tab-badge {
    min-width: 18px; height: 18px; padding: 0 5px; border-radius: 9px; background: var(--bad); color: #fff;
    font-size: 11px; font-weight: 700; display: inline-grid; place-items: center; font-variant-numeric: tabular-nums;
  }
  .grid-2 { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 14px; align-items: start; }
  @media (max-width: 1000px) { .grid-2 { grid-template-columns: 1fr; } }
  .stack { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
  .note { font-size: 12.5px; color: var(--muted); margin: -6px 0 14px; max-width: 70ch; }
  .kv { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 10px 20px; margin: 0; font-size: 13.5px; }
  .kv dt { color: var(--muted); }
  .kv dd { margin: 0; font-weight: 600; overflow-wrap: anywhere; }
  .pill { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 700; padding: 2px 9px; border-radius: 999px; }
  .pill-ok { background: var(--ok-soft); color: var(--ok); }
  .pill-bad { background: var(--bad-soft); color: var(--bad); }
  .pill-muted { background: var(--surface-3); color: var(--muted); }

  .alert-item { display: grid; grid-template-columns: 4px minmax(0, 1fr) auto; gap: 0 14px; padding: 12px 0; border-top: 1px solid var(--line-soft); align-items: start; }
  .alert-item:first-child { border-top: 0; padding-top: 0; }
  .alert-item .sev { align-self: stretch; border-radius: 4px; background: var(--bad); }
  .alert-item.acked .sev { background: var(--warn); }
  .alert-title { font-weight: 650; }
  .alert-detail { color: var(--ink-2); font-size: 13px; margin-top: 2px; }
  .alert-meta { color: var(--muted); font-size: 12px; margin-top: 4px; }
  .all-clear { display: flex; align-items: center; gap: 10px; color: var(--ok); font-weight: 600; padding: 6px 0; }
  .all-clear .dot { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-soft); }

  .channel { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 4px 12px; padding: 12px 0; border-top: 1px solid var(--line-soft); }
  .channel:first-child { border-top: 0; padding-top: 0; }
  .channel-name { font-weight: 650; }
  .channel-url { font-family: var(--mono); font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
  .channel-meta { grid-column: 1 / -1; display: flex; flex-wrap: wrap; gap: 6px; align-items: center; font-size: 12px; color: var(--muted); }
  .chip-sm { font-size: 11.5px; font-weight: 600; padding: 1px 7px; border-radius: 4px; background: var(--surface-3); color: var(--ink-2); }
  .status-ok { color: var(--ok); } .status-bad { color: var(--bad); }

  .form-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 0 12px; }
  .check-list { display: flex; flex-wrap: wrap; gap: 6px 14px; margin: 8px 0 4px; }
  .check-list label { display: inline-flex; gap: 6px; align-items: center; font-size: 13px; font-weight: 500; color: var(--ink-2); margin: 0; }
  .radio-row { display: flex; gap: 16px; flex-wrap: wrap; font-size: 13.5px; }
  .radio-row label { display: inline-flex; gap: 6px; align-items: center; font-weight: 500; color: var(--ink-2); margin: 0; }
  .help-list { margin: 6px 0 0; padding-left: 18px; font-size: 12px; color: var(--muted); font-family: var(--mono); }
  details.help summary { cursor: pointer; font-size: 12.5px; color: var(--muted); margin-top: 6px; }

  .stat-row { display: flex; gap: 28px; flex-wrap: wrap; margin-bottom: 12px; }
  .stat-row small { display: block; font-size: 12px; color: var(--muted); }
  .stat-row b { font-size: 20px; font-weight: 650; font-variant-numeric: tabular-nums; }
  .ping-chart svg { display: block; width: 100%; height: 170px; }
  .ping-chart .rtt { fill: none; stroke: var(--rx); stroke-width: 1.8; vector-effect: non-scaling-stroke; }
  .ping-chart .rtt-area { fill: var(--rx-soft); }
  .ping-chart .lossbar { fill: var(--bad); opacity: 0.7; }
  .ping-chart .grid { stroke: var(--line-soft); vector-effect: non-scaling-stroke; }

  .data-table { min-width: 0; table-layout: auto; }
  .data-table thead th { cursor: default; }
  .data-table tbody td { height: auto; padding: 9px 12px; white-space: normal; vertical-align: top; font-size: 13px; }
  .data-table td.nowrap { white-space: nowrap; }
  .data-table tr.dim td { opacity: 0.5; }
  .data-table tr.row-error td { background: var(--bad-soft); }
  .data-table tr.row-warn td { background: var(--warn-soft); }
  .table-wrap.tall { max-height: calc(100vh - 220px); }
  .topic { display: inline-block; font-size: 11.5px; font-weight: 600; padding: 1px 6px; border-radius: 4px; background: var(--surface-3); color: var(--ink-2); margin: 0 4px 2px 0; }
  .act { font-weight: 700; font-size: 12px; text-transform: none; }
  .act-accept, .act-fasttrack-connection, .act-masquerade, .act-dst-nat, .act-src-nat { color: var(--ok); }
  .act-drop, .act-reject, .act-tarpit { color: var(--bad); }
  .tag { font-size: 11px; font-weight: 700; padding: 1px 6px; border-radius: 4px; margin-left: 6px; }
  .tag-managed { background: var(--tx-soft); color: var(--tx); }
  .tag-dyn, .tag-off { background: var(--surface-3); color: var(--muted); }
  .tool-form { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end; margin-bottom: 10px; }
  .tool-form .field { margin: 0; min-width: 120px; }
  .tool-form .field.grow { flex: 1 1 220px; }
  .tool-summary { margin: 14px 0 10px; font-weight: 600; }
  .spinner { width: 14px; height: 14px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; display: inline-block; animation: spin 0.8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }


  /* Blocked apps */
  .app-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(118px, 1fr)); gap: 8px; margin: 12px 0 10px; }
  .app-tile { position: relative; display: flex; align-items: center; gap: 8px; padding: 9px 10px; border: 1px solid var(--line);
    border-radius: var(--radius); background: var(--surface-2); font-size: 13px; font-weight: 600; color: var(--ink-2); cursor: pointer; margin: 0; }
  .app-tile input { width: 15px; height: 15px; margin: 0; accent-color: var(--bad); flex: none; }
  .app-tile:has(input:checked) { border-color: color-mix(in srgb, var(--bad) 45%, var(--line)); background: var(--bad-soft); color: var(--bad); }
  .app-tile:focus-within { outline: 2px solid var(--focus); outline-offset: 1px; }
  .m-hint { font-size: 12px !important; margin-top: 2px !important; }
  .flag-apps { color: var(--bad); background: var(--bad-soft); }
  .apps-tag { display: inline-flex; align-items: center; gap: 4px; margin-top: 2px; font-size: 11.5px; font-weight: 600; color: var(--bad); }


  /* Internet provider (WAN tab) */
  .isp-card { margin-bottom: 14px; }
  .isp-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.25fr); gap: 18px 36px; align-items: start; }
  @media (max-width: 820px) { .isp-grid { grid-template-columns: 1fr; } }
  .isp-ip { font-family: var(--font-display); font-size: 34px; line-height: 1.1; font-weight: 650; letter-spacing: -0.02em; overflow-wrap: anywhere; }
  .isp-ip.pending { color: var(--muted); }
  .isp-name { font-size: 17px; font-weight: 600; margin-top: 6px; }
  .isp-name.bad { color: var(--bad); font-size: 14px; font-weight: 600; }
  .isp-meta { color: var(--muted); font-size: 13px; margin-top: 6px; }
  .isp-flags { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
  .isp-foot { margin: 16px 0 0; }

  @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation: none !important; transition: none !important; }
  }
  @media (max-width: 640px) {
    .page { padding: 16px; }
    .appbar-inner { padding: 10px 16px; gap: 10px; }
    .brand-version, .live-text, .appbar .brand-name, #controlStateText { display: none; }
    #unlockBtn, #logoutBtn { font-size: 0; gap: 0; width: 34px; padding: 0; justify-content: center; }
    .toolbar .segmented { max-width: 100%; overflow-x: auto; scrollbar-width: none; }
    .segmented button { flex: none; }
    .top-row .btn-vpn { height: 34px; }
    .top-row .manage { font-size: 0; gap: 0; width: 34px; height: 34px; padding: 0; justify-content: center; opacity: 1; }
    .top-row .manage svg { width: 16px; height: 16px; }
    .top-item { padding: 9px 4px; gap: 10px; }
    .card { padding: 16px 14px; }
    .usage-chart svg { height: 72px; }
    dialog.dialog .limit-grid { grid-template-columns: 1fr; gap: 0; }
    .m-row { flex-direction: column; align-items: stretch; }
    .router-name { font-size: 24px; }
    .toolbar-end { margin-left: 0; }
  }
</style>
</head>
<body>

<svg width="0" height="0" style="position:absolute" aria-hidden="true">
  <symbol id="i-search" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7" fill="none" stroke="currentColor" stroke-width="2"/><path d="m20 20-3.5-3.5" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></symbol>
  <symbol id="i-refresh" viewBox="0 0 24 24"><path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></symbol>
  <symbol id="i-download" viewBox="0 0 24 24"><path d="M12 4v11m0 0-4.5-4.5M12 15l4.5-4.5M5 20h14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></symbol>
  <symbol id="i-logout" viewBox="0 0 24 24"><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 16l-4-4 4-4M6 12h10" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></symbol>
  <symbol id="i-sun" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></symbol>
  <symbol id="i-moon" viewBox="0 0 24 24"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5Z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></symbol>
  <symbol id="i-router" viewBox="0 0 24 24"><rect x="3" y="13" width="18" height="7" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M7 16.5h.01M11 16.5h.01M12 13V9m-4-3a5.7 5.7 0 0 1 8 0" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></symbol>
  <symbol id="i-alert" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 7.5v5.5M12 16.5h.01" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></symbol>
  <symbol id="i-lock" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3" fill="none" stroke="currentColor" stroke-width="2"/></symbol>
  <symbol id="i-x" viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/></symbol>
  <symbol id="i-unlock" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 11V8a4 4 0 0 1 7.5-2" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></symbol>
  <symbol id="i-sliders" viewBox="0 0 24 24"><path d="M4 7h10M18 7h2M4 17h4M12 17h8" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="16" cy="7" r="2" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="10" cy="17" r="2" fill="none" stroke="currentColor" stroke-width="2"/></symbol>
  <symbol id="i-gauge" viewBox="0 0 24 24"><path d="M4.5 17a8 8 0 1 1 15 0" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><path d="m12 15 3.5-5" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></symbol>
  <symbol id="i-mark" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="var(--btn-ink)"/><path d="M7 20h4l3-9 4 13 3-8h4" fill="none" stroke="var(--rx)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></symbol>
</svg>

<!-- ==================== Sign-in and discovery ==================== -->
<main id="loginView" class="signin hidden">
  <div class="signin-top">
    <div class="brand">
      <svg class="brand-mark" aria-hidden="true"><use href="#i-mark"/></svg>
      <span class="brand-name">MikroTik Monitor</span>
      <span class="brand-version">v__APP_VERSION__</span>
    </div>
    <button type="button" class="btn btn-quiet btn-icon theme-toggle" aria-label="Switch color theme"><svg><use href="#i-moon"/></svg></button>
  </div>

  <div class="signin-grid">
    <section class="panel panel-pad" aria-labelledby="discoverTitle">
      <div class="panel-head">
        <div>
          <h2 id="discoverTitle">Routers on this network</h2>
          <p class="lede">MikroTik devices that announce themselves on your local network appear here. Select one to use its address.</p>
        </div>
        <button type="button" id="probeBtn" class="btn"><svg><use href="#i-refresh"/></svg>Scan again</button>
      </div>
      <div id="discoveryWarn" class="alert alert-warn hidden" role="status"></div>
      <div id="routerList" class="router-list" aria-live="polite">
        <div class="empty"><span class="scan-pulse"></span>Looking for routers…</div>
      </div>
    </section>

    <section class="panel panel-pad signin-form-panel" aria-labelledby="signinTitle">
      <h2 id="signinTitle">Connect to a router</h2>
      <p class="lede">Uses the RouterOS v7 REST API.</p>
      <div id="loginError" class="alert alert-error hidden" role="alert"></div>

      <form id="loginForm" novalidate>
        <div class="field">
          <label for="hostInput">Router address</label>
          <div class="address-row">
            <select id="protoInput" class="select" aria-label="Protocol">
              <option value="https" selected>HTTPS</option>
              <option value="http">HTTP</option>
            </select>
            <input type="text" id="hostInput" class="input" value="__DEFAULT_ROUTER_HOST__" placeholder="192.168.88.1" autocomplete="off" spellcheck="false" required />
            <input type="number" id="portInput" class="input num" value="443" min="1" max="65535" aria-label="Port" required />
          </div>
        </div>
        <div class="field">
          <label for="userInput">Username</label>
          <input type="text" id="userInput" class="input" value="__DEFAULT_ROUTER_USER__" autocomplete="username" spellcheck="false" required />
        </div>
        <div class="field">
          <label for="passInput">Password</label>
          <div class="password-wrap">
            <input type="password" id="passInput" class="input" autocomplete="current-password" />
            <button type="button" id="passToggle" class="btn btn-quiet" aria-pressed="false">Show</button>
          </div>
        </div>
        <label class="check hidden" id="rememberRow">
          <input type="checkbox" id="rememberInput" checked />
          <span>Connect automatically when the app starts<small>The password is stored encrypted on this device.</small></span>
        </label>
        <button type="submit" id="loginSubmitBtn" class="btn btn-primary btn-block">Connect</button>
      </form>
      <p class="form-note"><svg aria-hidden="true"><use href="#i-lock"/></svg><span>A read-only router user is enough for monitoring. Speed limits and disconnecting devices ask separately for a user that can make changes.</span></p>
    </section>
  </div>
</main>

<!-- ==================== Dashboard ==================== -->
<div id="dashboardView" class="hidden">
  <header class="appbar">
    <div class="appbar-inner">
      <div class="brand">
        <svg class="brand-mark" aria-hidden="true"><use href="#i-mark"/></svg>
        <span class="brand-name">MikroTik Monitor</span>
        <span class="brand-version">v__APP_VERSION__</span>
      </div>
      <div class="appbar-spacer"></div>
      <span id="liveStatus" class="live" data-state="busy" role="status"><span class="live-dot"></span><span class="live-text" id="liveText">Connecting…</span></span>
      <select id="refreshInterval" class="select select-compact" aria-label="Refresh interval">
        <option value="0">Paused</option>
        <option value="5000" selected>Every 5 s</option>
        <option value="15000">Every 15 s</option>
        <option value="30000">Every 30 s</option>
      </select>
      <button type="button" id="refreshBtn" class="btn btn-icon" aria-label="Refresh now" title="Refresh now"><svg><use href="#i-refresh"/></svg></button>
      <button type="button" class="btn btn-icon theme-toggle" aria-label="Switch color theme" title="Switch color theme"><svg><use href="#i-moon"/></svg></button>
      <span id="controlState" class="control-state hidden" role="status"><svg aria-hidden="true"><use href="#i-unlock"/></svg><span id="controlStateText"></span><button type="button" id="lockBtn" class="btn btn-quiet btn-sm">Lock</button></span>
      <button type="button" id="unlockBtn" class="btn" title="Unlock speed limits and disconnecting devices" aria-label="Unlock controls"><svg><use href="#i-lock"/></svg>Unlock controls</button>
      <button type="button" id="logoutBtn" class="btn" aria-label="Disconnect from router" title="Disconnect from router"><svg><use href="#i-logout"/></svg>Disconnect</button>
    </div>
  </header>

  <main class="page">
    <section class="router-head" aria-label="Router">
      <div>
        <h1 class="router-name" id="routerTitle">Router</h1>
        <div class="router-sub" id="routerSub"></div>
      </div>
      <div class="vitals">
        <div class="vital">
          <div class="vital-label">CPU <span id="cpuCores"></span></div>
          <div class="vital-value num" id="cpuValue">—</div>
          <div class="meter" id="cpuMeter"><i></i></div>
        </div>
        <div class="vital">
          <div class="vital-label">Memory <span id="memDetail" class="num"></span></div>
          <div class="vital-value num" id="memValue">—</div>
          <div class="meter" id="memMeter"><i></i></div>
        </div>
        <div class="vital">
          <div class="vital-label">Devices online</div>
          <div class="vital-value num" id="onlineValue">—</div>
          <div class="meter" id="onlineMeter"><i></i></div>
        </div>
      </div>
    </section>

    <div id="dashError" class="alert alert-error hidden" role="alert"></div>

    <nav class="tabs" role="tablist" aria-label="Sections">
      <button type="button" role="tab" data-tab="overview" aria-selected="true">Overview</button>
      <button type="button" role="tab" data-tab="alerts" aria-selected="false">Alerts <span class="tab-badge hidden" id="alertBadge"></span></button>
      <button type="button" role="tab" data-tab="wan" aria-selected="false">WAN</button>
      <button type="button" role="tab" data-tab="logs" aria-selected="false">Logs</button>
      <button type="button" role="tab" data-tab="firewall" aria-selected="false">Firewall</button>
      <button type="button" role="tab" data-tab="tools" aria-selected="false">Tools</button>
    </nav>

    <div class="tab-page" data-page="overview">
    <section class="overview">
      <div class="card" aria-labelledby="usageTitle">
        <div class="card-head">
          <h2 class="section-title" id="usageTitle">Internet usage</h2>
          <div class="card-tools">
            <select id="wanSelect" class="select select-compact" aria-label="Interface counted as internet" title="Interface counted as internet"></select>
            <button type="button" id="usageResetBtn" class="btn btn-quiet">Reset</button>
          </div>
        </div>
        <div class="usage-stats">
          <div class="ustat ustat-main">
            <div class="ustat-label">Downloaded today</div>
            <div class="ustat-down"><span class="arrow" aria-hidden="true">↓</span><b class="num" id="uTodayRx">—</b></div>
            <div class="ustat-up num">↑ <b id="uTodayTx">—</b> <span>uploaded</span></div>
          </div>
          <div class="ustat">
            <div class="ustat-label" id="uMonthLabel">This month</div>
            <div class="ustat-down"><span class="arrow" aria-hidden="true">↓</span><b class="num" id="uMonthRx">—</b></div>
            <div class="ustat-up num">↑ <b id="uMonthTx">—</b></div>
          </div>
          <div class="ustat">
            <div class="ustat-label" id="uTotalLabel">Since reset</div>
            <div class="ustat-down"><span class="arrow" aria-hidden="true">↓</span><b class="num" id="uTotalRx">—</b></div>
            <div class="ustat-up num">↑ <b id="uTotalTx">—</b></div>
          </div>
        </div>
        <div class="usage-chart" id="usageChart" aria-label="Download and upload for the last 14 days"></div>
        <div class="usage-note"><span id="usageNote"></span><button type="button" id="usageRecBtn" class="btn btn-sm hidden"></button></div>
      </div>

      <div class="card" aria-labelledby="topTitle">
        <div class="card-head">
          <h2 class="section-title" id="topTitle">Top 5 devices</h2>
          <div class="segmented small" role="group" aria-label="Rank devices by">
            <button type="button" data-top="speed" aria-pressed="true">Speed now</button>
            <button type="button" data-top="today" aria-pressed="false">Data today</button>
          </div>
        </div>
        <ol class="top-list" id="topList"></ol>
      </div>
    </section>

    <section class="section" aria-labelledby="portsTitle">
      <div class="section-head">
        <h2 class="section-title" id="portsTitle">Interfaces<span class="count num" id="portCount"></span></h2>
        <div class="legend"><span><i class="l-rx"></i>Download (Rx)</span><span><i class="l-tx"></i>Upload (Tx)</span><span class="section-hint">Select an interface to filter devices</span></div>
      </div>
      <div id="ifaceGrid" class="ports"></div>
    </section>

    <section class="section" aria-labelledby="devicesTitle">
      <div class="section-head">
        <h2 class="section-title" id="devicesTitle">Devices<span class="count num" id="deviceCount"></span></h2>
      </div>
      <div class="toolbar">
        <div class="search">
          <svg aria-hidden="true"><use href="#i-search"/></svg>
          <input type="search" id="searchInput" class="input" placeholder="Search name, IP, MAC, vendor or port" aria-label="Search devices" spellcheck="false" />
          <span class="kbd" aria-hidden="true">/</span>
        </div>
        <div class="segmented" role="group" aria-label="Filter devices">
          <button type="button" data-filter="ALL" aria-pressed="true">All <span class="n" id="countAll">0</span></button>
          <button type="button" data-filter="ONLINE" aria-pressed="false">Online <span class="n" id="countOnline">0</span></button>
          <button type="button" data-filter="STATIC" aria-pressed="false">Static <span class="n" id="countStatic">0</span></button>
          <button type="button" data-filter="DHCP" aria-pressed="false">DHCP <span class="n" id="countDhcp">0</span></button>
          <button type="button" data-filter="MANAGED" aria-pressed="false" title="Devices with a speed limit, blocked apps, the VPN, or disconnected">Managed <span class="n" id="countManaged">0</span></button>
        </div>
        <span id="portChip"></span>
        <div class="toolbar-end">
          <button type="button" id="resetColsBtn" class="btn btn-quiet">Reset columns</button>
          <button type="button" id="exportBtn" class="btn"><svg><use href="#i-download"/></svg>Export CSV</button>
        </div>
      </div>

      <div class="table-wrap">
        <table id="deviceTable">
          <colgroup id="deviceColGroup">
            <col data-col="status" /><col data-col="name" /><col data-col="ip" /><col data-col="mac" />
            <col data-col="vendor" /><col data-col="port" /><col data-col="speed" /><col data-col="bandwidth" />
            <col data-col="type" /><col data-col="last_seen" /><col data-col="actions" />
          </colgroup>
          <thead>
            <tr>
              <th data-col="status" tabindex="0" aria-sort="none">Status<span class="sort-icon" aria-hidden="true"></span></th>
              <th data-col="name" tabindex="0" aria-sort="none">Device<span class="sort-icon" aria-hidden="true"></span></th>
              <th data-col="ip" tabindex="0" aria-sort="none">IP address<span class="sort-icon" aria-hidden="true"></span></th>
              <th data-col="mac" tabindex="0" aria-sort="none">MAC address<span class="sort-icon" aria-hidden="true"></span></th>
              <th data-col="vendor" tabindex="0" aria-sort="none">Vendor<span class="sort-icon" aria-hidden="true"></span></th>
              <th data-col="port" tabindex="0" aria-sort="none">Interface<span class="sort-icon" aria-hidden="true"></span></th>
              <th data-col="speed" tabindex="0" aria-sort="none" title="Current download and upload speed">Speed<span class="sort-icon" aria-hidden="true"></span></th>
              <th data-col="bandwidth" tabindex="0" aria-sort="none" title="Data downloaded and uploaded today">Data today<span class="sort-icon" aria-hidden="true"></span></th>
              <th data-col="type" tabindex="0" aria-sort="none">Addressing<span class="sort-icon" aria-hidden="true"></span></th>
              <th data-col="last_seen" tabindex="0" aria-sort="none">Last seen<span class="sort-icon" aria-hidden="true"></span></th>
              <th class="th-actions"><span class="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody id="deviceBody"></tbody>
        </table>
      </div>
      <div class="footnote">
        <span id="trafficSource"></span>
        <span>Data today per device is estimated from its measured speed while this app is running.</span>
        <span>Last seen shows the DHCP lease's last activity, or time left on the lease.</span>
      </div>
    </section>
    </div>

    <!-- ==================== Alerts ==================== -->
    <div class="tab-page" data-page="alerts" hidden>
      <div class="grid-2">
        <div class="stack">
          <section class="card" aria-labelledby="alActiveTitle">
            <div class="card-head"><h2 class="section-title" id="alActiveTitle">Active alerts<span class="count num" id="alertActiveCount"></span></h2></div>
            <div id="alertActive"></div>
          </section>
          <section class="card" aria-labelledby="alHistTitle">
            <div class="card-head">
              <h2 class="section-title" id="alHistTitle">History</h2>
              <button type="button" class="btn btn-quiet btn-sm" id="alertClearBtn">Clear history</button>
            </div>
            <div class="table-wrap"><table class="data-table"><thead><tr><th>Started</th><th>Alert</th><th>Status</th></tr></thead><tbody id="alertHistory"></tbody></table></div>
          </section>
        </div>
        <div class="stack">
          <section class="card" aria-labelledby="chTitle">
            <div class="card-head">
              <h2 class="section-title" id="chTitle">Notification channels</h2>
              <button type="button" class="btn btn-sm" id="channelAddBtn">Add channel</button>
            </div>
            <p class="note">Alerts are checked and sent while this app is running. Keep the app open, or run it with <code>--serve</code> on an always-on PC, to get them around the clock.</p>
            <div id="channelList"></div>
          </section>
          <section class="card" aria-labelledby="rulesTitle">
            <div class="card-head"><h2 class="section-title" id="rulesTitle">Alert rules</h2></div>
            <form id="rulesForm" novalidate>
              <div id="rulesError" class="alert alert-error hidden" role="alert"></div>
              <div class="form-grid">
                <div class="field"><label for="ruleCpu">High CPU at (%)</label><input id="ruleCpu" type="number" class="input num" min="1" max="100" /></div>
                <div class="field"><label for="ruleLoss">Ping loss at (%)</label><input id="ruleLoss" type="number" class="input num" min="1" max="100" /></div>
                <div class="field"><label for="ruleHold">Hold time (s)</label><input id="ruleHold" type="number" class="input num" min="0" max="3600" /></div>
              </div>
              <div class="form-grid">
                <div class="field"><label for="rulePing">Ping target</label><input id="rulePing" type="text" class="input" spellcheck="false" /></div>
                <div class="field"><label>&nbsp;</label><label class="check" style="margin:8px 0 0"><input type="checkbox" id="rulePingOn" /><span>Ping it every 10 s</span></label></div>
              </div>
              <div class="field">
                <label>Watch interfaces for link loss</label>
                <div class="radio-row">
                  <label><input type="radio" name="watchMode" value="auto" /> Automatic</label>
                  <label><input type="radio" name="watchMode" value="custom" /> Choose</label>
                </div>
                <p class="note" style="margin:6px 0 0" id="watchHint">Automatic watches Ethernet, SFP, PPPoE, LTE and VPN interfaces once they have been up.</p>
                <div class="check-list" id="watchList"></div>
              </div>
              <div class="dialog-actions"><button type="submit" class="btn btn-primary" id="rulesSave">Save rules</button></div>
            </form>
          </section>
        </div>
      </div>
    </div>

    <!-- ==================== WAN ==================== -->
    <div class="tab-page" data-page="wan" hidden>
      <section class="card isp-card" aria-labelledby="ispTitle">
        <div class="card-head">
          <h2 class="section-title" id="ispTitle">Internet provider</h2>
          <button type="button" class="btn btn-sm" id="ispAgain">Check again</button>
        </div>
        <div class="isp-grid">
          <div>
            <div class="isp-ip num pending" id="ispIp">Checking…</div>
            <div class="isp-name" id="ispName"></div>
            <div class="isp-meta" id="ispMeta"></div>
            <div class="isp-flags" id="ispFlags"></div>
          </div>
          <dl class="kv" id="ispDet"></dl>
        </div>
        <p class="note isp-foot">The provider and location come from ip-api.com, reached over plain HTTP, so treat them as reported rather than proven. Asking means telling that service your router's public IP address, which it needs in order to answer. The app checks at most every six hours, or when the address changes.</p>
      </section>
      <section class="card vpn-card hidden" id="vpnCard" aria-labelledby="vpnTitle">
        <div class="card-head"><h2 class="section-title" id="vpnTitle">VPN</h2><span id="vpnPill"></span></div>
        <div id="vpnAllWarn" class="alert alert-warn hidden" role="status"><svg aria-hidden="true"><use href="#i-alert"/></svg><span>Every device is using the VPN, not only the ones you chose: the VPN server added its own routes. In WinBox, open the VPN client interface and set Route No Pull to yes.</span></div>
        <p class="note" id="vpnUsers"></p>
        <h3 class="vpn-sub">Bypass VPN</h3>
        <p class="note">These sites always use your normal connection, even on devices with the VPN on. Add local sites that only work inside your provider. A site name is added as the address ranges it uses now.</p>
        <div id="vpnDirect"></div>
        <form id="vpnDirectForm" class="vpn-form"><input class="input" id="vpnDirectInput" type="text" autocomplete="off" spellcheck="false" placeholder="example.com or 203.0.113.0/24" aria-label="Site, IP address or range" /><button type="submit" class="btn" id="vpnDirectAdd">Add</button></form>
      </section>
      <div class="grid-2">
        <section class="card" aria-labelledby="wanTitle">
          <div class="card-head"><h2 class="section-title" id="wanTitle">Internet connection</h2><span id="wanPill"></span></div>
          <dl class="kv" id="wanInfo"></dl>
        </section>
        <section class="card" aria-labelledby="pingTitle">
          <div class="card-head"><h2 class="section-title" id="pingTitle">Latency</h2><button type="button" class="btn btn-quiet btn-sm" data-goto="alerts">Change target</button></div>
          <div id="pingError" class="alert alert-warn hidden" role="status"></div>
          <div class="stat-row">
            <div><small>Now</small><b id="pingNow">—</b></div>
            <div><small>Average (1 h)</small><b id="pingAvg">—</b></div>
            <div><small>Packet loss (1 h)</small><b id="pingLoss">—</b></div>
          </div>
          <div class="ping-chart" id="pingChart"></div>
          <div class="chart-axis"><span id="pingFrom"></span><span id="pingLegend"></span><span>Now</span></div>
        </section>
      </div>
    </div>

    <!-- ==================== Logs ==================== -->
    <div class="tab-page" data-page="logs" hidden>
      <div class="toolbar">
        <div class="search">
          <svg aria-hidden="true"><use href="#i-search"/></svg>
          <input type="search" id="logSearch" class="input" placeholder="Search the router log" aria-label="Search the router log" spellcheck="false" />
        </div>
        <select id="logTopic" class="select select-compact" aria-label="Topic"><option value="">All topics</option></select>
        <label class="check" style="margin:0"><input type="checkbox" id="logLive" checked /><span>Follow live</span></label>
        <span class="muted" id="logCount"></span>
      </div>
      <div class="table-wrap tall"><table class="data-table"><thead><tr><th>Time</th><th>Topics</th><th>Message</th></tr></thead><tbody id="logBody"></tbody></table></div>
    </div>

    <!-- ==================== Firewall ==================== -->
    <div class="tab-page" data-page="firewall" hidden>
      <div class="toolbar">
        <div class="segmented" role="group" aria-label="Firewall table">
          <button type="button" data-fw="filter" aria-pressed="true">Filter <span class="n" id="fwCountFilter"></span></button>
          <button type="button" data-fw="nat" aria-pressed="false">NAT <span class="n" id="fwCountNat"></span></button>
          <button type="button" data-fw="lists" aria-pressed="false">Address lists <span class="n" id="fwCountLists"></span></button>
        </div>
        <div class="search">
          <svg aria-hidden="true"><use href="#i-search"/></svg>
          <input type="search" id="fwSearch" class="input" placeholder="Search rules" aria-label="Search rules" spellcheck="false" />
        </div>
        <div class="toolbar-end">
          <span class="muted">Read-only. Change rules in WinBox or WebFig.</span>
          <button type="button" id="fwRefresh" class="btn btn-icon" aria-label="Reload firewall" title="Reload"><svg><use href="#i-refresh"/></svg></button>
        </div>
      </div>
      <div class="table-wrap tall"><table class="data-table"><thead id="fwHead"></thead><tbody id="fwBody"></tbody></table></div>
    </div>

    <!-- ==================== Tools ==================== -->
    <div class="tab-page" data-page="tools" hidden>
      <section class="card">
        <form id="toolForm" class="tool-form" novalidate>
          <div class="segmented" role="group" aria-label="Tool">
            <button type="button" data-tool="ping" aria-pressed="true">Ping</button>
            <button type="button" data-tool="traceroute" aria-pressed="false">Traceroute</button>
          </div>
          <div class="field grow"><label for="toolAddr">Address</label><input id="toolAddr" class="input" value="1.1.1.1" spellcheck="false" /></div>
          <div class="field" id="toolCountField"><label for="toolCount">Count</label><input id="toolCount" type="number" class="input num" value="4" min="1" max="20" /></div>
          <button type="submit" class="btn btn-primary" id="toolRun">Run</button>
        </form>
        <p class="note" style="margin:0">Runs on the router, so it shows the router's own view of the network. Results appear when the run finishes. The router user needs the "test" policy.</p>
        <div id="toolError" class="alert alert-error hidden" role="alert" style="margin-top:14px"></div>
        <div class="tool-summary" id="toolSummary"></div>
        <div class="table-wrap"><table class="data-table"><thead id="toolHead"></thead><tbody id="toolBody"></tbody></table></div>
      </section>
    </div>
  </main>
</div>

<!-- ==================== Notification channel ==================== -->
<dialog id="channelDialog" class="dialog dialog-wide" aria-labelledby="channelTitle">
  <form class="dialog-body" id="channelForm" novalidate>
    <div class="dialog-head">
      <h2 id="channelTitle">Add notification channel</h2>
      <button type="button" class="btn btn-quiet btn-icon" data-close aria-label="Close"><svg><use href="#i-x"/></svg></button>
    </div>
    <div id="channelError" class="alert alert-error hidden" role="alert"></div>
    <div id="channelOk" class="alert alert-warn hidden" role="status" style="background:var(--ok-soft);color:var(--ok);border-color:transparent"></div>
    <div class="field"><label for="chName">Name</label><input id="chName" class="input" maxlength="60" placeholder="My phone" /></div>
    <div class="field">
      <label for="chUrl">Channel URL</label>
      <input id="chUrl" class="input" spellcheck="false" autocomplete="off" placeholder="ntfys://ntfy.sh/my-router-alerts" />
      <details class="help"><summary>Supported URL formats</summary><ul class="help-list" id="chFormats"></ul></details>
    </div>
    <div class="field">
      <label>Send these alerts</label>
      <div class="check-list" id="chTypes"></div>
    </div>
    <label class="check"><input type="checkbox" id="chEnabled" checked /><span>Channel is on</span></label>
    <div class="dialog-actions">
      <button type="button" id="chDelete" class="btn btn-danger hidden">Delete</button>
      <span style="flex:1"></span>
      <button type="button" id="chTest" class="btn">Send test</button>
      <button type="submit" id="chSave" class="btn btn-primary">Save channel</button>
    </div>
  </form>
</dialog>

<!-- ==================== Unlock device controls ==================== -->
<dialog id="unlockDialog" class="dialog" aria-labelledby="unlockTitle">
  <form class="dialog-body" id="unlockForm" novalidate>
    <h2 id="unlockTitle">Unlock device controls</h2>
    <p class="lede">Speed limits and disconnecting devices change the router's settings, so they need a router user that can write. This password is kept in memory only, and controls lock again after 30 minutes without changes.</p>
    <div id="unlockError" class="alert alert-error hidden" role="alert"></div>
    <div class="field">
      <label for="wUser">Router username</label>
      <input type="text" id="wUser" class="input" autocomplete="off" spellcheck="false" />
    </div>
    <div class="field">
      <label for="wPass">Password</label>
      <input type="password" id="wPass" class="input" autocomplete="off" />
    </div>
    <div class="dialog-actions">
      <button type="button" class="btn" data-close>Cancel</button>
      <button type="submit" class="btn btn-primary" id="unlockSubmit">Unlock</button>
    </div>
  </form>
</dialog>

<!-- ==================== Manage one device ==================== -->
<dialog id="manageDialog" class="dialog dialog-wide" aria-labelledby="mTitle">
  <div class="dialog-body">
    <div class="dialog-head">
      <div>
        <h2 id="mTitle">Device</h2>
        <div class="dialog-sub num" id="mSub"></div>
      </div>
      <button type="button" class="btn btn-quiet btn-icon" data-close aria-label="Close"><svg><use href="#i-x"/></svg></button>
    </div>
    <div id="manageError" class="alert alert-error hidden" role="alert"></div>

    <section class="m-block">
      <div class="m-row">
        <div>
          <h3>Internet access</h3>
          <p id="mAccessText"></p>
        </div>
        <button type="button" id="mBlockBtn" class="btn"></button>
      </div>
    </section>

    <section class="m-block" id="mVpnBlock">
      <div class="m-row">
        <div>
          <h3>VPN</h3>
          <p id="mVpnText"></p>
        </div>
        <button type="button" id="mVpnBtn" class="btn"></button>
      </div>
      <p class="m-hint" id="mVpnHint"></p>
    </section>

    <section class="m-block">
      <h3>Speed limit</h3>
      <p id="mLimitText"></p>
      <div class="limit-grid">
        <div class="field">
          <label for="mDown">Download limit (Mbps)</label>
          <input type="number" id="mDown" class="input num" min="0" step="0.5" placeholder="No limit" />
        </div>
        <div class="field">
          <label for="mUp">Upload limit (Mbps)</label>
          <input type="number" id="mUp" class="input num" min="0" step="0.5" placeholder="No limit" />
        </div>
      </div>
      <div class="presets" role="group" aria-label="Quick limits">
        <span>Quick limits:</span>
        <button type="button" data-preset="1,0.5">1 Mbps</button>
        <button type="button" data-preset="5,2">5 Mbps</button>
        <button type="button" data-preset="10,5">10 Mbps</button>
        <button type="button" data-preset="25,10">25 Mbps</button>
        <button type="button" data-preset="50,20">50 Mbps</button>
      </div>
      <div class="dialog-actions">
        <button type="button" id="mRemoveLimit" class="btn btn-quiet">Remove limit</button>
        <button type="button" id="mApplyLimit" class="btn btn-primary"><svg><use href="#i-gauge"/></svg>Apply limit</button>
      </div>
    </section>

    <section class="m-block">
      <h3>Blocked apps</h3>
      <p id="mAppsText"></p>
      <div class="app-grid" id="mApps" role="group" aria-label="Apps to block on this device"></div>
      <p class="m-hint" id="mAppsNote"></p>
      <div class="dialog-actions">
        <button type="button" id="mAppsClear" class="btn btn-quiet">Allow all apps</button>
        <button type="button" id="mAppsSave" class="btn btn-primary">Save app blocks</button>
      </div>
    </section>

    <p class="m-note"><svg aria-hidden="true"><use href="#i-alert"/></svg><span>Changes apply right away: the device's open connections restart so the new setting takes effect. The router keeps them until you change them here or remove the "mtmon" entries in WinBox.</span></p>
  </div>
</dialog>
<div id="toast" class="toast hidden" role="status" aria-live="polite"></div>

<script>
"use strict";

/* ---------------- State ---------------- */
const $ = (id) => document.getElementById(id);
const HISTORY_LEN = 45;
const COL_STORAGE_KEY = "mtmon-col-widths-v6";
const SORT_STORAGE_KEY = "mtmon-sort-v6";
const DEFAULT_COL_WIDTHS = {
  status: 104, name: 220, ip: 140, mac: 158, vendor: 160,
  port: 150, speed: 190, bandwidth: 190, type: 118, last_seen: 120, actions: 182,
};

const state = {
  devices: [], interfaces: [], router: {},
  filter: "ALL", port: "", query: "",
  sortCol: "ip", sortAsc: true,
  history: {}, visibleRows: [],
  lastOk: 0, lastError: "", inFlight: false,
  dashTimer: null, discoverTimer: null, tickTimer: null,
  selectedMac: "", justResized: false,
  usage: null, topMode: "speed", appMode: false,
  control: { unlocked: false }, manageKey: "", pendingManage: "", pendingVpn: "", vpnBusy: new Set(),
};
try { state.topMode = localStorage.getItem("mtmon-top-mode") === "today" ? "today" : "speed"; } catch (e) {}

try {
  const s = JSON.parse(localStorage.getItem(SORT_STORAGE_KEY) || "null");
  if (s && s.col) { state.sortCol = s.col; state.sortAsc = !!s.asc; }
} catch (e) {}

/* ---------------- Formatting ---------------- */
function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function formatBps(bps) {
  const n = Number(bps) || 0;
  if (n >= 1e9) return (n / 1e9).toFixed(2) + " Gbps";
  if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e8 ? 0 : 1) + " Mbps";
  if (n >= 1e3) return (n / 1e3).toFixed(n >= 1e5 ? 0 : 1) + " kbps";
  return n + " bps";
}
function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0, v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v : v.toFixed(v >= 100 ? 0 : 1)) + " " + units[i];
}
function formatUptime(s) {
  // RouterOS gives e.g. "3w2d04:05:06" or "2d3h4m5s"; show the two largest units.
  if (!s) return "—";
  const m = /^(?:(\d+)w)?(?:(\d+)d)?(?:(\d+):(\d+):(\d+))?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/.exec(s);
  if (!m) return s;
  const w = +m[1] || 0, d = +m[2] || 0, h = +(m[3] || m[6] || 0), min = +(m[4] || m[7] || 0);
  const days = w * 7 + d;
  if (days) return `${days}d ${h}h`;
  if (h) return `${h}h ${min}m`;
  return `${min}m`;
}
function ipToNum(ip) {
  const parts = (ip || "").split(".");
  if (parts.length !== 4) return Number.MAX_SAFE_INTEGER;
  return parts.reduce((acc, o) => acc * 256 + (parseInt(o, 10) || 0), 0);
}
function durationToSec(str) {
  if (!str || str === "—") return Number.MAX_SAFE_INTEGER;
  let total = 0, m;
  const re = /(\d+)([wdhms])/g;
  const mult = { w: 604800, d: 86400, h: 3600, m: 60, s: 1 };
  while ((m = re.exec(str)) !== null) total += parseInt(m[1], 10) * mult[m[2]];
  return total;
}
function relTime(ts) {
  const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (s < 5) return "just now";
  if (s < 60) return `${s} s ago`;
  return `${Math.floor(s / 60)} min ago`;
}

/* ---------------- Theme ---------------- */
function applyThemeIcon() {
  const dark = document.documentElement.dataset.theme === "dark";
  document.querySelectorAll(".theme-toggle use").forEach(u => u.setAttribute("href", dark ? "#i-sun" : "#i-moon"));
  document.querySelectorAll(".theme-toggle").forEach(b => b.setAttribute("aria-label", dark ? "Use light theme" : "Use dark theme"));
}
document.querySelectorAll(".theme-toggle").forEach(btn => btn.addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("mtmon-theme", next); } catch (e) {}
  applyThemeIcon();
}));
applyThemeIcon();

/* ---------------- API helper ---------------- */
// Inside the Android app there is no HTTP server: requests go to the native
// backend through the MTBridge interface and come back via window.__mtResolve.
const NATIVE = window.MTBridge || null;
const nativePending = {};
let nativeSeq = 0;
window.__mtResolve = (id, status, text) => {
  const done = nativePending[id];
  if (done) { delete nativePending[id]; done({ status, text }); }
};
function nativeRequest(path, options) {
  return new Promise(resolve => {
    const id = ++nativeSeq;
    nativePending[id] = resolve;
    NATIVE.request(id, options.method || "GET", path, options.body || "");
  });
}

async function api(path, options = {}) {
  let status, data = {};
  if (NATIVE) {
    const r = await nativeRequest(path, options);
    status = r.status;
    try { data = JSON.parse(r.text); } catch (e) {}
  } else {
    const res = await fetch(path, { credentials: "same-origin", ...options });
    status = res.status;
    try { data = await res.json(); } catch (e) {}
  }
  if (status < 200 || status >= 300) {
    const err = new Error(data.error || `Request failed (HTTP ${status}).`);
    err.status = status;
    err.data = data;
    throw err;
  }
  return data;
}

/* ---------------- Column resizing ---------------- */
function applySavedColumnWidths() {
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem(COL_STORAGE_KEY) || "{}"); } catch (e) {}
  document.querySelectorAll("#deviceColGroup col").forEach(col => {
    const width = saved[col.dataset.col] || DEFAULT_COL_WIDTHS[col.dataset.col] || 140;
    col.style.width = (col.dataset.col === "actions" ? Math.max(width, DEFAULT_COL_WIDTHS.actions) : width) + "px";
  });
}
function saveColumnWidths() {
  const widths = {};
  document.querySelectorAll("#deviceColGroup col").forEach(col => {
    const w = parseInt(col.style.width, 10);
    if (w >= 50) widths[col.dataset.col] = w;
  });
  try { localStorage.setItem(COL_STORAGE_KEY, JSON.stringify(widths)); } catch (e) {}
}
function initResizableColumns() {
  applySavedColumnWidths();
  const cols = document.querySelectorAll("#deviceColGroup col");
  document.querySelectorAll("#deviceTable thead th").forEach((th, idx) => {
    const col = cols[idx];
    if (!col) return;
    const handle = document.createElement("span");
    handle.className = "col-resizer";
    handle.title = "Drag to resize. Double-click to reset.";
    handle.setAttribute("aria-hidden", "true");
    th.appendChild(handle);

    let startX = 0, startW = 0;
    const clientX = (e) => (e.touches ? e.touches[0].clientX : e.clientX);
    const move = (e) => { col.style.width = Math.max(60, startW + clientX(e) - startX) + "px"; };
    const up = () => {
      handle.classList.remove("resizing");
      document.body.classList.remove("col-resizing");
      ["mousemove", "touchmove"].forEach(t => document.removeEventListener(t, move));
      ["mouseup", "touchend"].forEach(t => document.removeEventListener(t, up));
      saveColumnWidths();
      setTimeout(() => { state.justResized = false; }, 50);
    };
    const start = (e) => {
      e.stopPropagation(); e.preventDefault();
      state.justResized = true;
      startX = clientX(e);
      startW = th.getBoundingClientRect().width;
      handle.classList.add("resizing");
      document.body.classList.add("col-resizing");
      document.addEventListener("mousemove", move);
      document.addEventListener("touchmove", move, { passive: false });
      document.addEventListener("mouseup", up);
      document.addEventListener("touchend", up);
    };
    handle.addEventListener("mousedown", start);
    handle.addEventListener("touchstart", start, { passive: false });
    handle.addEventListener("click", e => e.stopPropagation());
    handle.addEventListener("dblclick", e => {
      e.stopPropagation();
      col.style.width = (DEFAULT_COL_WIDTHS[col.dataset.col] || 140) + "px";
      saveColumnWidths();
    });
  });
  $("resetColsBtn").addEventListener("click", () => {
    try { localStorage.removeItem(COL_STORAGE_KEY); } catch (e) {}
    applySavedColumnWidths();
  });
}

/* ---------------- Interfaces ---------------- */
function recordHistory() {
  const seen = new Set();
  state.interfaces.forEach(i => {
    seen.add(i.name);
    const h = state.history[i.name] || (state.history[i.name] = { rx: [], tx: [] });
    h.rx.push(i.rx_bps || 0); h.tx.push(i.tx_bps || 0);
    if (h.rx.length > HISTORY_LEN) { h.rx.shift(); h.tx.shift(); }
  });
  Object.keys(state.history).forEach(k => { if (!seen.has(k)) delete state.history[k]; });
}

function sparkline(h) {
  const W = 240, H = 42, n = HISTORY_LEN;
  const svgOpen = `<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true">`;
  if (!h || h.rx.length < 2) return svgOpen + "</svg>";
  const max = Math.max(1000, ...h.rx, ...h.tx) * 1.1;
  // Short histories stretch across the card; once full, the trace scrolls left.
  const span = Math.max(1, Math.min(n, h.rx.length) - 1);
  const pts = arr => arr.map((v, i) => [W * i / span, H - 1 - (v / max) * (H - 4)]);
  const path = p => p.map((q, i) => (i ? "L" : "M") + q[0].toFixed(1) + " " + q[1].toFixed(1)).join("");
  const rx = pts(h.rx), tx = pts(h.tx);
  const area = path(rx) + `L${rx[rx.length - 1][0].toFixed(1)} ${H}L${rx[0][0].toFixed(1)} ${H}Z`;
  return `${svgOpen}<path class="a-rx" d="${area}"/><path class="l-rx" d="${path(rx)}"/><path class="l-tx" d="${path(tx)}"/></svg>`;
}

function renderInterfaces() {
  const grid = $("ifaceGrid");
  const focused = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.iface : null;
  $("portCount").textContent = state.interfaces.length ? String(state.interfaces.filter(i => i.running).length) + " up of " + state.interfaces.length : "";

  if (!state.interfaces.length) {
    grid.innerHTML = state.lastOk ? '<div class="empty">The router reported no monitored interfaces.</div>' : "";
    return;
  }
  grid.innerHTML = state.interfaces.map(i => `
    <button type="button" class="port ${i.running ? "" : "down"}" data-iface="${escapeHtml(i.name)}"
            aria-pressed="${state.port === i.name}" title="${i.running ? "Link up" : "Link down"}">
      <div class="port-top">
        <span class="dot ${i.running ? "dot-up" : ""}" aria-hidden="true"></span>
        <span class="port-name">${escapeHtml(i.name)}</span>
        <span class="port-type">${escapeHtml(i.type)}</span>
      </div>
      <div class="port-comment">${escapeHtml(i.comment)}</div>
      <div class="port-rates num">
        <span class="rate rate-rx"><small>Download</small><b>${formatBps(i.rx_bps)}</b></span>
        <span class="rate rate-tx"><small>Upload</small><b>${formatBps(i.tx_bps)}</b></span>
      </div>
      ${sparkline(state.history[i.name])}
    </button>`).join("");

  grid.querySelectorAll(".port").forEach(card => {
    card.addEventListener("click", () => setPortFilter(state.port === card.dataset.iface ? "" : card.dataset.iface));
    if (focused && card.dataset.iface === focused) card.focus({ preventScroll: true });
  });
}

function setPortFilter(name) {
  state.port = name;
  renderInterfaces();
  renderPortChip();
  renderTable();
}
function renderPortChip() {
  const el = $("portChip");
  if (!state.port) { el.innerHTML = ""; return; }
  el.innerHTML = `<span class="chip">Interface: ${escapeHtml(state.port)}<button type="button" id="clearPort" aria-label="Clear interface filter"><svg><use href="#i-x"/></svg></button></span>`;
  $("clearPort").addEventListener("click", () => setPortFilter(""));
}

/* ---------------- Devices table ---------------- */
function compareDevices(a, b) {
  let res;
  switch (state.sortCol) {
    case "ip": res = ipToNum(a.primary_ip) - ipToNum(b.primary_ip); break;
    case "speed": res = (a.rx_bps + a.tx_bps) - (b.rx_bps + b.tx_bps); break;
    case "bandwidth": res = (a.today_rx + a.today_tx) - (b.today_rx + b.today_tx); break;
    case "last_seen": res = durationToSec(a.last_seen) - durationToSec(b.last_seen); break;
    case "status": {
      const rank = { Online: 0, Stale: 1, Idle: 2, Blocked: 3 };
      res = (rank[a.status] ?? 3) - (rank[b.status] ?? 3);
      break;
    }
    default:
      res = String(a[state.sortCol] || "").localeCompare(String(b[state.sortCol] || ""), undefined, { numeric: true, sensitivity: "base" });
  }
  if (res === 0 && state.sortCol !== "ip") res = ipToNum(a.primary_ip) - ipToNum(b.primary_ip);
  return state.sortAsc ? res : -res;
}

function matchesFilters(d) {
  if (state.filter === "ONLINE" && d.status !== "Online") return false;
  if (state.filter === "STATIC" && !d.type.includes("Static")) return false;
  if (state.filter === "DHCP" && d.type !== "DHCP") return false;
  if (state.filter === "MANAGED" && !(d.blocked || d.limit || d.vpn || (d.apps && d.apps.length))) return false;
  if (state.port && d.raw_port !== state.port) return false;
  if (!state.query) return true;
  const q = state.query;
  return [d.name, d.ip, d.mac, d.vendor, d.port, d.type].some(v => String(v || "").toLowerCase().includes(q));
}

function vendorCell(v) {
  if (!v || v === "—") return '<span class="idle-val">—</span>';
  const cls = v.startsWith("Private") ? "vendor-private" : v.startsWith("Unknown") ? "vendor-unknown" : "";
  return `<span class="${cls}" title="${escapeHtml(v)}">${escapeHtml(v)}</span>`;
}

function trafficCell(rx, tx, fmt, max, emptyText) {
  if (!rx && !tx) return `<span class="idle-val num">${emptyText}</span>`;
  const total = rx + tx;
  const scale = max > 0 ? Math.max(2, Math.round((total / max) * 100)) : 0;
  const rxW = total ? (rx / total) * scale : 0;
  const txW = total ? (tx / total) * scale : 0;
  return `<div class="traffic num" title="Download ${fmt(rx)}, upload ${fmt(tx)}">
      <span class="rx">↓ ${fmt(rx)}</span><span class="tx">↑ ${fmt(tx)}</span>
      <span class="bar"><i class="b-rx" style="width:${rxW.toFixed(1)}%"></i><i class="b-tx" style="width:${txW.toFixed(1)}%"></i></span>
    </div>`;
}

function updateSortHeaders() {
  document.querySelectorAll("#deviceTable th[data-col]").forEach(th => {
    const active = th.dataset.col === state.sortCol;
    th.setAttribute("aria-sort", active ? (state.sortAsc ? "ascending" : "descending") : "none");
    th.querySelector(".sort-icon").textContent = active ? (state.sortAsc ? "↑" : "↓") : "";
  });
}

function renderSkeleton() {
  $("deviceBody").innerHTML = Array.from({ length: 6 }, () =>
    `<tr>${Array.from({ length: 11 }, () => '<td><span class="skeleton"></span></td>').join("")}</tr>`).join("");
}

function renderTable() {
  const devs = state.devices;
  const online = devs.filter(d => d.status === "Online").length;
  $("countAll").textContent = devs.length;
  $("countOnline").textContent = online;
  $("countStatic").textContent = devs.filter(d => d.type.includes("Static")).length;
  $("countDhcp").textContent = devs.filter(d => d.type === "DHCP").length;
  $("countManaged").textContent = devs.filter(d => d.blocked || d.limit || d.vpn || (d.apps && d.apps.length)).length;

  const rows = devs.filter(matchesFilters).sort(compareDevices);
  state.visibleRows = rows;
  $("deviceCount").textContent = rows.length === devs.length ? String(devs.length) : `${rows.length} of ${devs.length}`;
  updateSortHeaders();

  const body = $("deviceBody");
  if (!rows.length) {
    const filtered = devs.length > 0;
    body.innerHTML = `<tr class="table-empty"><td colspan="11">
      <strong>${filtered ? "No devices match these filters" : "No devices reported yet"}</strong>
      ${filtered ? "Clear the search or choose another filter to see more devices." : "Devices appear once the router has DHCP leases or ARP entries."}
    </td></tr>`;
    return;
  }

  const maxSpeed = Math.max(0, ...rows.map(d => d.rx_bps + d.tx_bps));
  const maxBytes = Math.max(0, ...rows.map(d => d.today_rx + d.today_tx));

  body.innerHTML = rows.map(d => `
    <tr>
      <td><span class="status status-${escapeHtml(d.status)}"><span class="dot" aria-hidden="true"></span>${escapeHtml(d.status)}</span></td>
      <td class="cell-name" title="${escapeHtml(d.name || "Unnamed device")}">${d.name ? escapeHtml(d.name) : '<span class="unnamed">Unnamed device</span>'}</td>
      <td class="num" title="${escapeHtml(d.ip)}">${escapeHtml(d.ip)}</td>
      <td class="mono" title="${escapeHtml(d.mac)}">${escapeHtml(d.mac)}</td>
      <td>${vendorCell(d.vendor)}</td>
      <td title="${escapeHtml(d.port)}">${d.port !== "—" ? `<span class="port-tag">${escapeHtml(d.port)}</span>` : '<span class="idle-val">—</span>'}</td>
      <td>${trafficCell(d.rx_bps, d.tx_bps, formatBps, maxSpeed, d.blocked ? "Blocked" : "Idle")}${d.limit ? `<div class="limit-tag" title="Speed limit set by this app"><svg aria-hidden="true"><use href="#i-gauge"/></svg>Limit ${d.limit.down ? formatBps(d.limit.down) : "∞"} / ${d.limit.up ? formatBps(d.limit.up) : "∞"}</div>` : ""}${d.apps && d.apps.length ? `<div class="apps-tag" title="Blocked apps">Blocks ${escapeHtml(d.apps.map(appName).join(", "))}</div>` : ""}${d.vpn ? `<div class="vpn-tag" title="Internet traffic goes through the VPN">VPN${vpnInfo().label ? " · " + escapeHtml(vpnInfo().label) : ""}</div>` : ""}</td>
      <td>${trafficCell(d.today_rx, d.today_tx, formatBytes, maxBytes, "—")}</td>
      <td>${escapeHtml(d.type)}</td>
      <td class="num" title="${escapeHtml(d.last_seen)}">${escapeHtml(d.last_seen)}</td>
      <td class="cell-actions">${d.primary_ip ? `<span class="row-actions">${vpnButton(d)}<button type="button" class="btn btn-sm" data-manage="${escapeHtml(d.key)}" aria-label="Manage ${escapeHtml(d.name || d.ip)}"><svg aria-hidden="true"><use href="#i-sliders"/></svg>Manage</button></span>` : ""}</td>
    </tr>`).join("");
}

function exportCsv() {
  const cols = [
    ["Status", d => d.status], ["Device", d => d.name], ["IP address", d => d.ip], ["MAC address", d => d.mac],
    ["Vendor", d => d.vendor], ["Interface", d => d.port], ["Download bps", d => d.rx_bps], ["Upload bps", d => d.tx_bps],
    ["Downloaded today (bytes)", d => d.today_rx], ["Uploaded today (bytes)", d => d.today_tx], ["Addressing", d => d.type], ["Last seen", d => d.last_seen],
  ];
  const cell = v => {
    let s = String(v ?? "");
    if (/^[=+\-@]/.test(s)) s = "'" + s; // keep spreadsheets from evaluating formulas
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [cols.map(c => c[0]).join(",")].concat(state.visibleRows.map(d => cols.map(c => cell(c[1](d))).join(",")));
  const blob = new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");
  const ident = (state.router.identity || "router").replace(/[^\w.-]+/g, "_");
  if (NATIVE && NATIVE.saveFile) { NATIVE.saveFile(`devices-${ident}-${stamp}.csv`, "text/csv", String.fromCharCode(0xFEFF) + lines.join("\r\n")); return; }
  a.href = URL.createObjectURL(blob);
  a.download = `devices-${ident}-${stamp}.csv`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/* ---------------- Internet usage counter ---------------- */
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function shortDate(isoDay) {
  const [y, m, d] = isoDay.split("-").map(Number);
  return `${d} ${MONTHS[m - 1]}`;
}

function renderUsage() {
  renderVpnCard();
  const u = state.usage;
  if (!u) return;
  $("uTodayRx").textContent = formatBytes(u.today[0]);
  $("uTodayTx").textContent = formatBytes(u.today[1]);
  $("uMonthRx").textContent = formatBytes(u.month[0]);
  $("uMonthTx").textContent = formatBytes(u.month[1]);
  $("uTotalRx").textContent = formatBytes(u.total[0]);
  $("uTotalTx").textContent = formatBytes(u.total[1]);
  const now = new Date();
  $("uMonthLabel").textContent = `${MONTHS[now.getMonth()]} ${now.getFullYear()}`;
  const since = new Date(u.since * 1000);
  $("uTotalLabel").textContent = `${u.source === "router" ? "From" : "Since"} ${since.getDate()} ${MONTHS[since.getMonth()]} ${since.getFullYear()}`;

  const sel = $("wanSelect");
  const opts = (u.candidates || []).map(n => `<option value="${escapeHtml(n)}"${n === u.iface ? " selected" : ""}>${escapeHtml(n)}</option>`).join("");
  if (sel.dataset.sig !== opts && document.activeElement !== sel) { sel.innerHTML = opts; sel.dataset.sig = opts; }

  renderUsageNote(u);

  // 14-day chart: download bar with upload bar beside it, today on the right.
  const days = u.daily || [];
  const W = 700, H = 96, gap = 10, n = days.length || 1;
  const slot = W / n, bw = Math.max(3, (slot - gap) / 2);
  const max = Math.max(1, ...days.map(d => Math.max(d.rx, d.tx)));
  const bars = days.map((d, i) => {
    const x = i * slot + gap / 2;
    const hr = d.rx ? Math.max(2, (d.rx / max) * (H - 4)) : 0;
    const ht = d.tx ? Math.max(2, (d.tx / max) * (H - 4)) : 0;
    const tip = `${shortDate(d.day)}: ${d.est ? "about " : ""}${formatBytes(d.rx)} down, ${formatBytes(d.tx)} up${d.est ? " (estimated)" : ""}`;
    return `<g${d.est ? ' class="est"' : ""}><title>${escapeHtml(tip)}</title>
      <rect class="bar-bg" x="${(i * slot).toFixed(1)}" y="0" width="${slot.toFixed(1)}" height="${H}"/>
      <rect class="bar-rx" x="${x.toFixed(1)}" y="${(H - hr).toFixed(1)}" width="${bw.toFixed(1)}" height="${hr.toFixed(1)}" rx="2"/>
      <rect class="bar-tx" x="${(x + bw).toFixed(1)}" y="${(H - ht).toFixed(1)}" width="${bw.toFixed(1)}" height="${ht.toFixed(1)}" rx="2"/></g>`;
  }).join("");
  $("usageChart").innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img">
      ${bars}<line class="baseline" x1="0" x2="${W}" y1="${H}" y2="${H}"/></svg>
    <div class="chart-axis"><span>${days.length ? shortDate(days[0].day) : ""}</span><span>Last 14 days, max ${formatBytes(max)} per day</span><span>Today</span></div>`;
}

function renderUsageNote(u) {
  const onRouter = u.source === "router";
  const est = (u.daily || []).some(d => d.est && (d.rx || d.tx));
  let text = onRouter ? "Recorded by the router every hour, also while this app is closed."
    : u.recorder ? `The router records ${u.recorder}; this interface is counted by this app only.`
    : "Counted by this app. Days when it was closed may be estimates.";
  if (est) text += " Paler bars are estimates.";
  $("usageNote").textContent = text;
  const btn = $("usageRecBtn");
  btn.classList.toggle("hidden", !onRouter && !!u.recorder);
  btn.textContent = onRouter ? "Stop recording" : "Record on router";
  btn.classList.toggle("btn-quiet", onRouter);
  btn.title = onRouter ? "Remove the recorder and its history from the router" : "Adds a small hourly script to the router, so every day is counted even while this app is closed";
  btn.dataset.on = onRouter ? "" : "1";
}
$("usageRecBtn").addEventListener("click", async () => {
  const on = !!$("usageRecBtn").dataset.on;
  if (!state.control.unlocked) { openUnlock(""); return; }
  if (!on && !confirm("Stop recording and remove the daily history from the router? This can't be undone.")) return;
  $("usageRecBtn").disabled = true;
  try {
    const r = await api("/api/usage/router", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ on }) });
    applyControlState(r.control);
    toast(r.message);
    await loadDevices();
  } catch (err) {
    if (err.data && err.data.locked) { applyControlState({ unlocked: false }); openUnlock(""); }
    else toast(err.message);
  } finally { $("usageRecBtn").disabled = false; }
});

$("wanSelect").addEventListener("change", async (e) => {
  try {
    await api("/api/usage/wan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ iface: e.target.value }) });
  } catch (err) {}
  loadDevices();
});

$("usageResetBtn").addEventListener("click", async () => {
  if (!confirm("Reset the internet usage counter and per-device totals for this router? This can't be undone.")) return;
  try { await api("/api/usage/reset", { method: "POST" }); } catch (err) {
    if (err.data && err.data.locked) { applyControlState({ unlocked: false }); openUnlock(""); toast("Unlock device controls first: the history is on the router."); return; }
    toast(err.message);
  }
  loadDevices();
});

/* ---------------- Top 5 devices ---------------- */
function flags(d) {
  const f = [];
  if (d.blocked) f.push('<span class="flag flag-block">Disconnected</span>');
  if (d.limit) f.push('<span class="flag flag-limit">Limited</span>');
  if (d.vpn) f.push('<span class="flag flag-vpn">VPN</span>');
  if (d.apps && d.apps.length) f.push(`<span class="flag flag-apps">${d.apps.length} app${d.apps.length > 1 ? "s" : ""} blocked</span>`);
  return f.length ? `<span class="top-flags">${f.join("")}</span>` : "";
}
function renderTop() {
  const bySpeed = state.topMode === "speed";
  const val = d => bySpeed ? d.rx_bps + d.tx_bps : d.today_rx + d.today_tx;
  const fmt = bySpeed ? formatBps : formatBytes;
  const top = state.devices.filter(d => val(d) > 0).sort((a, b) => val(b) - val(a)).slice(0, 5);
  document.querySelectorAll("[data-top]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.top === state.topMode)));

  const list = $("topList");
  if (!top.length) {
    list.innerHTML = `<li class="empty">${bySpeed ? "No device is using the network right now." : "No device data counted yet today."}</li>`;
    return;
  }
  const max = val(top[0]);
  list.innerHTML = top.map((d, i) => {
    const rx = bySpeed ? d.rx_bps : d.today_rx;
    const tx = bySpeed ? d.tx_bps : d.today_tx;
    const total = rx + tx;
    const scale = (total / max) * 100;
    return `<li class="top-row"><button type="button" class="top-item" data-ip="${escapeHtml(d.primary_ip)}" title="Show this device in the table">
      <span class="top-rank">${i + 1}</span>
      <span class="top-main">
        <span class="top-line">
          <span class="top-name">${d.name ? escapeHtml(d.name) : '<span class="unnamed">Unnamed device</span>'}${flags(d)}</span>
          <span class="top-total">${fmt(total)}</span>
        </span>
        <span class="top-bar"><i class="b-rx" style="width:${(total ? rx / total * scale : 0).toFixed(1)}%"></i><i class="b-tx" style="width:${(total ? tx / total * scale : 0).toFixed(1)}%"></i></span>
        <span class="top-sub">
          <span class="ident"><span>${escapeHtml(d.ip)}</span><span>${escapeHtml(d.vendor)}</span></span>
          <span class="vals"><span class="rx">↓ ${fmt(rx)}</span><span class="tx">↑ ${fmt(tx)}</span></span>
        </span>
      </span>
    </button><span class="row-actions">${vpnButton(d)}<button type="button" class="btn btn-sm manage" data-manage="${escapeHtml(d.key)}" aria-label="Manage ${escapeHtml(d.name || d.ip)}"><svg aria-hidden="true"><use href="#i-sliders"/></svg>Manage</button></span></li>`;
  }).join("");
  list.querySelectorAll(".top-item").forEach(btn => btn.addEventListener("click", () => {
    const search = $("searchInput");
    search.value = btn.dataset.ip;
    state.query = btn.dataset.ip.toLowerCase();
    renderTable();
    document.querySelector(".table-wrap").scrollIntoView({ behavior: "smooth", block: "start" });
  }));
}

document.querySelectorAll("[data-top]").forEach(btn => btn.addEventListener("click", () => {
  state.topMode = btn.dataset.top;
  try { localStorage.setItem("mtmon-top-mode", state.topMode); } catch (e) {}
  renderTop();
}));

/* ---------------- Router header ---------------- */
function setMeter(id, pct, warnAt, badAt) {
  const m = $(id);
  const p = Math.max(0, Math.min(100, pct || 0));
  m.querySelector("i").style.width = p + "%";
  m.dataset.level = badAt != null && p >= badAt ? "bad" : warnAt != null && p >= warnAt ? "warn" : "";
}

function renderRouter() {
  const r = state.router;
  $("routerTitle").textContent = r.identity || "MikroTik";
  document.title = `${r.identity || "Router"} · MikroTik Monitor`;
  const sub = [
    r.board && `<span>${escapeHtml(r.board)}</span>`,
    r.version && `<span>RouterOS <b>${escapeHtml(r.version)}</b></span>`,
    r.uptime && `<span>Up <b>${escapeHtml(formatUptime(r.uptime))}</b></span>`,
    r.url && `<span class="num">${escapeHtml(r.url)}</span>`,
  ].filter(Boolean);
  $("routerSub").innerHTML = sub.join("");

  $("cpuValue").textContent = (r.cpu ?? 0) + "%";
  $("cpuCores").textContent = r.cpu_count ? `${r.cpu_count} cores` : "";
  setMeter("cpuMeter", r.cpu, 70, 90);
  $("memValue").textContent = (r.mem_pct ?? 0) + "%";
  $("memDetail").textContent = r.mem_total ? `${formatBytes(r.mem_used)} of ${formatBytes(r.mem_total)}` : "";
  setMeter("memMeter", r.mem_pct, 80, 92);

  const online = state.devices.filter(d => d.status === "Online").length;
  $("onlineValue").textContent = `${online} / ${state.devices.length}`;
  setMeter("onlineMeter", state.devices.length ? (online / state.devices.length) * 100 : 0);
  $("trafficSource").textContent = r.traffic_source ? `Per-device traffic from ${r.traffic_source}.` : "";
}

/* ---------------- Live status ---------------- */
function setLive(kind, text) {
  $("liveStatus").dataset.state = kind;
  $("liveText").textContent = text;
}
function tickLive() {
  if (state.inFlight) return;
  if (state.lastError) { setLive("error", "Connection lost"); return; }
  const paused = $("refreshInterval").value === "0";
  if (state.lastOk) setLive(paused ? "idle" : "ok", (paused ? "Paused, updated " : "Live, updated ") + relTime(state.lastOk));
}

/* ---------------- Views ---------------- */
function showLoginView() {
  stopDashTimers();
  $("dashboardView").classList.add("hidden");
  $("loginView").classList.remove("hidden");
  document.title = "Connect · MikroTik Monitor";
  loadDiscoveredRouters();
  if (!state.discoverTimer) state.discoverTimer = setInterval(loadDiscoveredRouters, 3000);
  setTimeout(() => { const p = $("passInput"); if (!p.value) p.focus(); }, 0);
}

function showDashboardView() {
  if (state.discoverTimer) { clearInterval(state.discoverTimer); state.discoverTimer = null; }
  $("loginView").classList.add("hidden");
  $("dashboardView").classList.remove("hidden");
  if (!state.devices.length) renderSkeleton();
  let startTab = location.hash.slice(1);
  try { startTab = startTab || localStorage.getItem("mtmon-tab") || "overview"; } catch (e) {}
  showTab(startTab);
  loadDevices();
  setupDashAutoRefresh();
  if (!state.tickTimer) state.tickTimer = setInterval(tickLive, 1000);
}

function stopDashTimers() {
  if (state.dashTimer) { clearInterval(state.dashTimer); state.dashTimer = null; }
  if (state.tickTimer) { clearInterval(state.tickTimer); state.tickTimer = null; }
}

/* ---------------- Discovery & sign-in ---------------- */
async function loadDiscoveredRouters() {
  let data;
  try { data = await api("/api/discover"); } catch (e) { return; }
  const warn = $("discoveryWarn");
  if (data.error) {
    warn.innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span>${escapeHtml(data.error)}</span>`;
    warn.classList.remove("hidden");
  } else {
    warn.classList.add("hidden");
  }

  const list = $("routerList");
  const routers = data.routers || [];
  if (!routers.length) {
    list.innerHTML = data.listening
      ? '<div class="empty"><strong><span class="scan-pulse"></span>Looking for routers…</strong>None found yet. Routers must be on the same network segment with neighbor discovery on. You can still connect by address.</div>'
      : '<div class="empty"><strong>Discovery unavailable</strong>Enter the router address in the form to connect.</div>';
    return;
  }
  // A router with several subnets on one bridge announces only the first address; when it is
  // this device's gateway, the backend gives the gateway address (connect_ip) to use instead.
  const addrNote = r => r.via === "gateway"
    ? `<span class="router-note">${r.verified ? "Your gateway (same router, matched by MAC)" : "Your gateway, probably this router"}. It announces ${escapeHtml(r.ip)}.</span>`
    : r.via === "routed" ? `<span class="router-note">On another subnet; reached through your gateway.</span>` : "";
  list.innerHTML = routers.map(r => `
    <button type="button" class="router-item" data-ip="${escapeHtml(r.connect_ip || r.ip)}" data-mac="${escapeHtml(r.mac)}"
            aria-pressed="${!!state.selectedMac && state.selectedMac === r.mac}">
      <span class="router-glyph" aria-hidden="true"><svg><use href="#i-router"/></svg></span>
      <span class="router-title">${escapeHtml(r.identity || "MikroTik")}</span>
      <span class="router-board">${escapeHtml(r.board || r.platform || "RouterOS")}</span>
      <span class="router-meta num">
        <span><strong>${escapeHtml(r.connect_ip || r.ip)}</strong></span>
        ${r.version ? `<span>RouterOS ${escapeHtml(r.version)}</span>` : ""}
        ${r.interface ? `<span>via ${escapeHtml(r.interface)}</span>` : ""}
        <span>seen ${r.age_sec < 5 ? "just now" : r.age_sec + " s ago"}</span>
      </span>
      ${addrNote(r)}
    </button>`).join("");

  list.querySelectorAll(".router-item").forEach(item => item.addEventListener("click", () => {
    state.selectedMac = item.dataset.mac;
    $("hostInput").value = item.dataset.ip;
    ($("userInput").value.trim() ? $("passInput") : $("userInput")).focus();
    list.querySelectorAll(".router-item").forEach(b => b.setAttribute("aria-pressed", String(b === item)));
  }));
}

$("probeBtn").addEventListener("click", async () => {
  const btn = $("probeBtn");
  btn.disabled = true;
  try { await api("/api/discover/probe", { method: "POST" }); } catch (e) {}
  setTimeout(() => { loadDiscoveredRouters(); btn.disabled = false; }, 700);
});

$("protoInput").addEventListener("change", (e) => {
  const port = $("portInput");
  if (e.target.value === "https" && port.value === "80") port.value = "443";
  if (e.target.value === "http" && port.value === "443") port.value = "80";
});

$("passToggle").addEventListener("click", () => {
  const input = $("passInput"), btn = $("passToggle");
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  btn.textContent = show ? "Hide" : "Show";
  btn.setAttribute("aria-pressed", String(show));
});

function showLoginError(msg) {
  const el = $("loginError");
  el.innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span>${escapeHtml(msg)}</span>`;
  el.classList.remove("hidden");
}

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("loginError").classList.add("hidden");
  const host = $("hostInput").value.trim();
  const port = parseInt($("portInput").value, 10);
  const username = $("userInput").value.trim();
  if (!host) { showLoginError("Enter the router's IP address or host name."); $("hostInput").focus(); return; }
  if (!(port >= 1 && port <= 65535)) { showLoginError("Enter a port between 1 and 65535."); $("portInput").focus(); return; }
  if (!username) { showLoginError("Enter the router username."); $("userInput").focus(); return; }

  const btn = $("loginSubmitBtn");
  btn.disabled = true;
  btn.textContent = "Connecting…";
  try {
    await api("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ protocol: $("protoInput").value, host, port, username, password: $("passInput").value,
                             remember: state.appMode && $("rememberInput").checked }),
    });
    $("passInput").value = "";
    state.history = {};
    state.lastOk = 0; state.lastError = "";
    showDashboardView();
  } catch (err) {
    showLoginError(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Connect";
  }
});

$("logoutBtn").addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST" }); } catch (e) {}
  Object.assign(state, { devices: [], interfaces: [], router: {}, history: {}, usage: null, port: "", lastOk: 0, lastError: "" });
  renderPortChip();
  showLoginView();
});

/* ---------------- Polling ---------------- */
async function loadDevices() {
  if (state.inFlight) return; // never stack requests on a slow router
  state.inFlight = true;
  setLive("busy", "Updating…");
  const errEl = $("dashError");
  try {
    const data = await api("/api/devices");
    state.devices = data.devices || [];
    state.interfaces = data.interfaces || [];
    state.router = data.router || {};
    state.usage = data.usage || null;
    state.appCatalog = data.app_catalog || state.appCatalog || [];
    state.lastOk = Date.now();
    state.lastError = "";
    if (data.error) {
      // The collector's latest poll failed; these figures are from its last good poll.
      errEl.innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span><strong>The router stopped answering.</strong> ${escapeHtml(data.error)} Showing the last figures received; retrying automatically.</span>`;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
    applyControlState(data.control);
    recordHistory();
    renderRouter();
    renderUsage();
    renderTop();
    renderInterfaces();
    renderTable();
    if ($("manageDialog").open) fillManage();
    const badge = $("alertBadge");
    badge.textContent = data.alerts_active || "";
    badge.classList.toggle("hidden", !data.alerts_active);
    if (state.tab !== "overview") loadTab(false);
  } catch (err) {
    if (err.status === 401) { showLoginView(); showLoginError(err.message || "Your session ended. Connect again."); return; }
    state.lastError = err.message;
    errEl.innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span><strong>Can't refresh data.</strong> ${escapeHtml(err.message)}${state.lastOk ? " The figures below are from the last successful update." : ""}</span>`;
    errEl.classList.remove("hidden");
    if (!state.devices.length) renderTable();
  } finally {
    state.inFlight = false;
    tickLive();
  }
}

function setupDashAutoRefresh() {
  if (state.dashTimer) clearInterval(state.dashTimer);
  state.dashTimer = null;
  const ms = parseInt($("refreshInterval").value, 10);
  if (ms > 0 && !document.hidden) state.dashTimer = setInterval(loadDevices, ms);
  tickLive();
}

document.addEventListener("visibilitychange", () => {
  if ($("dashboardView").classList.contains("hidden")) return;
  if (document.hidden) {
    if (state.dashTimer) { clearInterval(state.dashTimer); state.dashTimer = null; }
  } else {
    loadDevices();
    setupDashAutoRefresh();
  }
});


/* ---------------- Device controls (limits, internet access) ---------------- */
let toastTimer = null;
function toast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
}

function applyControlState(c) {
  if (!c) return;
  state.control = c;
  $("unlockBtn").classList.toggle("hidden", !!c.unlocked);
  $("controlState").classList.toggle("hidden", !c.unlocked);
  $("controlStateText").textContent = c.unlocked ? `Changes allowed as ${c.username}` : "";
}

function openUnlock(afterKey, vpnKey) {
  state.pendingManage = afterKey || "";
  state.pendingVpn = vpnKey || "";
  $("unlockError").classList.add("hidden");
  $("wPass").value = "";
  $("unlockDialog").showModal();
  ($("wUser").value ? $("wPass") : $("wUser")).focus();
}

$("unlockBtn").addEventListener("click", () => openUnlock(""));
$("lockBtn").addEventListener("click", async () => {
  try { const r = await api("/api/control/lock", { method: "POST" }); applyControlState(r.control); } catch (e) {}
  if ($("manageDialog").open) $("manageDialog").close();
  toast("Device controls locked.");
});

$("unlockForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = $("unlockError"), btn = $("unlockSubmit");
  errEl.classList.add("hidden");
  const username = $("wUser").value.trim();
  if (!username) { errEl.textContent = "Enter the username of a router user that can make changes."; errEl.classList.remove("hidden"); return; }
  btn.disabled = true; btn.textContent = "Checking…";
  try {
    const r = await api("/api/control/unlock", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password: $("wPass").value }),
    });
    $("wPass").value = "";
    applyControlState(r.control);
    $("unlockDialog").close();
    toast(`Device controls unlocked as ${username}.`);
    if (state.pendingManage) openManage(state.pendingManage);
    else if (state.pendingVpn) toggleVpn(state.pendingVpn);
  } catch (err) {
    errEl.innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span>${escapeHtml(err.message)}</span>`;
    errEl.classList.remove("hidden");
  } finally {
    btn.disabled = false; btn.textContent = "Unlock";
  }
});

function openManage(key) {
  if (!state.control.unlocked) { openUnlock(key); return; }
  const d = state.devices.find(x => x.key === key);
  if (!d) return;
  state.manageKey = key;
  $("manageError").classList.add("hidden");
  $("mDown").value = d.limit && d.limit.down ? +(d.limit.down / 1e6).toFixed(2) : "";
  $("mUp").value = d.limit && d.limit.up ? +(d.limit.up / 1e6).toFixed(2) : "";
  renderAppTiles(d);
  fillManage();
  $("manageDialog").showModal();
}

function fillManage() {
  if (!$("manageDialog").open && !state.manageKey) return;
  const d = state.devices.find(x => x.key === state.manageKey);
  if (!d) return;
  $("mTitle").textContent = d.name || "Unnamed device";
  $("mSub").innerHTML = [d.ip, d.mac !== "—" ? d.mac : "", d.vendor, d.port !== "—" ? d.port : ""]
    .filter(Boolean).map(s => `<span>${escapeHtml(s)}</span>`).join("");
  const blocked = !!d.blocked;
  const access = $("mAccessText");
  access.textContent = blocked ? "Disconnected. This device can't reach the internet." : "Connected. This device can reach the internet.";
  access.classList.toggle("m-state-off", blocked);
  const bb = $("mBlockBtn");
  bb.textContent = blocked ? "Reconnect to internet" : "Disconnect from internet";
  bb.className = blocked ? "btn btn-primary" : "btn btn-danger";
  fillVpn(d);
  $("mLimitText").textContent = d.limit
    ? `Limited to ${d.limit.down ? formatBps(d.limit.down) : "unlimited"} download and ${d.limit.up ? formatBps(d.limit.up) : "unlimited"} upload. Current speed: ${formatBps(d.rx_bps)} down, ${formatBps(d.tx_bps)} up.`
    : `No limit. Current speed: ${formatBps(d.rx_bps)} down, ${formatBps(d.tx_bps)} up.`;
  $("mRemoveLimit").disabled = !d.limit;
  const apps = d.apps || [];
  $("mAppsText").textContent = apps.length ? `Blocked on this device: ${apps.map(appName).join(", ")}.` : "No apps blocked. Choose the ones this device shouldn't use.";
  $("mAppsClear").disabled = !apps.length;
}

async function deviceAction(action, extra = {}) {
  const errEl = $("manageError");
  errEl.classList.add("hidden");
  const buttons = $("manageDialog").querySelectorAll("button");
  buttons.forEach(b => b.disabled = true);
  try {
    const r = await api("/api/control/device", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: state.manageKey, action, ...extra }),
    });
    applyControlState(r.control);
    toast(r.message || "Done.");
    await loadDevices();
    if (action === "unlimit") { $("mDown").value = ""; $("mUp").value = ""; }
  } catch (err) {
    if (err.data && err.data.locked) {
      applyControlState({ unlocked: false });
      $("manageDialog").close();
      openUnlock(state.manageKey);
      $("unlockError").textContent = err.message;
      $("unlockError").classList.remove("hidden");
      return;
    }
    errEl.innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span>${escapeHtml(err.message)}</span>`;
    errEl.classList.remove("hidden");
  } finally {
    buttons.forEach(b => b.disabled = false);
    fillManage();
  }
}

/* VPN button on every device: in the table and the top 5 list. Hidden while the router has no VPN. */
function vpnButton(d) {
  if (!d.primary_ip || !(vpnInfo().available || d.vpn)) return "";
  const busy = state.vpnBusy.has(d.key), name = d.name || d.ip;
  const tip = d.vpn ? `${name} uses the VPN. Click to go back to the normal connection.` : `Send ${name}'s internet traffic through the VPN.`;
  return `<button type="button" class="btn btn-sm btn-vpn" data-vpn="${escapeHtml(d.key)}" aria-pressed="${!!d.vpn}" aria-label="VPN for ${escapeHtml(name)}" title="${escapeHtml(tip)}"${busy ? " disabled" : ""}>${busy ? "VPN…" : d.vpn ? "VPN on" : "VPN"}</button>`;
}
async function toggleVpn(key) {
  if (!state.control.unlocked) { openUnlock("", key); return; }
  const d = state.devices.find(x => x.key === key);
  if (!d || state.vpnBusy.has(key)) return;
  const turnOn = !d.vpn;
  state.vpnBusy.add(key);
  renderTable(); renderTop();
  try {
    const r = await api("/api/control/device", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key, action: turnOn ? "vpn_on" : "vpn_off" }),
    });
    applyControlState(r.control);
    toast((r.message || "Done.") + (turnOn && !vpnInfo().running ? " The tunnel isn't connected right now." : ""));
    await loadDevices();
  } catch (err) {
    if (err.data && err.data.locked) { applyControlState({ unlocked: false }); openUnlock("", key); }
    else toast(err.message);
  } finally {
    state.vpnBusy.delete(key);
    renderTable(); renderTop();
  }
}
document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-vpn]");
  if (btn) { e.stopPropagation(); toggleVpn(btn.dataset.vpn); }
});
function renderVpnCard() {
  const v = vpnInfo(), direct = v.direct || [];
  $("vpnCard").classList.toggle("hidden", !v.available);
  if (!v.available) return;
  $("vpnPill").innerHTML = `<span class="pill ${v.running ? "pill-ok" : "pill-bad"}">${escapeHtml(v.label || v.name || "VPN")} ${v.running ? "connected" : "not connected"}</span>`;
  $("vpnAllWarn").classList.toggle("hidden", !v.all_devices);
  const on = state.devices.filter(d => d.vpn).map(d => d.name || d.ip);
  $("vpnUsers").textContent = on.length ? `On the VPN: ${on.join(", ")}.` : "No device is set to use the VPN.";
  const html = direct.map(r => `<div class="vpn-row"><span>${escapeHtml(r.name || r.dst)}<small>${escapeHtml(r.dst)}</small></span><button type="button" class="btn btn-quiet btn-sm" data-vpndirect="${escapeHtml(r.id)}" aria-label="Remove ${escapeHtml(r.name || r.dst)}">Remove</button></div>`).join("");
  if ($("vpnDirect").dataset.html !== html) { $("vpnDirect").innerHTML = html; $("vpnDirect").dataset.html = html; }
}
async function changeVpnDirect(body, btn) {
  if (!state.control.unlocked) { openUnlock(""); return false; }
  btn.disabled = true;
  try {
    const r = await api("/api/vpn/direct", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    applyControlState(r.control);
    toast(r.message);
    await loadDevices();
    return true;
  } catch (err) {
    if (err.data && err.data.locked) { applyControlState({ unlocked: false }); openUnlock(""); }
    else toast(err.message);
    return false;
  } finally { btn.disabled = false; }
}
$("vpnDirectForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const add = $("vpnDirectInput").value.trim();
  if (add && await changeVpnDirect({ add }, $("vpnDirectAdd"))) $("vpnDirectInput").value = "";
});
$("vpnDirect").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-vpndirect]");
  if (btn) changeVpnDirect({ remove: btn.dataset.vpndirect }, btn);
});
function vpnInfo() { return (state.router && state.router.vpn) || {}; }
function fillVpn(d) {
  const v = vpnInfo(), on = !!d.vpn;
  const name = v.label || v.name || "the VPN";
  const where = v.server ? ` (${v.server})` : "";
  let tunnel = "";
  if (v.available && v.name) {
    tunnel = v.running ? `<span class="m-vpn-state up">Tunnel ${escapeHtml(v.name)} is connected.</span>`
      : `<span class="m-vpn-state down">Tunnel ${escapeHtml(v.name)} is ${v.disabled ? "disabled" : "not connected"}; VPN devices use the normal connection until it comes up.</span>`;
  }
  const text = $("mVpnText");
  if (!v.available) {
    text.textContent = "No VPN is set up on this router. It needs a routing table named \"vpn\" whose default route goes through a VPN tunnel.";
  } else {
    text.innerHTML = (on ? `On. This device's internet traffic goes through ${escapeHtml(name)}${escapeHtml(where)}. ` : `Off. This device uses your normal internet connection. `) + tunnel;
  }
  const btn = $("mVpnBtn");
  btn.textContent = on ? "Stop using VPN" : "Use VPN";
  btn.className = on ? "btn btn-quiet" : "btn btn-primary";
  btn.disabled = !v.available && !on;
  $("mVpnHint").textContent = d.type === "DHCP"
    ? "This device's address comes from a dynamic DHCP lease. If it changes, turn the VPN on again, or make the lease static in WinBox (IP > DHCP Server > Leases > Make Static)."
    : "Local traffic (other devices, the router, the NAS) never goes through the VPN. DNS lookups go through the VPN too, except on devices with blocked apps.";
}
$("mVpnBtn").addEventListener("click", () => {
  const d = state.devices.find(x => x.key === state.manageKey);
  if (d) deviceAction(d.vpn ? "vpn_off" : "vpn_on");
});
$("mBlockBtn").addEventListener("click", () => {
  const d = state.devices.find(x => x.key === state.manageKey);
  if (d) deviceAction(d.blocked ? "unblock" : "block");
});
$("mApplyLimit").addEventListener("click", () => {
  const down = $("mDown").value.trim(), up = $("mUp").value.trim();
  if (!down && !up) {
    $("manageError").innerHTML = '<svg aria-hidden="true"><use href="#i-alert"/></svg><span>Enter a download or upload limit in Mbps.</span>';
    $("manageError").classList.remove("hidden");
    $("mDown").focus();
    return;
  }
  deviceAction("limit", { down_mbps: down, up_mbps: up });
});
$("mRemoveLimit").addEventListener("click", () => deviceAction("unlimit"));
/* Blocked apps (inside the Manage dialog) */
function appName(key) { return ((state.appCatalog || []).find(a => a.key === key) || { name: key }).name; }
function renderAppTiles(d) {
  const chosen = new Set(d.apps || []);
  $("mApps").innerHTML = (state.appCatalog || []).map(a =>
    `<label class="app-tile" title="${escapeHtml(a.note || "")}"><input type="checkbox" value="${escapeHtml(a.key)}"${chosen.has(a.key) ? " checked" : ""}/>${escapeHtml(a.name)}</label>`).join("");
  updateAppNote();
}
function checkedApps() { return Array.from($("mApps").querySelectorAll("input:checked")).map(i => i.value); }
function updateAppNote() {
  const notes = (state.appCatalog || []).filter(a => a.note && checkedApps().includes(a.key)).map(a => `${a.name}: ${a.note}`);
  $("mAppsNote").textContent = notes.length ? notes.join(" ")
    : "Blocks each app's servers, found through the router's DNS. The device is made to use the router for DNS; a VPN can still get around it. Turn the device's Wi-Fi off and on once so it forgets addresses it already knew.";
}
$("mApps").addEventListener("change", updateAppNote);
$("mAppsSave").addEventListener("click", () => deviceAction("apps", { apps: checkedApps() }));
$("mAppsClear").addEventListener("click", () => {
  $("mApps").querySelectorAll("input").forEach(i => { i.checked = false; });
  deviceAction("apps", { apps: [] });
});

document.querySelectorAll("[data-preset]").forEach(b => b.addEventListener("click", () => {
  const [down, up] = b.dataset.preset.split(",");
  $("mDown").value = down; $("mUp").value = up;
}));

document.querySelectorAll("dialog").forEach(dlg => {
  dlg.addEventListener("click", (e) => { if (e.target === dlg) dlg.close(); }); // click on backdrop
  dlg.querySelectorAll("[data-close]").forEach(b => b.addEventListener("click", () => dlg.close()));
});
$("manageDialog").addEventListener("close", () => { state.manageKey = ""; });

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-manage]");
  if (btn) { e.stopPropagation(); openManage(btn.dataset.manage); }
});

/* ---------------- Controls ---------------- */
function sortBy(col) {
  if (state.justResized) return;
  if (state.sortCol === col) state.sortAsc = !state.sortAsc;
  else { state.sortCol = col; state.sortAsc = !(col === "speed" || col === "bandwidth"); }
  try { localStorage.setItem(SORT_STORAGE_KEY, JSON.stringify({ col: state.sortCol, asc: state.sortAsc })); } catch (e) {}
  renderTable();
}
document.querySelectorAll("#deviceTable th[data-col]").forEach(th => {
  th.addEventListener("click", () => sortBy(th.dataset.col));
  th.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); sortBy(th.dataset.col); } });
});

document.querySelectorAll("[data-filter]").forEach(btn => btn.addEventListener("click", () => {
  document.querySelectorAll("[data-filter]").forEach(b => b.setAttribute("aria-pressed", String(b === btn)));
  state.filter = btn.dataset.filter;
  renderTable();
}));

$("searchInput").addEventListener("input", e => { state.query = e.target.value.trim().toLowerCase(); renderTable(); });
$("searchInput").addEventListener("keydown", e => { if (e.key === "Escape") { e.target.value = ""; state.query = ""; renderTable(); e.target.blur(); } });
document.addEventListener("keydown", e => {
  if (e.key !== "/" || $("dashboardView").classList.contains("hidden")) return;
  const tag = (document.activeElement && document.activeElement.tagName) || "";
  if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA") return;
  e.preventDefault();
  $("searchInput").focus();
});
$("refreshBtn").addEventListener("click", loadDevices);
$("refreshInterval").addEventListener("change", setupDashAutoRefresh);
$("exportBtn").addEventListener("click", exportCsv);


/* ---------------- Section tabs ---------------- */
const TABS = ["overview", "alerts", "wan", "logs", "firewall", "tools"];
state.tab = "overview";
state.fwTab = "filter";
state.tool = "ping";

function showTab(name) {
  if (!TABS.includes(name)) name = "overview";
  state.tab = name;
  document.querySelectorAll(".tabs [data-tab]").forEach(b => b.setAttribute("aria-selected", String(b.dataset.tab === name)));
  document.querySelectorAll(".tab-page").forEach(p => { p.hidden = p.dataset.page !== name; });
  try { history.replaceState(null, "", "#" + name); localStorage.setItem("mtmon-tab", name); } catch (e) {}
  loadTab(true);
}
function loadTab(first) {
  if (state.tab === "alerts") loadAlerts();
  else if (state.tab === "wan") { loadWan(); if (first) loadIsp(false); }
  else if (state.tab === "logs" && (first || $("logLive").checked)) loadLogs();
  else if (state.tab === "firewall" && first && !state.fw) loadFirewall();
}
document.querySelectorAll(".tabs [data-tab]").forEach(b => b.addEventListener("click", () => showTab(b.dataset.tab)));
document.addEventListener("click", (e) => { const g = e.target.closest("[data-goto]"); if (g) showTab(g.dataset.goto); });

function fmtWhen(ts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}
function fmtDuration(sec) {
  sec = Math.max(0, Math.round(sec));
  if (sec < 60) return `${sec} s`;
  if (sec < 3600) return `${Math.floor(sec / 60)} min`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} h ${Math.floor(sec % 3600 / 60)} min`;
  return `${Math.floor(sec / 86400)} d ${Math.floor(sec % 86400 / 3600)} h`;
}
function fmtMs(v) { return v == null ? "—" : (v < 10 ? v.toFixed(2) : v.toFixed(1)) + " ms"; }
function showErr(id, msg) {
  const el = $(id);
  if (!msg) { el.classList.add("hidden"); return; }
  el.innerHTML = `<svg aria-hidden="true"><use href="#i-alert"/></svg><span>${escapeHtml(msg)}</span>`;
  el.classList.remove("hidden");
}
function postJson(path, body) {
  return api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
}

/* ---------------- Alerts ---------------- */
async function loadAlerts() {
  try { state.alertData = await api("/api/alerts"); } catch (e) { return; }
  renderAlerts();
}

function typeLabel(key) {
  const t = ((state.alertData && state.alertData.settings.types) || []).find(x => x.key === key);
  return t ? t.label : key;
}

function renderAlerts() {
  const d = state.alertData;
  if (!d) return;
  const now = Date.now() / 1000;
  $("alertActiveCount").textContent = d.active.length ? String(d.active.length) : "";
  $("alertActive").innerHTML = d.active.length ? d.active.map(a => `
    <div class="alert-item ${a.ack ? "acked" : ""}">
      <span class="sev" aria-hidden="true"></span>
      <div>
        <div class="alert-title">${escapeHtml(a.title)}${a.target ? ` <span class="muted">${escapeHtml(a.target)}</span>` : ""}</div>
        <div class="alert-detail">${escapeHtml(a.detail)}</div>
        <div class="alert-meta">Since ${escapeHtml(fmtWhen(a.started))}, ${escapeHtml(fmtDuration(now - a.started))} ago${a.ack ? ". Acknowledged" : ""}</div>
      </div>
      ${a.ack ? "" : `<button type="button" class="btn btn-sm" data-ack="${escapeHtml(a.id)}">Acknowledge</button>`}
    </div>`).join("")
    : `<div class="all-clear"><span class="dot" aria-hidden="true"></span>No active alerts</div>`;

  $("alertHistory").innerHTML = d.history.length ? d.history.map(a => `
    <tr>
      <td class="nowrap num">${escapeHtml(fmtWhen(a.started))}</td>
      <td><strong>${escapeHtml(a.title)}</strong>${a.target ? ` <span class="muted">${escapeHtml(a.target)}</span>` : ""}<div class="muted">${escapeHtml(a.detail)}</div></td>
      <td class="nowrap">${a.resolved ? `<span class="pill pill-muted">Resolved</span><div class="muted">after ${escapeHtml(fmtDuration(a.resolved - a.started))}</div>` : `<span class="pill pill-bad">Open</span>`}</td>
    </tr>`).join("")
    : `<tr class="table-empty"><td colspan="3"><strong>No alerts yet</strong>Alerts appear here when a rule fires.</td></tr>`;

  const s = d.settings;
  $("channelList").innerHTML = s.channels.length ? s.channels.map(c => {
    const status = c.last_at == null ? "Not used yet"
      : c.last_ok ? `<span class="status-ok">Delivered ${escapeHtml(fmtWhen(c.last_at))}</span>`
      : `<span class="status-bad">Failed ${escapeHtml(fmtWhen(c.last_at))}: ${escapeHtml(c.last_error)}</span>`;
    return `<div class="channel">
      <div><div class="channel-name">${escapeHtml(c.name)} ${c.enabled ? "" : '<span class="tag tag-off">Off</span>'}</div><div class="channel-url">${escapeHtml(c.url_hint)}</div></div>
      <button type="button" class="btn btn-sm" data-channel="${escapeHtml(c.id)}">Edit</button>
      <div class="channel-meta">${c.types.map(k => `<span class="chip-sm">${escapeHtml(typeLabel(k))}</span>`).join("")}<span>${status}</span></div>
    </div>`;
  }).join("") : `<div class="empty"><strong>No channels yet</strong>Add Telegram, ntfy, Discord, Slack, Gotify, Pushover or a JSON webhook to get alerts on your phone.</div>`;

  if (!state.rulesFilled) fillRules();
}

function fillRules() {
  const d = state.alertData;
  if (!d) return;
  const s = d.settings;
  state.rulesFilled = true;
  $("ruleCpu").value = s.cpu_threshold;
  $("ruleLoss").value = s.loss_threshold;
  $("ruleHold").value = s.hold_sec;
  $("rulePing").value = s.ping_target;
  $("rulePingOn").checked = !!s.ping_enabled;
  const custom = Array.isArray(s.watch_ifaces);
  document.querySelectorAll('input[name="watchMode"]').forEach(r => { r.checked = r.value === (custom ? "custom" : "auto"); });
  const chosen = new Set(custom ? s.watch_ifaces : []);
  $("watchList").innerHTML = d.interfaces.map(i =>
    `<label><input type="checkbox" value="${escapeHtml(i.name)}"${chosen.has(i.name) ? " checked" : ""}/>${escapeHtml(i.name)}</label>`).join("");
  updateWatchMode();
}
function updateWatchMode() {
  const custom = document.querySelector('input[name="watchMode"]:checked')?.value === "custom";
  $("watchList").classList.toggle("hidden", !custom);
  $("watchHint").classList.toggle("hidden", custom);
}
document.querySelectorAll('input[name="watchMode"]').forEach(r => r.addEventListener("change", updateWatchMode));

$("rulesForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  showErr("rulesError", "");
  const custom = document.querySelector('input[name="watchMode"]:checked')?.value === "custom";
  const btn = $("rulesSave");
  btn.disabled = true;
  try {
    await postJson("/api/monitor/settings", {
      cpu_threshold: $("ruleCpu").value, loss_threshold: $("ruleLoss").value, hold_sec: $("ruleHold").value,
      ping_target: $("rulePing").value.trim(), ping_enabled: $("rulePingOn").checked,
      watch_ifaces: custom ? Array.from($("watchList").querySelectorAll("input:checked")).map(i => i.value) : null,
    });
    toast("Alert rules saved.");
    state.rulesFilled = false;
    loadAlerts();
  } catch (err) {
    showErr("rulesError", err.message);
  } finally { btn.disabled = false; }
});

document.addEventListener("click", async (e) => {
  const ack = e.target.closest("[data-ack]");
  if (ack) { try { await postJson("/api/alerts/ack", { id: ack.dataset.ack }); } catch (err) {} loadAlerts(); return; }
  const ch = e.target.closest("[data-channel]");
  if (ch) openChannel(ch.dataset.channel);
});
$("alertClearBtn").addEventListener("click", async () => {
  if (!confirm("Clear the alert history? Active alerts stay.")) return;
  try { await postJson("/api/alerts/clear"); } catch (err) {}
  loadAlerts();
});

/* Channel dialog */
function openChannel(id) {
  const s = state.alertData.settings;
  const c = s.channels.find(x => x.id === id) || null;
  state.channelId = c ? c.id : "";
  $("channelTitle").textContent = c ? "Edit notification channel" : "Add notification channel";
  $("chName").value = c ? c.name : "";
  $("chUrl").value = "";
  $("chUrl").placeholder = c ? `${c.url_hint}  (leave blank to keep)` : "ntfys://ntfy.sh/my-router-alerts";
  $("chEnabled").checked = c ? c.enabled : true;
  const types = new Set(c ? c.types : s.types.map(t => t.key));
  $("chTypes").innerHTML = s.types.map(t =>
    `<label title="${escapeHtml(t.desc)}"><input type="checkbox" value="${escapeHtml(t.key)}"${types.has(t.key) ? " checked" : ""}/>${escapeHtml(t.label)}</label>`).join("");
  $("chFormats").innerHTML = Object.values(s.schemes).map(f => `<li>${escapeHtml(f)}</li>`).join("");
  $("chDelete").classList.toggle("hidden", !c);
  showErr("channelError", "");
  $("channelOk").classList.add("hidden");
  $("channelDialog").showModal();
  $("chName").focus();
}
$("channelAddBtn").addEventListener("click", () => openChannel(""));
function channelBody() {
  return {
    id: state.channelId || undefined, name: $("chName").value.trim(), url: $("chUrl").value.trim(),
    enabled: $("chEnabled").checked,
    types: Array.from($("chTypes").querySelectorAll("input:checked")).map(i => i.value),
  };
}
$("channelForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  showErr("channelError", "");
  try {
    await postJson("/api/monitor/channel", channelBody());
    $("channelDialog").close();
    toast("Channel saved.");
    loadAlerts();
  } catch (err) { showErr("channelError", err.message); }
});
$("chTest").addEventListener("click", async () => {
  showErr("channelError", "");
  $("channelOk").classList.add("hidden");
  const b = channelBody();
  if (!b.url && !b.id) { showErr("channelError", "Enter the channel URL to test."); return; }
  $("chTest").disabled = true;
  try {
    const r = await postJson("/api/monitor/channel/test", { id: b.id, url: b.url });
    $("channelOk").textContent = r.message || "Test notification sent.";
    $("channelOk").classList.remove("hidden");
  } catch (err) { showErr("channelError", err.message); }
  finally { $("chTest").disabled = false; }
});
$("chDelete").addEventListener("click", async () => {
  if (!confirm("Delete this notification channel?")) return;
  try { await postJson("/api/monitor/channel/delete", { id: state.channelId }); } catch (err) {}
  $("channelDialog").close();
  loadAlerts();
});

/* ---------------- WAN ---------------- */
async function loadWan() {
  let d;
  try { d = await api("/api/wan"); } catch (e) { return; }
  const w = d.wan;
  const rows = [];
  if (w) {
    $("wanPill").innerHTML = w.running ? '<span class="pill pill-ok">Up</span>' : '<span class="pill pill-bad">Down</span>';
    rows.push(["Interface", `${escapeHtml(w.iface)}${w.comment ? ` <span class="muted">${escapeHtml(w.comment)}</span>` : ""}`]);
    rows.push(["Public IP", w.public_ip ? `<span class="num">${escapeHtml(w.public_ip)}</span>` : '<span class="muted">Not known (behind another router, or DDNS off)</span>']);
    if (w.dns_name) rows.push(["DNS name", escapeHtml(w.dns_name)]);
    rows.push(["Address", w.addresses.length ? `<span class="num">${w.addresses.map(escapeHtml).join(", ")}</span>` : '<span class="muted">—</span>']);
    rows.push(["Gateway", w.gateway ? `<span class="num">${escapeHtml(w.gateway)}</span> ${w.route_active ? '<span class="pill pill-ok">Default route active</span>' : '<span class="pill pill-bad">Route inactive</span>'}` : '<span class="muted">No default route</span>']);
    if (w.dhcp) rows.push(["DHCP client", `${escapeHtml(w.dhcp.status || "—")}${w.dhcp.expires ? ` <span class="muted">lease ${escapeHtml(w.dhcp.expires)}</span>` : ""}`]);
    if (w.pppoe) rows.push(["PPPoE", `${w.pppoe.running ? "Connected" : "Not connected"}${w.pppoe.user ? ` <span class="muted">as ${escapeHtml(w.pppoe.user)}</span>` : ""}`]);
    rows.push(["Speed now", `<span class="num"><span style="color:var(--rx)">↓ ${formatBps(w.rx_bps)}</span>&nbsp;&nbsp;<span style="color:var(--tx)">↑ ${formatBps(w.tx_bps)}</span></span>`]);
  }
  $("wanInfo").innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");

  const p = d.ping;
  $("pingTitle").textContent = p.target ? `Latency to ${p.target}` : "Latency";
  showErr("pingError", !p.enabled ? "The ping monitor is off. Turn it on under Alerts, Alert rules." : p.error);
  $("pingNow").textContent = p.current ? (p.current.loss >= 100 ? "Timeout" : fmtMs(p.current.rtt)) : "—";
  $("pingAvg").textContent = fmtMs(p.avg_ms);
  $("pingLoss").textContent = p.loss_avg == null ? "—" : p.loss_avg + "%";
  renderPingChart(p.samples || []);
}

function renderPingChart(samples) {
  const W = 700, H = 170, n = 360;
  const rtts = samples.map(s => s.rtt).filter(v => v != null);
  const max = Math.max(10, ...rtts) * 1.15;
  // A full hour fills the width; a shorter history is stretched across it.
  const span = Math.max(1, Math.min(n, samples.length) - 1);
  const x = i => W * i / span;
  $("pingFrom").textContent = samples.length ? new Date(samples[0].t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
  const y = v => H - 4 - (v / max) * (H - 12);
  let line = "", started = false;
  samples.forEach((s, i) => {
    if (s.rtt == null) { started = false; return; }
    line += (started ? "L" : "M") + x(i).toFixed(1) + " " + y(s.rtt).toFixed(1);
    started = true;
  });
  const bars = samples.map((s, i) => s.loss > 0
    ? `<rect class="lossbar" x="${(x(i) - 1).toFixed(1)}" y="${(H - (s.loss / 100) * 40).toFixed(1)}" width="2.4" height="${((s.loss / 100) * 40).toFixed(1)}"><title>${s.loss}% loss</title></rect>` : "").join("");
  const grid = [0.25, 0.5, 0.75].map(f => `<line class="grid" x1="0" x2="${W}" y1="${(H * f).toFixed(0)}" y2="${(H * f).toFixed(0)}"/>`).join("");
  $("pingChart").innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Latency over the last hour">${grid}${bars}<path class="rtt" d="${line}"/></svg>`;
  $("pingLegend").textContent = samples.length ? `Top of chart ${Math.round(max)} ms; red bars show packet loss` : "Collecting the first samples…";
}


/* ---------------- Internet provider ---------------- */
function ispPlace(c) {
  // City and region are often the same word; "Lagos, Lagos, Nigeria" reads like a bug.
  const a = [c.city, c.region, c.country].filter(Boolean);
  return a.filter((v, i) => a.indexOf(v) === i).join(", ");
}
function ispAge(s) {
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
async function loadIsp(force) {
  const btn = $("ispAgain");
  btn.disabled = true; btn.textContent = "Checking…";
  try { state.isp = await api("/api/isp" + (force ? "?force=1" : "")); }
  catch (e) { state.isp = { valid: false, error: e.message }; }
  finally { btn.disabled = false; btn.textContent = "Check again"; }
  renderIsp();
}
function renderIsp() {
  const c = state.isp;
  if (!c) return;
  const ip = $("ispIp"), name = $("ispName");
  if (!c.valid) {
    ip.textContent = "Not known"; ip.classList.add("pending");
    name.textContent = c.error || "The lookup did not return an answer."; name.classList.add("bad");
    $("ispMeta").textContent = ""; $("ispDet").innerHTML = ""; $("ispFlags").innerHTML = "";
    return;
  }
  ip.textContent = c.ip; ip.classList.remove("pending");
  name.textContent = c.isp || "Provider not reported"; name.classList.remove("bad");
  const place = ispPlace(c);
  $("ispMeta").textContent = (place ? `Seen from ${place}. ` : "") + `Checked ${ispAge(c.checked_age_s || 0)}.` +
    (c.error ? ` The latest check failed: ${c.error}` : "");
  const flags = [];
  if (c.mobile) flags.push('<span class="pill pill-muted">Mobile network</span>');
  if (c.proxy) flags.push('<span class="pill pill-bad">VPN or proxy</span>');
  if (c.hosting) flags.push('<span class="pill pill-muted">Data centre address</span>');
  $("ispFlags").innerHTML = flags.join("");
  const row = (k, v, mono) => v ? `<dt>${k}</dt><dd${mono ? ' class="num"' : ""}>${escapeHtml(v)}</dd>` : "";
  const network = c.as_name && c.asn && !c.asn.includes(c.as_name) ? `${c.asn} (${c.as_name})` : c.asn;
  $("ispDet").innerHTML = row("Organisation", c.org) + row("Network", network) + row("Location", place) +
    row("Time zone", c.timezone, true) + row("Lookup round trip", c.rtt_ms != null ? c.rtt_ms + " ms" : "", true) +
    row("Looked up", c.source === "router" ? "The router's public address" : "This device's own connection (the router's public address isn't known)");
}
$("ispAgain").addEventListener("click", () => loadIsp(true));

/* ---------------- Logs ---------------- */
async function loadLogs() {
  try { state.logs = (await api("/api/logs")).lines || []; } catch (e) { $("logCount").textContent = e.message; return; }
  const topics = new Set();
  state.logs.forEach(l => l.topics.split(",").forEach(t => t && topics.add(t)));
  const sel = $("logTopic"), cur = sel.value;
  const opts = '<option value="">All topics</option>' + Array.from(topics).sort().map(t => `<option${t === cur ? " selected" : ""}>${escapeHtml(t)}</option>`).join("");
  if (sel.dataset.sig !== opts) { sel.innerHTML = opts; sel.dataset.sig = opts; }
  renderLogs();
}
function renderLogs() {
  const q = $("logSearch").value.trim().toLowerCase(), topic = $("logTopic").value;
  const rows = (state.logs || []).filter(l =>
    (!topic || l.topics.split(",").includes(topic)) && (!q || (l.message + " " + l.topics).toLowerCase().includes(q)));
  $("logCount").textContent = `${rows.length} of ${(state.logs || []).length} lines`;
  $("logBody").innerHTML = rows.slice(0, 1000).map(l => {
    const t = l.topics.split(",");
    const cls = t.some(x => x === "error" || x === "critical") ? "row-error" : t.includes("warning") ? "row-warn" : "";
    return `<tr class="${cls}"><td class="nowrap num">${escapeHtml(l.time)}</td><td class="nowrap">${t.map(x => `<span class="topic">${escapeHtml(x)}</span>`).join("")}</td><td>${escapeHtml(l.message)}</td></tr>`;
  }).join("") || `<tr class="table-empty"><td colspan="3"><strong>No log lines match</strong>Clear the search or choose All topics.</td></tr>`;
}
$("logSearch").addEventListener("input", renderLogs);
$("logTopic").addEventListener("change", renderLogs);

/* ---------------- Firewall ---------------- */
async function loadFirewall() {
  $("fwBody").innerHTML = `<tr><td colspan="8" class="muted"><span class="spinner"></span> Loading…</td></tr>`;
  try { state.fw = await api("/api/firewall"); } catch (e) { $("fwBody").innerHTML = `<tr class="table-empty"><td colspan="8"><strong>Couldn't load the firewall</strong>${escapeHtml(e.message)}</td></tr>`; return; }
  $("fwCountFilter").textContent = state.fw.filter.length;
  $("fwCountNat").textContent = state.fw.nat.length;
  $("fwCountLists").textContent = state.fw.lists.length;
  renderFirewall();
}
function ruleMatch(r) {
  const parts = [];
  if (r.protocol) parts.push(r.protocol);
  if (r.src || r.src_port) parts.push(`from ${r.src || "any"}${r.src_port ? ":" + r.src_port : ""}`);
  if (r.dst || r.dst_port) parts.push(`to ${r.dst || "any"}${r.dst_port ? ":" + r.dst_port : ""}`);
  if (r.in) parts.push(`in ${r.in}`);
  if (r.out) parts.push(`out ${r.out}`);
  if (r.state) parts.push(r.state);
  return parts.join(", ") || "any";
}
function renderFirewall() {
  if (!state.fw) return;
  const q = $("fwSearch").value.trim().toLowerCase();
  const match = o => !q || JSON.stringify(o).toLowerCase().includes(q);
  if (state.fwTab === "lists") {
    $("fwHead").innerHTML = "<tr><th>List</th><th>Address</th><th>Comment</th><th>Timeout</th><th>Added</th></tr>";
    const rows = state.fw.lists.filter(match);
    $("fwBody").innerHTML = rows.map(e => `<tr class="${e.disabled ? "dim" : ""}"><td class="nowrap"><strong>${escapeHtml(e.list)}</strong>${e.dynamic ? '<span class="tag tag-dyn">Dynamic</span>' : ""}</td><td class="num nowrap">${escapeHtml(e.address)}</td><td>${escapeHtml(e.comment)}</td><td class="nowrap">${escapeHtml(e.timeout || "—")}</td><td class="nowrap">${escapeHtml(e.created || "—")}</td></tr>`).join("")
      || `<tr class="table-empty"><td colspan="5"><strong>No address-list entries</strong></td></tr>`;
    return;
  }
  const nat = state.fwTab === "nat";
  $("fwHead").innerHTML = `<tr><th>#</th><th>Chain</th><th>Action</th><th>Matches</th>${nat ? "<th>To</th>" : ""}<th>Comment</th><th>Packets</th><th>Bytes</th></tr>`;
  const rows = state.fw[state.fwTab].filter(match);
  $("fwBody").innerHTML = rows.map(r => `<tr class="${r.disabled ? "dim" : ""}">
      <td class="num">${r.n}</td><td class="nowrap">${escapeHtml(r.chain)}</td>
      <td class="nowrap"><span class="act act-${escapeHtml(r.action)}">${escapeHtml(r.action)}</span></td>
      <td>${escapeHtml(ruleMatch(r))}</td>${nat ? `<td class="num nowrap">${escapeHtml(r.to || "—")}</td>` : ""}
      <td>${escapeHtml(r.comment)}${r.managed ? '<span class="tag tag-managed">This app</span>' : ""}${r.dynamic ? '<span class="tag tag-dyn">Dynamic</span>' : ""}${r.disabled ? '<span class="tag tag-off">Disabled</span>' : ""}</td>
      <td class="num nowrap">${r.packets.toLocaleString()}</td><td class="num nowrap">${formatBytes(r.bytes)}</td></tr>`).join("")
    || `<tr class="table-empty"><td colspan="8"><strong>No rules match</strong></td></tr>`;
}
document.querySelectorAll("[data-fw]").forEach(b => b.addEventListener("click", () => {
  state.fwTab = b.dataset.fw;
  document.querySelectorAll("[data-fw]").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
  renderFirewall();
}));
$("fwSearch").addEventListener("input", renderFirewall);
$("fwRefresh").addEventListener("click", loadFirewall);

/* ---------------- Tools ---------------- */
document.querySelectorAll("[data-tool]").forEach(b => b.addEventListener("click", () => {
  state.tool = b.dataset.tool;
  document.querySelectorAll("[data-tool]").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
  $("toolCountField").classList.toggle("hidden", state.tool !== "ping");
}));
$("toolForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  showErr("toolError", "");
  const btn = $("toolRun");
  const address = $("toolAddr").value.trim();
  if (!address) { showErr("toolError", "Enter an IP address or host name."); return; }
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Running';
  $("toolSummary").textContent = state.tool === "ping" ? `Pinging ${address}…` : `Tracing the route to ${address}…`;
  $("toolHead").innerHTML = ""; $("toolBody").innerHTML = "";
  try {
    const r = await postJson(`/api/tools/${state.tool}`, { address, count: $("toolCount").value });
    if (state.tool === "ping") {
      $("toolSummary").textContent = `${r.sent} sent, ${r.received} received, ${r.loss}% loss` +
        (r.avg_ms != null ? `. Round trip min ${fmtMs(r.min_ms)}, average ${fmtMs(r.avg_ms)}, max ${fmtMs(r.max_ms)}` : "");
      $("toolHead").innerHTML = "<tr><th>Seq</th><th>Host</th><th>Time</th><th>TTL</th><th>Size</th><th>Status</th></tr>";
      $("toolBody").innerHTML = r.replies.map(x => `<tr><td class="num">${x.seq}</td><td class="num">${escapeHtml(x.host)}</td><td class="num">${fmtMs(x.time_ms)}</td><td class="num">${escapeHtml(x.ttl)}</td><td class="num">${escapeHtml(x.size)}</td><td>${escapeHtml(x.status || (x.time_ms != null ? "reply" : ""))}</td></tr>`).join("");
    } else {
      $("toolSummary").textContent = `${r.hops.length} hops to ${r.address}`;
      $("toolHead").innerHTML = "<tr><th>Hop</th><th>Address</th><th>Loss</th><th>Last</th><th>Average</th><th>Best</th><th>Worst</th><th>Status</th></tr>";
      $("toolBody").innerHTML = r.hops.map(h => `<tr><td class="num">${h.hop}</td><td class="num">${escapeHtml(h.address || "*")}</td><td class="num">${escapeHtml(h.loss)}</td><td class="num">${fmtMs(h.last_ms)}</td><td class="num">${fmtMs(h.avg_ms)}</td><td class="num">${fmtMs(h.best_ms)}</td><td class="num">${fmtMs(h.worst_ms)}</td><td>${escapeHtml(h.status)}</td></tr>`).join("");
    }
  } catch (err) {
    $("toolSummary").textContent = "";
    showErr("toolError", err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Run";
  }
});

/* ---------------- Boot ---------------- */
initResizableColumns();
updateSortHeaders();
// Lets the desktop app know its window is still open (the app quits when this stops).
if (!NATIVE) setInterval(() => { fetch("/api/health", { cache: "no-store" }).catch(() => {}); }, 10000);

(async function init() {
  try {
    const data = await api("/api/session");
    state.appMode = !!data.app_mode;
    $("rememberRow").classList.toggle("hidden", !state.appMode);
    if (data.authenticated) { showDashboardView(); return; }
    if (data.saved) {
      $("protoInput").value = data.saved.protocol || "https";
      $("hostInput").value = data.saved.host || "";
      $("portInput").value = data.saved.port || "";
      $("userInput").value = data.saved.username || "";
    }
    showLoginView();
    if (data.autologin_error) showLoginError(data.autologin_error);
  } catch (e) {
    showLoginView();
  }
})();
</script>
</body>
</html>
"""


def render_index() -> bytes:
    page = (
        HTML_PAGE
        .replace("__DEFAULT_ROUTER_HOST__", html.escape(CONFIG["router_host"], quote=True))
        .replace("__DEFAULT_ROUTER_USER__", html.escape(CONFIG["router_user"], quote=True))
        .replace("__APP_VERSION__", APP_VERSION)
    )
    return page.encode("utf-8")


# =====================================================================
# 7. HTTP request handler
# =====================================================================
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)

CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def normalize_router_host(raw: str) -> str | None:
    """Accept an IPv4/IPv6 address or DNS name; reject anything that could alter the URL."""
    host = (raw or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        ip = ipaddress.ip_address(host)
        return f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
    except ValueError:
        pass
    return host if HOSTNAME_RE.match(host) else None


class BadRequest(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class MonitorHandler(BaseHTTPRequestHandler):
    server_version = f"MikroTikMonitor/{APP_VERSION}"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # --- plumbing ---
    def log_message(self, fmt, *args):
        log.debug("%s %s", self.address_string(), fmt % args)

    def _send(self, code: int, body: bytes, content_type: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, code: int, payload: dict, extra: dict | None = None):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8", extra)

    def send_error_json(self, code: int, message: str):
        self.send_json(code, {"error": message})

    def read_json_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise BadRequest("Invalid Content-Length header.")
        if length > MAX_BODY_BYTES:
            raise BadRequest("Request body is too large.", 413)
        if length <= 0:
            return {}
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise BadRequest("Request body is not valid JSON.")
        if not isinstance(data, dict):
            raise BadRequest("Request body must be a JSON object.")
        return data

    def route_path(self) -> str:
        return self.path.split("?", 1)[0]

    # --- dispatch ---
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        routes = {
            "/": self.handle_index,
            "/index.html": self.handle_index,
            "/favicon.ico": self.handle_favicon,
            "/api/session": self.handle_session,
            "/api/discover": self.handle_discover,
            "/api/devices": self.handle_devices,
            "/api/health": self.handle_health,
            "/api/alerts": self.handle_alerts,
            "/api/wan": self.handle_wan,
            "/api/logs": self.handle_logs,
            "/api/firewall": self.handle_firewall,
            "/api/isp": self.handle_isp,
        }
        self._dispatch(routes)

    def do_POST(self):
        routes = {
            "/api/login": self.handle_login,
            "/api/logout": self.handle_logout,
            "/api/discover/probe": self.handle_probe,
            "/api/usage/wan": self.handle_usage_wan,
            "/api/usage/reset": self.handle_usage_reset,
            "/api/usage/router": self.handle_usage_router,
            "/api/vpn/direct": self.handle_vpn_direct,
            "/api/control/unlock": self.handle_control_unlock,
            "/api/control/lock": self.handle_control_lock,
            "/api/control/device": self.handle_control_device,
            "/api/alerts/ack": self.handle_alert_ack,
            "/api/alerts/clear": self.handle_alert_clear,
            "/api/monitor/settings": self.handle_monitor_settings,
            "/api/monitor/channel": self.handle_channel_save,
            "/api/monitor/channel/delete": self.handle_channel_delete,
            "/api/monitor/channel/test": self.handle_channel_test,
            "/api/tools/ping": self.handle_tool,
            "/api/tools/traceroute": self.handle_tool,
        }
        self._dispatch(routes)

    def _dispatch(self, routes: dict):
        global LAST_UI_ACTIVITY
        handler = routes.get(self.route_path())
        if handler is None:
            self.send_error_json(404, "Not found.")
            return
        LAST_UI_ACTIVITY = time.monotonic()
        try:
            handler()
        except BadRequest as exc:
            self.send_error_json(exc.status, str(exc))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            log.exception("Unhandled error on %s %s", self.command, self.path)
            try:
                self.send_error_json(500, "Internal error. See monitor.log in the app's data folder.")
            except OSError:
                pass

    def is_local_client(self) -> bool:
        try:
            return ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            return False

    @staticmethod
    def session_cookie(token: str) -> dict:
        return {"Set-Cookie": f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; "
                              f"Max-Age={SESSION_TTL_SEC}"}

    def require_session(self) -> tuple:
        token, sess = get_session(self.headers.get("Cookie"))
        if not sess:
            self.send_error_json(401, "Your session ended. Connect to the router again.")
            return None, None
        return token, sess

    # --- handlers ---
    def handle_index(self):
        self._send(200, render_index(), "text/html; charset=utf-8", {"Content-Security-Policy": CSP})

    def handle_favicon(self):
        self._send(204, b"", "image/x-icon")

    def handle_health(self):
        self.send_json(200, {"ok": True, "app": APP_NAME, "version": APP_VERSION})

    def handle_session(self):
        _, sess = get_session(self.headers.get("Cookie"))
        if sess:
            self.send_json(200, {"authenticated": True, "router_url": sess["router_url"],
                                 "username": sess["username"]})
            return
        payload: dict = {"authenticated": False, "app_mode": CONFIG["app_mode"]}
        # Desktop app: sign in automatically with the saved credentials (this PC only).
        saved = load_credentials() if CONFIG["app_mode"] and self.is_local_client() else None
        if saved:
            payload["saved"] = {k: saved.get(k) for k in ("protocol", "host", "port", "username")}
            try:
                token, meta = sign_in(saved["protocol"], saved["host"], int(saved["port"]),
                                      saved["username"], saved["password"])
            except RouterError as err:
                payload["autologin_error"] = f"Automatic sign-in failed. {err.args[0]}"
            except (KeyError, ValueError, TypeError):
                forget_credentials()
            else:
                self.send_json(200, {"authenticated": True, "router": meta},
                               extra=self.session_cookie(token))
                return
        self.send_json(200, payload)

    def handle_discover(self):
        self.send_json(200, get_discovered_routers())

    def handle_probe(self):
        send_mndp_probe()
        self.send_json(200, {"ok": True})

    def handle_devices(self):
        token, sess = self.require_session()
        if not sess:
            return
        col = sess["collector"]
        col.first_result.wait(timeout=ROS_TIMEOUT_SEC * 2 + 2)
        if col.auth_failed:
            msg = col.error.args[0] if col.error else "The router rejected the credentials."
            delete_session(token)
            self.send_error_json(401, msg)
            return
        if col.snapshot is None:
            err = col.error or RouterError("Still waiting for the router's first answer.", 504)
            self.send_error_json(err.status, err.args[0])
            return
        payload = dashboard_payload(col)
        payload["control"] = control_state(sess)
        if col.error:
            payload["error"] = col.error.args[0]
        self.send_json(200, payload)

    # --- device controls ---
    def require_json(self) -> None:
        # Blocks cross-site form posts: browsers can't send JSON cross-origin without CORS.
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            raise BadRequest("Expected a JSON request.", 415)

    def handle_control_unlock(self):
        self.require_json()
        _, sess = self.require_session()
        if not sess:
            return
        body = self.read_json_body()
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        if not username:
            raise BadRequest("Enter the username of a router user that can make changes.")
        col = sess["collector"]
        try:
            auth = check_write_user(col.router_url, username, password)
        except RouterError as err:
            log.info("Unlock as %s on %s failed: %s", username, col.router_url, err)
            # 401 would look like the dashboard session ended, so report it as 403.
            self.send_error_json(403 if err.status == 401 else err.status, err.args[0])
            return
        sess["write"] = {"username": username, "auth": auth, "expires_at": time.time() + WRITE_TTL_SEC}
        log.info("Device controls unlocked as %s on %s", username, col.router_url)
        self.send_json(200, {"ok": True, "control": control_state(sess)})

    def handle_control_lock(self):
        _, sess = self.require_session()
        if not sess:
            return
        sess.pop("write", None)
        self.send_json(200, {"ok": True, "control": control_state(sess)})

    def handle_control_device(self):
        self.require_json()
        _, sess = self.require_session()
        if not sess:
            return
        write = active_write(sess)
        if not write:
            self.send_json(403, {"error": "Device controls are locked. Unlock them with a write user.",
                                 "locked": True})
            return
        body = self.read_json_body()
        col = sess["collector"]
        key = str(body.get("key") or "")
        device = next((d for d in (col.snapshot or {}).get("devices", []) if d["key"] == key), None)
        if not device:
            raise BadRequest("That device is no longer in the router's device list.", 404)
        ip = device["primary_ip"]
        try:
            if ipaddress.ip_address(ip).version != 4:
                raise ValueError
        except ValueError:
            raise BadRequest("This device has no IPv4 address, so it can't be controlled.")
        label = device["name"] or (device["mac"] if device["mac"] != "—" else ip)
        action = body.get("action")

        def mbps(field: str) -> int:
            raw = body.get(field)
            if raw in (None, ""):
                return 0
            try:
                value = float(raw)
            except (TypeError, ValueError):
                raise BadRequest("Speed limits must be numbers in Mbps.")
            if not 0 <= value <= MAX_LIMIT_MBPS:
                raise BadRequest(f"Speed limits must be between 0 and {MAX_LIMIT_MBPS} Mbps.")
            return int(value * 1_000_000)

        try:
            with col.control_lock:  # changes from two windows must not interleave
                if action == "limit":
                    down, up = mbps("down_mbps"), mbps("up_mbps")
                    if not down and not up:
                        raise BadRequest("Enter a download or upload limit, or choose Remove limit.")
                    set_device_limit(col.router_url, write["auth"], ip, label, down, up)
                    parts = []
                    if down:
                        parts.append(f"{down / 1e6:g} Mbps download")
                    if up:
                        parts.append(f"{up / 1e6:g} Mbps upload")
                    result = f"Limited {label} to {' and '.join(parts)}"
                elif action == "unlimit":
                    set_device_limit(col.router_url, write["auth"], ip, label, 0, 0)
                    result = f"Removed the speed limit from {label}"
                elif action == "apps":
                    apps = body.get("apps") or []
                    if not isinstance(apps, list) or any(a not in APP_KEYS for a in apps):
                        raise BadRequest("Unknown app in the list.")
                    set_device_apps(col.router_url, write["auth"], ip, label, apps)
                    names = [a["name"] for a in APP_CATALOG if a["key"] in apps]
                    result = (f"Blocked {', '.join(names)} on {label}" if names
                              else f"Removed all app blocks from {label}")
                elif action in ("vpn_on", "vpn_off"):
                    set_device_vpn(col.router_url, write["auth"], ip, label, action == "vpn_on")
                    vpn = ((col.snapshot or {}).get("router") or {}).get("vpn") or {}
                    via = vpn.get("label") or "the VPN"
                    result = (f"{label} now uses {via}" if action == "vpn_on"
                              else f"{label} no longer uses {via}")
                elif action in ("block", "unblock"):
                    set_device_blocked(col.router_url, write["auth"], ip, label, action == "block")
                    result = (f"Disconnected {label} from the internet" if action == "block"
                              else f"Reconnected {label} to the internet")
                else:
                    raise BadRequest("Unknown action.")
        except BadRequest:
            raise
        except Exception as exc:
            err = describe_router_error(exc, col.router_url)
            if isinstance(exc, urllib.error.HTTPError) and exc.code == 404:
                err = RouterError("The router couldn't find something this change needs. "
                                  "Wait a few seconds and try again.", 409)
            if err.status == 401:
                sess.pop("write", None)
                self.send_json(403, {"error": "The router no longer accepts the write user's password. "
                                              "Unlock controls again.", "locked": True})
                return
            log.warning("Control action %s on %s failed: %s", action, ip, err)
            self.send_error_json(err.status, err.args[0])
            return

        write["expires_at"] = time.time() + WRITE_TTL_SEC
        log.info("%s (%s, as %s)", result, ip, write["username"])
        col.refresh_now()
        self.send_json(200, {"ok": True, "message": result + ".", "control": control_state(sess)})


    # --- monitoring: alerts, WAN, logs, firewall, tools ---
    def require_collector(self):
        _, sess = self.require_session()
        if not sess:
            return None
        col = sess["collector"]
        if col.snapshot is None:
            col.first_result.wait(timeout=ROS_TIMEOUT_SEC * 2 + 2)
        return col

    def handle_alerts(self):
        col = self.require_collector()
        if not col:
            return
        ifaces = [{"name": i["name"], "type": i["type"], "comment": i.get("comment", "")}
                  for i in (col.snapshot or {}).get("interfaces", [])]
        self.send_json(200, {**ALERTS.view(col.router_url), "settings": monitor_settings_view(),
                             "interfaces": ifaces, "auto_watch_types": sorted(AUTO_WATCH_TYPES)})

    def handle_alert_ack(self):
        self.require_json()
        if not self.require_collector():
            return
        ALERTS.ack(str(self.read_json_body().get("id") or ""))
        self.send_json(200, {"ok": True})

    def handle_alert_clear(self):
        if not self.require_collector():
            return
        ALERTS.clear_history()
        self.send_json(200, {"ok": True})

    def handle_monitor_settings(self):
        self.require_json()
        if not self.require_collector():
            return
        b = self.read_json_body()
        changes = {}
        if "ping_enabled" in b:
            changes["ping_enabled"] = bool(b["ping_enabled"])
        if "ping_target" in b:
            target = str(b["ping_target"] or "").strip()
            if not valid_target(target):
                raise BadRequest("Enter an IP address or host name to ping, such as 1.1.1.1.")
            changes["ping_target"] = target
        for key, lo, hi, label in (("cpu_threshold", 1, 100, "CPU threshold"), ("loss_threshold", 1, 100, "Ping loss threshold"),
                                   ("hold_sec", 0, 3600, "Hold time")):
            if key in b:
                try:
                    v = int(b[key])
                except (TypeError, ValueError):
                    raise BadRequest(f"{label} must be a whole number.")
                if not lo <= v <= hi:
                    raise BadRequest(f"{label} must be between {lo} and {hi}.")
                changes[key] = v
        if "watch_ifaces" in b:
            w = b["watch_ifaces"]
            changes["watch_ifaces"] = None if w is None else [str(x) for x in w][:256]
        SETTINGS.update(changes)
        self.send_json(200, {"ok": True, "settings": monitor_settings_view()})

    def handle_channel_save(self):
        self.require_json()
        if not self.require_collector():
            return
        b = self.read_json_body()
        name = str(b.get("name") or "").strip()[:60]
        url = str(b.get("url") or "").strip()
        types = [t for t in (b.get("types") or []) if t in ALERT_KEYS]
        if not name:
            raise BadRequest("Give the channel a name.")
        if not types:
            raise BadRequest("Choose at least one alert type for this channel.")
        channels = SETTINGS.get()["channels"]
        existing = next((c for c in channels if c["id"] == b.get("id")), None)
        if url:
            try:
                build_notify_request(url, "t", "b")
            except ValueError as exc:
                raise BadRequest(str(exc))
        elif not existing:
            raise BadRequest("Enter the channel URL.")
        if existing:
            existing.update(name=name, types=types, enabled=bool(b.get("enabled", True)))
            if url:
                existing["url"] = url
        else:
            channels.append({"id": secrets.token_hex(6), "name": name, "url": url, "types": types,
                             "enabled": bool(b.get("enabled", True))})
        SETTINGS.update({"channels": channels})
        self.send_json(200, {"ok": True, "settings": monitor_settings_view()})

    def handle_channel_delete(self):
        self.require_json()
        if not self.require_collector():
            return
        cid = self.read_json_body().get("id")
        SETTINGS.update({"channels": [c for c in SETTINGS.get()["channels"] if c["id"] != cid]})
        self.send_json(200, {"ok": True, "settings": monitor_settings_view()})

    def handle_channel_test(self):
        self.require_json()
        col = self.require_collector()
        if not col:
            return
        b = self.read_json_body()
        url = str(b.get("url") or "").strip()
        if not url:
            ch = next((c for c in SETTINGS.get()["channels"] if c["id"] == b.get("id")), None)
            if not ch:
                raise BadRequest("Enter the channel URL to test.")
            url = ch["url"]
        try:
            send_notification(url, f"{col.identity or 'MikroTik Monitor'}: test notification",
                              "If you can read this, MikroTik Monitor alerts will reach this channel.")
        except ValueError as exc:
            raise BadRequest(str(exc))
        except urllib.error.HTTPError as exc:
            self.send_error_json(502, f"The channel answered HTTP {exc.code}. Check the token or topic in the URL.")
            return
        except Exception as exc:
            self.send_error_json(502, f"Couldn't reach the channel: {getattr(exc, 'reason', exc)}.")
            return
        if b.get("id"):
            CHANNEL_STATUS[b["id"]] = {"ok": True, "at": time.time(), "error": ""}
        self.send_json(200, {"ok": True, "message": "Test notification sent."})

    def handle_wan(self):
        col = self.require_collector()
        if not col:
            return
        self.send_json(200, {"wan": (col.snapshot or {}).get("wan"), "ping": col.pinger.view(),
                             "settings": monitor_settings_view()})

    def handle_isp(self):
        col = self.require_collector()
        if not col:
            return
        force = "force=1" in (self.path.split("?", 1)[1] if "?" in self.path else "")
        self.send_json(200, isp_info(col, force))

    def handle_logs(self):
        col = self.require_collector()
        if not col:
            return
        try:
            self.send_json(200, fetch_logs(col))
        except Exception as exc:
            err = describe_router_error(exc, col.router_url)
            self.send_error_json(err.status, err.args[0])

    def handle_firewall(self):
        col = self.require_collector()
        if not col:
            return
        try:
            self.send_json(200, fetch_firewall(col))
        except Exception as exc:
            err = describe_router_error(exc, col.router_url)
            self.send_error_json(err.status, err.args[0])

    def handle_tool(self):
        self.require_json()
        col = self.require_collector()
        if not col:
            return
        b = self.read_json_body()
        address = str(b.get("address") or "").strip()
        if not valid_target(address):
            raise BadRequest("Enter an IP address or host name, such as 1.1.1.1 or mikrotik.com.")
        try:
            if self.route_path().endswith("/ping"):
                try:
                    count = int(b.get("count") or 4)
                except (TypeError, ValueError):
                    raise BadRequest("Count must be a number.")
                count = max(1, min(count, 20))
                result = router_ping(col.router_url, col.auth_header, address, count, "1")
            else:
                result = run_traceroute(col, address)
        except BadRequest:
            raise
        except Exception as exc:
            err = tool_error(exc, col.router_url)
            self.send_error_json(err.status, err.args[0])
            return
        log.info("Tool %s %s run on %s", self.route_path().rsplit("/", 1)[-1], address, col.router_url)
        self.send_json(200, result)

    def handle_usage_wan(self):
        _, sess = self.require_session()
        if not sess:
            return
        name = str(self.read_json_body().get("iface") or "").strip()
        if not name:
            raise BadRequest("Choose an interface.")
        USAGE.set_wan(sess["collector"].usage_key, name)
        self.send_json(200, {"ok": True})

    def handle_usage_reset(self):
        _, sess = self.require_session()
        if not sess:
            return
        col = sess["collector"]
        rec = col.router_usage
        if rec:  # the router keeps the history, so clearing it is a change on the router
            if not self.usage_change(sess, lambda auth: start_router_usage(
                    col.router_url, auth, rec["iface"], {}, [], local_day())):
                return
        USAGE.reset(col.usage_key)
        USAGE.save(force=True)
        log.info("Usage counters reset for %s", sess["router_url"])
        col.refresh_now()
        self.send_json(200, {"ok": True})

    def handle_usage_router(self):
        """Turn the router's own usage recorder on or off."""
        self.require_json()
        _, sess = self.require_session()
        if not sess:
            return
        col = sess["collector"]
        if self.read_json_body().get("on"):
            wan = pick_wan_interface((col.snapshot or {}).get("interfaces", []), USAGE.get_wan(col.usage_key))
            days, est = USAGE.history(col.usage_key, wan)
            done = self.usage_change(sess, lambda auth: start_router_usage(
                col.router_url, auth, wan, days, est, local_day()))
            message = f"The router now records daily usage of {wan}."
        else:
            done = self.usage_change(sess, lambda auth: stop_router_usage(col.router_url, auth))
            message = "The router no longer records daily usage."
        if done:
            log.info(message)
            col.refresh_now()
            self.send_json(200, {"ok": True, "message": message, "control": control_state(sess)})

    def handle_vpn_direct(self):
        """Add or remove a site or range that bypasses the VPN."""
        self.require_json()
        _, sess = self.require_session()
        if not sess:
            return
        col, body = sess["collector"], self.read_json_body()
        if body.get("remove"):
            done = self.usage_change(sess, lambda auth: remove_vpn_direct(col.router_url, auth, str(body["remove"])))
            message = "Removed from the bypass list."
        else:
            target = str(body.get("add") or "").strip()
            if not target or len(target) > 200:
                raise BadRequest("Enter a site, an IP address or a range.")
            done = self.usage_change(sess, lambda auth: add_vpn_direct(col.router_url, auth, target))
            message = f"{target} now bypasses the VPN."
        if done:
            log.info(message)
            col.refresh_now()
            self.send_json(200, {"ok": True, "message": message, "control": control_state(sess)})

    def usage_change(self, sess: dict, change) -> bool:
        write = active_write(sess)
        if not write:
            self.send_json(403, {"error": "Device controls are locked. Unlock them with a write user.", "locked": True})
            return False
        col = sess["collector"]
        try:
            with col.control_lock:
                change(write["auth"])
        except Exception as exc:
            err = describe_router_error(exc, col.router_url)
            log.warning("Change failed: %s", err)
            self.send_error_json(409 if err.status == 401 else err.status, err.args[0])
            return False
        write["expires_at"] = time.time() + WRITE_TTL_SEC
        return True

    def handle_login(self):
        body = self.read_json_body()
        proto = str(body.get("protocol") or "https").lower()
        if proto not in ("http", "https"):
            raise BadRequest("Protocol must be HTTP or HTTPS.")
        try:
            port = int(body.get("port") or (443 if proto == "https" else 80))
        except (TypeError, ValueError):
            raise BadRequest("Port must be a number.")
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        try:
            token, meta = sign_in(proto, str(body.get("host") or ""), port, username, password)
        except RouterError as err:
            self.send_error_json(err.status, err.args[0])
            return
        if CONFIG["app_mode"] and self.is_local_client():
            if body.get("remember"):
                save_credentials(proto, str(body.get("host")).strip(), port, username, password)
            else:
                forget_credentials()
        self.send_json(200, {"ok": True, "router": meta}, extra=self.session_cookie(token))

    def handle_logout(self):
        token, _ = get_session(self.headers.get("Cookie"))
        delete_session(token)
        if CONFIG["app_mode"] and self.is_local_client():
            forget_credentials()  # disconnecting means "don't sign me in automatically"
        self.send_json(200, {"ok": True}, extra={
            "Set-Cookie": f"{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        })


LAST_UI_ACTIVITY = time.monotonic()


def active_write(sess: dict) -> dict | None:
    write = sess.get("write")
    if write and write["expires_at"] < time.time():
        sess.pop("write", None)
        return None
    return write


def control_state(sess: dict) -> dict:
    write = active_write(sess)
    return {
        "unlocked": bool(write),
        "username": write["username"] if write else "",
        "expires_in": int(write["expires_at"] - time.time()) if write else 0,
    }


def sign_in(proto: str, raw_host: str, port: int, username: str, password: str) -> tuple:
    """Validate input, test the credentials against the router and open a session."""
    host = normalize_router_host(raw_host)
    if not host:
        raise RouterError("Enter a valid router IP address or host name.", 400)
    if not 1 <= port <= 65535:
        raise RouterError("Port must be between 1 and 65535.", 400)
    if not username:
        raise RouterError("Enter the router username.", 400)
    router_url = f"{proto}://{host}:{port}"
    try:
        meta = test_router_credentials(router_url, username, password)
    except Exception as exc:
        err = describe_router_error(exc, router_url)
        log.info("Sign-in to %s as %s failed: %s", router_url, username, err)
        raise err
    token = create_session(router_url, username, password, meta["identity"], meta["board"])
    log.info("Connected to %s (%s, %s) as %s", meta["identity"], meta["board"], router_url, username)
    return token, meta


# =====================================================================
# 8. Entry point: desktop window (default) or LAN web server (--serve)
# =====================================================================
DEFAULT_APP_PORT = 47180  # fixed so the window keeps its settings (theme, columns) between runs


def primary_lan_ip() -> str | None:
    """Best-effort guess of this machine's LAN address (no packets are sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return None


def setup_logging(verbose: bool, to_file: bool) -> str | None:
    handlers: list[logging.Handler] = []
    log_path = None
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler())
    if to_file or sys.stderr is None:
        from logging.handlers import RotatingFileHandler
        log_path = os.path.join(data_dir(), "monitor.log")
        handlers.append(RotatingFileHandler(log_path, maxBytes=1_000_000, backupCount=2, encoding="utf-8"))
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s  %(levelname)-7s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=handlers,
    )
    return log_path


def find_app_browser() -> str | None:
    """Microsoft Edge (built into Windows 10/11) or Chrome, used to draw the app window."""
    candidates = []
    for env in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        root = os.environ.get(env)
        if root:
            candidates.append(os.path.join(root, "Microsoft", "Edge", "Application", "msedge.exe"))
    for env in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        root = os.environ.get(env)
        if root:
            candidates.append(os.path.join(root, "Google", "Chrome", "Application", "chrome.exe"))
    for path in candidates:
        if os.path.isfile(path):
            return path
    for name in ("msedge", "google-chrome", "chromium", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


def open_app_window(url: str) -> subprocess.Popen | None:
    exe = find_app_browser()
    if not exe:
        return None
    args = [
        exe,
        f"--app={url}",
        f"--user-data-dir={os.path.join(data_dir(), 'window')}",
        "--window-size=1440,900",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
        "--disable-features=Translate,msEdgeSidebarV2,msHubApps",
        # Keep the dashboard polling while minimized so the app knows its window is open.
        "--disable-background-timer-throttling",
        "--disable-renderer-backgrounding",
        "--disable-backgrounding-occluded-windows",
    ]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        return subprocess.Popen(args, creationflags=flags, close_fds=True)
    except OSError as exc:
        log.warning("Could not open the app window with %s: %s", exe, exc)
        return None


def instance_file() -> str:
    return os.path.join(data_dir(), "instance.json")


def running_instance_url() -> str | None:
    """If another copy of the app is already running, return its address."""
    try:
        with open(instance_file(), "r", encoding="utf-8") as fh:
            url = json.load(fh)["url"]
        with urllib.request.urlopen(url + "/api/health", timeout=1.5) as resp:
            if json.loads(resp.read().decode("utf-8")).get("app") == APP_NAME:
                return url
    except Exception:
        pass
    return None


def bind_server(host: str, port: int, allow_fallback: bool) -> ThreadingHTTPServer:
    try:
        return ThreadingHTTPServer((host, port), MonitorHandler)
    except OSError:
        if not allow_fallback:
            raise
        log.info("Port %d is busy; using a free port instead.", port)
        return ThreadingHTTPServer((host, 0), MonitorHandler)


def start_background_services() -> None:
    global OUI_DB, USAGE, SETTINGS, ALERTS
    OUI_DB = load_external_oui_files()
    USAGE = UsageStore(os.path.join(data_dir(), "usage.json"))
    SETTINGS = SettingsStore(data_dir())
    ALERTS = AlertStore(data_dir())
    threading.Thread(target=mndp_listener_worker, name="mndp", daemon=True).start()
    threading.Thread(target=session_janitor, name="sessions", daemon=True).start()
    threading.Thread(target=usage_saver, name="usage-saver", daemon=True).start()


def shutdown(server: ThreadingHTTPServer) -> None:
    stop_all_collectors()
    if USAGE is not None:
        USAGE.save(force=True)
    try:
        server.shutdown()
    except Exception:
        pass
    server.server_close()
    ROS_POOL.shutdown(wait=False, cancel_futures=True)


def run_app(args: argparse.Namespace) -> int:
    """Desktop mode: private server on 127.0.0.1 plus a chromeless app window."""
    existing = running_instance_url()
    if existing:
        log.info("%s is already running; opening another window.", APP_NAME)
        if not open_app_window(existing):
            webbrowser.open(existing)
        return 0

    CONFIG["app_mode"] = True
    start_background_services()
    server = bind_server("127.0.0.1", args.port or DEFAULT_APP_PORT, allow_fallback=True)
    url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with open(instance_file(), "w", encoding="utf-8") as fh:
            json.dump({"url": url, "pid": os.getpid()}, fh)
    except OSError:
        pass
    threading.Thread(target=server.serve_forever, name="http", daemon=True).start()
    log.info("%s %s started at %s", APP_NAME, APP_VERSION, url)

    proc = open_app_window(url)
    if proc is None:
        log.warning("Edge or Chrome was not found; opening the default browser instead.")
        webbrowser.open(url)

    # Quit when the window is gone: its process exited and the page stopped
    # checking in, or (if the browser keeps running in the background) the page
    # has been silent for a while.
    try:
        while True:
            time.sleep(1)
            idle = time.monotonic() - LAST_UI_ACTIVITY
            window_gone = proc is None or proc.poll() is not None
            if (window_gone and idle > 25) or idle > APP_IDLE_EXIT_SEC:
                log.info("Window closed; shutting down.")
                break
    except KeyboardInterrupt:
        pass
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
        shutdown(server)
        try:
            os.remove(instance_file())
        except OSError:
            pass
    return 0


def run_server(args: argparse.Namespace) -> int:
    """Web-server mode, as in v6: anyone who can reach the port can open the dashboard."""
    start_background_services()
    listen = args.listen
    port = args.port or DEFAULT_LISTEN_PORT
    try:
        server = bind_server(listen, port, allow_fallback=False)
    except OSError as exc:
        log.error("Cannot serve on %s:%d (%s). Another program, or another copy of this "
                  "monitor, may be using the port. Try --port %d.", listen, port, exc, port + 1)
        return 1

    local_url = f"http://127.0.0.1:{port}"
    log.info("%s %s is running", APP_NAME, APP_VERSION)
    log.info("  On this PC:   %s", local_url)
    if listen in ("0.0.0.0", "::"):
        lan_ip = primary_lan_ip()
        if lan_ip:
            log.info("  On your LAN:  http://%s:%d", lan_ip, port)
    log.info("Press Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(local_url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Stopping.")
    finally:
        stop_all_collectors()
        USAGE.save(force=True)
        server.server_close()
        ROS_POOL.shutdown(wait=False, cancel_futures=True)
    return 0


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=f"{APP_NAME} {APP_VERSION}: live device and traffic monitor for MikroTik RouterOS v7. "
                    "Opens as a desktop window by default; use --serve to share it on your network.")
    p.add_argument("--serve", action="store_true",
                   help="run as a web server for other computers instead of opening a window")
    p.add_argument("--listen", default=DEFAULT_LISTEN_HOST, metavar="ADDR",
                   help=f"with --serve: address to listen on (default {DEFAULT_LISTEN_HOST}; "
                        "127.0.0.1 = this PC only)")
    p.add_argument("--port", type=int, default=0,
                   help=f"port to use (default {DEFAULT_APP_PORT} for the window, "
                        f"{DEFAULT_LISTEN_PORT} with --serve)")
    p.add_argument("--poll", type=float, default=DEFAULT_POLL_SEC, metavar="SEC",
                   help=f"seconds between router polls (default {DEFAULT_POLL_SEC}, minimum 2)")
    p.add_argument("--router", default=DEFAULT_ROUTER_HOST, metavar="HOST",
                   help="router address pre-filled on the sign-in form")
    p.add_argument("--user", default=DEFAULT_ROUTER_USER, help="username pre-filled on the sign-in form")
    p.add_argument("--no-browser", action="store_true", help="with --serve: don't open a browser on startup")
    p.add_argument("-v", "--verbose", action="store_true", help="log every HTTP request")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    log_path = setup_logging(args.verbose, to_file=not args.serve)
    CONFIG.update(router_host=args.router, router_user=args.user, poll_sec=max(2.0, args.poll))
    try:
        return run_server(args) if args.serve else run_app(args)
    except Exception:
        log.exception("Fatal error")
        if IS_WINDOWS and sys.stderr is None:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                None, f"{APP_NAME} stopped because of an unexpected error.\n\nDetails: {log_path}",
                APP_NAME, 0x10)
        return 1


if __name__ == "__main__":
    sys.exit(main())
