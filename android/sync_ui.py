"""Copy the dashboard UI and MAC vendor table from the desktop app into the Android assets.

The desktop app (mikrotik_monitor-v7.py) is the single source of the web UI; run this
before every Android build (build.ps1 does it for you).
"""
import html
import importlib.util
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "..", "mikrotik_monitor-v7.py")
ASSETS = os.path.join(HERE, "app", "src", "main", "assets")

spec = importlib.util.spec_from_file_location("mtmon_desktop", SOURCE)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

page = (
    mod.HTML_PAGE
    .replace("__DEFAULT_ROUTER_HOST__", html.escape(mod.DEFAULT_ROUTER_HOST, quote=True))
    .replace("__DEFAULT_ROUTER_USER__", html.escape(mod.DEFAULT_ROUTER_USER, quote=True))
    .replace("__APP_VERSION__", mod.APP_VERSION)
)
os.makedirs(ASSETS, exist_ok=True)
with open(os.path.join(ASSETS, "index.html"), "w", encoding="utf-8", newline="\n") as fh:
    fh.write(page)
with open(os.path.join(ASSETS, "oui.json"), "w", encoding="utf-8") as fh:
    json.dump(mod.BUILTIN_OUI_DB, fh, separators=(",", ":"), sort_keys=True)
print(f"Synced UI v{mod.APP_VERSION} and {len(mod.BUILTIN_OUI_DB)} vendor prefixes into {ASSETS}")
