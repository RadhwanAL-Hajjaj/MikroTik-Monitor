# MikroTik Monitor

A live monitor and device controller for MikroTik routers running RouterOS v7, as a Windows
desktop app and an Android app. Both talk to the router over its REST API.

## Features

- Live traffic per interface and per device, with a merged DHCP, ARP and bridge device list
- Internet usage by day and month, recorded on the router itself so it keeps counting while the app is closed
- Per-device speed limits, disconnect, and app blocking
- Per-device VPN button that uses a VPN client already set up on the router, with a bypass list for sites that need the normal connection
- WAN status, latency, ISP details, logs, firewall view, ping and traceroute
- Alerts to Telegram, ntfy, Discord, Slack, Gotify, Pushover or a JSON webhook

## Router setup

Edit the settings at the top of `router-setup.rsc` (set your own passwords), then run it on the
router. It creates a read-only user, an optional write user for the device controls, and turns on
the REST API for your LAN only. Delete the file from the router afterwards.

## Run

```
python mikrotik_monitor-v7.py            # desktop window
python mikrotik_monitor-v7.py --serve    # LAN web server on port 8080
```

Python 3.10+, standard library only.

## Build

- Windows: `build.ps1` (needs PyInstaller) creates `dist\MikroTikMonitor.exe`
- Android: `android\build.ps1` (needs the Android SDK, JDK 17+ and Gradle 8.9) creates `dist\MikroTikMonitor.apk`, signed with the local debug key
- Both: `build-all.bat`

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for credits.
