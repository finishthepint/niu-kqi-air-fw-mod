#!/usr/bin/env python3
"""mitmproxy addon to capture NIU scooter BLE credentials from /v5/ble/bleinfo.

Usage:
    pip install mitmproxy
    mitmdump -s ble_creds_sniff.py

Then point your phone's Wi-Fi proxy at this machine (port 8080), trust the
mitmproxy CA certificate (http://mitm.it), and open the NIU mobile app.
When the app fetches /v5/ble/bleinfo, this addon saves ./ble_creds.json
with mode 0600.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from mitmproxy import ctx, http

OUT_PATH = Path.cwd() / "ble_creds.json"


def extract_creds(payload: object) -> dict[str, str] | None:
    if not isinstance(payload, dict):
        return None
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload

    # Standard /v5/ble/bleinfo JSON fields (BleConnectInfo)
    mac = data.get("bleMac") or data.get("mac")
    password = data.get("blePassword") or data.get("secret")
    aes = data.get("bleAes") or data.get("aesSecret")
    name = data.get("bleName") or ""

    # Fallback: comma-separated "MAC,SECRET,AES" string in bleInfo
    if (not mac or not password) and isinstance(data.get("bleInfo"), str):
        parts = [p.strip() for p in data["bleInfo"].split(",")]
        if len(parts) >= 3:
            mac = mac or parts[0]
            password = password or parts[1]
            aes = aes or parts[2]

    if not mac or not (password or aes):
        return None

    result: dict[str, str] = {"bleMac": str(mac)}
    if password:
        result["blePassword"] = str(password)
    if aes:
        result["bleAes"] = str(aes)
    if name:
        result["bleName"] = str(name)
    return result


class NiuBleCredsSniff:
    def response(self, flow: http.HTTPFlow) -> None:
        if not flow.response:
            return
        path = flow.request.path.lower()
        if "/ble/bleinfo" not in path:
            return

        raw = flow.response.get_text(strict=False) or ""
        try:
            body = json.loads(raw)
        except json.JSONDecodeError as exc:
            ctx.log.warn(f"[NIU-BLE] Non-JSON response on {flow.request.path}: {exc}")
            return

        creds = extract_creds(body)
        if not creds:
            ctx.log.warn(
                f"[NIU-BLE] Saw {flow.request.path} but could not find BLE fields "
                f"(status={body.get('status') if isinstance(body, dict) else 'unknown'})"
            )
            return

        OUT_PATH.write_text(json.dumps(creds, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(OUT_PATH, 0o600)
        ctx.log.info(
            f"[NIU-BLE] Saved BLE credentials for {creds.get('bleName') or creds['bleMac']} "
            f"to {OUT_PATH} (mode 0600)"
        )


addons = [NiuBleCredsSniff()]
