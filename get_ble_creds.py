#!/usr/bin/env python3
"""
Fetch NIU KickScooter BLE credentials directly from the NIU Cloud API
and save them to ble_creds.json (mode 0600) for use with niu_flash.py.

Uses only the Python standard library (no extra pip packages required).

Flow (verified against the official NIU Android app):
  1. POST https://account-fk.niu.com/v3/api/oauth2/token  (MD5-hashed password)
  2. GET  https://app-api-fk.niu.com/v5/scooter/list      (to look up scooter SN)
  3. GET  https://app-api-fk.niu.com/v5/ble/bleinfo?sn=... (returns bleMac/blePassword/bleAes)

Note: Logging in via this API may log out your active NIU mobile app session;
simply sign back in on the phone afterward.
"""

import argparse
import getpass
import hashlib
import json
import os
import random
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

EXPECTED_ORIG_FW_SHA256 = (
    "7f11d51021b526e0d76a4a3eae496309a5e7f4d9d9d8558c750cd95bf0b2b37b"
)

REGIONS = {
    "overseas": {
        "account_base": "https://account-fk.niu.com",
        "api_base": "https://app-api-fk.niu.com",
        "app_id": "niu_8xt1afu6",
        "client_id": "Overseas",
    },
    "cn": {
        "account_base": "https://account.niu.com",
        "api_base": "https://app-api.niu.com",
        "app_id": "niu_ktdrr960",
        "client_id": "Domestic",
    },
}


class NiuApiError(RuntimeError):
    pass


def build_headers(client_id: str, token: str = "") -> dict:
    headers = {
        "User-Agent": (
            f"manager/5.14.0 (android; Generic 14);"
            f"lang=en-US;clientIdentifier={client_id};ostype=android"
        ),
        "Accept": "application/json",
        "X-No-Encrypt": "1",
    }
    if token:
        headers["token"] = token
    return headers


def http_json(
    url: str,
    headers: dict,
    form_data: dict = None,
    json_body: dict = None,
    timeout: int = 20,
) -> dict:
    req_headers = dict(headers)
    data = None
    if form_data is not None:
        data = urllib.parse.urlencode(form_data).encode("utf-8")
        req_headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        raise NiuApiError(f"HTTP {e.code} from {url}: {body or e.reason}") from e
    except urllib.error.URLError as e:
        raise NiuApiError(f"Network error contacting {url}: {e.reason}") from e

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as e:
        raise NiuApiError(f"Non-JSON response from {url}: {raw[:200]}") from e

    if not isinstance(parsed, dict):
        raise NiuApiError(f"Unexpected JSON payload from {url}")
    return parsed


def check_niu_status(payload: dict, step: str) -> None:
    status = payload.get("status")
    if status is not None and status != 0:
        desc = payload.get("desc") or payload.get("message") or payload.get("trace") or ""
        raise NiuApiError(f"{step} failed (status={status}): {desc}")


def normalize_mac(mac: str) -> str:
    mac = (mac or "").strip().upper()
    if re.fullmatch(r"[0-9A-F]{12}", mac):
        return ":".join(mac[i : i + 2] for i in range(0, 12, 2))
    return mac


def extract_access_token(login_payload: dict) -> str:
    check_niu_status(login_payload, "Login")
    data = login_payload.get("data")
    if not isinstance(data, dict):
        data = login_payload

    token_obj = data.get("token")
    if isinstance(token_obj, dict):
        tok = token_obj.get("access_token") or token_obj.get("accessToken")
        if tok:
            return str(tok)
    elif isinstance(token_obj, str) and token_obj:
        return token_obj

    for key in ("access_token", "accessToken"):
        if data.get(key):
            return str(data[key])

    raise NiuApiError("Login succeeded but no access_token was found in response.")


def extract_scooters(list_payload: dict) -> list:
    check_niu_status(list_payload, "Scooter list")
    data = list_payload.get("data")
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        items = data.get("items")
        if isinstance(items, list):
            return [x for x in items if isinstance(x, dict)]
    return []


def extract_ble_creds(ble_payload: dict) -> dict:
    check_niu_status(ble_payload, "BLE info")
    data = ble_payload.get("data")
    if not isinstance(data, dict):
        data = ble_payload

    mac = normalize_mac(data.get("bleMac") or data.get("mac") or "")
    ble_password = data.get("blePassword") or data.get("blePass") or data.get("secret") or ""
    ble_aes = data.get("bleAes") or data.get("aesSecret") or ""

    if not mac or not (ble_password or ble_aes):
        raise NiuApiError(
            "Response from /v5/ble/bleinfo did not contain bleMac and blePassword/bleAes."
        )

    out = {"bleMac": mac}
    if ble_password:
        out["blePassword"] = str(ble_password)
    if ble_aes:
        out["bleAes"] = str(ble_aes)
    for opt in ("bleName", "bleSign", "bus_protocol_type"):
        if opt in data and data[opt] not in (None, ""):
            out[opt] = data[opt]
    return out


def login(region_cfg: dict, account: str, password: str, country_code: str = "") -> str:
    pw_md5 = hashlib.md5(password.encode("utf-8")).hexdigest()
    form = {
        "account": account,
        "password": pw_md5,
        "grant_type": "password",
        "scope": "base",
        "app_id": region_cfg["app_id"],
    }
    if country_code:
        form["country_code"] = country_code.lstrip("+")

    url = f"{region_cfg['account_base']}/v3/api/oauth2/token"
    payload = http_json(url, build_headers(region_cfg["client_id"]), form_data=form)
    return extract_access_token(payload)


def list_scooters(region_cfg: dict, token: str) -> list:
    url = f"{region_cfg['api_base']}/v5/scooter/list"
    payload = http_json(url, build_headers(region_cfg["client_id"], token))
    return extract_scooters(payload)


def fetch_ble_info(region_cfg: dict, token: str, sn: str) -> dict:
    qs = urllib.parse.urlencode({"sn": sn, "_": str(random.randint(1, 2**31 - 1))})
    url = f"{region_cfg['api_base']}/v5/ble/bleinfo?{qs}"
    payload = http_json(url, build_headers(region_cfg["client_id"], token))
    return extract_ble_creds(payload)


def extract_ota_items(ota_payload: dict) -> list:
    check_niu_status(ota_payload, "OTA checkupdate")
    data = ota_payload.get("data")
    if isinstance(data, dict):
        items = data.get("items")
        if isinstance(items, list):
            return [x for x in items if isinstance(x, dict)]
    elif isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    return []


def check_ota_update(
    region_cfg: dict,
    token: str,
    sn: str,
    devices: list,
    trans_encryption: str = "2",
) -> list:
    url = f"{region_cfg['api_base']}/v5/ota/checkupdate"
    body = {
        "sn": sn,
        "device_assign": "ECU_BT,DB,FOC,BMS,LCU",
        "devices": devices,
    }
    if trans_encryption:
        body["trans_encryption"] = trans_encryption
    payload = http_json(url, build_headers(region_cfg["client_id"], token), json_body=body)
    return extract_ota_items(payload)


def download_bytes(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "okhttp/4.9.3"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        raise NiuApiError(f"HTTP {e.code} downloading {url}: {e.reason}") from e
    except urllib.error.URLError as e:
        raise NiuApiError(f"Network error downloading {url}: {e.reason}") from e


def write_bytes_file(path: str, data: bytes, mode: int = 0o644) -> None:
    tmp_path = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp_path, path)
        os.chmod(path, mode)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def scooter_sn(entry: dict) -> str:
    return str(entry.get("sn_id") or entry.get("sn") or "").strip()


def scooter_label(entry: dict) -> str:
    return str(
        entry.get("scooter_name")
        or entry.get("name")
        or entry.get("sku_name")
        or entry.get("skuName")
        or entry.get("product_type")
        or "Scooter"
    ).strip()


def choose_scooter(scooters: list) -> str:
    if not scooters:
        raise NiuApiError(
            "No scooters found on this NIU account. "
            "Check --region (overseas vs cn) or pass --sn manually."
        )
    if len(scooters) == 1:
        s = scooters[0]
        sn = scooter_sn(s)
        print(f"Found 1 scooter: {scooter_label(s)} (SN: {sn})")
        return sn

    print("Found multiple scooters on this account:")
    for idx, s in enumerate(scooters, 1):
        print(f"  [{idx}] {scooter_label(s)} (SN: {scooter_sn(s) or '?'})")

    while True:
        choice = input(f"Select scooter [1-{len(scooters)}]: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(scooters):
            return scooter_sn(scooters[int(choice) - 1])
        print("Invalid selection, try again.")


def write_creds_file(path: str, creds: dict) -> None:
    tmp_path = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(creds, f, indent=2)
            f.write("\n")
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fetch NIU scooter BLE credentials via NIU Cloud API into ble_creds.json."
    )
    parser.add_argument(
        "--account",
        help="NIU account email or phone number (prompted if omitted)",
    )
    parser.add_argument(
        "--country-code",
        default="",
        help="Numeric phone country code without '+' (only needed if logging in by phone, e.g. 1 or 49)",
    )
    parser.add_argument(
        "--region",
        choices=sorted(REGIONS.keys()),
        default="overseas",
        help="NIU Cloud region (default: overseas; use 'cn' for mainland China accounts)",
    )
    parser.add_argument(
        "--sn",
        default="",
        help="Scooter serial number (if omitted, automatically queried from /v5/scooter/list)",
    )
    parser.add_argument(
        "--out",
        default="ble_creds.json",
        help="Output JSON path for BLE credentials (default: ./ble_creds.json)",
    )
    parser.add_argument(
        "--fetch-fw",
        action="store_true",
        help="Also query /v5/ota/checkupdate and download the stock dashboard firmware",
    )
    parser.add_argument(
        "--fw-only",
        action="store_true",
        help="Only download stock firmware (skip writing ble_creds.json); implies --fetch-fw",
    )
    parser.add_argument(
        "--fw-out",
        default="orig_fw.bin",
        help="Output path for downloaded stock firmware (default: ./orig_fw.bin)",
    )
    parser.add_argument(
        "--devicetype",
        default="DB",
        help="OTA device type to query (default: DB)",
    )
    parser.add_argument(
        "--hw-ver",
        default="KAC2FV01",
        help="Hardware version for OTA lookup (default: KAC2FV01)",
    )
    parser.add_argument(
        "--soft-ver",
        default="",
        help="Software version to report for OTA lookup (if omitted, probes common prior versions)",
    )
    args = parser.parse_args()
    if args.fw_only:
        args.fetch_fw = True

    account = (args.account or input("NIU account (email or phone): ")).strip()
    if not account:
        print("Error: account is required.", file=sys.stderr)
        return 1

    password = getpass.getpass("NIU password: ")
    if not password:
        print("Error: password is required.", file=sys.stderr)
        return 1

    region_cfg = REGIONS[args.region]

    try:
        print(f"1. Logging in to {region_cfg['account_base']}...")
        token = login(region_cfg, account, password, country_code=args.country_code)
        print("   Login OK.")

        sn = args.sn.strip()
        if not sn:
            print("2. Fetching scooter list...")
            scooters = list_scooters(region_cfg, token)
            sn = choose_scooter(scooters)
            if not sn:
                raise NiuApiError("Selected scooter entry is missing an 'sn' field.")
        else:
            print(f"2. Using provided SN: {sn}")

        if not args.fw_only:
            print("3. Fetching BLE credentials (/v5/ble/bleinfo)...")
            creds = fetch_ble_info(region_cfg, token, sn)
            write_creds_file(args.out, creds)

            name = creds.get("bleName", "(unnamed)")
            pwd_len = len(creds.get("blePassword", ""))
            aes_len = len(creds.get("bleAes", ""))
            print(f"   Saved credentials for {name} ({creds['bleMac']}) to {args.out} (mode 0600).")
            print(f"   Keys present: blePassword={pwd_len} chars, bleAes={aes_len} chars.")

        if args.fetch_fw:
            step = "3" if args.fw_only else "4"
            probe_vers = (
                [args.soft_ver]
                if args.soft_ver
                else ["KAC2FV26", "KAC2FV25", "KAC2FV20", "KAC2FV10", "KAC2FV00"]
            )
            print(
                f"{step}. Checking stock firmware (/v5/ota/checkupdate, "
                f"type={args.devicetype}, hw={args.hw_ver})..."
            )
            target = None
            last_items = []
            for sv in probe_vers:
                for te in ("2", ""):
                    devices = [
                        {
                            "devicetype": args.devicetype,
                            "soft_version": sv,
                            "hard_version": args.hw_ver,
                        },
                        {
                            "devicetype": "ECU_BT",
                            "soft_version": sv,
                            "hard_version": "",
                        },
                    ]
                    items = check_ota_update(
                        region_cfg, token, sn, devices=devices, trans_encryption=te
                    )
                    last_items = items
                    for it in items:
                        if it.get("url"):
                            target = it
                            print(
                                f"   Matched with soft_version={sv}, "
                                f"trans_encryption={te!r} -> {it.get('devicetype')} {it.get('version')}"
                            )
                            break
                    if target:
                        break
                if target:
                    break
            if not target:
                summary = [
                    {
                        k: it.get(k)
                        for k in ("devicetype", "hasnew", "version", "size", "url")
                    }
                    for it in last_items
                ]
                raise NiuApiError(
                    f"No firmware download URL returned for {args.devicetype}. "
                    f"Last server response: {summary}"
                )

            fw_ver = target.get("version", "?")
            fw_size = int(target.get("size") or 0)
            fw_url = target["url"]
            print(f"   Found firmware {fw_ver} ({fw_size} B), downloading...")
            fw_bytes = download_bytes(fw_url)
            if fw_size and len(fw_bytes) != fw_size:
                raise NiuApiError(
                    f"Downloaded size mismatch: got {len(fw_bytes)} B, expected {fw_size} B"
                )
            write_bytes_file(args.fw_out, fw_bytes, mode=0o644)
            sha = hashlib.sha256(fw_bytes).hexdigest()
            print(f"   Saved {len(fw_bytes)} B to {args.fw_out}")
            print(f"   SHA-256: {sha}")
            if sha == EXPECTED_ORIG_FW_SHA256:
                print("   MATCHES expected KAC2FV27 orig_fw.bin checksum!")
            else:
                print(
                    "   Note: SHA-256 differs from KAC2FV27 "
                    f"({EXPECTED_ORIG_FW_SHA256[:16]}...); verify before patching."
                )

        if not args.fw_only:
            print("   Next step: ./niu_flash.py --creds", args.out, "--test-auth")
        return 0
    except NiuApiError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
