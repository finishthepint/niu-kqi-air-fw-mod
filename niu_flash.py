#!/usr/bin/env python3
"""NIU KickScooter BLE Auth v2 & Dashboard OTA Flasher.

Install dependencies:
    pip install bleak pycryptodome
"""

import argparse
import asyncio
import json
import os
import struct
import time
from Crypto.Cipher import AES
from bleak import BleakClient, BleakScanner

# Primary GATT service candidates (mod_fw_v2.bin advertises ...ea50 but exposes GATT ...ea51)
SVC_CANDIDATES = [
    (
        "8ec94e30-f315-4f60-9fb8-838830daea51",
        "8ec94e31-f315-4f60-9fb8-838830daea51",  # notify
        "8ec94e32-f315-4f60-9fb8-838830daea51",  # write
    ),
    (
        "8ec94e30-f315-4f60-9fb8-838830daea50",
        "8ec94e31-f315-4f60-9fb8-838830daea50",  # notify
        "8ec94e32-f315-4f60-9fb8-838830daea50",  # write
    ),
]

# Staging flash region in firmware: 0x01048000..0x0107a000 (200 KB)
MAX_STAGING_SIZE = 0x0107A000 - 0x01048000  # 204,800 bytes
TARGET_DEV_ADDR = 0x11  # Dashboard (DB)


def crc16_reflected(data: bytes, poly: int, init: int = 0xFFFF) -> int:
    crc = init
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ poly) if (crc & 1) else (crc >> 1)
    return crc & 0xFFFF


def aes_enc(key: bytes, block: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(block)


def aes_dec(key: bytes, block: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).decrypt(block)


def frame20(pkt_type: int, b1: int, b2: int, payload16: bytes) -> bytes:
    assert len(payload16) == 16
    body = bytes([pkt_type, b1, b2]) + payload16
    return body + bytes([sum(body) & 0xFF])


def parse_key16(raw: str, name: str) -> bytes:
    key = bytes.fromhex(raw) if len(raw) == 32 else raw.encode("ascii")
    if len(key) != 16:
        raise ValueError(f"{name} must decode to 16 bytes, got {len(key)}")
    return key


def collect_auth_keys(creds: dict, key_field: str | None) -> list[tuple[str, bytes]]:
    if key_field:
        if key_field not in creds:
            raise KeyError(f"Key field {key_field!r} not found in credentials JSON")
        return [(key_field, parse_key16(creds[key_field], key_field))]

    # APK uses `secret` / `blePassword` for Auth v2 Step 1, while some dumps store it as `bleAes`.
    # Try `blePassword`/`blePass`/`secret` first when present, then fall back to `bleAes`.
    candidates: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()
    for field in ("blePassword", "blePass", "secret", "bleAes", "aesSecret"):
        val = creds.get(field)
        if val:
            key = parse_key16(val, field)
            if key not in seen:
                seen.add(key)
                candidates.append((field, key))
    if not candidates:
        raise KeyError("No BLE key found in credentials JSON (expected blePass/secret/bleAes)")
    return candidates


def build_auth_step1_plaintext(rand1: bytes) -> bytes:
    """APK n0.j(): rand1(4B) + (unix_now + 7d)(4B BE) + zeros(6B) + crc16_0xA1E8(2B BE)."""
    assert len(rand1) == 4
    ts = (int(time.time()) + 604800) & 0xFFFFFFFF
    body = rand1 + struct.pack(">I", ts) + bytes(6)
    crc = crc16_reflected(body, poly=0xA1E8, init=0xFFFF)
    return body + struct.pack(">H", crc)


def build_auth_step2_plaintext(dec1: bytes, token: bytes) -> bytes:
    """APK n0.l0(): dec1[4:8](4B) + token(4B) + zeros(6B) + crc16_0xA1E8(2B BE)."""
    assert len(dec1) == 16 and len(token) == 4
    body = dec1[4:8] + token + bytes(6)
    crc = crc16_reflected(body, poly=0xA1E8, init=0xFFFF)
    return body + struct.pack(">H", crc)


async def run(
    creds_path: str,
    fw_path: str | None,
    do_flash: bool,
    svc_override: str | None,
    key_field: str | None,
    chunk_delay: float,
    crc_poly: int,
):
    with open(creds_path, "r", encoding="utf-8") as f:
        creds = json.load(f)
    mac = creds.get("mac") or creds.get("bleMac")
    if not mac:
        raise KeyError("No MAC address found in credentials JSON (expected 'mac' or 'bleMac')")
    auth_keys = collect_auth_keys(creds, key_field)

    fw = b""
    if do_flash:
        with open(fw_path, "rb") as f:
            fw = f.read()
        if not fw:
            raise ValueError(f"Firmware file {fw_path} is empty")
        if len(fw) > MAX_STAGING_SIZE:
            raise ValueError(
                f"Firmware size ({len(fw)} B) exceeds staging flash capacity ({MAX_STAGING_SIZE} B)"
            )

    rx_queue: asyncio.Queue[bytes] = asyncio.Queue()

    def on_notify(_sender, data: bytearray):
        rx_queue.put_nowait(bytes(data))

    def drain_rx():
        while not rx_queue.empty():
            rx_queue.get_nowait()

    print(f"Scanning for {mac}...")
    device = await BleakScanner.find_device_by_address(mac, timeout=10.0)
    if device:
        print(f"Found {device.name or mac} ({device.address}), connecting...")
    else:
        print(f"Not seen in scan; attempting direct connect to {mac}...")
    async with BleakClient(device or mac, timeout=20.0) as client:
        svc = None
        notify_uuid = None
        write_uuid = None

        if svc_override:
            svc = client.services.get_service(svc_override)
            if not svc:
                raise RuntimeError(f"Service {svc_override} not found")
        else:
            for s_uuid, n_uuid, w_uuid in SVC_CANDIDATES:
                svc = client.services.get_service(s_uuid)
                if svc:
                    notify_uuid, write_uuid = n_uuid, w_uuid
                    break
            if not svc:
                if client.services.get_service("8ec94e30-f315-4f60-9fb8-838830daea52"):
                    raise RuntimeError(
                        "Found BLE v2.1 service (...daea52), which uses 5aa5/CRC-32 OTA — unsupported by this script."
                    )
                avail = [s.uuid for s in client.services]
                raise RuntimeError(f"NIU BLE service not found. Available services: {avail}")

        notify_char = svc.get_characteristic(notify_uuid) if notify_uuid else None
        write_char = svc.get_characteristic(write_uuid) if write_uuid else None
        if not notify_char:
            notify_char = next((c for c in svc.characteristics if "notify" in c.properties), None)
        if not write_char:
            write_char = next(
                (c for c in svc.characteristics if "write" in c.properties or "write-without-response" in c.properties),
                None,
            )
        if not write_char or not notify_char:
            raise RuntimeError(f"Could not locate write/notify characteristics in {svc.uuid}")

        supports_write_resp = "write" in write_char.properties
        supports_write_no_resp = "write-without-response" in write_char.properties

        print(f"  Service:     {svc.uuid}")
        print(f"  Write char:  {write_char.uuid} (props={sorted(write_char.properties)})")
        print(f"  Notify char: {notify_char.uuid}")
        await client.start_notify(notify_char.uuid, on_notify)

        async def write_pkt(pkt: bytes, with_response: bool):
            use_resp = with_response if supports_write_resp else False
            if not with_response and not supports_write_no_resp:
                use_resp = True
            await client.write_gatt_char(write_char.uuid, pkt, response=use_resp)

        async def send_and_wait(
            pkt: bytes,
            expect_type: int,
            expect_b1: int | None = None,
            expect_b2: int | None = None,
            error_b1s: tuple[int, ...] = (),
            timeout: float = 10.0,
            with_response: bool = True,
        ) -> bytes:
            drain_rx()
            await write_pkt(pkt, with_response=with_response)
            deadline = asyncio.get_running_loop().time() + timeout
            while True:
                rem = deadline - asyncio.get_running_loop().time()
                if rem <= 0:
                    raise TimeoutError(f"Timed out waiting for response to {pkt[:3].hex()}")
                resp = await asyncio.wait_for(rx_queue.get(), timeout=rem)
                if len(resp) != 20 or (sum(resp[:19]) & 0xFF) != resp[19]:
                    continue
                if resp[0] != expect_type:
                    continue
                if error_b1s and resp[1] in error_b1s:
                    raise RuntimeError(
                        f"Scooter returned error frame {resp[:3].hex()} (raw={resp.hex()})"
                    )
                if expect_b1 is not None and resp[1] != expect_b1:
                    continue
                if expect_b2 is not None and resp[2] != expect_b2:
                    continue
                return resp

        # --- Auth v2 (APK n0.j/k0/l0 + firmware fn_0101c670) ---
        session_key = None
        dec1 = None
        last_err = None
        for key_name, auth_key in auth_keys:
            print(f"1. Running Auth v2 Step 1 (cmd 0x34, key={key_name})...")
            rand1 = os.urandom(4)
            pt1 = build_auth_step1_plaintext(rand1)
            ct1 = aes_enc(auth_key, pt1)

            # Firmware fn_0101c670 derives: rand1(4B) + ct1[:10](10B) + crc16_0xA1E8(2B)
            expected_body = rand1 + ct1[:10]
            expected_key = expected_body + struct.pack(
                ">H", crc16_reflected(expected_body, poly=0xA1E8, init=0xFFFF)
            )

            try:
                resp1 = await send_and_wait(
                    frame20(0x01, 0x34, 0x01, ct1),
                    expect_type=0x01,
                    expect_b1=0xB4,
                    error_b1s=(0xD4, 0xF4),
                    timeout=5.0,
                    with_response=True,
                )
            except RuntimeError as e:
                last_err = e
                print(f"   Key {key_name!r} rejected: {e}")
                continue

            cand_dec1 = aes_dec(ct1, resp1[3:19])
            if cand_dec1[:4] != rand1:
                last_err = RuntimeError(
                    f"Auth Step 1 rand1 mismatch with key {key_name!r} "
                    f"(expected prefix {rand1.hex()}, got {cand_dec1.hex()})"
                )
                print(f"   {last_err}")
                continue

            if cand_dec1 != expected_key:
                print(
                    f"   Note: scooter session key differs from ct1[:10] formula; "
                    f"adopting scooter key ({cand_dec1.hex()})"
                )
            dec1 = cand_dec1
            session_key = cand_dec1
            print(f"   Step 1 OK — session key verified using {key_name!r}.")
            break

        if session_key is None or dec1 is None:
            raise last_err or RuntimeError("Auth v2 Step 1 failed with all candidate keys")

        print("2. Running Auth v2 Step 2 (cmd 0x14)...")
        token = os.urandom(4)
        p2 = build_auth_step2_plaintext(dec1, token)
        resp2 = await send_and_wait(
            frame20(0x01, 0x14, 0x00, aes_enc(session_key, p2)),
            expect_type=0x01,
            expect_b1=0x94,
            error_b1s=(0xD4,),
            timeout=5.0,
            with_response=True,
        )
        dec2 = aes_dec(session_key, resp2[3:19])
        if dec2[:4] != token:
            raise RuntimeError(
                f"Auth Step 2 token mismatch! expected {token.hex()}, got {dec2[:4].hex()}"
            )
        print("   Step 2 OK — BLE session authenticated!")

        if not do_flash:
            print("\nDry-run auth succeeded. Re-run with --flash <bin> to stage and flash.")
            return

        total_len = len(fw)
        fw_crc = crc16_reflected(fw, poly=crc_poly, init=0xFFFF)
        print(
            f"\n3. Starting OTA for {fw_path} "
            f"({total_len} B, CRC-16[0x{crc_poly:04x}]=0x{fw_crc:04x})..."
        )

        def ota_ctrl(payload: bytes) -> bytes:
            return frame20(0x01, 0x0A, 0x00, aes_enc(session_key, payload.ljust(16, b"\x00")))

        async def send_ota_ctrl(payload: bytes, expect_prefix: bytes, timeout: float) -> bytes:
            resp = await send_and_wait(
                ota_ctrl(payload),
                expect_type=0x01,
                expect_b1=0x8A,
                error_b1s=(0xCA,),
                timeout=timeout,
                with_response=True,
            )
            dec = aes_dec(session_key, resp[3:19])
            if not dec.startswith(expect_prefix):
                raise RuntimeError(
                    f"Unexpected OTA ACK for {payload[:2].hex()}: "
                    f"expected prefix {expect_prefix.hex()}, got {dec.hex()}"
                )
            return dec

        # Sub-opcode 1: Handshake (APK timeout: 15s)
        dec = await send_ota_ctrl(
            bytes([TARGET_DEV_ADDR, 0x01]),
            expect_prefix=bytes([TARGET_DEV_ADDR, 0x01]),
            timeout=15.0,
        )
        print(f"   Sub-op 1 ACK: {dec.hex()}")

        # Sub-opcode 2: Start & erase staging flash (APK timeout: 20s)
        dec = await send_ota_ctrl(
            struct.pack(">BBI", TARGET_DEV_ADDR, 0x02, total_len),
            expect_prefix=bytes([TARGET_DEV_ADDR, 0x02]),
            timeout=20.0,
        )
        print(f"   Sub-op 2 ACK (staging erased): {dec.hex()}")

        # Data chunks (16 B each, final chunk padded with 0xFF, ACK every 64 chunks = 1 KB and on final chunk)
        padded = fw + b"\xFF" * ((16 - (total_len % 16)) % 16)
        num_pkts = len(padded) // 16
        print(f"4. Streaming {num_pkts} chunks ({(num_pkts + 63) // 64} x 1 KB blocks)...")
        for seq in range(num_pkts):
            chunk_enc = aes_enc(session_key, padded[seq * 16:(seq + 1) * 16])
            b1, b2 = (seq >> 8) & 0xFF, seq & 0xFF
            pkt = frame20(0x02, b1, b2, chunk_enc)
            is_ack_boundary = (seq & 0x3F) == 0x3F or seq == num_pkts - 1
            if is_ack_boundary:
                ack = await send_and_wait(
                    pkt,
                    expect_type=0x02,
                    expect_b1=b1,
                    expect_b2=b2,
                    timeout=10.0,
                    with_response=True,
                )
                status = aes_dec(session_key, ack[3:19])[0]
                if status != 0:
                    raise RuntimeError(
                        f"Chunk block ending at seq {seq} failed with status 0x{status:02x}"
                    )
                if ((seq + 1) % 640) == 0 or seq == num_pkts - 1:
                    print(f"   Progress: {seq + 1}/{num_pkts} chunks ({(seq + 1) * 100 // num_pkts}%)")
            else:
                await write_pkt(pkt, with_response=False)
                if chunk_delay > 0:
                    await asyncio.sleep(chunk_delay)

        # Sub-opcode 3: Finalize & verify RAM + flash-readback CRC-16 (APK timeout: 15s)
        print("5. Finalizing & verifying CRC-16...")
        dec3 = await send_ota_ctrl(
            struct.pack(">BBH", TARGET_DEV_ADDR, 0x03, fw_crc),
            expect_prefix=bytes([TARGET_DEV_ADDR, 0x03]),
            timeout=15.0,
        )
        if dec3[2] != 0:
            raise RuntimeError(f"OTA finalize CRC mismatch! status=0x{dec3[2]:02x} response={dec3.hex()}")
        print(f"   Sub-op 3 ACK (CRC verified & boot flag written): {dec3.hex()}")

        # Sub-opcode 4: End OTA & reboot into bootloader (APK m0.Z sends 00 04; firmware ACKs then resets)
        print("6. Sending OTA end/reboot command (sub-op 4)...")
        try:
            ack4 = await send_and_wait(
                ota_ctrl(bytes([0x00, 0x04])),
                expect_type=0x01,
                expect_b1=0x8A,
                error_b1s=(0xCA,),
                timeout=2.0,
                with_response=True,
            )
            print(f"   Sub-op 4 ACK: {aes_dec(session_key, ack4[3:19]).hex()}")
        except Exception as e:
            print(f"   Scooter disconnected/rebooted after sub-op 4 ({e}).")
        print("   Done! Scooter is rebooting to apply the staged firmware.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="NIU KickScooter BLE OTA Flasher")
    ap.add_argument("--creds", default=os.path.expanduser("~/ble_creds.json"))
    ap.add_argument("--flash", metavar="BIN", help="Path to firmware .bin to flash")
    ap.add_argument("--test-auth", action="store_true", help="Verify BLE Auth v2 only (read-only)")
    ap.add_argument("--service", help="Override GATT service UUID")
    ap.add_argument("--key-field", help="Override JSON field name in --creds (e.g. blePass or bleAes)")
    ap.add_argument("--chunk-delay", type=float, default=0.015, help="Delay (s) between unacked data chunks (default: 0.015)")
    ap.add_argument(
        "--crc-poly",
        type=lambda x: int(x, 0),
        default=0xA001,
        help="CRC-16 reflected polynomial (default: 0xA001; older v1 models use 0xE38A)",
    )
    args = ap.parse_args()
    if not args.test_auth and not args.flash:
        ap.error("Specify --test-auth or --flash <file.bin>")
    asyncio.run(
        run(
            args.creds,
            args.flash,
            do_flash=bool(args.flash),
            svc_override=args.service,
            key_field=args.key_field,
            chunk_delay=args.chunk_delay,
            crc_poly=args.crc_poly,
        )
    )
