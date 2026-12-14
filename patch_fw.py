#!/usr/bin/env python3
"""Reproducible firmware patcher for NIU KQi dashboard/BLE ECU firmware.

Target MCU: Yichip (ARM Cortex-M0 Thumb), load base 0x01010000.
Base image: orig_fw.bin (87,068 bytes).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path

BASE_ADDR = 0x01010000
EXPECTED_SIZE = 87068
EXPECTED_ORIG_SHA256 = (
    "7f11d51021b526e0d76a4a3eae496309a5e7f4d9d9d8558c750cd95bf0b2b37b"
)


@dataclass(frozen=True)
class Patch:
    name: str
    offset: int
    expected: bytes
    replacement: bytes
    asm_change: str
    description: str


PATCHES: tuple[Patch, ...] = (
    Patch(
        name="disable_off_heartbeat_mode",
        offset=0x005E1E,
        expected=b"\x08",
        replacement=b"\x00",
        asm_change="0x01015e1e: movs r1, #8 (08 21) -> movs r1, #0 (00 21)",
        description=(
            "Off-state display handler (0x01015e0c) selects mode 0 (RGB LEDs off) "
            "instead of mode 8 (3-LED RGB breathing/heartbeat animation) when BLE "
            "proximity flag 0x000248da bit 3 is set."
        ),
    ),
    Patch(
        name="skip_heartbeat_in_led_selector",
        offset=0x0064FB,
        expected=b"\xd5",
        replacement=b"\xe0",
        asm_change="0x010164fa: bpl #0x1016500 (01 d5) -> b #0x1016500 (01 e0)",
        description=(
            "LED mode selector (0x010163e0) skips mode 8 and falls through to normal "
            "power-state selection (mode 7 solid ON while riding, mode 0 OFF when parked)."
        ),
    ),
    Patch(
        name="power_off_display_with_proximity",
        offset=0x006890,
        expected=b"\x09\xd4",
        replacement=b"\x00\xbf",
        asm_change="0x01016890: bmi #0x10168a6 (09 d4) -> nop (00 bf)",
        description=(
            "Power-off routine (0x01016866) always clears display/RGB buffers and "
            "sends the I2C display-off command (0xb7) even while BLE proximity is active, "
            "without clearing 0x000248da bit 3 (keeping button proximity unlock working)."
        ),
    ),
    Patch(
        name="disable_charger_unplug_auto_arm",
        offset=0x0069C1,
        expected=b"\xd4",
        replacement=b"\xe0",
        asm_change="0x010169c0: bmi #0x10169ca (03 d4) -> b #0x10169ca (03 e0)",
        description=(
            "Charger-unplug power-off path (0x010169b6, reason 0x0c) always takes the "
            "phone-nearby branch (0x010169ca), skipping bl 0x01016834(0) auto-arm."
        ),
    ),
    Patch(
        name="disable_alarm_turn_signal_blink",
        offset=0x006CF6,
        expected=b"\x88\x76",
        replacement=b"\x00\xbf",
        asm_change="0x01016cf6: strb r0, [r1, #0x1a] (88 76) -> nop (00 bf)",
        description=(
            "Anti-theft alarm trigger (0x01016cba) skips setting alarm-blinker enable "
            "bit 0 at 0x00024882, suppressing turn-signal flashing during an alarm."
        ),
    ),
    Patch(
        name="disable_auto_arm_timer",
        offset=0x00805D,
        expected=b"\xd0",
        replacement=b"\xe0",
        asm_change="0x0101805c: beq #0x1018086 (13 d0) -> b #0x1018086 (13 e0)",
        description=(
            "1-second timer task (0x01017ee0) skips the auto-arm countdown block "
            "(0x0101805e-0x01018084) so bl 0x01016834(1) is never called and counter "
            "0x000247da stays cleanly at 0 instead of saturating at 0xffff."
        ),
    ),
    Patch(
        name="disable_broken_24h_low_soc_cutoff",
        offset=0x008125,
        expected=b"\xd0",
        replacement=b"\xe0",
        asm_change="0x01018124: beq #0x1018144 (0e d0) -> b #0x1018144 (0e e0)",
        description=(
            "1-second timer task (0x01017ee0) skips the 24-hour low-battery (<5%) "
            "GPIO 0x27 hard power-cutoff check. On stock firmware, power-off calls "
            "0x0101ecec() which zeroes 0x00024820 (battery_soc) to 0% and stops BMS "
            "polling, causing a false 24-hour hard shutdown even at 90%/100% charge "
            "that leaves NFC unresponsive until a long power-button press."
        ),
    ),
    Patch(
        name="extend_standby_cutoff_to_30d",
        offset=0x008234,
        expected=b"\x80\x3a\x09\x00",
        replacement=b"\x00\x8d\x27\x00",
        asm_change="0x01018234: .word 0x00093a80 (7d) -> .word 0x00278d00 (30d)",
        description=(
            "Extends the unconditional parked-standby GPIO 0x27 hard power-cutoff "
            "threshold (referenced only by ldr r1, [pc, #0x128] at 0x0101810a) from "
            "7 days (604,800 s) to 30 days (2,592,000 s), preventing dead-NFC lockouts "
            "during multi-week charging while retaining long-term storage protection."
        ),
    ),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_and_verify_base(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) != EXPECTED_SIZE:
        raise ValueError(
            f"{path} size mismatch: got {len(data)} bytes, expected {EXPECTED_SIZE}"
        )
    digest = sha256_bytes(data)
    if digest != EXPECTED_ORIG_SHA256:
        raise ValueError(
            f"{path} SHA-256 mismatch:\n  got:      {digest}\n  expected: {EXPECTED_ORIG_SHA256}"
        )
    return data


def apply_patches(orig: bytes) -> bytes:
    buf = bytearray(orig)
    for p in PATCHES:
        assert len(p.expected) == len(p.replacement), p.name
        actual = bytes(buf[p.offset : p.offset + len(p.expected)])
        if actual != p.expected:
            raise ValueError(
                f"Patch '{p.name}' mismatch at 0x{p.offset:06x}: "
                f"got {actual.hex()}, expected {p.expected.hex()}"
            )
        buf[p.offset : p.offset + len(p.replacement)] = p.replacement
    return bytes(buf)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--orig",
        type=Path,
        default=Path(__file__).resolve().parent / "orig_fw.bin",
        help="Path to original firmware binary (default: ./orig_fw.bin)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "mod_fw_v2.bin",
        help="Path to output patched firmware binary (default: ./mod_fw_v2.bin)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify that --out matches the exact result of patching --orig",
    )
    args = parser.parse_args()

    orig = load_and_verify_base(args.orig)
    patched = apply_patches(orig)

    diff_offsets = [i for i in range(len(orig)) if orig[i] != patched[i]]
    expected_byte_count = sum(
        sum(a != b for a, b in zip(p.expected, p.replacement)) for p in PATCHES
    )
    if len(diff_offsets) != expected_byte_count:
        raise RuntimeError(
            f"Unexpected diff count: {len(diff_offsets)} != {expected_byte_count}"
        )

    if args.verify:
        existing = args.out.read_bytes()
        if existing != patched:
            print(f"FAIL: {args.out} does not match expected patched image", file=sys.stderr)
            return 1
        print(f"OK: {args.out} verified ({len(diff_offsets)} patched bytes, sha256={sha256_bytes(existing)})")
        return 0

    args.out.write_bytes(patched)
    os.chmod(args.out, 0o644)

    print(f"Wrote {args.out} ({len(patched)} bytes, mode 0644)")
    print(f"Base SHA-256:   {sha256_bytes(orig)}")
    print(f"Output SHA-256: {sha256_bytes(patched)}")
    print(f"Patched bytes:  {len(diff_offsets)}")
    for p in PATCHES:
        print(
            f"  0x{p.offset:06x} (VA 0x{BASE_ADDR + p.offset:08x}): "
            f"{p.expected.hex()} -> {p.replacement.hex()} | {p.asm_change}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
