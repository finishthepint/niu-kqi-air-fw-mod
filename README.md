# Every single thing below was created by Gemini.  I have successfully followed it to modify my scooter to disable the ridiculous and annoying alarm function that makes this scooter unusable on public  transport.
# NIU KQi Dashboard / BLE ECU Firmware Modification & BLE OTA Flasher

Reproducible binary patches, reverse-engineering notes, and a standalone BLE OTA flasher for a Yichip-based NIU KQi scooter dashboard/BLE ECU (`ARM Cortex-M0`, Thumb, load base `0x01010000`, firmware `KAC2FV27` / HW `KAC2FV01`, 87,068 bytes).

> **Disclaimer:** Modifying and flashing scooter firmware is done at your own risk. Always verify that your stock firmware binary matches the exact SHA-256 checksum below before patching or flashing, and keep a copy of your stock firmware (`orig_fw.bin`) on hand to revert if needed. No copyrighted vendor firmware binaries are included in this repository — `get_ble_creds.py --fetch-fw` downloads your scooter's official stock firmware directly from NIU using your own account.

## What the Patches Do

- **Disable automatic anti-theft arming & motor locking** on power-off, walk-away timeout, and charger unplug (manual locking via the NIU mobile app still works).
- **Suppress turn-signal blinking** during anti-theft alarms.
- **Keep Bluetooth proximity single-button unlock working** for as long as your phone stays in BLE range (fixes the stock 5-minute timeout that breaks button unlock until you walk out of range and back).
- **Disable the parked 3-LED RGB breathing/heartbeat animation** and power down the display cleanly on power-off so standby battery isn't wasted while your phone is nearby.
- **Fix the stock 24-hour dead-NFC shutdown bug** (where powering off or finishing a 90%/100% charge wiped cached battery SoC to `0%`, causing a false low-battery hard cutoff after 24 hours that left NFC unresponsive until a long power-button press).
- **Extend the unconditional standby hard-cutoff timer** from 7 days to 30 days.

## Repository Contents

| File | Description |
|---|---|
| `patch_fw.py` | Reproducible Python binary patcher & verifier (`orig_fw.bin` → `mod_fw_v2.bin`) |
| `get_ble_creds.py` | Fetch your scooter's BLE credentials (`ble_creds.json`) and stock firmware (`orig_fw.bin`) via NIU Cloud login (Python stdlib only) |
| `niu_flash.py` | Standalone BLE Auth v2 & Dashboard OTA flasher (`bleak` + `pycryptodome`) |
| `ble_creds_sniff.py` | Fallback `mitmproxy` addon that captures `/v5/ble/bleinfo` and writes `ble_creds.json` |
| `ble_creds.example.json` | Template showing the expected `ble_creds.json` format |
| `requirements.txt` | Python dependencies for `niu_flash.py` |

### Requirements

- **One device with Bluetooth Low Energy (BLE) and Python 3** (e.g., a Linux/macOS/Windows laptop or a Raspberry Pi Zero 2 W / 3 / 4 / 5) — no phone proxy, rooted device, or manual firmware hunting required.
- Your NIU account email/phone and password.

### Quick Start

```bash
# 1. Fetch BLE credentials (ble_creds.json) and stock KAC2FV27 firmware (orig_fw.bin) from NIU
./get_ble_creds.py --fetch-fw

# 2. Verify orig_fw.bin SHA-256 and generate mod_fw_v2.bin
./patch_fw.py && ./patch_fw.py --verify

# 3. Install BLE flasher dependencies, test auth, and flash
python3 -m venv ~/niu-venv && source ~/niu-venv/bin/activate
pip install -r requirements.txt
./niu_flash.py --creds ./ble_creds.json --test-auth
./niu_flash.py --creds ./ble_creds.json --flash ./mod_fw_v2.bin
```

---

## Step 1: Fetch BLE Credentials (`ble_creds.json`) & Stock Firmware (`orig_fw.bin`)

Each scooter has a unique 16-byte BLE password (`blePassword`) and AES key (`bleAes`) stored on NIU's servers (`/v5/ble/bleinfo`), and NIU serves the official stock dashboard firmware (`KAC2FV27`, HW `KAC2FV01`, 87,068 bytes) via `/v5/ota/checkupdate`.

### Option A: Fetch both directly via NIU Cloud login (recommended)

`get_ble_creds.py` uses only the Python standard library (no `mitmproxy`, no phone, no extra packages) to log in to NIU's API, look up your scooter's serial number, save `ble_creds.json` (`0600`), and download `orig_fw.bin` (`0644`):

```bash
./get_ble_creds.py --fetch-fw
```

It will prompt for your NIU email/phone and password (input is hidden and never saved), and automatically verify the downloaded `orig_fw.bin` against the expected `KAC2FV27` SHA-256 (`7f11d51021b526e0d76a4a3eae496309a5e7f4d9d9d8558c750cd95bf0b2b37b`).

Useful options:
- **Credentials only (if you already have `orig_fw.bin`):** `./get_ble_creds.py`
- **Firmware only:** `./get_ble_creds.py --fw-only`
- **Phone-number login:** `./get_ble_creds.py --fetch-fw --country-code 1` *(numeric country code without `+`, e.g., `1` for US, `49` for Germany)*
- **Mainland China accounts:** `./get_ble_creds.py --fetch-fw --region cn`
- **Explicit serial number:** `./get_ble_creds.py --fetch-fw --sn <YOUR_SCOOTER_SN>`

> **Notes:**
> - Logging in via the NIU Cloud API may sign out your active NIU mobile app session; just log back in on your phone afterward. Accounts created exclusively with Apple/Google sign-in need a NIU password set (or use Option B below).
> - `/v5/ota/checkupdate` returns whatever NIU currently serves as the latest release for `KAC2FV01`. As long as `KAC2FV27` is current, it downloads the exact matching `orig_fw.bin`. If NIU later publishes a newer version, `patch_fw.py` will safely refuse to patch it on the SHA-256 check.

### Option B: Capture credentials with `mitmproxy` (fallback)

Use this if you don't have a NIU password (e.g., SSO-only login) or prefer capturing credentials from the mobile app:

1. **Install `mitmproxy`** on your laptop, desktop, or Raspberry Pi on the same Wi-Fi network as your phone:
   ```bash
   python3 -m venv ~/mitm-venv && source ~/mitm-venv/bin/activate
   pip install mitmproxy
   ```
2. **Start `mitmdump` with the included capture addon** from this repo's directory:
   ```bash
   mitmdump -s ./ble_creds_sniff.py
   ```
   *(By default `mitmdump` listens on TCP port `8080`. Make sure your host firewall allows inbound port `8080` on your LAN.)*
3. **Configure your phone to use the proxy:**
   - Open your phone's Wi-Fi settings for your current network → set **HTTP Proxy** to **Manual**, enter your computer's LAN IP and port `8080`.
   - Open a browser on your phone and visit `http://mitm.it` to download and install the `mitmproxy` CA certificate:
     - **iOS:** Install the downloaded profile in *Settings → General → VPN & Device Management*, then enable full trust in *Settings → General → About → Certificate Trust Settings*.
     - **Android:** Stock Android 7+ ignores user-installed CAs for apps without a custom `network_security_config.xml` (including the NIU app), so Android capture requires an older Android device/emulator or a rooted device with the CA installed to the system store.
4. **Trigger `/v5/ble/bleinfo`:**
   - Force-close and reopen the NIU mobile app, then select your scooter (or toggle Bluetooth / pull to refresh vehicle details).
   - When the app calls `/v5/ble/bleinfo`, `mitmdump` will log:
     ```text
     [NIU-BLE] Saved BLE credentials for NIU Link XXXX to .../ble_creds.json (mode 0600)
     ```
5. **Remove the proxy settings** from your phone's Wi-Fi configuration (and uninstall/untrust the `mitmproxy` CA cert once done).

### Option C: Manual `ble_creds.json` creation

If you already have your scooter's MAC and 16-byte BLE keys, copy `ble_creds.example.json` to `ble_creds.json`, fill in your values, and lock down permissions:

```bash
cp ble_creds.example.json ble_creds.json
chmod 600 ble_creds.json
```

Expected format (see `ble_creds.example.json`):

```json
{
  "bleMac": "AA:BB:CC:DD:EE:FF",
  "blePassword": "16_CHAR_BLE_PASSWORD",
  "bleAes": "16_CHAR_BLE_AES_KEY",
  "bleName": "NIU Link EEFF"
}
```

> `niu_flash.py` accepts either `bleMac` or `mac`. For Auth v2 Step 1, it automatically tries `blePassword` / `blePass` / `secret` first (matching the official app) and falls back to `bleAes` if needed.

---

## Step 2: Patch `orig_fw.bin` → `mod_fw_v2.bin`

Verify `orig_fw.bin` (`KAC2FV27`, HW `KAC2FV01`, `87,068` bytes, SHA-256 `7f11d51021b526e0d76a4a3eae496309a5e7f4d9d9d8558c750cd95bf0b2b37b`) and build the patched image:

```bash
./patch_fw.py            # Validates orig_fw.bin SHA-256 & bytes, then writes mod_fw_v2.bin
./patch_fw.py --verify   # Verifies mod_fw_v2.bin matches the exact expected 8 patches
```

- **Expected `mod_fw_v2.bin` SHA-256:** `c4dda9a183bf3aad0c8965c16e19438ac2b7e489adb79f2171c2dbb1b621f725`
- **Expected `mod_fw_v2.bin` CRC-16/Modbus (`0xA001`):** `0x788d`

`patch_fw.py` refuses to write anything if the base file size, SHA-256, or original bytes at any patch offset do not match.

---

## Step 3: Flash the Modified Firmware over BLE OTA

You can flash from any Linux, macOS, Windows, or Raspberry Pi machine with Bluetooth Low Energy within range of the scooter (1–2 meters recommended).

### 1. Install dependencies

```bash
python3 -m venv ~/niu-venv && source ~/niu-venv/bin/activate
pip install -r requirements.txt
```

### 2. Prepare the scooter & phone

- **Force-close the NIU mobile app and turn off Bluetooth on your phone.** The scooter only allows one active BLE connection at a time.
- Keep the scooter powered on (or awake within BLE range) and the flashing host close by.
- *(Linux / Raspberry Pi)* Ensure Bluetooth is powered on (`bluetoothctl power on`). If flashing over SSH on a Raspberry Pi, run inside `tmux` (`tmux new -s niu`) so an SSH drop won't interrupt the flash.

### 3. Run a read-only Auth v2 test first

Always test connectivity, GATT service discovery, and BLE credentials before touching flash:

```bash
./niu_flash.py --creds ./ble_creds.json --test-auth
```

Expected output:

```text
Scanning for AA:BB:CC:DD:EE:FF...
Found NIU Link EEFF (AA:BB:CC:DD:EE:FF), connecting...
  Service:     8ec94e30-f315-4f60-9fb8-838830daea51
  Write char:  8ec94e32-f315-4f60-9fb8-838830daea51 (props=['read', 'write', 'write-without-response'])
  Notify char: 8ec94e31-f315-4f60-9fb8-838830daea51
1. Running Auth v2 Step 1 (cmd 0x34, key=blePassword)...
   Step 1 OK — session key verified using 'blePassword'.
2. Running Auth v2 Step 2 (cmd 0x14)...
   Step 2 OK — BLE session authenticated!

Dry-run auth succeeded. Re-run with --flash <bin> to stage and flash.
```

### 4. Flash `mod_fw_v2.bin`

```bash
./niu_flash.py --creds ./ble_creds.json --flash ./mod_fw_v2.bin
```

You should see:
- `Sub-op 1 ACK: 1101...` (OTA handshake)
- `Sub-op 2 ACK (staging erased): 1102...` (staging flash `0x01048000` erased)
- `Progress: ... 5442/5442 chunks (100%)` (86 × 1 KB blocks streamed & ACKed)
- `Sub-op 3 ACK (CRC verified & boot flag written): 110300...` (RAM + flash-readback CRC-16 `0x788d` verified)
- `Sub-op 4 ACK: 000400...` (reset triggered)

### 5. Wait & verify

1. **Wait ~10–15 seconds** without cutting power while the bootloader copies the staged image from `0x01048000` to active flash and reboots.
2. **Re-run `--test-auth`** to confirm the new firmware booted cleanly and BLE/OTA still respond:
   ```bash
   ./niu_flash.py --creds ./ble_creds.json --test-auth
   ```
3. **Power-cycle and bench-test** modes, lights, brake lever cutoff, and throttle (with the drive wheel lifted off the ground) before riding. You can now re-enable Bluetooth on your phone and reconnect the NIU app.

### Reverting to stock firmware

As long as BLE/OTA is running, flash your unmodified `orig_fw.bin` back at any time:

```bash
./niu_flash.py --creds ./ble_creds.json --flash ./orig_fw.bin
```

### Troubleshooting

- **BlueZ permission denied on Linux/Pi:** Run with `sudo ~/niu-venv/bin/python3 ./niu_flash.py ...` or add your user to the `bluetooth` group.
- **Dropped chunks / CRC mismatch at Step 5 (common on Raspberry Pi with Wi-Fi + BLE sharing 2.4 GHz):** Move closer to the scooter and increase the inter-chunk delay:
  ```bash
  ./niu_flash.py --creds ./ble_creds.json --flash ./mod_fw_v2.bin --chunk-delay 0.025
  ```
  An interrupted transfer or CRC mismatch does **not** brick the scooter — the firmware is staged at `0x01048000` and the boot flag is only written after both RAM and flash-readback CRCs pass.
- **Older v1 KickScooter models:** Some older models use CRC-16 polynomial `0xE38A` instead of `0xA001` (`--crc-poly 0xE38A`). Newer BLE v2.1 models exposing service `...ea52` use a different `5aa5`/CRC-32 OTA protocol and are not supported by `niu_flash.py`.
- **No BLE readout:** NIU's BLE OTA protocol is write-only (there is no flash-readback command over BLE). Always keep `orig_fw.bin` backed up.

---

## Patch Details (`orig_fw.bin` → `mod_fw_v2.bin`)

All 8 patches (12 bytes changed total) are 16-bit Thumb instruction edits plus one 32-bit literal-pool constant update, with no stack, register, or alignment side effects:

| # | File Offset | Virtual Addr | Original | Patched | Function | Effect |
|---|---|---|---|---|---|---|
| 1 | `0x005e1e` | `0x01015e1e` | `08 21` (`movs r1, #8`) | `00 21` (`movs r1, #0`) | `0x01015e0c` (off-state display) | Selects RGB mode `0` (LEDs off) instead of mode `8` (3-LED breathing/heartbeat) when proximity flag `0x000248da` bit 3 is set |
| 2 | `0x0064fb` | `0x010164fa` | `01 d5` (`bpl #0x1016500`) | `01 e0` (`b #0x1016500`) | `0x010163e0` (LED mode selector) | Skips mode `8` and falls through to normal power-state selection (mode `7` solid ON when riding, mode `0` OFF when parked) |
| 3 | `0x006890`–`0x006891` | `0x01016890` | `09 d4` (`bmi #0x10168a6`) | `00 bf` (`nop`) | `0x01016866` (power-off) | Always clears display/RGB buffers (`0x0101571c`, `0x01015bde`, `0x01015c1e`) and sends I2C display-off (`0xb7` via `0x01015bc4(0)`) even when phone proximity is active |
| 4 | `0x0069c1` | `0x010169c0` | `03 d4` (`bmi #0x10169ca`) | `03 e0` (`b #0x10169ca`) | `0x010168ea` (power-off SM, reason `0x0c`) | Unplugging the charger without your phone nearby takes the phone-nearby branch (`0x010169ca`), skipping `bl 0x01016834(0)` auto-arm |
| 5 | `0x006cf6`–`0x006cf7` | `0x01016cf6` | `88 76` (`strb r0, [r1, #0x1a]`) | `00 bf` (`nop`) | `0x01016cba` (alarm trigger) | Prevents setting alarm-blinker enable bit 0 at `0x00024882`, suppressing turn-signal blinking during an anti-theft alarm |
| 6 | `0x00805d` | `0x0101805c` | `13 d0` (`beq #0x1018086`) | `13 e0` (`b #0x1018086`) | `0x01017ee0` (1-second timer) | Skips the auto-arm countdown block (`0x0101805e`–`0x01018084`) so `bl 0x01016834(1)` never fires and counter `0x000247da` stays cleanly at `0` |
| 7 | `0x008125` | `0x01018124` | `0e d0` (`beq #0x1018144`) | `0e e0` (`b #0x1018144`) | `0x01017ee0` (1-second timer) | Disables the broken 24-hour low-battery (`<5%`) GPIO `0x27` hard cutoff, returning cleanly via `pop {r1..r7, pc}` at `0x01018144` |
| 8 | `0x008234`–`0x008237` | `0x01018234` | `80 3a 09 00` (`0x00093a80`, 7d) | `00 8d 27 00` (`0x00278d00`, 30d) | `0x01017ee0` literal pool | Extends the unconditional parked-standby GPIO `0x27` hard power-cutoff threshold (referenced only by `0x0101810a`) from 7 days to 30 days |

## Technical & Behavioral Notes

- **Auto-arming & motor lock:** Disabled for all automatic paths (power-off timer, walk-away timer, and charger unplug). Manual locking from the mobile app (`0x0101b4b8`) remains functional.
- **Bluetooth proximity unlock (`0x000248da` bit 3):** Keeping bit 3 from timing out after 5 minutes preserves single-button power-on (`0x010172b0`) while your phone is within BLE range, while Patches 1–3 keep the dashboard LED and display off. Walking out of range still clears bit 3 immediately. *Security note: anyone nearby can power on the scooter with a single button press while your phone stays in BLE range.*
- **Auto-arm counter (`0x000247da`):** Kept at `0` via Patch 6 rather than saturating at `0xffff`. Disassembly of peer `0x70` handlebar firmware (`KAB2FV20`) confirms it copies the 22-byte UART0 `cmd = 0x81` payload (`0x0101b22e`) into RAM but never reads `payload[6..7]` where `0x000247da` is placed.
- **Deep-shutdown & dead-NFC charger bug (Patches 7–8):** Every power-off (`0x01016866`) calls `0x0101ecec()`, wiping cached `battery_soc` (`0x00024820`) to `0%` and halting BMS polling — causing the stock 24-hour `<5%` check (`0x01018120`) to drop GPIO `0x27` even at 90%/100% charge and kill the `YC5018` NFC reader until a long power-button press. Patch 7 bypasses that broken check; Patch 8 extends the unconditional standby cutoff from 7 days (`0x00093a80` s) to 30 days (`0x00278d00` s).
- **BLE OTA protocol summary:**
  - **GATT Service:** Advertises `8ec94e30-f315-4f60-9fb8-838830daea50` (`0x146ce`), exposes primary GATT service `8ec94e30-f315-4f60-9fb8-838830daea51` (`0x13b88`) with notify `8ec94e31-...ea51` and write `8ec94e32-...ea51`.
  - **Auth v2 (`0x0101c670`):** Step 1 `01 34 01` encrypted with `blePassword` (`01 B4 01` reply decrypted with `ct1` yields 16-byte `session_key`); Step 2 `01 14 00` encrypted with `session_key` (`01 94 00` reply echoes 4-byte token); embedded CRCs use reflected CRC-16 polynomial `0xA1E8`.
  - **OTA (`0x0101c11a`–`0x0101c928`):** Control frames `01 0A 00 <AES-128-ECB(session_key, 16B)> <sum8>` with sub-ops `11 01` (start), `11 02 <len32_be>` (erase staging flash `0x01048000`–`0x0107a000`), `11 03 <crc16_be>` (verify RAM + flash-readback CRC-16/Modbus `0xA001` and write boot flag `0xaa5555aa` to `0x0107b000`), and `00 04` (end + reset). Data chunks use `02 <seq16_be> <AES-128-ECB(session_key, 16B)> <sum8>` with `0xFF` padding on the final chunk and block ACKs every 64 chunks (1 KB).
