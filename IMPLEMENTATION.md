# PineAppleX — Implementation Notes

A handoff document for the defensive Wi‑Fi audit modules for the Hak5 WiFi Pineapple NANO.
It holds the facts that are hard to find again: the device limits, the module design, and the build and test steps.

> This file has no passwords, keys, network names, or addresses of real devices. Examples use placeholders such as `aa:bb:cc:dd:ee:ff`.

---

## 1. Hardware and firmware

| Item | Value |
|---|---|
| Device | Hak5 WiFi Pineapple NANO (MIPS, ~61 MB RAM) |
| Firmware | 2.7.0 (OpenWrt 19.07, Python 2.7) |
| Default address | `172.16.42.1` (dashboard on port `1471`) |
| Control computer | macOS with `ssh`. The Mac tool also needs Python 3.10 or later. |
| Radio | One built-in 2.4 GHz radio. **One channel at a time.** |

The Mac keeps its own internet if the USB network service uses a manual address such as `172.16.42.42/255.255.255.0` with **no router**.

SSH needs the old algorithm: `ssh -o HostKeyAlgorithms=+ssh-rsa root@172.16.42.1`.

---

## 2. Device constraints (read before you change code)

These caused real bugs. Keep them in mind.

- **One radio, one channel.** The driver reports `#channels <= 1`. A monitor interface added to `phy0` always uses the channel of the access point. To watch a different channel, you must move the access point, and its clients lose the connection. A channel change through the monitor interface was not tested.
- **A monitor interface reports no channel.** `iw dev <mon> info` prints no `channel` line. Read the channel from the access point interface (`wlan0`) instead.
- **BusyBox is small.** No `timeout`, no `xxd`, no `od`. `sleep` takes whole seconds only. `ps w` cuts long command lines. To limit a capture, start it in the background and `kill` it after a `sleep`.
- **Python 2.7 is light.** No UTF‑8 codec for `str.decode()` / `str.encode()`. Use `codecs.utf_8_decode(data, "replace", True)[0]`. The default encoding is `ascii`, so do not `print` a unicode value with `%r` in an inline script; write JSON instead.
- **Process checks match your own shell.** `pgrep -f` and greps of `/proc/*/cmdline` match the SSH shell that runs them. Check the exact PID file, or `grep` the script name in `/proc/<pid>/cmdline` of the PID file's PID.
- **Overlay is small** (~1.3 MB, a few hundred KB free). Keep module files small. State goes in `/tmp` (RAM), which clears on restart.
- **Adding a monitor interface does not disrupt an active uplink** if you do not change the channel. This was tested: add the interface, capture on the current channel, remove it — the uplink stays connected.

---

## 3. Repository layout

```
module/
  WifiSessions/     HttpMonitor/     InternetUplink/     DeauthMonitor/
    module.info       — name, title, description, category
    module.html       — the dashboard page (AngularJS 1.x, Bootstrap 3)
    js/module.js      — the page controller
    api/module.php    — the module API (class extends Module; POST to /api/)
    scripts/*.py      — the background collector (Python 2.7)
install_module.sh     — install or remove one module over SSH
install_menu.sh       — install or remove the Modules menu with branches
menu/menu_patch.py    — the change of the dashboard files (runs on the device)
deauth_monitor.py     — the Mac deauthentication monitor
test_*.py             — offline tests (no device, no network)
docs/                 — the product site and the guides
```

### Module conventions
- Dashboard route: `#!/modules/<Name>`.
- API replies start with the prefix `)]}',\n` then JSON. Strip the first line before `JSON.parse`.
- Background start:
  `start-stop-daemon -S -b -m -p /var/run/<name>.pid -x /usr/bin/python -- <script.py>`
- A collector writes a small JSON state file in `/tmp/<folder>/state.json` once per second. The page polls it through the API.
- Write state atomically: write `state.json.new`, then `os.rename` it to `state.json`.
- The firmware keeps original dashboard files in `/rom/pineapple/`. The menu patch reads from there and can always restore.

---

## 4. Modules

| Module | Category | Purpose | Status |
|---|---|---|---|
| WiFi Sessions | Audit | Per-client traffic, session time, signal, last 5 DNS domains | In use |
| HTTP Traffic | Audit | Live web destinations of all clients, with a "likely a person opened this" estimate | In use |
| Internet Uplink | Network | Connect the Pineapple to a Wi‑Fi network and share the internet | In use |
| Deauth Monitor (module) | Audit | Dashboard wizard: scan, choose a network, watch for deauth/disassoc frames | Runs on the device; detection not proven with a real attack |
| Deauth Monitor (Mac tool) | — | `deauth_monitor.py`: the same, from the Mac over SSH | Tested with recorded frames only |

### WiFi Sessions
- Reads the Wi‑Fi driver counters (not the traffic content).
- Recent Sites: turns the dnsmasq query log on while it records (`logqueries`, `logfacility=/tmp/wifisessions-dns.log`), and off when it stops. Domains only, not paths. It does not see encrypted DNS (DoH/DoT).
- Start/Stop restart the DNS service, so clients lose DNS for a few seconds.

### HTTP Traffic
- `tcpdump` on `br-lan`: ports 80/8080 for HTTP, and TLS ClientHello on 443 for the host name (SNI).
- HTTPS shows the host name only. The method and the path are encrypted.
- Folds repeats into a `hits` count.
- A `PageGuess` heuristic marks a request that a person probably started, from the host name and the quiet time before the request (`QUIET = 2.0 s`). It is an estimate. The page shows only these, with an "All traffic" toggle.
- Not visible: HTTP/3 (QUIC), Encrypted Client Hello, reused connections, IPv6, host names outside the first packet of a large ClientHello.

### Internet Uplink
- Sets a fixed interface name for the first access point, so the client connection does not rename it (this was the cause of a connection failure).
- One radio, one channel: the Pineapple's own Wi‑Fi moves to the channel of the chosen network and is off while the radio connects.
- If the connection fails, it restores the earlier configuration and gives a specific reason.
- If the uplink is lost for 3 minutes, it pauses so the Pineapple's own Wi‑Fi can work. **Reconnect** starts it again.
- Blocks the administration ports on the uplink side.
- Signal quality bands: Excellent ≥ −55, Good −56..−67, Fair −68..−75, Weak −76..−82, Very weak ≤ −83 dBm.

---

## 5. Deauth Monitor module — the wizard (recent work)

### Goal
Make the setup simple: scan for networks, choose one, watch it. Replace the old "start, then click rows in a table" flow.

### Design decision — passive, current channel only
The NANO has one radio and one channel. So:
- The monitor listens **only on the channel of the Pineapple's own Wi‑Fi**.
- **No channel hopping** (it would move the access point and drop its clients).
- **No active scan** (it transmits probe requests, which breaks the "it only receives" rule).
- The wizard states the channel and explains: to watch another channel, set the Pineapple's Wi‑Fi to that channel, then scan again.
- It watches **one** network at a time (the old module allowed up to 20).

### Data flow
```
phy0 -> dmon1 (monitor, current channel) -> tcpdump (radiotap) -> monitor.py -> /tmp/deauthmon/state.json -> page
```

### `scripts/monitor.py` (Python 2.7)
- Adds a monitor interface `dmon1` on `phy0`, runs `tcpdump` with a management-frame filter (beacon, deauth, disassoc), parses radiotap + 802.11.
- `configure(config)` reads `config.json` each second. Returns `True` if the mode, target, or `nonce` changed. A new watch target clears the counts.
  - Config fields: `mode` ("scan" or "watch"), `bssid` (watch target), `threshold` (1..1000), `nonce` (a value that forces a re-read).
  - `mode == "watch"` needs a `bssid`, else it falls back to `scan`.
- **scan mode:** `bssids` is empty, so only beacons are collected into the access-point list. No alerts.
- **watch mode:** watches one BSSID. Counts deauth/disassoc. An alert fires at `threshold` frames in a 10 s window, with a 30 s cooldown per BSSID.
- Reads the current channel from `wlan0` (`current_channel("wlan0")`), reports it as `state.channel`.
- Counts and logs retry frames and protected (802.11w) frames, but does not use them for alerts. A retry repeats one frame, and a protected frame cannot be forged.
- State fields: `mode`, `target`, `channel`, `scanning`, `counts`, `aps`, `events`, `alerts`, `received`, `error`.

### `api/module.php` (PHP)
- Actions: `getStatus`, `start`, `stop`, `setConfig`, `clear`, `getLog`.
- `setConfig` validates: `threshold` 1..1000; for watch, a valid BSSID. Writes `config.json`.
- `start` launches the daemon with `start-stop-daemon` and clears the old state.
- `pid()` confirms the PID file's process is the monitor script.

### `js/module.js` + `module.html` (AngularJS)
- The page shows the **wizard** when the last state is not a watch, and the **monitor view** when it is (even after Stop, so the results and the log stay).
- `scan()` writes the scan config first, then calls `start` (a no-op if it runs, a relaunch if it stopped).
- `watch()` writes the watch config with the chosen BSSID, then `start`.
- Shows `state.error` when the daemon stops with an error.

### What is proven
- The wizard works end to end on the device (scan, select, watch, stop), no JS errors.
- Capture runs next to an active uplink with no disruption.
- 61 offline tests pass.

### What is not proven
- Alerting against a **real** deauth attack on the device. The alert logic has offline tests, and the capture path works live, but no forged frames were transmitted (by rule).

---

## 6. Build, deploy, and test

### Offline tests (no device)
```
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest
```
Files: `test_sessions.py`, `test_http.py`, `test_uplink.py`, `test_menu.py`, `test_module.py`, `test_deauth_monitor.py`.
Current count: **61 tests, all pass**.

### Deploy a module
```
./install_module.sh <Name>            # copy the module over SSH
./install_module.sh --remove <Name>   # remove it
```
Use `PINEAPPLE_SSH_OPTS="-o BatchMode=yes"`. Installing stops that module's Python program and replaces its folder, so a running capture stops and its list clears. For a page-only or `module.info` change, copy the files with `tar` to avoid an interruption.

### Deploy the menu with branches
```
./install_menu.sh            # install
./install_menu.sh list       # show the branch of each module
./install_menu.sh set <module> "Audit/Wi-Fi"
./install_menu.sh --remove   # restore the firmware menu
```
The branch is the `category` field in each `module.info`.

### Verify on the device (examples)
- PHP lint: `php-cgi -l <module.php>`.
- Python import check: copy the script and `python -c "import <name>"` on the device (confirms 2.7 compatibility and imports such as `re`).
- Capture check: add the monitor interface, run `tcpdump` in the background, `sleep`, `kill`, parse the pcap with the module's own parser.
- UI check: drive the real dashboard with Playwright (log in with `context.request.post('/api/', …)`; Chromium needs `--disable-features=LocalNetworkAccessChecks,PrivateNetworkAccessRespectPreflightResults,BlockInsecurePrivateNetworkRequests`).

---

## 7. Known limits

- HTTP/3 (QUIC) is not visible. Reused TLS connections hide later pages. Large ClientHello without SNI in the first packet is missed. IPv6 is not in the HTTP list.
- Recent Sites misses encrypted DNS.
- The second radio and the SD card reader fail on all firmware versions tried (hardware/power).
- State is in RAM. A restart clears it. A firmware update removes the modules.

---

## 8. Pending and not done

- Deauth alerting is not proven with a real attack.
- The product site needs GitHub **Settings → Pages → branch `main`, folder `/docs`** to go online.
- The repository has no license file (the owner's choice).
- General device hardening: turn off open networks that you do not use, set a long root password, and use a 2 A power supply.

---

## 9. Safety rules (keep in effect)

- Use only on a network that you own or have written permission to test.
- The monitor **only receives**. Do not add code that transmits or forges 802.11 frames.
- Do not publish a capture or a log. It holds the private data of real devices.
- Keep credentials, keys, real network names, and addresses out of the repository and out of handoff files.
