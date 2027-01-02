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

- **One radio, one channel.** The driver reports `#channels <= 1`. A monitor interface added to `phy0` always uses the channel of the access point. To watch a different channel, you must move the access point, and its clients lose the connection. The Deauth Monitor now moves the access point itself (`iw dev wlan0 set channel`, with a `uci` + `wifi reload` fallback) and restarts the capture. A channel change with a monitor interface present is not yet tested on the device.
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
| Deauth Monitor (module) | Audit | Dashboard wizard: scan, choose a target (IP or channel), restart the monitor on that channel, watch | Runs on the device; channel move and locating not proven on the device |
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

## 5. Deauth Monitor module — the wizard and the channel control (recent work)

### Goal
Make the setup simple: scan for networks, choose a target (an IP or a channel), and watch. The monitor restarts on the channel of the target, and the page shows what is happening.

### Design decision — one radio, the module moves it
The NANO has one radio and one channel. The monitor interface follows the channel of the access point (`wlan0`). So the module moves the radio itself:

- **Target BSSID** — watch one access point. The radio stays on its channel unless the access point is on another one.
- **Target channel** — `iw dev wlan0 set channel N` (fallback: `uci set wireless.radio0.channel` + `wifi reload`), then the capture restarts. With a BSSID from the scan it watches that network; without one it counts every deauth frame on the channel (`bssids = None`).
- **Target IP** — resolve the IP to a MAC in `/proc/net/arp` and `/tmp/dhcp.leases`. If the MAC is a station of `wlan0`, the client is already on the current channel. If not, the module **locates** it: it hops channels 1–13, listens 1.5 s per channel for frames that name the MAC, and restarts on the channel where it was heard.
- A channel move drops the clients of the Pineapple's own Wi‑Fi for a few seconds. The dashboard runs over USB, so the page stays.
- The monitor still **only receives**. No active scan, no forged frames.

### Data flow
```
phy0 -> dmon1 (monitor, follows wlan0) -> tcpdump (radiotap) -> monitor.py -> /tmp/deauthmon/state.json -> page
config.json (PHP) -> monitor.py Session -> Radio.set_channel / Capture restart
```

### `scripts/monitor.py` (Python 2.7)
- `Monitor` — the analysis: parse, count, alert, rate, state. `configure(config)` returns `True` when the mode, target, channel, or target IP changed; a new watch target clears the counts.
  - Config fields: `mode` ("scan" or "watch"), `bssid`, `channel` (1–13), `target_ip`, `threshold` (1..1000), `nonce`.
- `Radio` — `channel()`, `set_channel()` (iw, then uci fallback, waits for the radio to settle), `station(mac)`.
- `Capture` — the monitor interface and tcpdump, with `start()` / `stop()` / `packets(timeout)` so a channel change can restart it.
- `Session` — the orchestrator. A config change sets a **phase**; the next tick runs it, so the restarting phase reaches the state file:
  - `plan()` — resolve the target, decide the wanted channel, set the phase.
  - `do_restart()` — stop the capture, move the radio, restart the capture, count a restart.
  - `do_locate_step()` — one channel of the survey per tick, with progress in the state.
  - Phases: `idle`, `scanning`, `watching`, `locating`, `restarting`, `failed`.
- State fields: `phase`, `channel`, `wanted_channel`, `restarts`, `target` (ip, mac, bssid), `locate` (channel, tried, total), `rate` (frames per second over 10 s), `last_deauth_age`, plus the old `mode`, `target`, `counts`, `aps`, `events`, `alerts`, `received`, `error`.

### `api/module.php` (PHP)
- Actions: `getStatus`, `start`, `stop`, `setConfig`, `clear`, `getLog`.
- `setConfig` validates: `threshold` 1..1000; for watch, an optional BSSID, a `channel` 1..13, and a `target_ip`; at least one of the three. Writes `config.json`.
- `start` launches the daemon with `start-stop-daemon` and clears the old state.
- `pid()` confirms the PID file's process is the monitor script.

### `js/module.js` + `module.html` (AngularJS)
- The page shows the **wizard** when the last state is not a watch, and the **monitor view** when it is (even after Stop, so the results and the log stay).
- The wizard: (1) scan and select a network (optional), (2) target IP or target channel, (3) threshold and start.
- The monitor view shows the indicators: the phase badge (scanning / locating with the channel progress / restarting / watching), the channel, the deauth and disassoc counts, the deauth rate, the restart count, the target, and the last deauth age.

### Mac tool
- `deauth_monitor.py` gained `--channel N` for `scan` and `watch`: the remote script moves the radio before it adds the monitor interface, and the program reports the channel it listens on.

### What is proven
- The wizard and the channel control have offline tests (fake radio and capture): 83 tests pass.
- The earlier wizard (scan, select, watch) worked end to end on the device.
- Capture runs next to an active uplink with no disruption.

### What is not proven
- `iw dev wlan0 set channel` with a monitor interface present, on the real device. The uci fallback covers a driver that refuses.
- Locating a target IP by listening, on the real device.
- Alerting against a **real** deauth attack. The alert logic has offline tests, and the capture path works live, but no forged frames were transmitted (by rule).

---

## 6. Build, deploy, and test

### Offline tests (no device)
```
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest
```
Files: `test_sessions.py`, `test_http.py`, `test_uplink.py`, `test_menu.py`, `test_module.py`, `test_deauth_monitor.py`.
Current count: **83 tests, all pass**.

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
