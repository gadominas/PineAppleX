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
- **The tcpdump of firmware 2.7.0 is 4.9.3.** It knows the `wlan addr1` / `wlan addr2` primitives (endian independent), but `wlan[x:y]` with a 6-byte size does not compile: the BPF load size must be 1, 2, or 4. Match a MAC with the `wlan addr` primitives, not with byte offsets.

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
| Deauth Monitor (module) | Audit | Dashboard wizard: scan, choose a target (IP, MAC, or channel), restart the monitor on that channel, watch; client list with a Target button; attack mode | Runs on the device; channel move and locating not proven on the device |
| Deauth Monitor (Mac tool) | — | `deauth_monitor.py`: the same, from the Mac over SSH, plus `clients` | Tested with recorded frames only |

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
Make the setup simple: scan for networks, choose a target (an IP, a MAC, or a channel), and watch. The monitor restarts on the channel of the target, and the page shows what is happening. The monitor also hears the clients of the target network, so the page can show which stations are on it and let the user pick one as the target.

### Design decision — one radio, the module moves it
The NANO has one radio and one channel. The monitor interface follows the channel of the access point (`wlan0`). So the module moves the radio itself:

- **Target BSSID** — watch one access point. The radio stays on its channel unless the access point is on another one.
- **Target channel** — `iw dev wlan0 set channel N` (fallback: `uci set wireless.radio0.channel` + `wifi reload`), then the capture restarts. With a BSSID from the scan it watches that network; without one it counts every deauth frame on the channel (`bssids = None`).
- **Target IP** — resolve the IP to a MAC in `/proc/net/arp` and `/tmp/dhcp.leases`. If the MAC is a station of `wlan0`, the client is already on the current channel. If not, the module **locates** it: it hops channels 1–13, listens 1.5 s per channel for frames that name the MAC, and restarts on the channel where it was heard.
- A channel move drops the clients of the Pineapple's own Wi‑Fi for a few seconds. The dashboard runs over USB, so the page stays.
- The monitor only receives for now. **An active part is planned**: deauth sessions launched against the target. The never-transmits rule is lifted. (Built — see the next section.)

### The active part — deauth sessions (attack mode)

The module can transmit. The wizard's step 3 has an **Attack mode** switch: the monitor restarts on the target's channel as usual, then opens a raw packet socket on the monitor interface and sends 802.11 deauthentication frames at the rate you choose, while the capture keeps watching.

- **Frame** — `deauth_frame(dst, src, bssid, reason, seq)` builds the 26-byte management frame (FC `C0 00`, duration, dst, src, bssid, sequence, reason). The driver adds the radiotap header; this is how aireplay-ng and mdk3 inject.
- **Injector** — a raw `AF_PACKET` socket bound to `dmon1`. The module owns the interface, so it does not fight the native Deauth module's `airmon-ng`.
- **Attack BSSID resolution** — the config BSSID, then the BSSID the locate found, then the Pineapple's own AP BSSID (station case), then the strongest beacon on the channel (`find_access_point`, a 3 s survey).
- **Burst** — `burst` frames (0 = keep sending); the burst ends at its count and the phase returns to `watching`. `rate` is 1–500 frames per second, `reason` 0–65535.
- **Phases** — `attacking` is added. `sent` counts the frames; the state carries `attack` (dst, src, bssid, started), `target_mac`, `burst`, `send_rate`, `reason`.
- **Config** — `mode: "attack"`, `target_mac`, `burst`, `rate`, `reason`. The PHP validates them; the rate is stored as `send_rate` because `rate()` is a method.
- **Page** — the wizard has a MAC radio and the attack options; the monitor view has a FRAMES SENT tile, the attacking alert, and the attack info line.

### The client list — monitor the clients of a network

The wizard can target a network, an IP, a MAC, or a channel, but it cannot show *which stations* are on the target access point. The client list fills that gap: the monitor hears the probe requests, the association requests, and the data frames, and keeps the stations in a list. The page shows it in the wizard and in the monitor view, with a **Target** button that restarts the monitor on the chosen client.

- **Filter** — `capture_filter(bssid)` builds the tcpdump filter. The management part adds `probe-req`, `assoc-req`, `reassoc-req`, and `authentication` to the old three. The data part is `type data`, or, when the BSSID is known, `type data and (wlan addr1 <bssid> or wlan addr2 <bssid>)`, so a busy channel does not flood the monitor. The `wlan addr` primitives are endian independent; `wlan[x:y]` with a 6-byte size does not compile (the BPF load size must be 1, 2, or 4).
- **Parser** — `parse()` knows the probe, association, reassociation, authentication, and data frames. A probe request names no access point, so the BSSID check (not zero, not a group address) applies only to beacons, deauths, and disassoc frames. The probe and association frames carry the SSID the client is looking for.
- **Tracking** — `Monitor.track_client()` keeps at most `CLIENT_LIMIT` (100) stations, drops them after `CLIENT_MAX_AGE` (300 s) of silence, and the state lists the 50 newest (`CLIENT_STATE_LIMIT`). A data frame or an association request marks the client *associated*; a probe request does not. The client frames cause no alerts and no log records; they only fill the list. `is_group()` skips the multicast and broadcast addresses: the first run on the device listed two `01:00:5e:…` group addresses as clients, and a station address never has the group bit.
- **Data frames without a BSSID** — in channel mode and in scan mode the BSSID set is empty or `None`, so the beacon table tells the access points apart from the stations; a data frame between two access points is skipped.
- **The page** — the wizard lists the clients heard during the scan with a **Target** button (it fills the target MAC). The monitor view lists the clients with a **Target** button that sets the config (target MAC, the BSSID of the client) and restarts.
- **Mac tool** — `deauth_monitor.py clients` lists the stations the same way, from a live capture. `Detector.process` ignores the client frames, so `watch` still logs only deauth and disassoc. Each command has its own capture filter: `scan` only the beacons, `watch` only the deauth frames, and `clients` the full set, so the data frames stay out of the SSH pipe of the other two.

### Data flow
```
phy0 -> dmon1 (monitor, follows wlan0) -> tcpdump (radiotap, capture_filter) -> monitor.py -> /tmp/deauthmon/state.json -> page
config.json (PHP) -> monitor.py Session -> Radio.set_channel / Capture restart
dmon1 (monitor) <- Injector (raw AF_PACKET socket) <- Session.send_attack
```
The filter of the capture follows the target: `capture_filter(bssid)` narrows the data frames to the target network when the BSSID is known, and takes every data frame on the channel when it is not.

### `scripts/monitor.py` (Python 2.7)
- `Monitor` — the analysis: parse, count, alert, rate, state, and the client list. `configure(config)` returns `True` when the mode, target, channel, or target IP changed; a new watch target clears the counts and the clients.
  - Config fields: `mode` ("scan", "watch", or "attack"), `bssid`, `channel` (1–13), `target_ip`, `target_mac`, `burst`, `rate`, `reason`, `threshold` (1..1000), `nonce`.
  - `track_client(now, address, bssid, ssid, kind, signal, associated)` — the client list; `data_client(frame)` — the station of a data frame; `is_group(address)` — the multicast bit.
- `Radio` — `channel()`, `set_channel()` (iw, then uci fallback, waits for the radio to settle), `station(mac)`, `bssid()` (the Pineapple's own AP address).
- `Capture` — the monitor interface and tcpdump, with `start()` / `stop()` / `packets(timeout)` so a channel change can restart it. `Session.start_capture()` sets the filter of the current target before every start.
- `Injector` — a raw `AF_PACKET` socket on the monitor interface; `send(frame)` puts one 802.11 frame on the air.
- `capture_filter(bssid)` — the tcpdump filter; `parse(packet)` — the frame parser (deauth, disassoc, beacon, probe, assoc, reassoc, auth, data).
- `Session` — the orchestrator. A config change sets a **phase**; the next tick runs it, so the restarting phase reaches the state file:
  - `plan()` — resolve the target, decide the wanted channel, set the phase.
  - `do_restart()` — stop the capture, move the radio, restart the capture, count a restart.
  - `do_locate_step()` — one channel of the survey per tick, with progress in the state.
  - `start_attack()` / `send_attack()` / `stop_attack()` / `find_access_point()` — the attack.
  - Phases: `idle`, `scanning`, `watching`, `attacking`, `locating`, `restarting`, `failed`.
- State fields: `phase`, `channel`, `wanted_channel`, `restarts`, `target` (ip, mac, bssid), `locate` (channel, tried, total), `rate` (frames per second over 10 s), `last_deauth_age`, `sent`, `attack` (dst, src, bssid, started), `target_mac`, `burst`, `send_rate`, `reason`, `clients` (mac, bssid, ssid, kind, signal, frames, age, associated), plus the old `mode`, `target`, `counts`, `aps`, `events`, `alerts`, `received`, `error`.

### `api/module.php` (PHP)
- Actions: `getStatus`, `start`, `stop`, `setConfig`, `clear`, `getLog`.
- `setConfig` validates: `threshold` 1..1000; for watch or attack, an optional BSSID, a `channel` 1..13, a `target_ip`, and a `target_mac`; at least one of them. For attack, `burst` 0..1000000, `rate` 1..500, `reason` 0..65535. Writes `config.json`.
- `start` launches the daemon with `start-stop-daemon` and clears the old state.
- `pid()` confirms the PID file's process is the monitor script.

### `js/module.js` + `module.html` (AngularJS)
- The page shows the **wizard** when the last state is not a watch or an attack, and the **monitor view** when it is (even after Stop, so the results and the log stay).
- The wizard: (1) scan and select a network (optional), with the clients heard below the network list, (2) target IP, target MAC, or target channel, (3) threshold, the **Attack mode** switch with burst/rate/reason, and start.
- The monitor view shows the indicators: the phase badge (scanning / locating with the channel progress / restarting / watching / attacking), the channel, the deauth and disassoc counts, the deauth rate, the restart count, the frames sent, the target, and the last deauth age.
- The client tables: `pickTarget(client)` in the wizard fills the target MAC and switches to the MAC radio; `targetClient(client)` in the monitor view sets the config (target MAC, the BSSID of the client, the attack options when the mode is attack) and restarts. The chosen client is highlighted with the `warning` class.

### Mac tool
- `deauth_monitor.py` gained `--channel N` for `scan` and `watch`: the remote script moves the radio before it adds the monitor interface, and the program reports the channel it listens on.
- The `clients` command lists the stations on the air, newest first: MAC, access point, SSID, kind, frames, last seen, and signal. `ClientTracker` does the same tracking as the module; `parse_frame` knows the probe, association, reassociation, authentication, and data frames.
- `filter_for(command)` gives each command its own capture filter (`SCAN_FILTER`, `WATCH_FILTER`, `CLIENTS_FILTER`), and `remote_script` takes it, so the data frames stay out of the SSH pipe of `scan` and `watch`.

### What is proven
- The wizard and the channel control have offline tests (fake radio and capture): 84 tests pass.
- The attack has offline tests too: the frame layout and its round trip through the parser, the attack config and its clamping, and the session orchestration (rate, burst, locate, station, no-AP failure) with a fake injector: 96 tests pass.
- The client list has offline tests: the parser for the probe, association, authentication, and data frames, the tracking (both directions, the BSSID filter, the scan mode, the limits, the expiry), the filter builder, and the session that sets the filter: 130 tests pass. The BPF filter was checked against a recorded pcap with `tcpdump -r` on the Mac.
- The earlier wizard (scan, select, watch) worked end to end on the device.
- Capture runs next to an active uplink with no disruption.

### What is not proven
- Locating a target IP by listening, on the real device. The survey works per hop, but each hop needs the slow uci fallback (see below), so a full survey takes minutes.
- Alerting against a **real** deauth attack. The alert logic has offline tests, and the capture path works live, but no forged frames were transmitted yet.
- The attack's **effect on a real client**: the frames are injected and counted, but no client was connected to the attacked AP, so no deauth was received back.
- The **Target** button of the page and the attack of a picked client, end to end on the device.

### Device validation (2027-01-02, NANO, firmware 2.7.0)

Proven on the device:
- Python 2.7 compile and import; `php-cgi -l` on the API.
- Scan mode: beacons captured, the access-point list fills (the Pineapple's own APs, the uplink AP).
- **Channel move 11 → 6**: the `restarting` phase is visible on the page, the uci fallback moves the radio, the capture restarts, `restarts` counts up, and the state reports the new channel.
- Target IP with no ARP entry: the monitor fails with the right message, and the page shows it.
- The wizard and the indicator strip render on the dashboard.

### Device validation of the attack (2027-01-02, NANO, firmware 2.7.0)

Proven on the device:
- **Burst attack** (burst 50, rate 20): `restarting` → `attacking` → `watching`, `sent` counts to 50, the injector closes, and the state carries the attack (dst, src, bssid).
- **Sustained attack** (burst 0, rate 10): `attacking` with `sent` climbing at about 10–20 frames per second.
- **Attack BSSID resolution**: the strongest beacon on the channel (the uplink AP `c8:3a:35:02:47:c0`), and the config BSSID when one is given.
- A clean restart to scan mode after the attack.

Device facts that the code must respect:
- **`iw dev wlan0 set channel N` fails with EBUSY** when a second access-point vif exists (`wlan0-1`, the renamed first AP). The **uci fallback** (`uci set wireless.radio0.channel` + `wifi reload`) is the path that works. `iw dev dmon1 set channel N` on the monitor interface also fails with EBUSY.
- **The uplink holds the radio.** While the Internet Uplink is connected, the radio sits on the uplink's channel and a move is pulled back. Suspend the uplink to test a channel move.
- `wifi reload` can rename `wlan0` to `wlan0-1`. Both vifs report the radio channel, and `iwinfo wlan0` keeps working.
- The locate survey needs the uci fallback per hop: about 18 s per hop (6 s settle + `wifi reload` + 6 s settle), so 13 hops take minutes.
- The ARP entry of the uplink IP disappears when the uplink is suspended, so a target-IP lookup fails until it reconnects.
- BusyBox `ps w` is unreliable here; check `/proc/<pid>` instead.
- **Python 2.7 has no `bytes.fromhex`**, and Python 3 has no `str.decode("hex")`. `unhex()` tries both, and strips the colons before decoding, because Python 2.7's hex codec rejects the colons.
- **The uci fallback can leave the radio on the old channel** when the wanted channel equals the current one (the uplink's 40 MHz channel 9): `iw dev wlan0 info` then still reports the old channel, and the monitor reports "the radio did not move". The attack still runs on the current channel.

Bugs the validation found (all fixed):
- `Radio.set_channel` called `run("uci", "set", …)` while `run()` takes one list argument → TypeError in the uci fallback.
- `main()`'s finally called `session.state(uptime(), session.error)` while `state()` takes one argument → TypeError on every exit, so the last state was never written.
- `deauth_frame` used `bytes.fromhex` (Python 3 only) → the attack failed on the device with "type object 'str' has no attribute 'fromhex'". The first fix used `str.decode("hex")` (Python 2 only) → "Odd-length string" (the colons). `unhex()` fixes both.

### Device validation of the client list (2027-01-02, NANO, firmware 2.7.0)

Proven on the device:
- Python 2.7 compile of the new monitor.py.
- The tcpdump filter with `wlan addr1` / `wlan addr2` compiles and runs on the tcpdump 4.9.3 of firmware 2.7.0.
- Scan mode: 3 access points and 4 clients in 15 s, and the NANO keeps up (646 frames).
- Watch mode on the strongest BSSID: the running daemon takes the config change, restarts, and the client list fills with 5 stations of that network, all marked associated. The `wlan addr` filter narrows the data frames to the target.

Device facts:
- The first scan run listed two multicast group addresses (`01:00:5e:…`) as clients. A station address never has the group bit, so `is_group()` skips them.
- A data frame between two access points is skipped in scan mode: the beacon table tells the access points apart from the stations.
- In scan mode the BSSID set is empty, so the data frames of a scan go through the beacon table, not the BSSID filter.

---

## 6. Build, deploy, and test

### Offline tests (no device)
```
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest
```
Files: `test_sessions.py`, `test_http.py`, `test_uplink.py`, `test_menu.py`, `test_module.py`, `test_deauth_monitor.py`.
Current count: **130 tests, all pass**.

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
- Filter check: add the monitor interface, run `tcpdump -i dmon1 -c 20 -w /tmp/filt.pcap '<filter>'` for a few seconds, and check that it does not exit with "can't parse filter expression".
- Daemon check without the dashboard: write `/tmp/deauthmon/config.json`, start the daemon with `start-stop-daemon`, `sleep`, `kill -TERM`, and read `state.json`. The daemon takes a config change on its next tick, so scan and watch can run in one session.
- UI check: drive the real dashboard with Playwright (log in with `context.request.post('/api/', …)`; Chromium needs `--disable-features=LocalNetworkAccessChecks,PrivateNetworkAccessRespectPreflightResults,BlockInsecurePrivateNetworkRequests`).

---

## 7. Known limits

- HTTP/3 (QUIC) is not visible. Reused TLS connections hide later pages. Large ClientHello without SNI in the first packet is missed. IPv6 is not in the HTTP list.
- Recent Sites misses encrypted DNS.
- The second radio and the SD card reader fail on all firmware versions tried (hardware/power).
- State is in RAM. A restart clears it. A firmware update removes the modules.
- The client list shows the stations the monitor hears. A MAC address can be forged, so it is who is on the air, not a proof of who is associated. The list stays in RAM and clears with a new target.
- The client list hears only 2.4 GHz, on one channel at a time. A client on another channel does not show until the radio moves.

---

## 8. Pending and not done

- **Active deauth sessions**: built and proven on the device (burst, sustained, BSSID resolution). The **effect on a real client** is not proven: no client was connected to the attacked AP.
- **The client list**: built and proven on the device (scan and watch, the filter, the tracking). The **Target** button of the page and the attack of a picked client are not proven end to end on the device.
- Deauth alerting is not proven with a real attack.
- The locate survey is slow (uci fallback per hop). A faster channel move would help.
- The product site needs GitHub **Settings → Pages → branch `main`, folder `/docs`** to go online.
- The repository has no license file (the owner's choice).
- General device hardening: turn off open networks that you do not use, set a long root password, and use a 2 A power supply.

---

## 9. Safety rules (keep in effect)

- Use only on a network that you own or have written permission to test.
- Do not publish a capture or a log. It holds the private data of real devices.
- Keep credentials, keys, real network names, and addresses out of the repository and out of handoff files.
