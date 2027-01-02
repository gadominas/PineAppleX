# 🍍 PineAppleX

**Defensive Wi‑Fi audit modules for the Hak5 WiFi Pineapple NANO.**

See who is connected to your lab network, which sites the devices contact, and how much data they use.

[Modules](#the-modules) · [Supported devices](#supported-devices) · [Install](#install) · [Menu branches](#menu-with-branches) · [Limits](#limits) · [Safety and law](#safety-ethics-and-law)

![HTTP Traffic module with sample data](docs/img/HttpMonitor.png)

The pictures show sample data.

## The modules

| Module | Function | Status |
|---|---|---|
| **WiFi Sessions** | Shows the traffic, session time, signal, and last 5 domains of each client. | In use on a NANO |
| **HTTP Traffic** | Shows the web requests of the clients, and marks the pages that a person probably opened. | In use on a NANO |
| **Internet Uplink** | Connects the Pineapple to a Wi‑Fi network and shares the internet connection. | In use on a NANO |
| **Deauth Monitor** (Mac program) | Logs deauthentication frames, and lists the clients on the air. It only receives. | Tested with recorded frames. Not tested with a real attack |
| **Deauth Monitor** (module) | A dashboard wizard: scan, choose a target (IP, MAC, or channel), restart the monitor on that channel, watch — or send a burst of deauth frames at the target. Lists the clients it hears, and lets you pick one as the target. | Runs on a NANO. Detection not proven with a real attack |

## Supported devices

| Item | Requirement |
|---|---|
| Hardware | **Hak5 WiFi Pineapple NANO** |
| Firmware | **2.7.0** (OpenWrt 19.07, Python 2.7) |
| Control computer | macOS, with `ssh`. The Mac tool also needs **Python 3.10 or later**. |
| Radio | The modules use the built-in 2.4 GHz radio only. |

Other Pineapple models, such as the TETRA and the Mark VII, are not tested. Hak5 supplies the firmware on its [download page](https://downloads.hak5.org/).

## Install

Connect the Pineapple to the Mac with the USB cable. The address of the Pineapple is **172.16.42.1**.

If the Mac has no connection to the Pineapple, set the USB network service to the manual address `172.16.42.42` and the mask `255.255.255.0`. Do not set a router. The Mac then continues to use its usual internet connection.

**1. Get the code**

```
git clone https://github.com/gadominas/PineAppleX.git
cd PineAppleX
```

**2. Install a module**

The `install_module.sh` script copies a module to the Pineapple over SSH. The default module is WiFi Sessions.

```
./install_module.sh WifiSessions      # install WiFi Sessions
./install_module.sh HttpMonitor       # install HTTP Traffic
./install_module.sh InternetUplink    # install Internet Uplink
./install_module.sh --remove HttpMonitor   # remove a module
```

The script logs in as `root`. To use an SSH key instead of the password, add your public key to the Pineapple first:

```
ssh -o HostKeyAlgorithms=+ssh-rsa root@172.16.42.1 \
    "mkdir -p /root/.ssh && cat >> /root/.ssh/authorized_keys" < ~/.ssh/id_ed25519.pub
```

**3. Open the module**

Open **http://172.16.42.1:1471**, log in, and select the module under **Modules**. Push **Start**. If the page shows an old version, load it again with Cmd+Shift+R.

Before you install **Internet Uplink** again or remove it, push **Disconnect** or **Forget** on its page. An installation stops the recording of that module and clears its list.

## Menu with branches

The firmware shows all modules in one level. `install_menu.sh` adds branches to the **Modules** menu:

```
./install_menu.sh                         # install the menu with branches
./install_menu.sh list                    # show the branch of each module
./install_menu.sh set tcpdump "Tools"     # put a module in a branch
./install_menu.sh set wps "Tools/Wi-Fi"   # use / for more levels
./install_menu.sh unset tcpdump           # put a module at the top level
./install_menu.sh --remove                # restore the menu of the firmware
```

The branch is the optional `category` field in the `module.info` file of a module:

```json
{ "title": "HTTP Traffic", "category": "Audit" }
```

The script changes three dashboard files. It accepts only the files of firmware 2.7.0, and it can always restore them from the firmware.

---

## Module details

### WiFi Sessions

Shows the clients of the Pineapple's own access points: download, upload, session time, signal, and idle time. **Recent Sites** shows the last 5 domains that each device looked up.

- It reads the counters of the Wi‑Fi driver. It does not read the content of the traffic.
- For **Recent Sites** it turns on the DNS query log while it records, and off again when it stops. This shows domain names only, not paths. It does not see names that a browser resolves with its own encrypted DNS (DoH or DoT).
- **Download CSV** saves the sessions.

### HTTP Traffic

A separate window for a deeper audit. It captures the web destinations of every client on `br-lan` and shows them live in a table that you can filter by host, path, device, IP address, user agent, method, or scheme.

| | HTTP (ports 80, 8080) | HTTPS (port 443) |
|---|---|---|
| Host name | Yes | Yes, from the TLS handshake |
| Method (GET, POST) | Yes | No, it is encrypted |
| Path | Yes | No, it is encrypted |

- The label **PAGE** marks a request that a person probably started. At first, the list shows only these requests. Select **All traffic** to see everything.
- The label is an **estimate**. HTTPS hides the cause of a request, so the module uses the host name and the quiet time before the request.
- The module does not record the body of a request. But a path can contain private data.

### Internet Uplink

Connects the Pineapple to a 2.4 GHz Wi‑Fi network and shares that internet with the clients of the Pineapple.

- If a connection fails, the module restores the earlier Wi‑Fi configuration.
- One radio uses one channel, so the Pineapple's own Wi‑Fi changes to the channel of the selected network, and it is off while the radio connects.
- If the uplink is lost for 3 minutes, the module pauses it so the Pineapple's own Wi‑Fi can operate. Push **Reconnect** to start it again.
- The Pineapple keeps the Wi‑Fi password as plain text in `/etc/config/wireless`, as OpenWrt usually does.
- It blocks the administration ports of the Pineapple on the uplink side.

| Signal quality | Level |
|---|---|
| Excellent | −55 dBm or better |
| Good | −56 to −67 dBm |
| Fair | −68 to −75 dBm |
| Weak | −76 to −82 dBm |
| Very weak | −83 dBm or worse |

### Deauth Monitor (Mac tool)

`deauth_monitor.py` finds and logs Wi‑Fi deauthentication and disassociation frames in your lab. It names the affected access points and clients, and it recommends mitigations.

```
python3 deauth_monitor.py scan
python3 deauth_monitor.py clients
python3 deauth_monitor.py watch --bssid aa:bb:cc:dd:ee:ff
python3 deauth_monitor.py watch --bssid aa:bb:cc:dd:ee:ff --channel 6
python3 deauth_monitor.py replay capture.pcap --bssid aa:bb:cc:dd:ee:ff
```

`clients` lists the stations on the air — the probe requests, the association requests, and the data frames it hears — with the last time and the frame count of each. Use it to find the MAC of a client before you target it.

`--channel` moves the Pineapple's radio to that channel before the capture starts, and the program reports the channel it listens on.

Read the [guide of the deauthentication monitor](docs/deauth-monitor.md) for the safe lab tests, the alerts, and the mitigations.

### Deauth Monitor (module)

A dashboard version with a setup wizard. Install it with `./install_module.sh DeauthMonitor`.

1. Push **Scan**. The module lists the networks that it hears. Select one, or skip it. It also lists the **clients** it hears; push **Target** next to one to pick it as the target MAC.
2. Choose the target: a **target IP**, a **target MAC**, or a **target channel**.
3. Push **Start watching** — or turn on **Attack mode** and push **Start attack**.

The Pineapple has one 2.4 GHz radio, so the module moves the radio to the channel of the target and restarts the monitor there:

- **Target IP** — the module looks the IP up in the ARP and DHCP tables. If the device is on the Pineapple's own Wi‑Fi, it listens on the current channel. If not, it listens on every channel to find the device, then restarts on that channel.
- **Target MAC** — the module listens on every channel to find the device and its access point, then restarts on that channel.
- **Target channel** — the radio moves to that channel. With a network selected from the scan, it watches only that network; without one, it counts every deauth frame on the channel.

**Attack mode** sends deauthentication frames at the target while the monitor keeps watching. You choose the **burst** (how many frames, 0 to keep sending), the **rate** (1–500 frames per second), and the **reason code**. The access point comes from the selected network, from the located target, or from the strongest beacon on the channel. A burst ends at its frame count and the monitor keeps watching.

The page shows the indicators live: the phase (scanning, locating, restarting, watching, attacking), the channel, the deauth and disassoc counts, the deauth rate per second, the number of monitor restarts, the frames sent, and the time of the last deauth frame.

The monitor view lists the **clients on the air** — the stations the monitor hears in probe requests, association requests, and data frames — with a **Target** button. Push it to restart the monitor on that client; with the attack options on, it sends frames at it. A MAC address can be forged, so the list is who is on the air, not a proof of who is associated.

The module watches one target at a time.

---

## Limits

- **HTTP/3 (QUIC)** is not visible. Many browsers use it for large sites.
- **Open connections:** if a browser uses a connection again, a new page on the same site is not visible.
- **Large TLS handshakes:** if the host name is not in the first packet, the request is not in the list.
- **IPv6** traffic is not in the HTTP Traffic list.
- **Recent Sites** does not include names that a device resolves with encrypted DNS.
- **Start** and **Stop** in WiFi Sessions restart the DNS service. The clients have no DNS for some seconds.
- The Deauth Monitor moves the radio to the channel of its target. The clients of the Pineapple's own Wi‑Fi reconnect for a few seconds.
- The Deauth Monitor's attack mode transmits. Use it only on a network that you own or have permission to test.
- The lists stay in RAM. A restart of the Pineapple clears them. A firmware update removes the modules.

## Development

Every tool has offline tests. They need no device and no network.

```
python3 -m unittest            # run all tests
```

| File | Covers |
|---|---|
| `test_sessions.py` | The WiFi Sessions collector and the DNS log. |
| `test_http.py` | The HTTP and TLS (SNI) packet parsers. |
| `test_uplink.py` | The Internet Uplink logic. |
| `test_menu.py` | The menu with branches. |
| `test_module.py`, `test_deauth_monitor.py` | The deauthentication monitor. |

### Project layout

```
module/
  WifiSessions/     HttpMonitor/     InternetUplink/     DeauthMonitor/
    module.info       — name, title, description
    module.html       — the dashboard page (AngularJS)
    js/module.js      — the page controller
    api/module.php    — the module API (start, stop, status)
    scripts/*.py      — the background collector
install_module.sh     — install or remove a module over SSH
install_menu.sh       — install or remove the menu with branches
menu/menu_patch.py    — the change of the dashboard files
deauth_monitor.py     — the Mac deauthentication monitor
test_*.py             — offline tests
docs/                 — the product site and the guides
```

A Pineapple module is a folder under `/pineapple/modules/`. The PHP class `extends Module` and answers a POST to `/api/`. The background work runs as a Python program that writes a small JSON state file in `/tmp`, which the page reads.

---

## Safety, ethics, and law

PineAppleX is for **authorized, defensive** use on a network that you own or have written permission to test.

- Do not capture, monitor, or connect on a network without permission.
- The HTTP Traffic and WiFi Sessions modules record the destinations that people visit. **Tell the users of the network.**
- Do not publish a capture or a log. It contains the private data of real devices.
- The Deauth Monitor listens for deauth frames and, in attack mode, transmits them at the target. Use it only on a network that you own or have permission to test.

Your local law on monitoring and data protection applies. You are responsible for your use of these tools.
