# Deauthentication monitor

`deauth_monitor.py` finds Wi‑Fi deauthentication and disassociation frames in your lab network. It logs the access points and clients that the frames name.

Use it only on networks that you own or have permission to monitor.

## Operation

```
WiFi Pineapple NANO                        Mac
radio -> dmon0 (monitor) -> tcpdump -- SSH --> deauth_monitor.py -> alerts + JSONL log
```

- The program only receives. It has no function that transmits 802.11 frames.
- The access points of the Pineapple and the PineAP service can transmit. For a fully passive device, set them to off.
- The program adds a temporary interface, `dmon0`, and removes it when it stops.
- It logs only the access points that you specify with `--bssid`.

## Use

The program needs Python 3.10 or later. It has no other dependencies.

```
python3 deauth_monitor.py scan
python3 deauth_monitor.py watch --bssid aa:bb:cc:dd:ee:ff
python3 deauth_monitor.py replay capture.pcap --bssid aa:bb:cc:dd:ee:ff
```

Push Ctrl-C to stop `watch`. Ten frames in 10 seconds cause an alert. To change this, use `--threshold` and `--window`.

`--channel N` moves the Pineapple's radio to channel N before the capture starts. The program reports the channel it listens on, and the summary names it.

The log is `deauth-log.jsonl`. It contains device addresses. Do not publish it.

## Safe lab tests

Do not transmit forged deauthentication frames for these tests.

1. **Offline test.** Run `python3 -m unittest -v`. The frames exist only in memory.
2. **Receive test.** Set your lab access point to 2.4 GHz and to the channel of the Pineapple. Run `scan`. The list must show your access point with a dBm value.
3. **Log test.** Connect your own phone to the lab access point. Run `watch` with `--threshold 1`. Then set Wi‑Fi on the phone to off. Some devices send no frame, so do the test some times.
4. **Baseline.** Run `watch` with the default values for one hour. If usual operation causes alerts, increase `--threshold`.

## Alerts

- **The source address is only a claim.** An attacker can forge it. An alert does not identify the device that sent the frames.
- Compare the signal level of the frames with the level of the beacon. A large difference can show a different transmitter.
- An access point that restarts can also cause an alert.

## Mitigations

1. Set management frame protection (802.11w) to **required**, or use WPA3.
2. Update clients that do not support 802.11w, or put them on a separate network.
3. Connect critical devices by cable.

802.11w does not prevent radio jamming.

## Dashboard module

A dashboard module does the same on the Pineapple, with a setup wizard:

1. Push **Scan** and select a network, or skip it.
2. Choose the target: a **target IP** or a **target channel**.
3. Push **Start watching**.

The module has one 2.4 GHz radio, so it moves the radio to the channel of the target and restarts the monitor there. A target IP is looked up in the ARP and DHCP tables; when the device is not on the Pineapple's own Wi‑Fi, the module listens on every channel to find it. The page shows the phase, the channel, the counts, the deauth rate, and the number of restarts.

The module watches one target at a time.

## Limits

- The radio receives only 2.4 GHz, on one channel at a time. A channel move drops the clients of the Pineapple's own Wi‑Fi for a few seconds.
- Locating a target IP by listening takes up to 20 seconds, and a quiet device may not be found.
- A monitor does not receive all frames. Zero alerts is not proof that the network is safe.
