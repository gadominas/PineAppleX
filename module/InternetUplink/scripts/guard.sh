#!/bin/sh
# Cron runs this each minute. While the uplink is lost, the radio searches for
# it, and the Pineapple's own Wi-Fi is off. After 3 checks, pause the uplink.
DIR=/tmp/wifiuplink; MISSED=$DIR/missed; PID=/var/run/wifiuplink.pid
SCRIPT=/pineapple/modules/InternetUplink/scripts/uplink.py
[ -n "$(uci -q get wireless.uplink)" ] || exit 0
[ "$(uci -q get wireless.uplink.disabled)" = 1 ] && exit 0
grep -q uplink.py "/proc/$(cat $PID 2>/dev/null)/cmdline" 2>/dev/null && exit 0
mkdir -p -m 700 $DIR
if iw dev wlan0-sta link 2>/dev/null | grep -q '^Connected to'; then rm -f $MISSED; exit 0; fi
N=$(($(cat $MISSED 2>/dev/null || echo 0) + 1)); echo $N > $MISSED
[ $N -ge 3 ] || exit 0
rm -f $MISSED $PID
start-stop-daemon -S -b -m -p $PID -x /usr/bin/python -- $SCRIPT suspend
