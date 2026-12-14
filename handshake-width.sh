#!/bin/bash

GREY='\x1b[90m'
RESET='\x1b[0m'

[ -z "$IFACE" ] && IFACE=wlan0
[ -z "$TIMEOUT" ] && TIMEOUT=15

mkdir /tmp/handshake 2> /dev/null && chmod o+rw /tmp/handshake

while :
do
  sudo ifconfig $IFACE up
  typeset -a bssids=()
  typeset -a essids=()
  typeset -a signals=()
  typeset -a channels=()
  echo -ne $GREY'scanning...             \r'$RESET
  IFS=$'\x0a'
  for line in $(sudo iw dev $IFACE scan 2> /dev/null | egrep '^BSS|SSID:|DS Parameter set: channel|signal:|Authentication' | tr $'\n' $'\t' | sed -e 's/BSS/\nBSS/g' | grep 'PSK')
  do
    IFS=$'\t' read -r bssid signal channel 2>/dev/null <<< $(echo -e "$line" | sed -rn 's/BSS (.+)\(.*\t+signal: (.*).00 dBm.*\t.*\t+DS Parameter set: channel ([0-9]+)\t.*/\1\t\2\t\3/p')
    read -r essid 2>/dev/null <<< $(echo -e "$line" | sed -rn 's/.*\t+SSID: ([^\t]*)\t+.*/\1/p')
    if [ -n "$essid" ]; then
      #echo -e "[*] $bssid $signal $essid $channel"
      bssids+=($bssid)
      essids+=($essid)
      signals+=($signal)
      channels+=($channel)
    fi
  done

  for ((i=0; i<${#bssids[@]}; i++))
  do
    echo -e "${essids[i]}"$'\t'"${bssids[i]}"$'\t'"${channels[i]}"$'\t'"${signals[i]}"
  done | sort -n -t $'\t' -k 4 -r | uniq > /tmp/handshake/wpa_net.txt

  IFS=$'\x0a'
  for net in $(cat /tmp/handshake/wpa_net.txt)
  do
    IFS=$'\t' read -r essid bssid channel signal <<< $(echo "$net")
  	fgrep -q "$bssid" /tmp/handshake/bssids_known.txt 1> /dev/null 2> /dev/null && continue
    [ -f /tmp/handshake/whitelist.txt ] && ! fgrep -q -e "$bssid" -e "$essid" /tmp/handshake/whitelist.txt && continue
    [ -f /tmp/handshake/blacklist.txt ] && fgrep -q -e "$bssid" -e "$essid" /tmp/handshake/blacklist.txt && continue
    echo -e "[*] $essid $bssid $channel $signal"
    IFS=' '
    timeout $TIMEOUT $(dirname "$0")/handshake.sh "$channel" "$bssid" "$essid"
    echo -e "$bssid" >> /tmp/handshake/bssids_known.txt
    break
  done
done
