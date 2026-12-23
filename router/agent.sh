#!/bin/sh
set -eu
umask 077
DIR=/data/jarvis-wake
LOCK=/tmp/jarvis-wake.lock
die() { echo "$*" >&2; exit 1; }
valid_mac() { printf '%s\n' "$1" | grep -Eq '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$'; }
valid_ip() { printf '%s\n' "$1" | awk -F. 'NF!=4 {exit 1} {for(i=1;i<=4;i++) if($i !~ /^[0-9]+$/ || $i>255) exit 1}'; }
valid_url() { printf '%s\n' "$1" | grep -Eq '^https://[a-zA-Z0-9.-]+$'; }
check() {
  for c in lua curl sha256sum grep awk; do command -v "$c" >/dev/null || die "Missing $c"; done
  lua -e 'assert(require("socket"))'
}
load() {
  url=$(cat "$DIR/url"); mac=$(cat "$DIR/mac"); broadcast=$(cat "$DIR/broadcast")
  valid_url "$url" && valid_mac "$mac" && valid_ip "$broadcast" || die "Invalid config"
  [ -r "$DIR/curl.conf" ] || die "Missing curl.conf"
}
api() {
  curl --config "$DIR/curl.conf" --fail --silent --show-error --connect-timeout 5 --max-time 12 --proto '=https' -X POST "$url/$1"
}
wol() { lua "$DIR/wake.lua" "$mac" "$broadcast"; }
case "${1:-}" in
  init)
    [ "$#" -eq 4 ] || die "Usage: agent.sh init HTTPS_URL MAC BROADCAST"
    check
    url=$2; mac=$3; broadcast=$4
    valid_url "$url" && valid_mac "$mac" && valid_ip "$broadcast" || die "Invalid config"
    mkdir -p "$DIR"; chmod 700 "$DIR"
    [ -f "$DIR/wake.lua" ] || die "Copy wake.lua into $DIR"
    [ ! -e "$DIR/curl.conf" ] || die "Already configured; do not overwrite keys"
    token=$(lua -e 'local f=assert(io.open("/dev/urandom","rb")); local b=assert(f:read(32)); f:close(); assert(#b==32); for i=1,#b do io.write(string.format("%02x",b:byte(i))) end')
    printf '%s\n' "$token" | grep -Eq '^[0-9a-f]{64}$' || die "No secure key"
    printf '%s\n' "$url" > "$DIR/url"
    printf '%s\n' "$mac" > "$DIR/mac"
    printf '%s\n' "$broadcast" > "$DIR/broadcast"
    printf 'header = "Authorization: Bearer %s"\n' "$token" > "$DIR/curl.conf"
    chmod 600 "$DIR/curl.conf"
    printf 'ROUTER_HASH='; printf '%s' "$token" | sha256sum | awk '{print $1}'
    unset token
    ;;
  test) load; wol ;;
  poll) load; api poll ;;
  run)
    load; check
    mkdir "$LOCK" 2>/dev/null || die "Already running or stale lock"
    trap 'rm -f "$LOCK/pid"; rmdir "$LOCK"' EXIT
    trap 'exit 0' TERM INT
    trap '' HUP
    printf '%s\n' "$$" > "$LOCK/pid"
    last_id=""; last_status=""
    while :; do
      if response=$(api poll 2>/dev/null); then
        case "$response" in
          'WAKE '*)
            id=${response#WAKE }
            if printf '%s\n' "$id" | grep -Eq '^[a-f0-9]{32}$'; then
              if [ "$id" != "$last_id" ]; then
                last_id=$id
                if wol >/dev/null 2>&1; then last_status=sent; else last_status=failed; fi
              fi
              api "ack/$id/$last_status" >/dev/null 2>&1 || :
            fi ;;
        esac
        sleep 30
      else
        sleep 30
      fi
    done ;;
  *) die "Usage: agent.sh init HTTPS_URL MAC BROADCAST | test | poll | run" ;;
esac
