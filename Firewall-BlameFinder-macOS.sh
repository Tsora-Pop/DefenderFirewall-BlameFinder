#!/bin/bash
#
# Firewall-BlameFinder-macOS.sh — who dropped the connection?
#
# Runs a live test of a failing connection and works out which layer dropped it:
#   * pf: mfw (ufw for macOS) rules, /etc/pf.conf, or a third-party pf anchor
#   * the macOS Application Firewall (ALF)
#   * third-party network software: VPN / ZTNA / SWG clients, network-extension
#     content filters, EDR network protection, app firewalls (LuLu, Little Snitch...)
#   * something outside this Mac: gateway, a router along the path, or the destination
#
# Usage:
#   sudo ./Firewall-BlameFinder-macOS.sh out <host|ip> [port] [tcp|udp|icmp]
#   sudo ./Firewall-BlameFinder-macOS.sh in  <port> [tcp|udp] [--app NAME] [--from IP] [--window SEC]
#   ./Firewall-BlameFinder-macOS.sh --ui            (point-and-click mode)
#
# Bash 3.2 compatible (stock macOS). No dependencies.

VERSION="1.0.0"
TITLE="Firewall Blame-Finder"

export PATH="${BF_MOCK:+$BF_MOCK:}/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin"
SFW="/usr/libexec/ApplicationFirewall/socketfilterfw"
[ -n "$BF_MOCK" ] && SFW="$BF_MOCK/socketfilterfw"
MFW_STATE="${BF_MOCK}/etc/mfw/mfw.json"
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
ORIG_ARGS=("$@")

DIRECTION="" TARGET="" PORT="" PROTO="" APP="" SRC="" WINDOW=30
OUTPUT="" UI=0 QUIET=0 NOTRACE=0 KEEP=0

# ------------------------------------------------------------------ output ---
if [ -t 1 ]; then B=$'\033[1m' R=$'\033[31m' Y=$'\033[33m' C=$'\033[36m' N=$'\033[0m'
else B="" R="" Y="" C="" N=""; fi

REPORT=""
say()     { [ "$QUIET" = 1 ] || printf '%s\n' "$*"; [ -n "$REPORT" ] && printf '%s\n' "$*" >> "$REPORT"; }
section() { [ "$QUIET" = 1 ] || printf '\n%s== %s ==%s\n' "$B$C" "$1" "$N"; [ -n "$REPORT" ] && printf '\n== %s ==\n' "$1" >> "$REPORT"; }
kv()      { say "$(printf '  %-18s %s' "$1" "$2")"; }
step()    { [ "$QUIET" = 1 ] || printf '%s..%s %s\n' "$Y" "$N" "$*"; }
die()     { printf '%sERROR:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

usage() {
cat <<EOF
$TITLE $VERSION — find out what dropped a connection on macOS

Outbound (this Mac can't reach something):
  sudo $0 out <host|ip> [port] [tcp|udp|icmp]
      e.g.  out 10.20.0.15 443         out files.corp.local 445 tcp
            out 8.8.8.8 53 udp         out 192.168.1.1 icmp

Inbound (something can't reach this Mac):
  sudo $0 in <port> [tcp|udp] [--app NAME|PATH] [--from CLIENT_IP] [--window SEC]
      e.g.  in 22                      in 5900 --from 192.168.1.40
            in --app "Plex Media Server" --window 45
  Retry the connection from the client while the capture window is open.

Options:
  --ui               native macOS dialogs (no Terminal knowledge needed)
  -o, --output FILE  save the full report (with packet evidence) to FILE
  --no-trace         skip traceroute
  --keep             keep raw captures in the work folder
  -q, --quiet        print only the verdict
  -h, --help | -V, --version

Exit codes: 0 not blocked, 2 blocked on this Mac, 3 blocked outside this Mac,
            4 inconclusive, 1 error
EOF
}

is_ipv4() { echo "$1" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; }
is_ip()   { is_ipv4 "$1" || echo "$1" | grep -Eq '^[0-9A-Fa-f:]+:[0-9A-Fa-f:.]*$'; }
lc()      { echo "$1" | tr '[:upper:]' '[:lower:]'; }

# ------------------------------------------------------------------- args ---
while [ $# -gt 0 ]; do
  case "$1" in
    --ui) UI=1 ;;
    out|outbound) DIRECTION=out ;;
    in|inbound) DIRECTION=in ;;
    -t|--target) TARGET=$2; shift ;;
    -p|--port) PORT=$2; shift ;;
    -P|--proto) PROTO=$(lc "$2"); shift ;;
    -a|--app) APP=$2; shift ;;
    -f|--from) SRC=$2; shift ;;
    -w|--window) WINDOW=$2; shift ;;
    -o|--output) OUTPUT=$2; shift ;;
    --no-trace) NOTRACE=1 ;;
    --keep) KEEP=1 ;;
    -q|--quiet) QUIET=1 ;;
    -h|--help) usage; exit 0 ;;
    -V|--version) echo "$TITLE $VERSION"; exit 0 ;;
    -*) die "Unknown option '$1' (see --help)" ;;
    *)
      a=$(lc "$1")
      case "$a" in
        tcp|udp|icmp|ping) PROTO=$a; [ "$a" = ping ] && PROTO=icmp ;;
        *[!0-9]*)
          if [ "$DIRECTION" = out ] && [ -z "$TARGET" ]; then TARGET=$1
          elif [ "$DIRECTION" = in ] && is_ip "$1"; then SRC=$1
          elif [ "$DIRECTION" = in ]; then APP=$1
          else die "Unexpected argument '$1' (see --help)"; fi ;;
        *) PORT=$1 ;;
      esac ;;
  esac
  shift
done

# ===================================================================== UI ===
ui_list() {   # prompt item...
osascript - "$TITLE" "$@" <<'EOF' 2>/dev/null
on run argv
  set t to item 1 of argv
  set p to item 2 of argv
  set opts to items 3 thru -1 of argv
  set r to choose from list opts with title t with prompt p default items {item 1 of opts}
  if r is false then error number -128
  return item 1 of r
end run
EOF
}
ui_text() {   # prompt default
osascript - "$TITLE" "$1" "$2" <<'EOF' 2>/dev/null
on run argv
  set r to display dialog (item 2 of argv) default answer (item 3 of argv) with title (item 1 of argv) buttons {"Cancel", "Next"} default button "Next" cancel button "Cancel"
  return text returned of r
end run
EOF
}
ui_info() {   # message [buttons...] -> button pressed
osascript - "$TITLE" "$@" <<'EOF' 2>/dev/null
on run argv
  if (count of argv) > 2 then
    set b to items 3 thru -1 of argv
  else
    set b to {"OK"}
  end if
  set r to display dialog (item 2 of argv) with title (item 1 of argv) buttons b default button (item -1 of b)
  return button returned of r
end run
EOF
}
ui_app() {
osascript <<'EOF' 2>/dev/null
set f to choose file with prompt "Choose the application that should receive the connection:" of type {"com.apple.application"} default location (path to applications folder)
return POSIX path of f
EOF
}
ui_notify() { osascript - "$TITLE" "$1" <<'EOF' >/dev/null 2>&1
on run argv
  display notification (item 2 of argv) with title (item 1 of argv)
end run
EOF
}

ui_main() {
  command -v osascript >/dev/null 2>&1 || die "--ui needs macOS (osascript not found)"
  local d args proto port tgt kind app src win report ap pid shown verdict conf btn
  d=$(ui_list "Which connection is failing?" \
      "Outbound: this Mac can't reach a server or device" \
      "Inbound: another device can't reach this Mac") || exit 0
  case "$d" in
    Outbound*)
      tgt=$(ui_text "Destination host name or IP address:" "") || exit 0
      [ -n "$tgt" ] || exit 0
      proto=$(ui_list "Protocol:" "TCP" "UDP" "ICMP (ping)") || exit 0
      args=(out "$tgt")
      case "$proto" in
        ICMP*) args+=(icmp) ;;
        *) port=$(ui_text "Destination port number:" "443") || exit 0
           args+=("$port" "$(lc "$proto")") ;;
      esac ;;
    *)
      kind=$(ui_list "What should receive the connection on this Mac?" \
             "A port" "An application" "An application on a specific port") || exit 0
      args=(in)
      case "$kind" in
        *application*) app=$(ui_app) || exit 0; args+=(--app "${app%/}") ;;
      esac
      case "$kind" in
        "An application") : ;;
        *) port=$(ui_text "Port number on this Mac:" "22") || exit 0; args+=("$port") ;;
      esac
      proto=$(ui_list "Protocol:" "TCP" "UDP") || exit 0
      args+=("$(lc "$proto")")
      src=$(ui_text "IP address of the device that can't connect (optional — leave blank for any):" "") || exit 0
      [ -n "$src" ] && args+=(--from "$src")
      win=$(ui_text "How many seconds should I watch for the connection attempt?" "30") || exit 0
      args+=(--window "${win:-30}")
      ui_info "After you enter your administrator password, I'll watch for ${win:-30} seconds.

When the \"Retry now\" notification appears, retry the connection from the other device." "Start" >/dev/null || exit 0
      ;;
  esac

  report="$HOME/Desktop/BlameFinder-$(date +%Y%m%d-%H%M%S).txt"
  ap=$(mktemp /tmp/bf-askpass.XXXXXX) || die "mktemp failed"
  cat > "$ap" <<'EOF'
#!/bin/bash
osascript -e 'text returned of (display dialog "Firewall Blame-Finder needs an administrator password to read firewall counters and capture packets." default answer "" with hidden answer with title "Firewall Blame-Finder" with icon caution)'
EOF
  chmod 700 "$ap"
  SUDO_ASKPASS="$ap" sudo -A "$SELF" "${args[@]}" --output "$report" --quiet >/dev/null 2>"$report.err" &
  pid=$!
  shown=0
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$shown" = 0 ] && [ -f "$report.watching" ]; then
      ui_notify "Retry the connection from the other device now (${win:-30}s)"; shown=1
    elif [ "$shown" = 0 ] && [ "${args[0]}" = out ] && [ -f "$report.running" ]; then
      ui_notify "Testing… this takes up to a minute"; shown=1
    fi
    sleep 0.5
  done
  wait "$pid"
  rm -f "$ap" "$report.watching" "$report.running"
  if [ ! -s "$report" ]; then
    ui_info "The test did not run.

$(head -c 600 "$report.err" 2>/dev/null)" "OK" >/dev/null
    rm -f "$report.err"; exit 1
  fi
  rm -f "$report.err"
  verdict=$(grep -m1 '^VERDICT:' "$report" | sed 's/^VERDICT: *//')
  conf=$(grep -m1 '^CONFIDENCE:' "$report" | sed 's/^CONFIDENCE: *//')
  btn=$(ui_info "$verdict

Confidence: $conf

Full report saved to your Desktop:
$(basename "$report")" "Open Full Report" "Done")
  [ "$btn" = "Open Full Report" ] && open -e "$report"
  exit 0
}

if [ "$UI" = 1 ] && [ "$(id -u)" -ne 0 ]; then ui_main; fi

# ============================================================ validation ===
[ -n "$DIRECTION" ] || { usage; exit 1; }
if [ "$(id -u)" -ne 0 ] && [ -z "$BF_MOCK" ]; then
  exec sudo "$SELF" "${ORIG_ARGS[@]}"
fi
case "$WINDOW" in ''|*[!0-9]*) die "--window must be a number of seconds" ;; esac
if [ -n "$PORT" ]; then
  case "$PORT" in *[!0-9]*) die "Port must be a number" ;; esac
  [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "Port must be 1-65535"
fi
if [ "$DIRECTION" = out ]; then
  [ -n "$TARGET" ] || die "Outbound test needs a host or IP (see --help)"
  [ -z "$PROTO" ] && { [ -n "$PORT" ] && PROTO=tcp || PROTO=icmp; }
  [ "$PROTO" != icmp ] && [ -z "$PORT" ] && die "A $PROTO test needs a port"
else
  [ -z "$PROTO" ] && PROTO=tcp
  [ "$PROTO" = icmp ] && die "Inbound tests support tcp or udp"
  [ -n "$PORT" ] || [ -n "$APP" ] || die "Inbound test needs a port and/or --app"
  [ -z "$SRC" ] || is_ip "$SRC" || die "--from must be an IP address"
fi

WORK=$(mktemp -d /tmp/blamefinder.XXXXXX) || die "mktemp failed"
REPORT="$WORK/report.txt"; : > "$REPORT"
CAP_PIDS="" ALF_LOG_RESTORE=""
cleanup() {
  for p in $CAP_PIDS; do kill "$p" 2>/dev/null; done
  [ -n "$ALF_LOG_RESTORE" ] && "$SFW" --setloggingmode "$ALF_LOG_RESTORE" >/dev/null 2>&1
  [ -n "$OUTPUT" ] && rm -f "$OUTPUT.watching" "$OUTPUT.running"
  if [ "$KEEP" = 1 ]; then echo "Raw evidence kept in $WORK" >&2; else rm -rf "$WORK"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
[ -n "$OUTPUT" ] && : > "$OUTPUT.running" 2>/dev/null

# ================================================================ verdict ===
V_LAYER="" V_CONF=0 V_TEXT=""
EVID=() RECS=()
evid() { local e; for e in "${EVID[@]}"; do [ "$e" = "$*" ] && return; done; EVID+=("$*"); }
rec()  { local r; for r in "${RECS[@]}"; do [ "$r" = "$1" ] && return; done; RECS+=("$1"); }
# blame LAYER CONFIDENCE(1-3) TEXT [RECOMMENDATION]
blame() {
  if [ "$2" -gt "$V_CONF" ]; then V_LAYER=$1; V_CONF=$2; V_TEXT=$3; fi
  evid "[$1] $3"
  [ -n "$4" ] && rec "$4"
}

# ======================================================== third parties ===
# pattern|product|category
VENDORS='zscaler|Zscaler Client Connector|ZTNA/SWG
netskope|nsauxsvc|stagent|Netskope Client|ZTNA/SWG
globalprotect|paloaltonetworks|pangp|Palo Alto GlobalProtect|VPN/ZTNA
anyconnect|secureclient|vpnagentd|com\.cisco|acsock|Cisco Secure Client / AnyConnect|VPN/ZTNA
umbrella|Cisco Umbrella|DNS/web filter
cloudflare|Cloudflare WARP / Zero Trust|ZTNA/SWG
tailscale|Tailscale|Mesh VPN
zerotier|ZeroTier|Mesh VPN
twingate|Twingate|ZTNA
netbird|NetBird|Mesh VPN
forticlient|fortinet|fctservctl|FortiClient|VPN/ZTNA/EDR
checkpoint|tracsrvwrapper|Check Point Endpoint / VPN|VPN/EDR
pulsesecure|ivanti|Ivanti / Pulse Secure|VPN
f5access|com\.f5|F5 BIG-IP Edge|VPN
perimeter81|harmony ?sase|Perimeter 81 / Harmony SASE|ZTNA
appgate|Appgate SDP|ZTNA
banyan|sonicwall|Banyan / SonicWall|ZTNA/VPN
catonetworks|cato ?client|Cato SASE|ZTNA/SWG
akamai|Akamai EAA / Guardicore|ZTNA
illumio|Illumio|Segmentation
citrix.*(secure|gateway|access)|Citrix Secure Access|VPN
nordvpn|nordlayer|NordVPN / NordLayer|VPN
expressvpn|ExpressVPN|VPN
protonvpn|ProtonVPN|VPN
mullvad|Mullvad|VPN
surfshark|Surfshark|VPN
wireguard|WireGuard|VPN
openvpn|tunnelblick|viscosity|OpenVPN client|VPN
littlesnitch|at\.obdev|Little Snitch|App firewall
objective-see|lulu|LuLu|App firewall
radiosilence|radio silence|Radio Silence|App firewall
murus|vallum|Murus / Vallum|App firewall
intego|netbarrier|Intego NetBarrier|App firewall
crowdstrike|falcond|CrowdStrike Falcon|EDR (network containment)
sentinelone|sentineld|SentinelOne|EDR (network control)
wdav|mdatp|microsoft.*defender|Microsoft Defender for Endpoint|EDR (network protection)
sophos|Sophos|EDR/web filter
jamf.*protect|jamf.*trust|wandera|Jamf Protect / Trust|EDR/ZTNA
carbonblack|cbagentd|VMware Carbon Black|EDR
cylance|Cylance|EDR
trendmicro|Trend Micro|EDR/web filter
kaspersky|Kaspersky|AV/firewall
bitdefender|Bitdefender|AV/firewall
norton|symantec|Norton / Symantec|AV/firewall
mcafee|trellix|McAfee / Trellix|AV/firewall
com\.eset|esets_|ESET|AV/firewall
malwarebytes|Malwarebytes|AV/web filter
nextdns|NextDNS|DNS filter
adguard|AdGuard|DNS/content filter'

vendor_for() {  # text -> product name (or empty)
  local line pat name
  while IFS= read -r line; do
    name=$(echo "$line" | awk -F'|' '{print $(NF-1)}')
    pat=$(echo "$line" | awk -F'|' '{for(i=1;i<=NF-2;i++) printf "%s%s", (i>1?"|":""), $i}')
    if echo "$1" | grep -qiE "$pat"; then echo "$name"; return; fi
  done <<EOF
$VENDORS
EOF
}

DETECTED=""        # "product|category|sources" lines
VPN_VENDORS=""     # products that can carry traffic in a tunnel
FILTER_VENDORS=""  # products that can drop traffic on the host
NE_FILTERS=""      # active network-extension system extensions

detect_third_party() {
  systemextensionsctl list 2>/dev/null > "$WORK/sysext.raw"
  awk '/^---/{cat=$2} /activated enabled/{print cat "\t" $0}' "$WORK/sysext.raw" > "$WORK/sysext.txt"
  ps -axo comm= 2>/dev/null > "$WORK/procs.txt"
  scutil --nc list 2>/dev/null > "$WORK/nc.txt"
  ls /Library/LaunchDaemons /Library/LaunchAgents 2>/dev/null > "$WORK/launchd.txt"
  kextstat -l 2>/dev/null | grep -v com.apple > "$WORK/kext.txt"
  NE_FILTERS=$(grep -i network_extension "$WORK/sysext.txt" | grep -oE '[A-Za-z0-9-]+(\.[A-Za-z0-9_-]+){2,}' | sort -u)

  local line pat name cat srcs f label
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    name=$(echo "$line" | awk -F'|' '{print $(NF-1)}')
    cat=$(echo "$line" | awk -F'|' '{print $NF}')
    pat=$(echo "$line" | awk -F'|' '{for(i=1;i<=NF-2;i++) printf "%s%s", (i>1?"|":""), $i}')
    srcs=""
    for f in sysext:system-extension procs:running anchors:pf-anchor nc:vpn-service launchd:launch-daemon kext:kext; do
      label=${f#*:}
      grep -qiE "$pat" "$WORK/${f%%:*}.txt" 2>/dev/null && srcs="$srcs${srcs:+, }$label"
    done
    [ -z "$srcs" ] && continue
    # an installed-but-idle LaunchDaemon alone is weak evidence; keep it but mark it
    DETECTED="$DETECTED$name|$cat|$srcs
"
    case "$cat" in *VPN*|*ZTNA*|*SWG*|*Mesh*|*Segment*) VPN_VENDORS="$VPN_VENDORS${VPN_VENDORS:+, }$name" ;; esac
    case "$srcs" in launch-daemon) ;; *)
      FILTER_VENDORS="$FILTER_VENDORS${FILTER_VENDORS:+, }$name" ;; esac
  done <<EOF
$VENDORS
EOF
}

# ============================================================ environment ===
PF_STATUS="" ALF_STATE=0 ALF_BLOCKALL=0 ALF_STEALTH=0 ALF_LOGGING=""
MFW_ON=0 DEF_IF="" DEF_GW="" TUNNELS="" PROXY=""

collect_env() {
  local osv
  osv=$(sw_vers -productVersion 2>/dev/null)
  pfctl -s info 2>/dev/null > "$WORK/pfinfo.txt"
  PF_STATUS=$(awk '/^Status:/{print $2; exit}' "$WORK/pfinfo.txt")
  pfctl -s Anchors -v 2>/dev/null | sed 's/^ *//' | grep -v '^$' > "$WORK/anchors.txt"
  pfctl -s References 2>/dev/null > "$WORK/pfrefs.txt"

  local s
  s=$("$SFW" --getglobalstate 2>/dev/null)
  echo "$s" | grep -qiE 'state = [12]|is enabled|firewall is on' && ALF_STATE=1
  s=$("$SFW" --getblockall 2>/dev/null)
  if echo "$s" | grep -qi disabled; then ALF_BLOCKALL=0
  elif echo "$s" | grep -qiE 'enabled|non-essential'; then ALF_BLOCKALL=1; fi
  s=$("$SFW" --getstealthmode 2>/dev/null)
  echo "$s" | grep -qiE 'stealth mode (is )?(enabled|on)' && ALF_STEALTH=1
  s=$("$SFW" --getloggingmode 2>/dev/null)
  if echo "$s" | grep -qiE 'is on|enabled'; then ALF_LOGGING=on; else ALF_LOGGING=off; fi

  [ -f "$MFW_STATE" ] && grep -q '"enabled": *true' "$MFW_STATE" && MFW_ON=1

  route -n get default 2>/dev/null > "$WORK/defroute.txt"
  DEF_IF=$(awk '/interface:/{print $2}' "$WORK/defroute.txt")
  DEF_GW=$(awk '/gateway:/{print $2}' "$WORK/defroute.txt")
  TUNNELS=$(ifconfig 2>/dev/null | awk '
    /^[a-z]/ { ifc=$1; sub(":","",ifc) }
    /inet6? / && ifc ~ /^(utun|ipsec|ppp|tun|tap|wg|gif)/ && $2 !~ /^fe80/ { if (!seen[ifc]++) printf "%s(%s) ", ifc, $2 }')
  local px
  px=$(scutil --proxy 2>/dev/null)
  echo "$px" | grep -q 'ProxyAutoConfigEnable : 1' && PROXY="PAC $(echo "$px" | awk '/ProxyAutoConfigURLString/{print $3}')"
  echo "$px" | grep -q 'HTTPSEnable : 1' && PROXY="$PROXY${PROXY:+; }HTTPS $(echo "$px" | awk '/HTTPSProxy /{h=$3} /HTTPSPort /{p=$3} END{print h":"p}')"
  echo "$px" | grep -q 'SOCKSEnable : 1' && PROXY="$PROXY${PROXY:+; }SOCKS"

  detect_third_party

  section "Environment"
  kv "macOS" "${osv:-unknown}"
  kv "pf" "${PF_STATUS:-unknown}"
  kv "pf anchors" "$(tr '\n' ' ' < "$WORK/anchors.txt")"
  local alf="off"
  [ "$ALF_STATE" = 1 ] && alf="ON"
  kv "App Firewall" "$alf | block-all: $([ $ALF_BLOCKALL = 1 ] && echo ON || echo off) | stealth: $([ $ALF_STEALTH = 1 ] && echo ON || echo off) | logging: $ALF_LOGGING"
  if [ -f "$MFW_STATE" ]; then
    kv "mfw (ufw)" "installed, $([ $MFW_ON = 1 ] && echo ENABLED || echo disabled), $(grep -c '"action"' "$MFW_STATE") rules"
  else
    kv "mfw (ufw)" "not installed"
  fi
  kv "Default route" "${DEF_IF:-none} via ${DEF_GW:-none}"
  kv "Tunnels up" "${TUNNELS:-none}"
  local vpns
  vpns=$(grep -E '\(Connected\)' "$WORK/nc.txt" 2>/dev/null | sed -E 's/.*"([^"]+)".*/\1/' | tr '\n' ',' | sed 's/,$//')
  kv "VPN services" "${vpns:-none connected}"
  kv "Proxy" "${PROXY:-none}"

  section "Third-party network software"
  if [ -z "$DETECTED" ]; then
    say "  none detected"
  else
    printf '%s' "$DETECTED" | while IFS='|' read -r n c s; do
      say "$(printf '  %-34s %-26s [%s]' "$n" "$c" "$s")"
    done
  fi
  if [ -n "$NE_FILTERS" ]; then
    say "  Active network extensions (can filter/redirect any traffic):"
    echo "$NE_FILTERS" | while read -r b; do say "    $b"; done
  fi
  [ "$PF_STATUS" = "Enabled" ] || evid "[INFO] pf is not enabled, so pf (and mfw) cannot be dropping traffic"
  [ "$ALF_STATE" = 1 ] || evid "[INFO] Application Firewall is off"
}

# ============================================================= pf helpers ===
pf_snapshot() {  # file : anchor<TAB>packets<TAB>rule for every block rule
  { echo "__main__"; cat "$WORK/anchors.txt"; } | while IFS= read -r a; do
    if [ "$a" = "__main__" ]; then pfctl -vsr 2>/dev/null; else pfctl -a "$a" -vsr 2>/dev/null; fi |
      awk -v A="$( [ "$a" = "__main__" ] && echo main || echo "$a")" '
        /^[a-z]/ { rule=$0; next }
        /Packets:/ { if (rule ~ /^block/) { s=$0; sub(/.*Packets: */,"",s); sub(/[^0-9].*/,"",s); print A "\t" s "\t" rule } }'
  done > "$1"
}
pf_delta() {  # before after -> anchor<TAB>delta<TAB>rule
  awk -F'\t' 'NR==FNR { b[$1 FS $3]=$2; next } { k=$1 FS $3; d=$2-(k in b?b[k]:0); if (d>0) print $1 "\t" d "\t" $3 }' "$1" "$2"
}
pf_layer() {  # anchor -> LAYER|description
  case "$1" in
    mfw|mfw/*) echo "MFW|mfw (ufw for macOS) rule" ;;
    main) echo "PF|a rule in /etc/pf.conf (main pf ruleset)" ;;
    com.apple*) echo "PF|an Apple pf anchor ($1)" ;;
    *) local v; v=$(vendor_for "$1")
       echo "THIRD-PARTY|pf anchor '$1'${v:+ belonging to $v}" ;;
  esac
}
pf_explain() {  # anchor rule
  local L; L=$(pf_layer "$1")
  echo "${L#*|}: $2"
}

# =========================================================== capture/parse ===
CAP_IFS=""
cap_start() {  # bpf-filter [fallback interfaces...]
  local filt=$1; shift
  ifconfig pflog0 create >/dev/null 2>&1
  tcpdump -n -l -tt -e -i pflog0 "$filt" > "$WORK/pflog.txt" 2>/dev/null &
  CAP_PIDS="$CAP_PIDS $!"
  tcpdump -n -l -tt -v -k I -i pktap,all "$filt" > "$WORK/cap.pktap" 2>"$WORK/cap.err" &
  local p=$!; CAP_PIDS="$CAP_PIDS $p"
  sleep 1.5
  if kill -0 "$p" 2>/dev/null; then CAP_IFS="all interfaces (pktap)"; return; fi
  rm -f "$WORK/cap.pktap"
  local i
  for i in "$@"; do
    [ -z "$i" ] && continue
    tcpdump -n -l -tt -v -i "$i" "$filt" > "$WORK/cap.$i" 2>/dev/null &
    CAP_PIDS="$CAP_PIDS $!"; CAP_IFS="$CAP_IFS $i"
  done
  sleep 1
}
cap_stop() {
  sleep 1.5
  local p; for p in $CAP_PIDS; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null; CAP_PIDS=""
  # one line per packet; tag interface for non-pktap captures
  : > "$WORK/packets.raw"
  local f i
  for f in "$WORK"/cap.*; do
    [ -f "$f" ] || continue
    i=${f##*/cap.}
    awk -v I="$i" '
      /^[0-9]/ { if (l!="") print l; l=$0; if (I!="pktap") l=l " (" I ", fallback)"; next }
      { l=l " " $0 }
      END { if (l!="") print l }' "$f" >> "$WORK/packets.raw"
  done
  # TSV: iface ttl src sport dst dport kind info
  awk '
    function split_addr(x,   q, n) {
      A=x; P=""
      if (x ~ /:/) { if (match(x, /\.[0-9]+$/)) { P=substr(x, RSTART+1); A=substr(x, 1, RSTART-1) } }
      else { n=split(x, q, "."); if (n==5) { P=q[5]; A=q[1] "." q[2] "." q[3] "." q[4] } }
    }
    {
      line=$0; ifc="?"; ttl=""
      if (match(line, /\([a-z]+[0-9]+[,)]/)) ifc=substr(line, RSTART+1, RLENGTH-2)
      if (match(line, /ttl [0-9]+/)) ttl=substr(line, RSTART+4, RLENGTH-4)
      if (!match(line, /[0-9a-fA-F:.]+ > [0-9a-fA-F:.]+: /)) next
      ep=substr(line, RSTART, RLENGTH-2); rest=substr(line, RSTART+RLENGTH)
      n=split(ep, e, " > ")
      split_addr(e[1]); sa=A; sp=P
      split_addr(e[2]); da=A; dp=P
      kind="other"; info=""
      if (match(rest, /Flags \[[A-Za-z.]*\]/)) { kind="tcp"; info=substr(rest, RSTART+7, RLENGTH-8) }
      else if (rest ~ /^ICMP/) { kind="icmp"; info=rest; sub(/, length [0-9]+.*/, "", info) }
      else if (sp != "") kind="udp"
      print ifc "\t" ttl "\t" sa "\t" sp "\t" da "\t" dp "\t" kind "\t" info
    }' "$WORK/packets.raw" > "$WORK/packets.tsv"
}
pk() { awk -F'\t' "$@" "$WORK/packets.tsv"; }    # query helper
ifs_of() { cut -f1 | sort -u | tr '\n' ' ' | sed 's/ $//'; }
is_tunnel_if() { case "$1" in utun*|ipsec*|ppp*|tun*|tap*|wg*|gif*) return 0 ;; esac; return 1; }

as_user() {
  if [ -n "$SUDO_USER" ] && [ "$SUDO_USER" != root ]; then sudo -u "$SUDO_USER" "$@"; else "$@"; fi
}

log_since() {  # predicate -> matching unified log lines since START
  log show --start "$START" --style compact --predicate "$1" 2>/dev/null | sed 1d
}
ne_hits() {  # grep-pattern
  log_since 'subsystem == "com.apple.networkextension" OR process == "nesessionmanager" OR process == "neagent" OR subsystem CONTAINS[c] "contentfilter"' |
    grep -iE 'drop|block|den(y|ied)|reject|disallow' | grep -E "$1" | head -8
}

ping_test() {  # ip -> sets PING_OK PING_TTL
  local cmd=ping; case "$1" in *:*) cmd=ping6 ;; esac
  local out
  if [ "$cmd" = ping ]; then out=$(ping -n -c 3 -t 6 "$1" 2>&1); else out=$(ping6 -n -c 3 "$1" 2>&1); fi
  PING_OK=0; PING_TTL=""
  echo "$out" | grep -qiE 'bytes from' && PING_OK=1
  PING_TTL=$(echo "$out" | grep -oE '(ttl|hlim)=[0-9]+' | head -1 | cut -d= -f2)
}

trace_test() {  # ip -> TRACE_LAST_HOP TRACE_LAST_IP TRACE_REACHED TRACE_OUT
  TRACE_LAST_HOP="" TRACE_LAST_IP="" TRACE_REACHED=0 TRACE_OUT=""
  [ "$NOTRACE" = 1 ] && return
  step "tracing the path to $1 (up to ~20s)"
  case "$1" in
    *:*) TRACE_OUT=$(traceroute6 -n -I -w 1 -q 1 -m 20 "$1" 2>/dev/null) ;;
    *)   TRACE_OUT=$(traceroute -n -I -w 1 -q 1 -m 20 "$1" 2>/dev/null) ;;
  esac
  local l
  l=$(echo "$TRACE_OUT" | awk '$1 ~ /^[0-9]+$/ && $2 != "*" { h=$1; ip=$2 } END { print h, ip }')
  TRACE_LAST_HOP=${l%% *}; TRACE_LAST_IP=${l#* }
  [ "$TRACE_LAST_IP" = "$1" ] && TRACE_REACHED=1
  [ "$TRACE_LAST_IP" = " " ] && TRACE_LAST_IP=""
}

pflog_blocks() {  # direction -> "anchor<TAB>line" for pf log entries that blocked
  grep -E "block $1" "$WORK/pflog.txt" 2>/dev/null | while IFS= read -r l; do
    a=$(echo "$l" | sed -nE 's/.*rule [0-9]+\.([^ /]+(\/[^ .]+)?)\.[0-9]+\/.*/\1/p')
    echo "${a:-main}	$l"
  done
}

report_pf_evidence() {  # direction ; sets PF_HIT_LAYER/PF_HIT_TEXT/PF_HIT_STRONG
  PF_HIT_LAYER="" PF_HIT_TEXT="" PF_HIT_STRONG=0
  local first
  first=$(pflog_blocks "$1" | head -1)
  if [ -n "$first" ]; then
    local a=${first%%	*} n rtxt
    n=$(echo "$first" | sed -nE 's/.*rule [0-9]+\.[^ ]+\.([0-9]+)\/.*/\1/p')
    [ -z "$n" ] && n=$(echo "$first" | sed -nE 's/.*rule ([0-9]+)\/.*/\1/p')
    if [ -n "$n" ]; then
      if [ "$a" = main ]; then rtxt=$(pfctl -sr 2>/dev/null | sed -n "$((n + 1))p")
      else rtxt=$(pfctl -a "$a" -sr 2>/dev/null | sed -n "$((n + 1))p"); fi
    fi
    PF_HIT_STRONG=1
    PF_HIT_LAYER=$(pf_layer "$a" | cut -d'|' -f1)
    PF_HIT_TEXT="pf logged the drop — $(pf_layer "$a" | cut -d'|' -f2)${rtxt:+: $rtxt}"
    evid "[PF-LOG] ${first#*	}"
    return
  fi
  pf_delta "$WORK/pf.before" "$WORK/pf.after" > "$WORK/pf.delta"
  local other="out"; [ "$1" = out ] && other="in"
  local hit
  hit=$(awk -F'\t' -v o=" $other " 'index($3, o) == 0' "$WORK/pf.delta" | sort -t'	' -k2,2nr | head -1)
  if [ -n "$hit" ]; then
    local a r d
    a=$(echo "$hit" | cut -f1); d=$(echo "$hit" | cut -f2); r=$(echo "$hit" | cut -f3)
    PF_HIT_LAYER=$(pf_layer "$a" | cut -d'|' -f1)
    PF_HIT_TEXT="block rule counter rose by $d during the test — $(pf_explain "$a" "$r")"
    evid "[PF-COUNTER] +$d  $a: $r"
  fi
}

mfw_hint() {  # suggestion for an mfw allow rule
  if [ "$DIRECTION" = out ]; then
    if [ "$PROTO" = icmp ]; then echo "sudo mfw allow out proto icmp to $IP"
    else echo "sudo mfw allow out proto $PROTO to $IP port $PORT"; fi
  else
    echo "sudo mfw allow proto $PROTO from ${SRC:-any} to any port ${PORTS// /,}"
  fi
}

blame_pf_hit() {  # confidence
  local recm
  case "$PF_HIT_LAYER" in
    MFW) recm="This is your mfw policy. Review with 'sudo mfw status numbered'; to allow it: $(mfw_hint)" ;;
    PF)  recm="Review /etc/pf.conf and 'sudo pfctl -a \"*\" -sr' for the blocking rule." ;;
    *)   recm="A third-party product loaded its own pf rules. Change the policy in that product (or its management console), not in pf directly." ;;
  esac
  blame "$PF_HIT_LAYER" "$1" "$PF_HIT_TEXT" "$recm"
}

# ======================================================= OUTBOUND testing ===
test_outbound() {
  section "Target"
  if is_ip "$TARGET"; then IP=$TARGET
  else
    IP=$(dscacheutil -q host -a name "$TARGET" 2>/dev/null | awk '/^ip_address:/ && !a {a=$2} /^ipv6_address:/ && !b {b=$2} END {print (a ? a : b)}')
    if [ -z "$IP" ]; then
      kv "Host" "$TARGET"
      blame DNS 3 "$TARGET does not resolve to an IP address, so no connection was ever attempted." \
        "Check DNS: 'scutil --dns' (VPN/ZTNA clients often add split-DNS resolvers) and 'dscacheutil -q host -a name $TARGET'."
      return
    fi
  fi
  if [ "$IP" = "$TARGET" ]; then kv "Host" "$IP"; else kv "Host" "$TARGET -> $IP"; fi
  kv "Test" "$(echo "$PROTO" | tr a-z A-Z)${PORT:+ port $PORT}"

  local fam=""; case "$IP" in *:*) fam="-inet6" ;; esac
  route -n get $fam "$IP" 2>/dev/null > "$WORK/route.txt"
  R_IF=$(awk '/interface:/{print $2}' "$WORK/route.txt")
  R_GW=$(awk '/gateway:/{print $2}' "$WORK/route.txt")
  kv "Route" "${R_IF:-NONE}${R_GW:+ via $R_GW}$( [ -z "$R_GW" ] && [ -n "$R_IF" ] && echo ' (directly connected)')"
  if [ -z "$R_IF" ]; then
    blame ROUTING 3 "This Mac has no route to $IP." "Check 'netstat -rn' — a VPN may have removed or replaced routes."
    return
  fi
  if is_tunnel_if "$R_IF"; then
    kv "Tunnel" "traffic to $IP goes INTO tunnel $R_IF (${VPN_VENDORS:-unknown VPN/ZTNA client})"
  fi
  [ -n "$PROXY" ] && case "$PORT" in 80|443|8080|8443) kv "Note" "a system proxy is set; browsers send this traffic to the proxy, this test does not" ;; esac

  START=$(date '+%Y-%m-%d %H:%M:%S')
  pf_snapshot "$WORK/pf.before"
  step "capturing packets on ${R_IF} while testing"
  cap_start "host $IP or icmp or icmp6" "$R_IF" "$DEF_IF"
  case "$PROTO" in
    tcp) as_user nc -z -v -G 6 -w 6 "$IP" "$PORT" > "$WORK/nc.txt" 2>&1 ;;
    udp) local _k; for _k in 1 2 3; do printf 'blamefinder\r\n' | as_user nc -u -w 2 "$IP" "$PORT" >> "$WORK/nc.txt" 2>&1; done ;;
    icmp) case "$IP" in *:*) ping6 -n -c 3 "$IP" ;; *) ping -n -c 3 -t 6 "$IP" ;; esac > "$WORK/nc.txt" 2>&1 ;;
  esac
  cap_stop
  pf_snapshot "$WORK/pf.after"
  [ -n "$CAP_IFS" ] || evid "[WARN] packet capture failed; conclusions rely on other evidence"

  local res; res=$(tr '\n' ' ' < "$WORK/nc.txt")
  local outcome="timeout"
  case "$(lc "$res")" in
    *succeeded*|*connected\ to*|*" open"*) outcome=ok ;;
    *refused*) outcome=refused ;;
    *"not permitted"*|*"permission denied"*) outcome=eperm ;;
    *"no route"*|*"host is down"*|*unreachable*) outcome=unreach ;;
    *"bytes from"*) outcome=ok ;;
  esac
  [ "$PROTO" = udp ] && [ "$outcome" = timeout ] && outcome=udp-silent

  # packet facts
  local P_OUT P_OUT_IFS P_REPLY P_RST P_ICMP RST_TTL
  case "$PROTO" in
    tcp)
      P_OUT=$(pk -v ip="$IP" -v p="$PORT" '$5==ip && $6==p && $7=="tcp" && $8=="S"')
      P_REPLY=$(pk -v ip="$IP" -v p="$PORT" '$3==ip && $4==p && $8=="S."')
      P_RST=$(pk -v ip="$IP" -v p="$PORT" '$3==ip && $4==p && $8 ~ /^R/')
      ;;
    udp)
      P_OUT=$(pk -v ip="$IP" -v p="$PORT" '$5==ip && $6==p && $7=="udp"')
      P_REPLY=$(pk -v ip="$IP" -v p="$PORT" '$3==ip && $4==p && $7=="udp"')
      ;;
    icmp)
      P_OUT=$(pk -v ip="$IP" '$5==ip && $7=="icmp" && $8 ~ /echo request/')
      P_REPLY=$(pk -v ip="$IP" '$3==ip && $7=="icmp" && $8 ~ /echo reply/')
      ;;
  esac
  P_ICMP=$(pk -v ip="$IP" '$7=="icmp" && index($8, ip) && $8 ~ /unreachable|exceeded|prohibited/')
  [ "$PROTO" = icmp ] && [ -z "$P_ICMP" ] && P_ICMP=$(pk -v ip="$IP" '$5!=ip && $3!=ip && $7=="icmp" && $8 ~ /unreachable|prohibited/')
  P_OUT_IFS=$(echo "$P_OUT" | grep -v '^$' | ifs_of)
  RST_TTL=$(echo "$P_RST" | head -1 | cut -f2)

  section "Test result"
  kv "Result" "$(echo "$res" | cut -c1-110)"
  kv "Packets out" "$(echo "$P_OUT" | grep -c .) ${P_OUT_IFS:+(on $P_OUT_IFS)}"
  kv "Replies" "$(echo "$P_REPLY" | grep -c .)"
  [ -n "$P_RST" ] && kv "TCP resets" "$(echo "$P_RST" | grep -c .) (ttl ${RST_TTL:-?})"
  [ -n "$P_ICMP" ] && kv "ICMP errors" "$(echo "$P_ICMP" | head -1 | awk -F'\t' '{print "from " $3 ": " $8}')"

  if [ "$outcome" = ok ] || { [ -n "$P_REPLY" ] && [ "$PROTO" != tcp ]; }; then
    blame NONE 3 "The connection to $IP${PORT:+:$PORT} works right now — nothing is blocking it at the network level." \
      "If an app still fails: check the app's own proxy/TLS settings$( [ -n "$PROXY" ] && echo ", the system proxy ($PROXY)")$( [ -n "$FILTER_VENDORS" ] && echo ", and per-app rules in $FILTER_VENDORS (they can allow 'nc' but block the app)")."
    return
  fi

  report_pf_evidence out

  # 1. pf wrote a log entry for this traffic
  [ "$PF_HIT_STRONG" = 1 ] && blame_pf_hit 3

  # 2. the kernel refused to send it
  if [ "$outcome" = eperm ]; then
    if [ -n "$PF_HIT_LAYER" ]; then blame_pf_hit 3
    else
      local ne; ne=$(ne_hits "$IP")
      if [ -n "$ne" ]; then
        evid "[NE-LOG] $(echo "$ne" | head -1 | cut -c1-200)"
        blame THIRD-PARTY 3 "A network-extension filter blocked the connection (${FILTER_VENDORS:-see log entry})." \
          "Change the rule in that product. Raw log: 'log show --last 10m --predicate 'subsystem == \"com.apple.networkextension\"''."
      elif [ -n "$NE_FILTERS$FILTER_VENDORS" ]; then
        blame THIRD-PARTY 2 "macOS refused to send the connection ('Operation not permitted') and pf did not block it. That points to a content-filter / EDR network extension: ${FILTER_VENDORS:-$NE_FILTERS}." \
          "Check that product's block/rule log for $IP:$PORT, or briefly disable it to confirm."
      else
        blame LOCAL 2 "macOS refused to send the connection ('Operation not permitted'), but no pf rule or filter could be tied to it." \
          "Check MDM-pushed content-filter profiles: System Settings > Privacy & Security > Profiles."
      fi
    fi
  fi

  # 3. nothing ever left the Mac
  if [ -z "$P_OUT" ] && [ -n "$CAP_IFS" ] && [ "$outcome" != refused ]; then
    if [ -n "$PF_HIT_LAYER" ]; then blame_pf_hit 2
    else
      local ne; ne=$(ne_hits "$IP")
      if [ -n "$ne" ]; then
        evid "[NE-LOG] $(echo "$ne" | head -1 | cut -c1-200)"
        blame THIRD-PARTY 3 "The packet never left this Mac and a network-extension filter logged a block for $IP." "Change the rule in: ${FILTER_VENDORS:-the filtering product}."
      elif [ -n "$FILTER_VENDORS$NE_FILTERS" ]; then
        blame THIRD-PARTY 2 "The packet never left this Mac and pf did not drop it — a network extension most likely swallowed it: ${FILTER_VENDORS:-$NE_FILTERS}." \
          "Check that product's logs/policy for $IP${PORT:+:$PORT}, or test with it paused."
      else
        blame LOCAL 1 "The packet never left this Mac, but no local firewall evidence was found." "Re-run with --keep and review the capture."
      fi
    fi
  fi

  # 4. something answered with an ICMP error
  if [ -n "$P_ICMP" ]; then
    local isrc itxt why
    isrc=$(echo "$P_ICMP" | head -1 | cut -f3); itxt=$(echo "$P_ICMP" | head -1 | cut -f8)
    why="could not deliver it"
    echo "$itxt" | grep -qiE 'prohibited|filter' && why="rejected it with 'administratively prohibited' — a firewall/ACL on that device"
    echo "$itxt" | grep -qiE 'port .*unreachable|unreachable port' && why="says nothing is listening on that port"
    if [ "$isrc" = "$IP" ]; then
      blame DESTINATION 3 "The destination $IP itself $why ($itxt)." \
        "Check the service and host firewall on $IP (is it listening on ${PORT:-it}? does its firewall allow this Mac's IP?)."
    elif [ "$isrc" = "$R_GW" ] || [ "$isrc" = "$DEF_GW" ]; then
      blame NETWORK 3 "Your gateway/router $isrc $why ($itxt)." "Check ACLs/firewall rules on $isrc."
    else
      blame NETWORK 3 "Router $isrc along the path $why ($itxt)." "Check ACLs/firewall/routing on $isrc."
    fi
  fi

  # 5. a TCP reset came back
  if [ -n "$P_RST" ] || [ "$outcome" = refused ]; then
    ping_test "$IP"
    local rif; rif=$(echo "$P_RST" | head -1 | cut -f1)
    if is_tunnel_if "$rif" || { is_tunnel_if "$R_IF" && [ -n "$VPN_VENDORS" ]; }; then
      blame THIRD-PARTY 2 "The connection was reset inside the tunnel ($R_IF). ZTNA/VPN clients (${VPN_VENDORS:-unknown}) send resets when policy denies an app/port; it may also be the destination." \
        "Check the access policy for $IP:$PORT in ${VPN_VENDORS:-the VPN/ZTNA} admin console; compare with the client disconnected."
    elif [ -n "$RST_TTL" ] && [ -n "$PING_TTL" ] && { [ $((RST_TTL - PING_TTL)) -gt 2 ] || [ $((PING_TTL - RST_TTL)) -gt 2 ]; }; then
      blame NETWORK 2 "A reset came back, but its TTL ($RST_TTL) doesn't match the destination's own replies (TTL $PING_TTL). A firewall/IPS in the path is resetting the connection, not $IP." \
        "Check firewalls/IPS between this Mac and $IP for a reject/reset rule on port $PORT."
    else
      blame DESTINATION 3 "$IP actively refused port $PORT (TCP reset). The host is reachable, but nothing is listening on that port or its host firewall rejects it." \
        "On $IP: confirm the service is running and listening on $PORT, and its firewall allows this Mac."
    fi
  fi

  # 6. sent, silence
  if [ -n "$P_OUT" ] && [ -z "$P_REPLY$P_RST$P_ICMP" ]; then
    if [ -n "$PF_HIT_LAYER" ]; then
      evid "[INFO] the request left this Mac, so the pf counter change above is probably unrelated traffic"
    fi
    if is_tunnel_if "$R_IF"; then
      blame THIRD-PARTY 2 "The request was sent into the VPN/ZTNA tunnel $R_IF (${VPN_VENDORS:-unknown client}) and nothing came back. It was dropped by the tunnel's policy or beyond the tunnel's exit." \
        "Check ${VPN_VENDORS:-the VPN/ZTNA} logs/policy for $IP${PORT:+:$PORT}; confirm the route ($R_IF) is intended (split tunnel config)."
    else
      ping_test "$IP"
      local onlink=0 arpst=""
      [ -z "$R_GW" ] && onlink=1
      echo "$R_GW" | grep -q '^link#' && onlink=1
      if [ "$onlink" = 1 ]; then arpst=$(arp -n "$IP" 2>/dev/null); fi
      if [ "$onlink" = 1 ] && echo "$arpst" | grep -qiE 'incomplete|no entry'; then
        blame DESTINATION 3 "$IP is on your local network but never answered ARP — it is offline, on a different VLAN, or that IP is wrong." "Check the device is powered on and its IP/subnet."
      elif [ "$PING_OK" = 1 ]; then
        blame DESTINATION 2 "The request left this Mac on $P_OUT_IFS and $IP answers ping, but ${PROTO} port ${PORT} got no response. It is being silently dropped by the destination's host firewall or a firewall right in front of it." \
          "Check the host firewall on $IP and any firewall/security group protecting it for port $PORT from this Mac's IP."
      else
        trace_test "$IP"
        if [ -n "$TRACE_LAST_IP" ] && [ "$TRACE_REACHED" = 0 ]; then
          blame NETWORK 2 "The request left this Mac, but nothing answered. The path stops after hop $TRACE_LAST_HOP ($TRACE_LAST_IP) — the drop is at or just past that device." \
            "Check firewall/routing on $TRACE_LAST_IP and the next hop after it."
        elif [ "$TRACE_REACHED" = 1 ]; then
          blame DESTINATION 2 "The path to $IP is fine (traceroute reaches it) but the ${PROTO}${PORT:+ port $PORT} request gets no answer — dropped by the destination or a firewall in front of it." \
            "Check the host firewall on $IP for port $PORT."
        else
          blame NETWORK 2 "The request left this Mac on $P_OUT_IFS but nothing beyond it answered (not even the first hop)." \
            "Check the local network: gateway ${R_GW:-?}, Wi-Fi/Ethernet, captive portal."
        fi
      fi
    fi
  fi

  if [ "$outcome" = unreach ] && [ "$V_CONF" -lt 2 ]; then
    blame NETWORK 2 "macOS reported '$(echo "$res" | grep -oiE 'no route to host|host is down|network is unreachable' | head -1)'." "Check routing and the gateway ($R_GW)."
  fi
  [ "$PROTO" = udp ] && [ "$outcome" = udp-silent ] && [ -n "$P_OUT" ] && [ -z "$P_ICMP" ] && [ "$V_CONF" -le 2 ] &&
    evid "[INFO] UDP: many services ignore unexpected data, so silence alone doesn't prove a drop"

  if [ "$ALF_STATE" = 1 ]; then evid "[INFO] the Application Firewall only filters inbound connections, so it is not involved here"; fi
}

# ======================================================== INBOUND testing ===
APP_PATH="" PORTS=""
resolve_app() {
  local a=$1
  [ -e "$a" ] && { (cd "$a" 2>/dev/null && pwd) || echo "$a"; return; }
  case "$a" in *.app) ;; *) a="$a.app" ;; esac
  local d; for d in /Applications /Applications/Utilities /System/Applications /System/Applications/Utilities "/Users/$SUDO_USER/Applications"; do
    [ -e "$d/$a" ] && { echo "$d/$a"; return; }
  done
  mdfind "kMDItemFSName == '$a'" 2>/dev/null | grep -m1 '\.app$'
}

test_inbound() {
  section "Target"
  if [ -n "$APP" ]; then
    APP_PATH=$(resolve_app "$APP")
    [ -n "$APP_PATH" ] || die "Can't find application '$APP' (give a full path to the .app)"
    kv "Application" "$APP_PATH"
  fi
  PORTS="$PORT"

  # ---- what is listening?
  local lproto=TCP; [ "$PROTO" = udp ] && lproto=UDP
  if [ -n "$APP_PATH" ] && [ -z "$PORTS" ]; then
    local pids; pids=$(pgrep -f "$APP_PATH/" 2>/dev/null | tr '\n' ',' | sed 's/,$//')
    if [ -z "$pids" ]; then
      blame APP 3 "$(basename "$APP_PATH") is not running, so nothing can accept the connection." "Start the app (and check it's configured to accept network connections)."
      return
    fi
    if [ "$lproto" = TCP ]; then lsof -nP -a -p "$pids" -iTCP -sTCP:LISTEN 2>/dev/null > "$WORK/lsof.txt"
    else lsof -nP -a -p "$pids" -iUDP 2>/dev/null > "$WORK/lsof.txt"; fi
    PORTS=$(awk 'NR>1 { n=$9; sub(/.*:/,"",n); if (n ~ /^[0-9]+$/) print n }' "$WORK/lsof.txt" | sort -un | head -10 | tr '\n' ' ' | sed 's/ $//')
    if [ -z "$PORTS" ]; then
      blame APP 3 "$(basename "$APP_PATH") is running but is not listening on any $lproto port." "Enable network access / remote connections in the app's own settings."
      return
    fi
  fi
  kv "Port(s)" "$PORTS/$PROTO"
  [ -n "$SRC" ] && kv "Client" "$SRC"

  local p
  for p in $PORTS; do
    if [ "$lproto" = TCP ]; then lsof -nP -iTCP:"$p" -sTCP:LISTEN 2>/dev/null | sed 1d
    else lsof -nP -iUDP:"$p" 2>/dev/null | sed 1d; fi
  done > "$WORK/listen.txt"
  if [ ! -s "$WORK/listen.txt" ]; then
    blame APP 3 "Nothing on this Mac is listening on $lproto port(s) $PORTS — the connection is refused/ignored by the OS, not a firewall." \
      "Start the service or enable it (e.g. System Settings > General > Sharing)."
  else
    local owner bind ppath
    owner=$(awk '{print $1 " (pid " $2 ")"}' "$WORK/listen.txt" | sort -u | tr '\n' ' ')
    bind=$(awk '{print $9}' "$WORK/listen.txt" | sort -u | tr '\n' ' ' | sed 's/ $//')
    kv "Listening" "$owner on $bind"
    if ! echo "$bind" | grep -qvE '^(127\.|\[::1\]|localhost)'; then
      blame APP 3 "The service only listens on localhost ($bind), so other devices can never reach it." "Change the app's bind/listen address to 0.0.0.0 or this Mac's IP."
    fi
    if [ -z "$APP_PATH" ]; then
      ppath=$(ps -o comm= -p "$(awk 'NR==1{print $2}' "$WORK/listen.txt")" 2>/dev/null)
      APP_PATH=$(echo "$ppath" | sed -nE 's#^(.*\.app)/.*#\1#p'); [ -z "$APP_PATH" ] && APP_PATH=$ppath
      [ -n "$APP_PATH" ] && kv "Receiving program" "$APP_PATH"
    fi
  fi

  # ---- static Application Firewall checks
  if [ "$ALF_STATE" = 1 ]; then
    if [ "$ALF_BLOCKALL" = 1 ]; then
      blame ALF 3 "The Application Firewall is set to 'Block all incoming connections' — only essential system services get through." \
        "Turn off block-all: 'sudo mfw appfw blockall off' or System Settings > Network > Firewall > Options."
    fi
    if [ -n "$APP_PATH" ]; then
      local st; st=$("$SFW" --getappblocked "$APP_PATH" 2>/dev/null)
      kv "ALF app rule" "$(echo "$st" | head -1 | sed 's/^ *//')"
      if echo "$st" | grep -qiE 'is blocked|blocking'; then
        blame ALF 3 "The Application Firewall has an explicit BLOCK rule for $(basename "$APP_PATH")." \
          "Allow it: sudo mfw appfw allow \"$APP_PATH\"  (or socketfilterfw --unblockapp)."
      elif echo "$st" | grep -qiE 'not (part|found|in)'; then
        local sig; sig=$(codesign -v "$APP_PATH" 2>&1)
        if [ -n "$sig" ]; then
          blame ALF 2 "$(basename "$APP_PATH") has no ALF rule and its code signature is invalid/missing ($sig). ALF blocks such apps without prompting." \
            "Add an explicit allow: sudo mfw appfw allow \"$APP_PATH\""
        else
          evid "[INFO] no ALF rule for this app; ALF will auto-allow it only if 'allow signed software' is on, otherwise it prompts once on this Mac"
        fi
      fi
    fi
  fi

  # ---- mfw rate-limit ban
  if [ -n "$SRC" ] && [ "$MFW_ON" = 1 ] && pfctl -a mfw -t mfw-limit -T test "$SRC" >/dev/null 2>&1; then
    blame MFW 3 "$SRC is in mfw's rate-limit ban list (<mfw-limit>) after too many connection attempts." \
      "Release it: sudo pfctl -a mfw -t mfw-limit -T delete $SRC  (bans expire after 10 min)."
  fi

  # ---- live capture
  local filt="" p2
  for p2 in $PORTS; do filt="$filt${filt:+ or }port $p2"; done
  filt="($filt)"
  [ -n "$SRC" ] && filt="$filt and host $SRC"
  filt="$filt or icmp or icmp6"
  if [ "$ALF_STATE" = 1 ] && [ "$ALF_LOGGING" = off ]; then
    "$SFW" --setloggingmode on >/dev/null 2>&1 && ALF_LOG_RESTORE=off
  fi
  START=$(date '+%Y-%m-%d %H:%M:%S')
  pf_snapshot "$WORK/pf.before"
  local tifs; tifs=$(echo "$TUNNELS" | grep -oE '[a-z]+[0-9]+\(' | tr -d '(' | tr '\n' ' ')
  # shellcheck disable=SC2086
  cap_start "$filt" "$DEF_IF" $tifs
  [ -n "$OUTPUT" ] && : > "$OUTPUT.watching" 2>/dev/null
  say ""
  say "  >>> Retry the connection from ${SRC:-the other device} NOW (watching for ${WINDOW}s) <<<"
  local t=$WINDOW
  while [ "$t" -gt 0 ]; do
    [ "$QUIET" = 1 ] || printf '\r  %3ss left ' "$t"
    sleep 1; t=$((t - 1))
  done
  [ "$QUIET" = 1 ] || printf '\r              \n'
  [ -n "$OUTPUT" ] && rm -f "$OUTPUT.watching"
  cap_stop
  pf_snapshot "$WORK/pf.after"

  local PP=" $PORTS "
  local S_IN S_SRCS S_IFS A_OUT A_IFS R_OUT
  if [ "$PROTO" = tcp ]; then
    S_IN=$(pk -v P="$PP" -v s="$SRC" 'index(P, " " $6 " ") && $7=="tcp" && $8=="S" && (s=="" || $3==s)')
    A_OUT=$(pk -v P="$PP" -v s="$SRC" 'index(P, " " $4 " ") && $7=="tcp" && $8=="S." && (s=="" || $5==s)')
    R_OUT=$(pk -v P="$PP" -v s="$SRC" 'index(P, " " $4 " ") && $7=="tcp" && $8 ~ /^R/ && (s=="" || $5==s)')
  else
    S_IN=$(pk -v P="$PP" -v s="$SRC" 'index(P, " " $6 " ") && $7=="udp" && (s=="" || $3==s)')
    A_OUT=$(pk -v P="$PP" -v s="$SRC" 'index(P, " " $4 " ") && $7=="udp" && (s=="" || $5==s)')
    R_OUT=$(pk -v P="$PP" '$7=="icmp" && $8 ~ /port.*unreachable|unreachable port/')
  fi
  S_SRCS=$(echo "$S_IN" | cut -f3 | grep . | sort -u | tr '\n' ' ')
  S_IFS=$(echo "$S_IN" | grep -v '^$' | ifs_of)
  A_IFS=$(echo "$A_OUT" | grep -v '^$' | ifs_of)

  section "Capture result"
  kv "Captured on" "${CAP_IFS:-FAILED}"
  kv "Requests in" "$(echo "$S_IN" | grep -c .)${S_IFS:+ on $S_IFS}${S_SRCS:+ from $S_SRCS}"
  kv "Replies out" "$(echo "$A_OUT" | grep -c .)${A_IFS:+ on $A_IFS}"
  [ -n "$R_OUT" ] && kv "Rejects out" "$(echo "$R_OUT" | grep -c .) (reset / port unreachable)"

  report_pf_evidence in
  local alf_log appname
  appname=$(basename "${APP_PATH:-zzzz}" .app)
  alf_log=$(log_since 'process == "socketfilterfw" OR subsystem == "com.apple.alf" OR sender == "ApplicationFirewall"' |
            grep -iE 'deny|block|stealth' | grep -E "($(echo "$PORTS" | tr ' ' '|'))|$appname${SRC:+|$SRC}" | head -5)
  [ -n "$alf_log" ] && evid "[ALF-LOG] $(echo "$alf_log" | head -1 | cut -c1-200)"

  if [ -z "$S_IN" ] && [ -n "$CAP_IFS" ]; then
    local hint=""
    if [ -n "$SRC" ]; then
      local sif; sif=$(route -n get "$SRC" 2>/dev/null | awk '/interface:/{print $2}')
      is_tunnel_if "$sif" && hint=" Note: this Mac routes $SRC into tunnel $sif (${VPN_VENDORS:-VPN}), so even a successful request would get its reply sent the wrong way."
    fi
    [ -n "$TUNNELS" ] && [ -n "$VPN_VENDORS" ] && hint="$hint Some VPN/ZTNA clients (${VPN_VENDORS}) also block inbound LAN traffic while connected."
    blame NETWORK 2 "No connection attempt from ${SRC:-any client} reached this Mac during the ${WINDOW}s window. It was dropped before arriving: on the client, by the network (Wi-Fi client isolation, VLAN/ACL), or the client is using the wrong IP/port.$hint" \
      "Confirm the client targets $(ipconfig getifaddr "$DEF_IF" 2>/dev/null || echo "this Mac's IP"):${PORTS%% *}, check the client's own firewall/VPN, and Wi-Fi 'client/AP isolation'."
    return
  fi

  if [ "$PF_HIT_STRONG" = 1 ]; then blame_pf_hit 3; fi
  if [ -n "$alf_log" ]; then
    blame ALF 3 "The Application Firewall logged a deny for this connection." "Allow it: sudo mfw appfw allow \"${APP_PATH:-/path/to/App.app}\""
  fi

  if [ -n "$S_IN" ] && [ -n "$A_OUT" ]; then
    local sif1 aif1
    sif1=$(echo "$S_IFS" | awk '{print $1}'); aif1=$(echo "$A_IFS" | awk '{print $1}')
    if [ -n "$sif1" ] && [ -n "$aif1" ] && [ "$sif1" != "$aif1" ] && [ "$sif1" != "?" ] && [ "$aif1" != "?" ]; then
      blame THIRD-PARTY 3 "Asymmetric routing: the request arrived on $sif1 but this Mac answered out through $aif1 (${VPN_VENDORS:-VPN}). The client never sees the reply." \
        "Exclude the client's subnet from the VPN tunnel (split-tunnel / 'allow local LAN access' setting)."
    else
      blame NETWORK 2 "This Mac received the request and answered it — neither pf nor the Application Firewall blocked it. The reply is being lost on the way back (client firewall, network, or NAT)." \
        "Check the client side: its firewall, VPN, and the network path back to it."
    fi
    return
  fi

  if [ -n "$S_IN" ] && [ -n "$R_OUT" ]; then
    if [ ! -s "$WORK/listen.txt" ]; then
      blame APP 3 "The request arrived and this Mac answered 'nothing listening here' (reset / port unreachable)." "Start/enable the service on port(s) $PORTS."
    elif [ "$ALF_STATE" = 1 ]; then
      blame ALF 2 "The request arrived, a service is listening, but the connection was rejected — consistent with the Application Firewall refusing it for $(basename "${APP_PATH:-the app}")." \
        "Allow it: sudo mfw appfw allow \"${APP_PATH:-/path/to/App.app}\""
    else
      blame APP 2 "The request arrived and was rejected by the listening service itself." "Check the app's own access controls (allowed hosts/IPs)."
    fi
    return
  fi

  # arrived, total silence
  if [ -n "$PF_HIT_LAYER" ]; then blame_pf_hit 2; fi
  local ne; ne=$(ne_hits "$(echo "$PORTS" | tr ' ' '|')${SRC:+|$SRC}")
  if [ -n "$ne" ]; then
    evid "[NE-LOG] $(echo "$ne" | head -1 | cut -c1-200)"
    blame THIRD-PARTY 3 "The request arrived and a network-extension filter logged a block (${FILTER_VENDORS:-see log})." "Change the inbound rule in ${FILTER_VENDORS:-that product}."
  fi
  if [ "$ALF_STATE" = 1 ] && [ "$ALF_STEALTH" = 1 ]; then
    blame ALF 2 "The request arrived and was silently dropped with no pf evidence. With stealth mode on, that is how the Application Firewall drops a blocked app." \
      "Allow the app: sudo mfw appfw allow \"${APP_PATH:-/path/to/App.app}\" — or test with 'sudo mfw appfw stealth off' to see a visible reject."
  fi
  if [ -n "$FILTER_VENDORS$NE_FILTERS" ]; then
    blame THIRD-PARTY 2 "The request arrived and was silently dropped; pf shows no block. A network extension / EDR is a likely cause: ${FILTER_VENDORS:-$NE_FILTERS}." \
      "Check inbound rules in ${FILTER_VENDORS:-that product}, or pause it and retest."
  fi
  blame APP 1 "The request arrived but no reply was sent and no firewall evidence was found. The service may be hung or ignoring this client." "Restart the service; check its logs."
}

# ================================================================== main ===
say "$TITLE $VERSION — $(date '+%Y-%m-%d %H:%M:%S') on $(scutil --get ComputerName 2>/dev/null || hostname)"
collect_env
case "$DIRECTION" in
  out) test_outbound ;;
  in)  test_inbound ;;
esac

[ -z "$V_LAYER" ] && { V_LAYER=UNKNOWN; V_CONF=1; V_TEXT="No conclusive evidence was found. Re-run with --keep and review the raw capture."; }
case "$V_CONF" in 3) CONF_TXT=High ;; 2) CONF_TXT=Medium ;; *) CONF_TXT=Low ;; esac
case "$V_LAYER" in
  NONE) WHERE="Not blocked"; RC=0 ;;
  PF|MFW|ALF|THIRD-PARTY|LOCAL|APP|DNS|ROUTING) WHERE="On this Mac"; RC=2 ;;
  NETWORK|DESTINATION) WHERE="Outside this Mac"; RC=3 ;;
  *) WHERE="Unknown"; RC=4 ;;
esac
case "$V_LAYER" in
  PF) LNAME="pf firewall" ;; MFW) LNAME="mfw (ufw) firewall rules" ;; ALF) LNAME="macOS Application Firewall" ;;
  THIRD-PARTY) LNAME="Third-party software (VPN / ZTNA / filter / EDR)" ;; LOCAL) LNAME="Local network stack" ;;
  APP) LNAME="The receiving application" ;; DNS) LNAME="DNS" ;; ROUTING) LNAME="Routing on this Mac" ;;
  NETWORK) LNAME="The network path" ;; DESTINATION) LNAME="The destination device" ;; NONE) LNAME="Nothing — connection works" ;;
  *) LNAME="Undetermined" ;;
esac

section "Evidence"
for e in "${EVID[@]}"; do say "  - $e"; done
section "Recommendations"
for r in "${RECS[@]}"; do say "  * $r"; done

[ "$QUIET" = 1 ] && QUIET=0 && QQ=1
say ""
say "${B}VERDICT: ${LNAME} — ${V_TEXT}${N}"
say "WHERE: $WHERE"
say "CONFIDENCE: $CONF_TXT"
[ "${QQ:-0}" = 1 ] && QUIET=1

if [ -n "$OUTPUT" ]; then
  {
    sed "s/\x1b\[[0-9;]*m//g" "$REPORT"
    printf '\n== Appendix: packets captured (%s) ==\n' "${CAP_IFS:-none}"
    head -60 "$WORK/packets.raw" 2>/dev/null
    printf '\n== Appendix: pf log ==\n'; head -20 "$WORK/pflog.txt" 2>/dev/null
    printf '\n== Appendix: pf block-rule counter changes ==\n'; cat "$WORK/pf.delta" 2>/dev/null
    printf '\n== Appendix: route ==\n'; cat "$WORK/route.txt" 2>/dev/null
    [ -n "$TRACE_OUT" ] && { printf '\n== Appendix: traceroute ==\n'; echo "$TRACE_OUT"; }
  } > "$OUTPUT"
  [ -n "$SUDO_USER" ] && chown "$SUDO_USER" "$OUTPUT" 2>/dev/null
  [ "${QQ:-0}" = 1 ] || echo "Report saved to $OUTPUT"
fi
exit $RC
