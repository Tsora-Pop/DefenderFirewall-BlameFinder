# Firewall Blame-Finder

**Stop guessing who dropped the connection.**

The host firewall gets blamed for every failed connection, even when the real cause is a VPN or ZTNA client, an EDR agent, a router, or a service that isn't listening. Firewall Blame-Finder runs a live test of the failing connection and collects evidence from the operating system. It then names the layer responsible, with its confidence and a concrete next step.

| Platform | Script | Version | Firewalls it attributes |
|---|---|---|---|
| **Windows** | [`windows/Firewall-BlameFinder.ps1`](windows/Firewall-BlameFinder.ps1) | 2.0.1 | Windows Defender Firewall, other Microsoft WFP components, third-party WFP providers |
| **macOS** | [`macos/Firewall-BlameFinder-macOS.sh`](macos/Firewall-BlameFinder-macOS.sh) | 1.0.0 | pf, mfw (ufw for macOS), Application Firewall, third-party network extensions |

Both versions:
- test **outbound** connections (this machine can't reach something) and **inbound** connections (something can't reach this machine)
- tell apart a drop **on this host** (host firewall, VPN, ZTNA, EDR or another filter) from one **outside it** (network path, destination, or the client)
- spot VPN/ZTNA tunnels and third-party filtering software
- check the listening side: no listener, or a loopback-only binding
- include an optional **GUI**, so help-desk staff don't need the command line
- save an evidence report and return a scriptable exit code

---

## Windows — `Firewall-BlameFinder.ps1`

PowerShell 5.1+, run as Administrator. No modules required.

### Quick start
```powershell
.\Firewall-BlameFinder.ps1 -GUI

# Outbound
.\Firewall-BlameFinder.ps1 -RemoteAddress app01.corp.local -Port 443

# Outbound for a specific app, and test a fix if Defender's default policy is the cause
.\Firewall-BlameFinder.ps1 -RemoteAddress 10.50.12.5 -Port 1433 `
    -ApplicationPath 'C:\Program Files\App\app.exe' -AutoTestFix -TempRuleTTLMinutes 30

# Inbound (trigger the connection from the client during the watch window)
.\Firewall-BlameFinder.ps1 -Direction Inbound -Port 8443 -RemoteAddress 10.20.0.15

# Remove every temporary rule and expiry task the tool created
.\Firewall-BlameFinder.ps1 -RemoveTempRules
```

### How it works
**Outbound**
1. Records the *effective* firewall profile state (ActiveStore = GPO + MDM + local) for the egress interface.
2. Inventories non-Microsoft WFP providers (VPN, ZTNA, EDR) and their filter and callout counts.
3. Runs `Test-NetConnection` and a raw socket probe, then classifies the result:
   - `WSAEACCES (10013)`: blocked on **this host** by WFP
   - `ConnectionRefused`: a TCP RST from the destination or a device in front of it
   - `TimedOut`: silent drop upstream or at the destination
   - `Host/NetUnreachable`: a router returned ICMP unreachable
4. Pulls WFP drop events (Security **5152/5157**, falling back to `netsh wfp show netevents`). It resolves the **FilterRTID** to the exact WFP filter and its provider, then matches that to a Defender rule in ActiveStore. If the needed WFP auditing is off, it is enabled temporarily and restored afterwards.
5. Checks **MDE Network Protection** (Defender Operational events 1125/1126), which is often mistaken for the firewall.
6. Flags `100.64.0.0/10` destinations, which are typical of ZTNA synthetic IPs such as Zscaler ZPA, or of CGNAT.
7. If Defender's **default policy** is the cause, it recommends a least-privilege allow rule as a ready-to-run `New-NetFirewallRule` command. With `-AutoTestFix`, it applies that rule temporarily, validates it, and rolls back on failure. A SYSTEM scheduled task removes the rule after `-TempRuleTTLMinutes`.
   - It also lists **near-miss allow rules**: rules for this port that didn't match because they are disabled or have the wrong profile, program, or address.
   - It warns when GPO/MDM sets `AllowLocalFirewallRules=False`, because a local test would be meaningless.

**Inbound**: checks for a listener (including loopback-only bindings and svchost service names), looks back for inbound drop events, then watches live while you trigger the connection from the client.

### Verdicts and exit codes
| Exit | Verdict | Meaning |
|---|---|---|
| 0 | `NO_ISSUE` | The connection succeeded from this host |
| 10 | `DEFENDER_EXPLICIT_BLOCK_RULE` | A Defender **block** rule dropped it. Block wins over allow, so fix it at the rule's source (GPO, MDM, or local) |
| 10 | `DEFENDER_DEFAULT_POLICY` | No allow rule matched, so the profile's default block applied |
| 10 | `DEFENDER_BOOT_TIME_FILTER` | The boot-time filter dropped it (MpsSvc not running) |
| 20 | `WINDOWS_SERVICE_HARDENING` | A service-hardening restriction (allow rules don't override these) |
| 20 | `WINDOWS_IPSEC_POLICY` | A connection security rule or IKE authentication failure |
| 20 | `MICROSOFT_NON_FIREWALL_WFP` | Another Microsoft WFP component: MDE isolation, AppContainer, Hyper-V/WinNAT |
| 20 | `DEFENDER_NETWORK_PROTECTION` | MDE Network Protection, indicators, or web content filtering. **Not** the firewall |
| 20 | `THIRD_PARTY_WFP` | A non-Microsoft WFP provider (VPN, ZTNA, EDR), with the provider and filter named |
| 20 | `LOCAL_WFP_DROP_UNATTRIBUTED` | Blocked on this host, but the filter couldn't be identified |
| 30 | `DESTINATION_REFUSED` | A TCP RST came back; nothing local blocked it |
| 30 | `NETWORK_UNREACHABLE` | A router returned ICMP unreachable |
| 30 | `UPSTREAM_OR_DESTINATION_SILENT_DROP` | The SYN left with no reply and no local drop: an upstream firewall, the destination's firewall, or routing |
| 30 | `TUNNEL_OR_UPSTREAM_SILENT_DROP` | Same, but traffic went through a VPN/ZTNA adapter |
| 30 | `INBOUND_NOT_REACHING_HOST` | No inbound attempts reached WFP: perimeter firewall, NSG, routing, or the client |
| 31 | `INBOUND_NO_LISTENER` / `INBOUND_LISTENER_LOOPBACK_ONLY` | The service isn't listening, or listens on loopback only |
| 1 | `UNDETERMINED` | Inconclusive; review the log |

### Parameters
| Parameter | Default | Purpose |
|---|---|---|
| `-RemoteAddress` | | Outbound: destination IP or hostname. Inbound: client IP (or omit) |
| `-Port` | | TCP port (remote port for outbound, local listening port for inbound) |
| `-Direction` | `Outbound` | `Outbound` or `Inbound` |
| `-ApplicationPath` | | The real failing app. Needed because the probe runs as `powershell.exe`, so app-scoped rules and blocks only show up when the app is given |
| `-AutoTestFix` | off | Apply, validate and roll back a temporary allow rule |
| `-TempRuleTTLMinutes` | 60 | Temporary rule lifetime (0 = no expiry) |
| `-LookbackMinutes` | 15 | How far back to search for past drop events |
| `-WatchSeconds` | 60 | Live watch window (inbound and app-scoped validation) |
| `-TimeoutMs` | 5000 | Probe timeout |
| `-GUI` | | Graphical (WPF) mode |
| `-RemoveTempRules` | | Clean up all temporary rules and tasks, then exit |
| `-KeepAuditPolicy` | | Don't restore the WFP audit policy afterwards |
| `-LogDirectory` | `%ProgramData%\FirewallBlameFinder\Logs` | Where the `.log` and `.json` evidence reports are written |

---

## macOS — `Firewall-BlameFinder-macOS.sh`

Bash on stock macOS (bash 3.2 compatible). No dependencies, nothing to install. Needs `sudo`.

### Quick start
```bash
chmod +x Firewall-BlameFinder-macOS.sh

# GUI: double-click "Firewall BlameFinder.command" (first time: right-click > Open), or:
./Firewall-BlameFinder-macOS.sh --ui

# Outbound
sudo ./Firewall-BlameFinder-macOS.sh out 10.20.0.15 443
sudo ./Firewall-BlameFinder-macOS.sh out files.corp.local 445
sudo ./Firewall-BlameFinder-macOS.sh out 8.8.8.8 53 udp
sudo ./Firewall-BlameFinder-macOS.sh out 192.168.1.1 icmp

# Inbound (retry from the client during the watch window)
sudo ./Firewall-BlameFinder-macOS.sh in 22 --from 192.168.1.40
sudo ./Firewall-BlameFinder-macOS.sh in --app "Plex Media Server" --window 45
sudo ./Firewall-BlameFinder-macOS.sh in 5900 -o ~/Desktop/vnc-report.txt
```
In GUI mode, native dialogs ask what's failing and request the admin password. The verdict appears in a dialog, and the full report is saved to the Desktop.

### How it works
**Evidence collected**
- pf status, every pf anchor, and per-rule **block counters before and after** the test
- the **pf log** (`pflog0`), which pins a drop to the exact rule and anchor. Anchors are attributed to mfw, Apple, `/etc/pf.conf`, or a third-party product
- a **packet capture on all interfaces** (`pktap`), showing whether the packet left, which interface it used (`en0` or a VPN `utun`), and what came back
- Application Firewall settings (block-all, stealth), the app's ALF rule, its code signature, and ALF deny log entries. Logging is switched on temporarily if it was off
- active **network/system extensions**, VPN services, tunnels, proxies, and running security agents, matched against about 45 known products (Zscaler, Netskope, GlobalProtect, Cisco, Cloudflare WARP, Tailscale, FortiClient, LuLu, Little Snitch, CrowdStrike, Defender, SentinelOne…)
- unified-log entries from network-extension filters
- route lookup, ARP, ping, and traceroute to locate drops outside the Mac
- mfw's rate-limit ban table, if mfw is installed

**Key rules**
- *Outbound*
  - "Operation not permitted", or a packet that never leaves the Mac, means a **local** drop: pf if its log or counters show it, otherwise a network-extension filter.
  - A packet sent into a `utun` with no reply points to the **VPN/ZTNA** path.
  - An ICMP error names the rejecting router or host.
  - A TCP reset's **TTL** is compared with ping replies to tell the destination apart from a reset injected by a middlebox.
  - With total silence, ping and traceroute locate the last hop that answers.
- *Inbound*
  - If the request never arrived, the drop happened before the Mac.
  - If it arrived and a reply went out, the return path is at fault, or routing is **asymmetric** because a VPN sent the reply through the tunnel.
  - If it arrived and was dropped, the cause is pf, ALF, or a filter.

### Verdicts and exit codes
| Exit | Verdict layer | Meaning |
|---|---|---|
| 0 | Nothing | The connection works; look at the app, proxy, or TLS |
| 2 | mfw (ufw) firewall rules | An mfw rule or default policy, with the exact pf rule shown |
| 2 | pf firewall | `/etc/pf.conf` or an Apple pf anchor |
| 2 | macOS Application Firewall | Explicit block, block-all, an unsigned app, or a stealth drop |
| 2 | Third-party software | VPN/ZTNA tunnel, content filter, EDR, app firewall, asymmetric VPN routing |
| 2 | Receiving application / DNS / routing | Nothing listening, localhost-only binding, name doesn't resolve, no route |
| 3 | The network path | A router or firewall on the path (hop or ICMP sender named) |
| 3 | The destination device | The destination refused or silently dropped the port |
| 4 | Undetermined | Inconclusive |
| 1 | — | Error |

Each verdict carries a confidence of **High** (direct evidence: a pf or ALF log entry, an ICMP error, a reset, or a static rule), **Medium**, or **Low**.

### Options
| Option | Purpose |
|---|---|
| `out <host\|ip> [port] [tcp\|udp\|icmp]` | Outbound test |
| `in <port> [tcp\|udp]` | Inbound test |
| `--app NAME\|PATH` | Inbound: the receiving app. Its ports are found automatically if no port is given |
| `--from IP` | Inbound: the client that can't connect |
| `--window SEC` | Inbound watch window (default 30) |
| `--ui` | Native dialog mode |
| `-o FILE` | Save the report with packet, pf-log and route appendices |
| `--no-trace` | Skip traceroute |
| `--keep` | Keep raw captures |
| `-q` | Print the verdict only |

---

## Platform differences
| | Windows | macOS |
|---|---|---|
| Protocols | TCP | TCP, UDP, ICMP |
| How a local drop is proven | WFP audit events 5152/5157 → FilterRTID → filter → provider and Defender rule | pf log and rule counters, ALF log, network-extension log, packet capture |
| How third parties are found | WFP provider and filter inventory | System/network extensions, VPN services, tunnels, processes, pf anchors |
| Fix assistance | Least-privilege rule, near-miss rules, temporary rule test with rollback and TTL | Suggested `mfw` / `socketfilterfw` command or a vendor console pointer |
| Evidence output | `.log` + `.json` in `%ProgramData%` | Text report (`-o`) with appendices |
| GUI | WPF window (`-GUI`) | AppleScript dialogs (`--ui`) or a double-click `.command` file |

## Limits
- **Third-party filters** are identified by product, but their internal rules can't be read. Check that product's console or logs.
- **Test traffic comes from the tool, not the real app.** Windows probes as `powershell.exe`, so pass `-ApplicationPath`. macOS probes with `nc`. Per-app rules (app-scoped Defender rules, LuLu, Little Snitch) can treat the test differently from the real app.
- A drop **outside the host** is narrowed to the best available evidence. To clear the other end, run the tool in **Inbound** mode on the destination.
- macOS UDP tests are inconclusive when the service ignores unexpected data.

## Repository layout
```
windows/Firewall-BlameFinder.ps1
macos/Firewall-BlameFinder-macOS.sh
macos/Firewall BlameFinder.command
README.md
```
