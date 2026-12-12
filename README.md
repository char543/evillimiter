# EvilLimiter - macOS Support

This document describes the macOS-specific features and setup for EvilLimiter.

## Overview

EvilLimiter has been updated to support macOS alongside Linux. The macOS implementation uses:

- **pfctl** (Packet Filter) for firewall rules and traffic blocking
- **dummynet** via **dnctl** for bandwidth limiting
- **sysctl** for IP forwarding configuration
- Standard networking libraries (netifaces, scapy) for interface detection and packet manipulation

## Feature status

| Feature | Status |
| ------- | ------ |
| Host discovery (`scan`, `hosts`), including IPv6 | Working |
| Device fingerprinting (`fingerprint`: vendor + type — phone/TV/console/printer/IoT/...) | Working (OUI + ports + mDNS) |
| Bandwidth limiting (`limit`, IPv4 and IPv6) | Working (queue sized to the rate) |
| Blocking (`block`, IPv4 and IPv6) | Working |
| DNS redirection (`redirect --dns` / `--to`) | Working, via DNS injection |
| Enforcement (`--harden` / `--lockdown`, force-IPv4) | Working |
| HTTPS/HTTP interception (`redirect --mitm`) | Works for clients that trust the CA or don't strictly validate |
| Bluetooth LE discovery + GATT auditing (`bt scan` / `enum` / `write` / `info`) | Working (needs `bleak`) |
| MITM spoofers: **ARP**, **DNS**, **NDP**, **DHCPv6** | Working (DHCPv6 only bites DHCPv6-using clients) |

IPv4 interception uses **ARP** spoofing; IPv6 uses **NDP** (Neighbor
Advertisement) spoofing, which starts automatically when an IPv6 gateway is
detected (you'll see `ipv6 interception active` at launch). Both run together,
so `limit` and `block` cover a device's IPv4 **and** IPv6 traffic — without the
IPv6 side a modern phone would simply pull its data over IPv6 and sail past an
IPv4-only limit.

For name resolution the tool runs **DNS** injection and, on IPv6, a **DHCPv6**
spoofer. DNS injection sniffs the target's DNS (while ARP-spoofed) and injects
forged answers, which is reliable on macOS where transparent `pf rdr` is not.
The DHCPv6 spoofer (started automatically, scoped to the hosts you `redirect`)
answers DHCPv6 messages from those hosts and pushes our address as their DNS
server — the IPv6 counterpart to the ARP/DNS path. It only affects clients that
actually use DHCPv6; many IPv6 LANs are SLAAC-only, where NDP + DNS injection do
the work and the DHCPv6 spoofer simply stays quiet.

`redirect` options: `--dns` maps one domain to an IP; `--to` maps every domain
to one IP; `--harden` blocks DoT/DoH and the Private-Relay/DoH canaries so the
device falls back to the plain DNS we forge; `--lockdown` allows only DNS, DHCP
and the target.

`--mitm` adds a full HTTPS/HTTP intercepting proxy: a local CA (generated once in
`~/.evillimiter/ca/`) mints a per-host certificate on the fly, the proxy
terminates TLS, relays to the real site, and logs every request. It intercepts
any client that trusts the CA (install `evillimiter-ca.crt` on devices you
control) or that does not strictly validate certificates. A strict browser on a
pinned or HSTS-preloaded site still needs the CA installed on the device, which
is a property of TLS, not of this tool.

## System Requirements

- macOS 10.15 (Catalina) or later
- Python 3.7 or later
- Administrator/root privileges
- Xcode Command Line Tools (for development)

## Quick start

The fastest path is the launcher script, `run.sh` in the repo root. It:

- clones the project to `~/evillimiter` only if it isn't already there, otherwise reuses the existing checkout;
- creates the virtualenv and installs dependencies on the first run only, skipping it if `.venv` exists;
- runs the tool as root, passing any arguments straight through.

```bash
# existing checkout
~/evillimiter/run.sh

# with arguments (e.g. choose the interface)
~/evillimiter/run.sh -i en0

# force a fresh dependency install
rm -rf ~/evillimiter/.venv && ~/evillimiter/run.sh
```

On a brand-new machine, save `run.sh` first (or `curl` its raw URL) and run it; it will clone and set everything up. The setup steps run as your user, so the virtualenv stays user-owned, and only the tool itself runs under `sudo`.

For the manual steps, see [Installation](#installation) below.

### Interactive commands

Once the prompt is up, `scan` first to populate the host list, then drive
everything off the host IDs it prints. Type `help` (or `?`) at any time for the
full reference, including the redirect modes. The complete command set:

| Command | What it does |
| ------- | ------------ |
| `scan (--range <range>)` | discover online hosts (IPv4 + best-effort IPv6); run first |
| `hosts (--force)` | list discovered hosts with IDs, MACs, device type and IPv6 |
| `fingerprint <IDs> (--duration <s>) (--no-ports)` | identify what each host *is* — see **Device fingerprinting** below |
| `limit <IDs> <rate> (--upload\|--download)` | throttle a host's bandwidth, e.g. `limit 3 1mbit` |
| `block <IDs> (--upload\|--download)` | cut a host off the internet entirely |
| `redirect <IDs> …` | reroute / intercept a host — see **Redirection** below |
| `free <IDs>` | remove every limit, block and redirect from a host |
| `add <IP> (--mac <MAC>)` | add a host to the list manually |
| `monitor (--interval <ms>)` | live per-host bandwidth usage |
| `analyze <IDs> (--duration <s>)` | measure a host's traffic without limiting it |
| `watch add\|remove <ID>` / `watch set <attr> <val>` | re-apply rules automatically when a host reconnects |
| `bt scan` / `bt devices` / `bt enum` / `bt write` / `bt info` | Bluetooth LE auditing — see **Bluetooth auditing** below |
| `clear` | clear the terminal |
| `quit` / `exit` | quit and flush all rules (full teardown) |

`<IDs>` accepts a single ID, a comma-separated list (`2,3,5`), or `all`. Hosts
can also be referenced by IP or MAC address instead of ID.

### Device fingerprinting

`scan` already labels each host with a vendor (from the MAC's IEEE OUI) and a
first-guess device type, shown in the `hosts` table's **Device** column — this
part is instant and offline. For a sharper guess, `fingerprint` actively probes
the selected hosts and classifies them into **phone, tablet, computer,
TV/streaming, game console, speaker, printer, camera, IoT, voice assistant,
router/network, NAS, server** and so on:

```bash
fingerprint all             # classify every known host
fingerprint 2,3             # just these two
fingerprint all --duration 5  # listen for mDNS a bit longer
fingerprint all --no-ports  # mDNS + vendor only, skip the port probe
```

It combines four independent signals, and prints the ones behind each verdict so
you can see *why* it decided what it did:

- **MAC OUI → vendor** (offline, via the database bundled with `netaddr`)
- **hostname** hints (from reverse DNS)
- **signature TCP ports** (a fast connect-scan of ~20 tell-tale ports, e.g.
  `62078`→iPhone, `8009`→Chromecast, `9100`→printer, `1400`→Sonos, `5555`→Android)
- **mDNS / Bonjour** service types the device answers (e.g. `_googlecast`,
  `_airplay`, `_ipp`, `_hap` for HomeKit), plus Apple `model=` strings

A low-confidence guess is shown with a trailing `?`. The signal tables live in
`evillimiter/networking/fingerprint.py` and are deliberately simple to extend —
add a row and the classifier uses it.

### Redirection

`redirect` is the most capable command, so it's worth calling out explicitly —
it's how you move beyond throttling into rerouting and interception:

```bash
redirect 3 --dns example.com=10.0.0.5   # resolve ONE domain to an IP for host 3
redirect 3 --to pornhub.com              # resolve EVERY domain to one site (IP or domain)
redirect 3 --mitm                        # intercept HTTPS/HTTP via a local CA, log requests
redirect 3 --mitm --harden               # + force plain DNS (block DoT/DoH + canaries)
redirect 3 --mitm --lockdown             # + allow only DNS/DHCP and the target
free 3                                   # tear it all back down
```

`--to` takes an IP **or** a domain (resolved for you), so
`redirect 3 --to pornhub.com` points every name host 3 looks up at that one site.
The other mechanics (DNS injection, `--harden`, `--lockdown`) are described under
[Feature status](#feature-status) above; `--mitm` and its CA are below.

### The MITM certificate authority

`--mitm` stands up a local certificate authority so it can terminate TLS and
present a valid-looking certificate for whatever host the client asks for:

- The **root CA is generated once**, on the first `--mitm`, at
  `~/.evillimiter/ca/evillimiter-ca.crt` (with its private key beside it, mode
  `600`). The path is also printed when the proxy starts.
- A **per-host leaf certificate** is minted on the fly for each domain the
  client visits and cached under `~/.evillimiter/ca/leaves/`.
- Clients that **don't strictly validate** are intercepted with no setup.
- To intercept a client that **does** validate, install that root CA on the
  device (one you control) and mark it trusted:

  | OS | How |
  | -- | --- |
  | macOS | open `evillimiter-ca.crt` → add to a keychain → Keychain Access ▸ the cert ▸ Trust ▸ *Always Trust* |
  | iOS/iPadOS | AirDrop/email the `.crt`, install the profile, then *Settings ▸ General ▸ About ▸ Certificate Trust Settings* ▸ enable it |
  | Android | *Settings ▸ Security ▸ Encryption & credentials ▸ Install a certificate ▸ CA certificate* |
  | Windows | import into *Trusted Root Certification Authorities* (certmgr.msc) |
  | curl/openssl | point at the file, e.g. `curl --cacert ~/.evillimiter/ca/evillimiter-ca.crt https://…` |

To reset the CA (e.g. to distribute a fresh one), delete `~/.evillimiter/ca/`
and it is recreated on the next `--mitm`; remove the old cert from any device
you installed it on. A pinned or HSTS-preloaded app will still refuse even with
the CA installed — that's a property of TLS, not a limitation of the tool.

### Bluetooth auditing

The `bluetooth` command group (short alias `bt`) adds Bluetooth Low Energy
discovery and GATT auditing:

```bash
bt scan                 # passively collect advertising BLE devices (default 8s)
bt scan --duration 15   # scan longer
bt devices              # list what the last scan found, with IDs
bt enum 0               # connect to device 0 and walk its GATT services
bt enum 0 --read        # also read the value of readable characteristics
bt write 0 ffe1 01ff    # write hex bytes to a characteristic (by UUID or 16-bit short)
bt write 0 ffe1 hello --text   # ...or write a string
bt info                 # local adapter + paired/connected devices (macOS)
```

`bt scan` is passive: it only receives the advertisements devices broadcast.
`bt enum` and `bt write` are active — they open a connection to the peripheral,
and `bt write` changes state on it — so only run them against devices **you own
or are explicitly authorised to test**. On macOS the
`address` column is a per-host CoreBluetooth UUID rather than the hardware MAC
(the OS hides the real MAC), and the first scan may require granting Bluetooth
access under *System Settings → Privacy & Security → Bluetooth*.

Live scanning uses the `bleak` library, which is installed with the other
dependencies (`requirements.txt`). `bt info` works without it, via
`system_profiler`.

## Installation

1. **Install Python:**

   ```bash
   brew install python
   ```

2. **Clone into a folder macOS does _not_ protect:**

   This tool runs as **root**, and macOS (TCC / System Integrity Protection)
   blocks root from reading certain folders. If the project — or its Python
   virtualenv — lives in a protected folder, `sudo` fails with
   `Operation not permitted`.

   **Avoid** these locations: `~/Downloads`, `~/Desktop`, `~/Documents`,
   iCloud Drive, and external or network volumes.

   **Use** a plain folder under your home directory instead, for example:

   ```bash
   # any of these are fine (not TCC-protected):
   #   ~/evillimiter        ~/src/evillimiter        ~/dev/evillimiter
   git clone https://github.com/<you>/evillimiter.git ~/evillimiter
   cd ~/evillimiter
   ```

3. **Create a project-local virtualenv and install dependencies:**

   Keeping the venv inside the project folder (not under `~/Library`) is what
   lets `sudo` run it without hitting TCC.

   ```bash
   python3 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   ```

## macOS-Specific Features

### Bandwidth Limiting

- Uses **dummynet pipes** instead of Linux traffic control (tc)
- Configured via `dnctl` command
- Integrates with pfctl for packet classification

### Firewall Rules

- Uses **pfctl** instead of iptables
- Rules are dynamically generated and loaded from temporary files
- Supports both blocking and bandwidth limiting rules

### Network Interface Handling

- Compatible with macOS network interface naming (en0, en1, etc.)
- Uses netifaces library for cross-platform interface detection
- Supports both Intel and Apple Silicon Macs

## Usage

The easiest way to run is the launcher: `~/evillimiter/run.sh` (see [Quick start](#quick-start)). To run manually from the project folder with the virtualenv's Python:

```bash
# Run with administrator privileges
sudo .venv/bin/python bin/evillimiter

# Or with a specific interface
sudo .venv/bin/python bin/evillimiter -i en0
```

The launcher `bin/evillimiter` disables Python bytecode writing itself
(`sys.dont_write_bytecode = True`), so running as root never leaves root-owned
`.pyc` files in the virtualenv that would later break `pip`. You no longer need
to pass `PYTHONDONTWRITEBYTECODE`.

## Platform Differences

| Feature         | Linux               | macOS                  |
| --------------- | ------------------- | ---------------------- |
| Traffic Control | tc (htb qdisc)      | dummynet pipes         |
| Firewall        | iptables            | pfctl                  |
| IP Forwarding   | net.ipv4.ip_forward | net.inet.ip.forwarding |
| Interface Names | eth0, wlan0         | en0, en1               |

## Troubleshooting

### Common Issues

1. **"Missing util" errors:**

   - Ensure you're running on a supported macOS version
   - Check that system utilities are in standard locations (/usr/bin, /sbin, etc.)

2. **Permission denied / Operation not permitted:**

   - EvilLimiter requires root privileges on macOS, so run it with `sudo`
   - `Operation not permitted` under `sudo` means the project or its virtualenv
     sits in a TCC-protected folder (`~/Downloads`, `~/Desktop`, `~/Documents`,
     iCloud, external/network volumes). Move it to a plain home folder such as
     `~/evillimiter` (see Installation)
   - `Permission denied` from `pip`/`pipx` usually means an earlier `sudo` run
     left root-owned `.pyc` files in the virtualenv. Delete the venv with
     `sudo rm -rf .venv` and recreate it. `bin/evillimiter` disables bytecode
     writing itself, so a fresh venv will not pick the problem back up

3. **pfctl errors:**

   - Disable any other firewall software
   - Check that pfctl is not already in use by other applications

4. **Network interface not found:**
   - Use `ifconfig` to list available interfaces
   - Specify the interface manually with `-i` flag

## Security Considerations

- pfctl rules are temporary and removed when the application exits
- IP forwarding is restored to its original state on cleanup
- Temporary rule files are securely created and cleaned up
- Teardown is guaranteed on every exit path — `quit`/`exit`, Ctrl-C, Ctrl-D,
  an unhandled error, or a `SIGTERM`/`SIGHUP` (closed terminal, `kill`). On exit
  the tool re-asserts the real ARP/NDP mappings for every spoofed host, so the
  target, the router and this machine all recover without a manual Wi-Fi bounce

## Architecture Support

EvilLimiter supports both:

- Intel Macs (x86_64)
- Apple Silicon Macs (arm64)

The implementation automatically detects the architecture and uses appropriate system paths.

## Known Limitations

1. **System Integrity Protection (SIP):** Some operations may be restricted on systems with SIP enabled
2. **Network Extensions:** macOS network extensions may interfere with packet manipulation
3. **Sandboxing:** The application must run outside of App Store sandbox restrictions

## Development

The code is laid out by concern. Each feature's implementation is a module under
`evillimiter/networking/`, and its interactive commands are handlers on
`MainMenu` in `evillimiter/menus/main_menu.py` (register the subcommand in
`MainMenu.__init__`, add a `_<name>_handler` method, and list it in `_help_handler`
and `_print_help_reminder`). Notable files:

- Interactive menu + all command handlers — `evillimiter/menus/main_menu.py`
- Host discovery — `evillimiter/networking/scan.py`
- Device fingerprinting (signal tables + classifier) — `evillimiter/networking/fingerprint.py`
- Spoofers — `spoof.py` (ARP), `ndp_spoof.py` (NDP), `dhcpv6_spoof.py` (DHCPv6), `dns_inject.py` (DNS)
- Bandwidth limiting / blocking — `limit.py`, `limit_macos.py`
- Bluetooth (BLE) auditing — `evillimiter/networking/bluetooth.py`
- HTTPS/HTTP interception — `mitm_proxy.py`, `cert_authority.py`
- Platform detection — `evillimiter/common/globals.py`
- Cross-platform utilities — `evillimiter/networking/utils.py`
- Shell execution handling — `evillimiter/console/shell.py`
