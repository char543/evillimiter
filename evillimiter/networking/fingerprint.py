"""
Device fingerprinting / classification.

Turns a bare (IP, MAC, hostname) host into a best-effort guess at *what the
device actually is* — phone, laptop, TV/streaming stick, console, printer,
speaker, camera, IoT gadget, router, NAS — the way bettercap's recon does.

It combines several independent signals, strongest last:

  * MAC OUI  -> vendor (IEEE database bundled with netaddr; instant, offline)
  * hostname -> regex hints (free; from reverse DNS)
  * open TCP signature ports (active, fast)
  * mDNS / Bonjour service types the device answers to (active)

Everything here is reconnaissance only. The data tables are deliberately simple
so they are easy to extend — add a row and the classifier picks it up.
"""
import re
import time
import socket
from concurrent.futures import ThreadPoolExecutor

from netaddr import EUI
from netaddr.core import NotRegisteredError, AddrFormatError


# --- signal tables (extend freely) -----------------------------------------

# Vendors that map confidently to a single device type (substring of the IEEE
# registrant string, lower-cased). Order: specific before generic.
VENDOR_TYPE = [
    ('nintendo', 'console'),
    ('sony interactive', 'console'),
    ('roku', 'tv/streaming'),
    ('sonos', 'speaker'),
    ('bose', 'speaker'),
    ('sonical', 'speaker'),
    ('vizio', 'tv/streaming'),
    ('tp-link', 'network'),
    ('netgear', 'network'),
    ('ubiquiti', 'network'),
    ('aruba', 'network'),
    ('arris', 'network'),
    ('ruckus', 'network'),
    ('mikrotik', 'network'),
    ('espressif', 'iot'),
    ('tuya', 'iot'),
    ('sonoff', 'iot'),
    ('signify', 'iot'),          # Philips Hue
    ('nest', 'iot'),
    ('ecobee', 'iot'),
    ('raspberry pi', 'sbc/computer'),
    ('canon', 'printer'),
    ('epson', 'printer'),
    ('brother', 'printer'),
    ('xerox', 'printer'),
    ('lexmark', 'printer'),
    ('ring', 'camera'),
    ('wyze', 'camera'),
    ('hikvision', 'camera'),
    ('dahua', 'camera'),
    ('axis communications', 'camera'),
    ('synology', 'nas'),
    ('qnap', 'nas'),
]

# Vendors that are ambiguous: they contribute small weights to several types,
# to be broken by stronger (port / mDNS / hostname) signals.
VENDOR_AMBIGUOUS = {
    'apple': ['mobile', 'computer', 'tv/streaming', 'speaker', 'watch'],
    'samsung': ['mobile', 'tv/streaming'],
    'lg electronics': ['tv/streaming', 'mobile'],
    'microsoft': ['computer', 'console'],
    'google': ['tv/streaming', 'iot'],
    'amazon': ['tv/streaming', 'iot/voice'],
    'intel': ['computer'],
    'dell': ['computer'],
    'hewlett packard': ['computer', 'printer'],
    'hp inc': ['computer', 'printer'],
    'asustek': ['computer', 'network'],
    'liteon': ['computer'],
}

# Signature TCP ports -> (device type or None, short label).
PORT_SIGNATURES = {
    62078: ('mobile', 'iOS-lockdownd'),
    5555:  ('mobile', 'android-adb'),
    8009:  ('tv/streaming', 'chromecast'),
    8008:  ('tv/streaming', 'cast-http'),
    7000:  ('tv/streaming', 'airplay'),
    3689:  ('speaker', 'daap'),
    1400:  ('speaker', 'sonos'),
    9100:  ('printer', 'jetdirect'),
    515:   ('printer', 'lpd'),
    631:   ('printer', 'ipp'),
    554:   ('camera', 'rtsp'),
    32400: ('server', 'plex'),
    445:   ('computer', 'smb'),
    139:   ('computer', 'netbios'),
    3389:  ('computer', 'rdp'),
    548:   ('computer', 'afp'),
    22:    ('computer', 'ssh'),
    1883:  ('iot', 'mqtt'),
    80:    (None, 'http'),
    443:   (None, 'https'),
    53:    ('network', 'dns'),
}
PORT_SCAN_LIST = sorted(PORT_SIGNATURES)

# mDNS/Bonjour service types to probe -> (device type or None, short label).
MDNS_SERVICES = {
    '_googlecast._tcp.local.':      ('tv/streaming', 'googlecast'),
    '_airplay._tcp.local.':         ('tv/streaming', 'airplay'),
    '_raop._tcp.local.':            ('speaker', 'airplay-audio'),
    '_spotify-connect._tcp.local.': ('speaker', 'spotify'),
    '_sonos._tcp.local.':           ('speaker', 'sonos'),
    '_ipp._tcp.local.':             ('printer', 'ipp'),
    '_ipps._tcp.local.':            ('printer', 'ipps'),
    '_printer._tcp.local.':         ('printer', 'lpd'),
    '_pdl-datastream._tcp.local.':  ('printer', 'pdl'),
    '_scanner._tcp.local.':         ('printer', 'scanner'),
    '_hap._tcp.local.':             ('iot', 'homekit'),
    '_amzn-alexa._tcp.local.':      ('iot/voice', 'alexa'),
    '_amzn-wplay._tcp.local.':      ('tv/streaming', 'amazon'),
    '_nvstream._tcp.local.':        ('console', 'nvidia-gamestream'),
    '_smb._tcp.local.':             ('computer', 'smb'),
    '_afpovertcp._tcp.local.':      ('computer', 'afp'),
    '_ssh._tcp.local.':             ('computer', 'ssh'),
    '_device-info._tcp.local.':     (None, 'device-info'),
}

# Hostname regex -> device type.
HOSTNAME_PATTERNS = [
    (r'iphone', 'mobile'),
    (r'ipad', 'tablet'),
    (r'ipod', 'mobile'),
    (r'macbook|imac|mac-?mini|mac-?pro|-mbp|-mba', 'computer'),
    (r'android|pixel|galaxy|oneplus|redmi|poco|huawei', 'mobile'),
    (r'chromecast|google-?home|google-?nest|nest-?(hub|mini|audio)', 'tv/streaming'),
    (r'roku|fire-?tv|apple-?tv|shield|bravia|aquos', 'tv/streaming'),
    (r'xbox', 'console'),
    (r'playstation|ps4|ps5', 'console'),
    (r'switch|nintendo', 'console'),
    (r'echo|alexa|homepod', 'iot/voice'),
    (r'hue|lifx|wemo|kasa|tuya|smartplug|smartthings|shelly', 'iot'),
    (r'print|officejet|laserjet|brother|epson|canon', 'printer'),
    (r'camera|ipcam|-cam\b|ring|wyze|nestcam', 'camera'),
    (r'smart-?tv|-tv\b', 'tv/streaming'),
    (r'desktop|laptop|-pc\b|win(dows)?-?pc', 'computer'),
    (r'router|gateway|-ap\b|unifi|eero|orbi|openwrt', 'network'),
    (r'\bnas\b|synology|diskstation|qnap', 'nas'),
    (r'raspberrypi|rpi\b', 'sbc/computer'),
]

# Apple mDNS device-info "model=" prefixes -> specific type.
APPLE_MODEL_HINTS = [
    ('iphone', 'mobile'),
    ('ipad', 'tablet'),
    ('macbook', 'computer'),
    ('imac', 'computer'),
    ('macmini', 'computer'),
    ('macpro', 'computer'),
    ('appletv', 'tv/streaming'),
    ('audioaccessory', 'speaker'),   # HomePod
    ('watch', 'watch'),
]

# Friendly labels for the canonical types.
TYPE_LABELS = {
    'mobile': 'phone',
    'tablet': 'tablet',
    'computer': 'computer',
    'tv/streaming': 'TV/streaming',
    'console': 'game console',
    'speaker': 'speaker',
    'printer': 'printer',
    'camera': 'camera',
    'iot': 'IoT',
    'iot/voice': 'voice assistant',
    'network': 'router/network',
    'nas': 'NAS',
    'server': 'server',
    'watch': 'watch',
    'sbc/computer': 'SBC',
}


def lookup_vendor(mac):
    """IEEE OUI registrant for a MAC, or '' if unknown/invalid."""
    try:
        return EUI(mac).oui.registration().org
    except (NotRegisteredError, AddrFormatError, Exception):
        return ''


def short_vendor(org):
    """Trim an IEEE registrant string to something table-friendly."""
    if not org:
        return ''
    name = org.split(',')[0].strip()
    for suffix in (' Inc', ' LLC', ' Ltd', ' Corporation', ' Corp', ' Co',
                   ' Technologies', ' Technology', ' Electronics', ' Foundation',
                   ' GmbH', ' B.V.', ' S.A.'):
        if name.lower().endswith(suffix.lower()):
            name = name[:-len(suffix)].strip()
    return name[:22]


def classify(vendor='', hostname='', open_ports=None, mdns=None, apple_model=''):
    """
    Weigh the available signals and return ``(device_type, reasons)`` where
    device_type is a canonical key (see TYPE_LABELS) with a trailing '?' when
    confidence is low, and reasons is a list of short human-readable signals.
    """
    open_ports = open_ports or []
    mdns = mdns or []
    scores = {}
    reasons = []

    def vote(dtype, weight, reason):
        if not dtype:
            return
        scores[dtype] = scores.get(dtype, 0) + weight
        if reason:
            reasons.append(reason)

    org = (vendor or '').lower()

    # vendor (confident) then vendor (ambiguous)
    matched_vendor = False
    for needle, dtype in VENDOR_TYPE:
        if needle in org:
            vote(dtype, 2, 'vendor:{}'.format(short_vendor(vendor)))
            matched_vendor = True
            break
    if not matched_vendor:
        for needle, candidates in VENDOR_AMBIGUOUS.items():
            if needle in org:
                for dtype in candidates:
                    vote(dtype, 1, None)
                reasons.append('vendor:{}'.format(short_vendor(vendor)))
                break

    # hostname
    low_name = (hostname or '').lower()
    for pattern, dtype in HOSTNAME_PATTERNS:
        if re.search(pattern, low_name):
            vote(dtype, 3, 'name~{}'.format(dtype))
            break

    # open ports
    for port in open_ports:
        dtype, label = PORT_SIGNATURES.get(port, (None, None))
        if dtype:
            vote(dtype, 3, 'port:{}'.format(label))

    # mDNS services
    for svc in mdns:
        dtype, label = MDNS_SERVICES.get(svc, (None, None))
        if dtype:
            vote(dtype, 5, 'mdns:{}'.format(label))

    # Apple device-info model string
    am = (apple_model or '').lower()
    for prefix, dtype in APPLE_MODEL_HINTS:
        if am.startswith(prefix):
            vote(dtype, 5, 'model:{}'.format(apple_model))
            break

    if not scores:
        return ('unknown', reasons)

    best = max(scores, key=lambda k: scores[k])
    low_confidence = scores[best] < 3
    return (best + ('?' if low_confidence else ''), reasons)


def type_label(device_type):
    """Friendly label for a (possibly '?'-suffixed) canonical type."""
    if not device_type:
        return ''
    uncertain = device_type.endswith('?')
    key = device_type[:-1] if uncertain else device_type
    label = TYPE_LABELS.get(key, key)
    return label + ('?' if uncertain else '')


def scan_ports(ip, ports=None, timeout=0.5, max_workers=40):
    """Return the open TCP ports from the signature list (fast connect scan)."""
    ports = ports or PORT_SCAN_LIST
    open_ports = []

    def probe(port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((ip, port)) == 0:
                    return port
        except OSError:
            return None
        return None

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        for result in executor.map(probe, ports):
            if result is not None:
                open_ports.append(result)
    return sorted(open_ports)


def mdns_probe(interface, duration=3.0):
    """
    Best-effort mDNS/Bonjour recon. Multicast-queries the curated service types
    and buckets responders by source IP, returning ``{ip: {service, ...}}`` plus
    any Apple ``model=`` strings as ``{ip: 'model=...'}`` in a second dict.

    Needs raw-socket privileges (the tool already runs as root). Any failure is
    swallowed and yields empty results so classification still works without it.
    """
    services = {}
    models = {}
    try:
        from scapy.all import ( # pylint: disable=no-name-in-module
            AsyncSniffer, IP, UDP, DNS, DNSQR, send)
    except Exception:
        return services, models

    def _decode(value):
        if isinstance(value, bytes):
            try:
                return value.decode('utf-8', 'ignore')
            except Exception:
                return ''
        return str(value or '')

    def handle(pkt):
        try:
            if not pkt.haslayer(DNS) or not pkt.haslayer(IP):
                return
            dns = pkt[DNS]
            if dns.qr != 1:
                return
            src = pkt[IP].src
            for section, count in (('an', dns.ancount), ('ar', dns.arcount)):
                records = getattr(dns, section, None)
                for i in range(count or 0):
                    try:
                        rr = records[i]
                    except Exception:
                        break
                    name = _decode(getattr(rr, 'rrname', b''))
                    for svc in MDNS_SERVICES:
                        if svc.rstrip('.') in name:
                            services.setdefault(src, set()).add(svc)
                    rdata = _decode(getattr(rr, 'rdata', b''))
                    if 'model=' in rdata:
                        for part in rdata.replace('\n', ' ').split():
                            if part.startswith('model='):
                                models[src] = part.split('=', 1)[1]
        except Exception:
            return

    sniffer = AsyncSniffer(iface=interface, filter='udp port 5353',
                           prn=handle, store=False)
    try:
        sniffer.start()
    except Exception:
        return services, models

    try:
        query = (IP(dst='224.0.0.251') / UDP(sport=5353, dport=5353) /
                 DNS(rd=0, qd=[DNSQR(qname=s, qtype='PTR') for s in MDNS_SERVICES]))
        send(query, iface=interface, verbose=0, count=2, inter=0.2)
    except Exception:
        pass

    time.sleep(duration)
    try:
        sniffer.stop()
    except Exception:
        pass
    return services, models


class DeviceFingerprinter(object):
    """
    Enriches :class:`Host` objects with vendor and device-type guesses.

    ``annotate_basic`` is free (OUI + hostname only) and is applied right after
    a scan. ``fingerprint`` does the active work (port signatures + mDNS) and is
    driven by the ``fingerprint`` command.
    """
    def __init__(self, interface):
        self.interface = interface

    def annotate_basic(self, hosts):
        """Instant, offline enrichment: vendor + a preliminary type guess."""
        for host in hosts:
            host.vendor = lookup_vendor(host.mac)
            dtype, _reasons = classify(vendor=host.vendor, hostname=host.name)
            host.device_type = dtype

    def fingerprint(self, hosts, scan_ports_enabled=True, mdns_duration=3.0):
        """
        Active enrichment for the given hosts. Returns a dict
        ``{host: {'type', 'vendor', 'ports', 'services', 'reasons'}}``.
        """
        mdns_services, mdns_models = ({}, {})
        if mdns_duration and mdns_duration > 0:
            mdns_services, mdns_models = mdns_probe(self.interface, mdns_duration)

        results = {}
        for host in hosts:
            if not host.vendor:
                host.vendor = lookup_vendor(host.mac)

            ports = []
            if scan_ports_enabled:
                ports = scan_ports(host.ip)

            services = sorted(mdns_services.get(host.ip, set()))
            model = mdns_models.get(host.ip, '')

            dtype, reasons = classify(
                vendor=host.vendor, hostname=host.name,
                open_ports=ports, mdns=services, apple_model=model)

            host.open_ports = ports
            host.services = services
            host.device_type = dtype
            host.fingerprinted = True

            results[host] = {
                'type': dtype, 'vendor': host.vendor,
                'ports': ports, 'services': services, 'reasons': reasons,
            }
        return results
