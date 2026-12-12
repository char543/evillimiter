from evillimiter.console.io import IO


class Host(object):
    def __init__(self, ip, mac, name):
        self.ip = ip
        self.mac = mac
        self.name = name
        self.ipv6 = []          # discovered IPv6 addresses for this device
        self.vendor = ''        # IEEE OUI registrant (from MAC)
        self.device_type = ''   # best-effort fingerprint guess (phone/tv/...)
        self.open_ports = []    # signature TCP ports found open
        self.services = []      # mDNS/Bonjour service types the device answers
        self.fingerprinted = False
        self.spoofed = False
        self.limited = False
        self.blocked = False
        self.watched = False

    def __eq__(self, other):
        return self.ip == other.ip

    def __hash__(self):
        return hash((self.mac, self.ip))

    def pretty_status(self):
        if self.limited:
            return '{}Limited{}'.format(IO.Fore.LIGHTRED_EX, IO.Style.RESET_ALL)
        elif self.blocked:
            return '{}Blocked{}'.format(IO.Fore.RED, IO.Style.RESET_ALL)
        else:
            return 'Free'

    def pretty_device(self):
        """Compact 'type / vendor' cell for the hosts table."""
        from .fingerprint import type_label, short_vendor
        label = type_label(self.device_type) if self.device_type else ''
        vendor = short_vendor(self.vendor) if self.vendor else ''
        if label and vendor:
            return '{}\n{}'.format(label, vendor)
        return label or vendor or '-'