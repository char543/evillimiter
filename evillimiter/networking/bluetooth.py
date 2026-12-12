"""
Bluetooth Low Energy discovery and GATT auditing.

Live BLE operations use the ``bleak`` library (CoreBluetooth on macOS, BlueZ on
Linux), imported lazily so the rest of the tool runs even if that native stack
is unavailable. Local-adapter inventory on macOS uses ``system_profiler`` and
needs no extra packages.

Everything here is reconnaissance/auditing: discovery, GATT enumeration, reads,
and explicit characteristic writes intended for devices you are authorised to
test.
"""
import json
import asyncio
import threading

import evillimiter.console.shell as shell
from evillimiter.common.globals import IS_MACOS


class BleakUnavailable(RuntimeError):
    """Raised when a live BLE operation is attempted but ``bleak`` is missing."""
    pass


def _require_bleak():
    try:
        import bleak  # noqa: F401
        return bleak
    except Exception as e:  # ImportError, or a broken backend install
        raise BleakUnavailable(
            'BLE scanning needs the "bleak" package (part of requirements.txt). '
            'if it is missing, reinstall deps:  .venv/bin/pip install -r requirements.txt'
        ) from e


def _normalize_rssi(value):
    """
    CoreBluetooth (and the HCI spec) use 127 as the "RSSI unavailable" sentinel,
    and real readings are negative dBm. Map the sentinel / implausible positive
    values to None so they show as unknown rather than as a strong signal.
    """
    if value is None or value >= 0:
        return None
    return value


class BluetoothDevice(object):
    """
    A Bluetooth device observed during a scan.

    ``address`` is a MAC on Linux/BlueZ, but on macOS CoreBluetooth hides the
    real MAC and hands out a per-host UUID instead — either way it is the stable
    handle used to reconnect for enumeration.
    """
    def __init__(self, address, name=None, rssi=None, kind='ble'):
        self.address = address
        self.name = name or ''
        self.rssi = rssi
        self.kind = kind                # 'ble' or 'classic'
        self.services = []              # advertised service UUIDs (strings)
        self.manufacturer = {}          # company id -> raw advertised bytes
        self.metadata = {}

    def __eq__(self, other):
        return isinstance(other, BluetoothDevice) and self.address == other.address

    def __hash__(self):
        return hash(self.address)

    def pretty_rssi(self):
        return '-' if self.rssi is None else '{} dBm'.format(self.rssi)

    def vendor_hint(self):
        """
        Best-effort vendor label from the advertised manufacturer company ID.
        Only a handful of ubiquitous IDs are named inline; anything else is
        shown as its hex company identifier (enough to look up).
        """
        if not self.manufacturer:
            return ''
        known = {
            0x004C: 'Apple', 0x0006: 'Microsoft', 0x00E0: 'Google',
            0x0075: 'Samsung', 0x0087: 'Garmin', 0x0157: 'Huawei',
            0x038F: 'Xiaomi', 0x0059: 'Nordic', 0x02E5: 'Espressif',
        }
        return ', '.join(known.get(cid, '0x{:04x}'.format(cid)) for cid in self.manufacturer)


# --- async BLE operations ---------------------------------------------------

async def _discover(duration=8.0):
    _require_bleak()
    from bleak import BleakScanner

    devices = []
    try:
        found = await BleakScanner.discover(timeout=duration, return_adv=True)
    except TypeError:
        # older bleak without return_adv: returns a list of BLEDevice
        for dev in await BleakScanner.discover(timeout=duration):
            d = BluetoothDevice(getattr(dev, 'address', str(dev)),
                                getattr(dev, 'name', None), kind='ble')
            d.rssi = _normalize_rssi(getattr(dev, 'rssi', None))
            devices.append(d)
        return devices

    for address, pair in found.items():
        dev, adv = pair
        device = BluetoothDevice(
            address=address,
            name=(getattr(adv, 'local_name', None) or getattr(dev, 'name', None)),
            kind='ble')
        device.rssi = _normalize_rssi(getattr(adv, 'rssi', None))
        device.services = list(getattr(adv, 'service_uuids', None) or [])
        device.manufacturer = {
            cid: bytes(val) for cid, val in (getattr(adv, 'manufacturer_data', None) or {}).items()}
        device.metadata = {
            'tx_power': getattr(adv, 'tx_power', None),
            'service_data': {
                uuid: bytes(val).hex()
                for uuid, val in (getattr(adv, 'service_data', None) or {}).items()},
        }
        devices.append(device)
    return devices


async def _enumerate_gatt(address, read=False, timeout=15.0):
    _require_bleak()
    from bleak import BleakClient

    result = {'address': address, 'error': None, 'services': []}
    try:
        async with BleakClient(address, timeout=timeout) as client:
            try:
                services = client.services
            except Exception:
                services = None
            if services is None:
                services = await client.get_services()

            for service in services:
                svc = {'uuid': service.uuid, 'description': service.description,
                       'characteristics': []}
                for char in service.characteristics:
                    entry = {
                        'uuid': char.uuid,
                        'description': char.description,
                        'properties': list(char.properties),
                        'descriptors': [d.uuid for d in char.descriptors],
                        'value': None,
                    }
                    if read and 'read' in char.properties:
                        try:
                            raw = await client.read_gatt_char(char.uuid)
                            entry['value'] = _render_value(raw)
                        except Exception as e:
                            entry['value'] = '<read failed: {}>'.format(e)
                    svc['characteristics'].append(entry)
                result['services'].append(svc)
    except Exception as e:
        result['error'] = str(e)
    return result


async def _write_gatt(address, char_uuid, data, response=True, timeout=15.0):
    _require_bleak()
    from bleak import BleakClient

    result = {'address': address, 'char': char_uuid, 'ok': False, 'error': None}
    try:
        async with BleakClient(address, timeout=timeout) as client:
            await client.write_gatt_char(char_uuid, data, response=response)
            result['ok'] = True
    except Exception as e:
        result['error'] = str(e)
    return result


def _render_value(raw):
    if not raw:
        return ''
    try:
        text = raw.decode('utf-8')
        if text.isprintable():
            return text
    except Exception:
        pass
    return raw.hex()


def adapter_info():
    """
    Local Bluetooth controller + paired/connected devices (macOS only, via
    ``system_profiler SPBluetoothDataType -json``). Returns parsed JSON or None.
    """
    if not IS_MACOS:
        return None
    binary = shell.locate_bin('system_profiler')
    if not binary:
        return None
    try:
        raw = shell.output_suppressed('{} SPBluetoothDataType -json'.format(binary), root=False)
        return json.loads(raw)
    except Exception:
        return None


class BluetoothManager(object):
    """
    Owns the discovered-device list and runs the async BLE operations on a
    single dedicated background event loop (CoreBluetooth wants one stable run
    loop for the session). The loop starts lazily on first use, so it is only
    spun up if a Bluetooth command is actually used.
    """
    def __init__(self):
        self.devices = []
        self.lock = threading.Lock()
        self._loop = None
        self._thread = None

    def _ensure_loop(self):
        if self._loop is not None:
            return
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, name='bluetooth-loop', daemon=True)
        self._thread.start()

    def _run_loop(self):
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def _run(self, coro, timeout):
        self._ensure_loop()
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return future.result(timeout=timeout)

    def scan(self, duration=8.0):
        devices = self._run(_discover(duration), timeout=duration + 20)
        devices.sort(key=lambda d: d.rssi if d.rssi is not None else -9999, reverse=True)
        with self.lock:
            self.devices = devices
        return devices

    def enumerate(self, address, read=False):
        return self._run(_enumerate_gatt(address, read=read), timeout=70)

    def write(self, address, char_uuid, data, response=True):
        return self._run(_write_gatt(address, char_uuid, data, response=response), timeout=40)

    def adapter_info(self):
        return adapter_info()

    def get_device(self, device_id):
        with self.lock:
            if 0 <= device_id < len(self.devices):
                return self.devices[device_id]
        return None

    def stop(self):
        if self._loop is not None:
            try:
                self._loop.call_soon_threadsafe(self._loop.stop)
            except Exception:
                pass
            self._loop = None
            self._thread = None
