"""Find the Enterprise Simulator hub on the local network without typing an address (mDNS / DNS-SD).

The hub announces the service type `_meridian-hub._tcp.local.` and the host name
`meridian-hub.local`. The announcement's TXT record carries the hub key pin (base64 SHA-256 of
the hub's public key), so a client can connect over TLS 1.3 straight away.

Multicast DNS is not authenticated: anyone on the same network could announce a fake hub. The
clients therefore remember the pin of the first hub they trust and refuse a hub that later shows
a different key (trust on first use, like SSH). A presenter can also compare the pin printed by
the hub with the one the app shows.

  python Hub_Discovery.py            # list the hubs on this network
"""
import socket
import threading
import time

from zeroconf import IPVersion, ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf

SERVICE = '_meridian-hub._tcp.local.'
HOST_NAME = 'meridian-hub.local'
PROTOCOL_VERSION = '1'


class Advertiser:
    """Announce this hub until close() is called."""

    def __init__(self, port, pin, addresses=None, instance=None):
        from Hub_Setup import lan_addresses
        # Announce only the address on the default route. Other adapters (VirtualBox, Hyper-V, VPNs)
        # are unreachable for phones and Pis, and DNS-SD clients usually take the first address.
        addresses = addresses or lan_addresses()[:1]
        if not addresses:
            raise OSError('no LAN address found')
        machine = socket.gethostname().split('.')[0] or 'hub'
        self.host_name = HOST_NAME
        self.info = ServiceInfo(
            SERVICE, f'{instance or "Meridian hub on " + machine}.{SERVICE}',
            port=port, server=f'{HOST_NAME}.',
            addresses=[socket.inet_aton(address) for address in addresses],
            properties={'pin': pin, 'v': PROTOCOL_VERSION, 'machine': machine,
                        'org': 'Meridian Dynamics', 'path': '/'})
        self.zeroconf = Zeroconf(ip_version=IPVersion.V4Only)
        self.zeroconf.register_service(self.info, allow_name_change=True)

    def close(self):
        try:
            self.zeroconf.unregister_service(self.info)
        finally:
            self.zeroconf.close()


class _Collector(ServiceListener):
    def __init__(self):
        self.names = set()
        self.changed = threading.Event()

    def add_service(self, zc, type_, name):
        self.names.add(name)
        self.changed.set()

    update_service = add_service

    def remove_service(self, zc, type_, name):
        self.names.discard(name)


def _decode(info):
    properties = {key.decode(): (value or b'').decode() for key, value in (info.properties or {}).items()}
    addresses = info.parsed_addresses(IPVersion.V4Only)
    if not addresses or not properties.get('pin'):
        return None
    return {'name': info.name.removesuffix('.' + SERVICE), 'address': addresses[0], 'addresses': addresses,
            'port': info.port, 'pin': properties['pin'], 'machine': properties.get('machine', ''),
            'host': (info.server or '').rstrip('.')}


def discover(timeout=3.0, first=False):
    """Return the hubs announced on the LAN, waiting up to `timeout` seconds (less with first=True)."""
    zeroconf = Zeroconf(ip_version=IPVersion.V4Only)
    collector = _Collector()
    browser = ServiceBrowser(zeroconf, SERVICE, collector)
    hubs = {}
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            collector.changed.wait(max(0.0, min(0.25, deadline - time.monotonic())))
            collector.changed.clear()
            for name in list(collector.names - hubs.keys()):
                info = zeroconf.get_service_info(SERVICE, name, timeout=1500)
                hub = _decode(info) if info else None
                if hub:
                    hubs[name] = hub
            if first and hubs:
                break
    finally:
        browser.cancel()
        zeroconf.close()
    return sorted(hubs.values(), key=lambda hub: hub['name'])


if __name__ == '__main__':
    found = discover()
    if not found:
        print('No Meridian hub announced itself on this network.')
    for hub in found:
        print(f'{hub["name"]}: https://{hub["address"]}:{hub["port"]}  (also {hub["host"]})  pin {hub["pin"]}')
