"""Prepare a LAN hub certificate for the Enterprise Simulator (PC or Raspberry Pi).

Creates certs/lan/server.crt and server.key with the machine's LAN address(es) and host name in
the subject alternative names, reusing an existing certificate while it still covers them and is
valid for more than a day. Prints the URLs and the SHA-256 fingerprint that the Pi and Android
clients pin.
"""
import argparse
import ipaddress
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509

from Generate_TLS_Cert import create_certificate
from enterprise_client import certificate_fingerprint, pretty_pin


def lan_addresses():
    """Usable IPv4 addresses, the one on the default route first (others may be VPN or VM adapters)."""
    primary = None
    found = set()
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(('192.0.2.1', 9))  # No packet is sent; this only selects the outgoing interface.
        primary = probe.getsockname()[0]
        found.add(primary)
    except OSError:
        pass
    finally:
        probe.close()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except OSError:
        pass
    usable = sorted(address for address in found
                    if not ipaddress.ip_address(address).is_loopback
                    and not ipaddress.ip_address(address).is_link_local)
    return sorted(usable, key=lambda address: address != primary)


def covers(cert_path, ips, names):
    certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
    if certificate.not_valid_after_utc < datetime.now(timezone.utc) + timedelta(days=1):
        return False
    san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    have_ips = {str(item) for item in san.get_values_for_type(x509.IPAddress)}
    have_names = set(san.get_values_for_type(x509.DNSName))
    return set(ips) <= have_ips and set(names) <= have_names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', default='certs/lan')
    parser.add_argument('--ip', action='append', default=[], help='Extra IP address to include.')
    parser.add_argument('--dns', action='append', default=[], help='Extra host name to include.')
    parser.add_argument('--port', type=int, default=55443)
    parser.add_argument('--force', action='store_true')
    args = parser.parse_args()

    ips = list(dict.fromkeys([*lan_addresses(), *args.ip]))
    host = socket.gethostname().lower()
    names = sorted({host, f'{host}.local', *args.dns})
    folder = Path(args.out)
    cert = folder / 'server.crt'
    if args.force or not cert.exists() or not covers(cert, ips, names):
        create_certificate(folder, force=True, dns_names=names, ip_addresses=ips)
    pin = certificate_fingerprint(cert)
    print('Hub addresses for the Pi and Android clients:')
    for index, address in enumerate([*ips, f'{host}.local']):
        print(f'  https://{address}:{args.port}' + ('   <- default network interface' if index == 0 and ips else ''))
    print(f'Hub certificate SHA-256 fingerprint (pin this on every client):\n  {pretty_pin(pin)}')
    print(f'Certificate valid until {x509.load_pem_x509_certificate(cert.read_bytes()).not_valid_after_utc:%Y-%m-%d}.')


if __name__ == '__main__':
    main()
