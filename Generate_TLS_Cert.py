"""Generate a NEW local-only HTTPS certificate; never ship the private key.

Run once: python Generate_TLS_Cert.py
This is an educational self-signed certificate for localhost and 127.0.0.1
by default. Optional subject alternative names can match a lab LAN address.
"""
import argparse
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def create_certificate(folder='certs', force=False, dns_names=(), ip_addresses=(), private_key=None, days=30):
    subject_alternatives = [
        x509.DNSName('localhost'),
        x509.IPAddress(ipaddress.ip_address('127.0.0.1')),
        *(x509.DNSName(hostname) for hostname in dns_names),
        *(x509.IPAddress(ipaddress.ip_address(address)) for address in ip_addresses),
    ]
    target = Path(folder)
    target.mkdir(parents=True, exist_ok=True)
    cert_path = target / 'server.crt'
    key_path = target / 'server.key'
    if (cert_path.exists() or key_path.exists()) and not force:
        raise FileExistsError('Certificate/key already exists; use --force to replace both.')

    # Reusing the key keeps the hub's public-key pin unchanged when the certificate is renewed.
    private_key = private_key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(subject_alternatives), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(private_key, hashes.SHA256())
    )
    key_path.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    print('Certificate:', cert_path.resolve())
    print('Private key:', key_path.resolve())
    print('Keep the private key secret; distribute the certificate only to trusted clients.')
    return cert_path, key_path


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', default='certs')
    parser.add_argument('--force', action='store_true')
    parser.add_argument('--dns', action='append', default=[], help='Add a DNS subject alternative name.')
    parser.add_argument('--ip', action='append', default=[], help='Add an IP subject alternative name.')
    args = parser.parse_args()
    try:
        create_certificate(args.out, args.force, args.dns, args.ip)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'{exc}\n')
