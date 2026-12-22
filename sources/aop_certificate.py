"""Single-use issuer per node. Only the two public certificates reach Linux."""
import argparse
import datetime as dt
import os
from pathlib import Path
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PEM = serialization.Encoding.PEM
CLIENT = ExtendedKeyUsageOID.CLIENT_AUTH


def names_for(domain, hosts):
    def valid(host):
        return (isinstance(host, str) and '.' in host and len(host) <= 253 and
                all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')))
    if (not valid(domain) or not 1 <= len(hosts) <= 32 or len(set(hosts)) != len(hosts)
            or any(not valid(h) or not h.endswith('.' + domain) for h in hosts)):
        raise ValueError('AOP_HOSTS_INVALID')
    return sorted(hosts)


def validate(chain, domain):
    if not isinstance(chain, str) or len(chain) > 16384:
        raise ValueError('AOP_CHAIN_INVALID')
    data = chain.replace('\r\n', '\n').encode('ascii')
    parts = data.split(b'-----END CERTIFICATE-----\n')
    if len(parts) != 3 or parts[2]:
        raise ValueError('AOP_CHAIN_INVALID')
    leaf, issuer = [x509.load_pem_x509_certificate(p + b'-----END CERTIFICATE-----\n') for p in parts[:2]]
    if (data != leaf.public_bytes(PEM) + issuer.public_bytes(PEM) or leaf.issuer != issuer.subject
            or issuer.subject != issuer.issuer or leaf.subject == issuer.subject
            or issuer.extensions.get_extension_for_class(x509.BasicConstraints).value != x509.BasicConstraints(True, 0)
            or leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) != [CLIENT]):
        raise ValueError('AOP_CHAIN_INVALID')
    now = dt.datetime.now(dt.timezone.utc)
    for cert in (issuer, leaf):
        if not isinstance(cert.public_key(), rsa.RSAPublicKey) or cert.public_key().key_size < 2048:
            raise ValueError('AOP_KEY_INVALID')
        if hasattr(cert, 'not_valid_before_utc'):
            start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
        else:  # Ubuntu 22.04 python3-cryptography
            start = cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
            end = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
        if not start <= now < end - dt.timedelta(days=1):
            raise ValueError('AOP_VALIDITY_INVALID')
        issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    names = names_for(domain, san.get_values_for_type(x509.DNSName))
    return names, leaf.fingerprint(hashes.SHA256()).hex(), issuer.public_bytes(PEM)


def generate(domain, hosts, output):
    hosts = names_for(domain, hosts)
    now = dt.datetime.now(dt.timezone.utc)
    ca = rsa.generate_private_key(65537, 3072)
    key = rsa.generate_private_key(65537, 2048)
    def name(label):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
    def builder(subject, public, days):
        return (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name('WiraLink AOP issuer'))
                .public_key(public).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=10)).not_valid_after(now + dt.timedelta(days=days)))
    issuer = (builder('WiraLink AOP issuer', ca.public_key(), 366)
              .add_extension(x509.BasicConstraints(True, 0), critical=True)
              .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
              .sign(ca, hashes.SHA256()))
    leaf = (builder('WiraLink AOP client', key.public_key(), 365)
            .add_extension(x509.BasicConstraints(False, None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([CLIENT]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), critical=False)
            .sign(ca, hashes.SHA256()))
    chain = leaf.public_bytes(PEM) + issuer.public_bytes(PEM)
    validate(chain.decode(), domain)
    output.mkdir(mode=0o700)
    for filename, data in [('1-cloudflare.crt', leaf.public_bytes(PEM)),
                           ('2-cloudflare.key', key.private_bytes(PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                                                  serialization.NoEncryption())),
                           ('3-vps-public.pem', chain)]:
        with os.fdopen(os.open(output / filename, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(data)
    return (now + dt.timedelta(days=365)).date()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('domain')
    parser.add_argument('hostnames', nargs='+')
    args = parser.parse_args()
    print('AOP expiry (UTC):', generate(args.domain, args.hostnames, args.output))
