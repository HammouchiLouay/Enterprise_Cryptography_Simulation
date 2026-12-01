"""Fictive SAML 2.0 federation between Corvane Logistics (IdP) and Meridian Dynamics (SP).

Flow: SP-initiated Web Browser SSO. The gateway sends an AuthnRequest with the HTTP-Redirect
binding, the Corvane IdP authenticates its own worker and returns a signed Response with the
HTTP-POST binding to the gateway's Assertion Consumer Service.

Lab simplification: assertions are signed with XML-DSig (enveloped, RSA-SHA256) but are
canonicalised with C14N 2.0 from the Python standard library instead of Exclusive C14N 1.0,
so this IdP and SP only interoperate with each other, not with production SAML products.
"""
import base64
import copy
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol'
SAML = 'urn:oasis:names:tc:SAML:2.0:assertion'
DS = 'http://www.w3.org/2000/09/xmldsig#'
for _prefix, _uri in (('samlp', SAMLP), ('saml', SAML), ('ds', DS)):
    ET.register_namespace(_prefix, _uri)

C14N = 'http://www.w3.org/2010/xml-c14n2'
ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature'
RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256'
BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer'
EMAIL_FORMAT = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success'
POST_BINDING = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST'
PASSWORD_CONTEXT = 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport'
BASIC_ATTRIBUTE = 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic'

IDP_ENTITY = 'https://idp.corvane-logistics.example/saml2'
SP_ENTITY = 'https://gateway.meridian-dynamics.example/saml2'
IDP_PATH = '/partner-idp/sso'
ACS_PATH = '/saml/acs'
SKEW = timedelta(seconds=60)
ASSERTION_LIFETIME = timedelta(minutes=5)
REQUEST_SECONDS = 600
MAX_XML = 64 * 1024
MAX_PENDING = 1024


class SamlError(Exception):
    """Any SAML message that must be rejected. The message is safe to show to the user."""


def tag(namespace, name):
    return f'{{{namespace}}}{name}'


def instant(value):
    return value.strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_instant(text):
    try:
        return datetime.strptime(text or '', '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise SamlError('The SAML message has an invalid timestamp.') from exc


def new_id():
    return '_' + secrets.token_hex(20)


def b64(data):
    return base64.b64encode(data).decode('ascii')


def canonical(element):
    clone = copy.deepcopy(element)
    clone.tail = None
    return ET.canonicalize(ET.tostring(clone, encoding='unicode')).encode('utf-8')


def parse_xml(data):
    if len(data) > MAX_XML:
        raise SamlError('The SAML message is too large.')
    if b'<!' in data:  # No DTDs, entities, comments or CDATA: blocks entity expansion attacks.
        raise SamlError('The SAML message contains a forbidden XML construct.')
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise SamlError('The SAML message is not well-formed XML.') from exc


def one(parent, path):
    found = parent.findall(path)
    if len(found) != 1:
        raise SamlError('The SAML message does not have the expected structure.')
    return found[0]


def text_of(parent, path):
    value = one(parent, path).text
    if not value or value != value.strip():
        raise SamlError('The SAML message has an empty or padded value.')
    return value


def self_signed(key, common_name, days=730):
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Corvane Logistics (fictive)'),
                      x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))


def load_signing_key(path):
    """Load the partner IdP's RSA signing key, creating it on first start."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'wb') as target:
                target.write(pem)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ValueError('The partner IdP key must be an RSA key of at least 2048 bits.')
    return key


class PartnerIdP:
    """Corvane Logistics' identity provider. It knows only Corvane workers and their passwords."""

    def __init__(self, key, workers, check_password):
        self.key = key
        self.certificate = self_signed(key, 'idp.corvane-logistics.example')
        self.workers = {worker.email: worker for worker in workers}
        self.check_password = check_password

    def read_request(self, encoded):
        """Decode an HTTP-Redirect AuthnRequest and check it comes from the registered SP."""
        try:
            compressed = base64.b64decode(encoded or '', validate=True)
            inflater = zlib.decompressobj(-15)
            data = inflater.decompress(compressed, MAX_XML + 1)
        except (ValueError, zlib.error) as exc:
            raise SamlError('The sign-in request could not be decoded.') from exc
        root = parse_xml(data)
        if root.tag != tag(SAMLP, 'AuthnRequest') or root.get('Version') != '2.0':
            raise SamlError('This is not a SAML 2.0 authentication request.')
        request_id = root.get('ID') or ''
        if not re.fullmatch(r'_[0-9a-f]{40}', request_id):
            raise SamlError('The authentication request has an invalid ID.')
        if text_of(root, tag(SAML, 'Issuer')) != SP_ENTITY:
            raise SamlError('This service provider is not registered with Corvane Logistics.')
        acs = root.get('AssertionConsumerServiceURL') or ''
        parts = urlsplit(acs)
        # The SP metadata registers only its HTTPS /saml/acs endpoint with the POST binding.
        if (parts.scheme != 'https' or parts.path != ACS_PATH or parts.query or parts.fragment
                or not parts.netloc or root.get('ProtocolBinding') != POST_BINDING):
            raise SamlError('The assertion consumer service is not registered for this SP.')
        issued = parse_instant(root.get('IssueInstant'))
        if abs(datetime.now(timezone.utc) - issued) > timedelta(seconds=REQUEST_SECONDS):
            raise SamlError('The sign-in request has expired. Start again from the gateway.')
        return {'id': request_id, 'acs': acs, 'issuer': SP_ENTITY}

    def authenticate(self, email, password):
        worker = self.workers.get(email)
        if worker is None or not self.check_password(worker, password):
            return None
        return worker

    def respond(self, worker, request):
        """Build a base64 SAML Response carrying one signed assertion for the worker."""
        now = datetime.now(timezone.utc)
        expires = instant(now + ASSERTION_LIFETIME)
        assertion = ET.Element(tag(SAML, 'Assertion'),
                               {'ID': new_id(), 'IssueInstant': instant(now), 'Version': '2.0'})
        ET.SubElement(assertion, tag(SAML, 'Issuer')).text = IDP_ENTITY
        subject = ET.SubElement(assertion, tag(SAML, 'Subject'))
        ET.SubElement(subject, tag(SAML, 'NameID'), {'Format': EMAIL_FORMAT}).text = worker.email
        confirmation = ET.SubElement(subject, tag(SAML, 'SubjectConfirmation'), {'Method': BEARER})
        ET.SubElement(confirmation, tag(SAML, 'SubjectConfirmationData'), {
            'InResponseTo': request['id'], 'NotOnOrAfter': expires, 'Recipient': request['acs']})
        conditions = ET.SubElement(assertion, tag(SAML, 'Conditions'),
                                   {'NotBefore': instant(now), 'NotOnOrAfter': expires})
        restriction = ET.SubElement(conditions, tag(SAML, 'AudienceRestriction'))
        ET.SubElement(restriction, tag(SAML, 'Audience')).text = request['issuer']
        statement = ET.SubElement(assertion, tag(SAML, 'AuthnStatement'),
                                  {'AuthnInstant': instant(now), 'SessionIndex': new_id()})
        context = ET.SubElement(statement, tag(SAML, 'AuthnContext'))
        ET.SubElement(context, tag(SAML, 'AuthnContextClassRef')).text = PASSWORD_CONTEXT
        attributes = ET.SubElement(assertion, tag(SAML, 'AttributeStatement'))
        for name, value in (('displayName', worker.name), ('title', worker.title),
                            ('organization', 'Corvane Logistics')):
            attribute = ET.SubElement(attributes, tag(SAML, 'Attribute'),
                                      {'Name': name, 'NameFormat': BASIC_ATTRIBUTE})
            ET.SubElement(attribute, tag(SAML, 'AttributeValue')).text = value
        self.sign(assertion)

        response = ET.Element(tag(SAMLP, 'Response'), {
            'ID': new_id(), 'InResponseTo': request['id'], 'Version': '2.0',
            'IssueInstant': instant(now), 'Destination': request['acs']})
        ET.SubElement(response, tag(SAML, 'Issuer')).text = IDP_ENTITY
        status = ET.SubElement(response, tag(SAMLP, 'Status'))
        ET.SubElement(status, tag(SAMLP, 'StatusCode'), {'Value': SUCCESS})
        response.append(assertion)
        return b64(ET.tostring(response, encoding='unicode').encode('utf-8'))

    def sign(self, assertion):
        digest = hashlib.sha256(canonical(assertion)).digest()
        signature = ET.Element(tag(DS, 'Signature'))
        signed_info = ET.SubElement(signature, tag(DS, 'SignedInfo'))
        ET.SubElement(signed_info, tag(DS, 'CanonicalizationMethod'), {'Algorithm': C14N})
        ET.SubElement(signed_info, tag(DS, 'SignatureMethod'), {'Algorithm': RSA_SHA256})
        reference = ET.SubElement(signed_info, tag(DS, 'Reference'), {'URI': '#' + assertion.get('ID')})
        transforms = ET.SubElement(reference, tag(DS, 'Transforms'))
        ET.SubElement(transforms, tag(DS, 'Transform'), {'Algorithm': ENVELOPED})
        ET.SubElement(transforms, tag(DS, 'Transform'), {'Algorithm': C14N})
        ET.SubElement(reference, tag(DS, 'DigestMethod'), {'Algorithm': SHA256})
        ET.SubElement(reference, tag(DS, 'DigestValue')).text = b64(digest)
        value = self.key.sign(canonical(signed_info), padding.PKCS1v15(), hashes.SHA256())
        ET.SubElement(signature, tag(DS, 'SignatureValue')).text = b64(value)
        key_info = ET.SubElement(signature, tag(DS, 'KeyInfo'))
        data = ET.SubElement(key_info, tag(DS, 'X509Data'))
        ET.SubElement(data, tag(DS, 'X509Certificate')).text = b64(
            self.certificate.public_bytes(serialization.Encoding.DER))
        assertion.insert(1, signature)  # After saml:Issuer, as the schema requires.


class ServiceProvider:
    """Meridian's gateway as a SAML SP. It trusts exactly one IdP signing certificate."""

    def __init__(self, idp_certificate):
        self.idp_key = idp_certificate.public_key()
        self.pending = {}
        self.used = {}
        self.lock = threading.Lock()

    def start(self, host):
        if not re.fullmatch(r'[A-Za-z0-9.\-]+(:\d{1,5})?|\[[0-9A-Fa-f:.]+\](:\d{1,5})?', host or ''):
            raise SamlError('The gateway address is not valid.')
        now = datetime.now(timezone.utc)
        request_id = new_id()
        acs = f'https://{host}{ACS_PATH}'
        request = ET.Element(tag(SAMLP, 'AuthnRequest'), {
            'ID': request_id, 'Version': '2.0', 'IssueInstant': instant(now),
            'Destination': f'https://{host}{IDP_PATH}', 'AssertionConsumerServiceURL': acs,
            'ProtocolBinding': POST_BINDING})
        ET.SubElement(request, tag(SAML, 'Issuer')).text = SP_ENTITY
        ET.SubElement(request, tag(SAMLP, 'NameIDPolicy'), {'Format': EMAIL_FORMAT, 'AllowCreate': 'false'})
        deflater = zlib.compressobj(9, zlib.DEFLATED, -15)
        compressed = deflater.compress(ET.tostring(request, encoding='unicode').encode()) + deflater.flush()
        expires = time.monotonic() + REQUEST_SECONDS
        with self.lock:
            now_mono = time.monotonic()
            self.pending = {key: value for key, value in self.pending.items() if value[1] > now_mono}
            if len(self.pending) >= MAX_PENDING:
                raise SamlError('Too many sign-in attempts are in progress. Try again shortly.')
            self.pending[request_id] = (acs, expires)
        return request_id, f'{IDP_PATH}?{urlencode({"SAMLRequest": b64(compressed)})}'

    def consume(self, encoded, browser_request_id):
        """Validate a POSTed SAML Response and return the asserted NameID (an email address)."""
        try:
            data = base64.b64decode(re.sub(r'\s+', '', encoded or ''), validate=True)
        except ValueError as exc:
            raise SamlError('The SAML response could not be decoded.') from exc
        root = parse_xml(data)
        if root.tag != tag(SAMLP, 'Response') or root.get('Version') != '2.0':
            raise SamlError('This is not a SAML 2.0 response.')
        request_id = root.get('InResponseTo') or ''
        # The request ID must match the one bound to this browser by a cookie, which stops an
        # attacker from logging a victim into the attacker's account (login CSRF).
        if not browser_request_id or not hmac.compare_digest(request_id, browser_request_id):
            raise SamlError('This response does not belong to the sign-in started in this browser.')
        with self.lock:
            pending = self.pending.pop(request_id, None)
        if pending is None or pending[1] < time.monotonic():
            raise SamlError('The sign-in request is unknown or has expired. Start again.')
        acs = pending[0]
        if root.get('Destination') != acs:
            raise SamlError('The SAML response was sent to a different endpoint.')
        issuer = root.find(tag(SAML, 'Issuer'))
        if issuer is not None and issuer.text != IDP_ENTITY:
            raise SamlError('The SAML response comes from an untrusted issuer.')
        status = one(root, f'{tag(SAMLP, "Status")}/{tag(SAMLP, "StatusCode")}')
        if status.get('Value') != SUCCESS:
            raise SamlError('The identity provider did not authenticate the user.')

        # Exactly one assertion, directly under the Response: no signature-wrapping tricks.
        assertions = root.findall(tag(SAML, 'Assertion'))
        if (len(assertions) != 1 or len(list(root.iter(tag(SAML, 'Assertion')))) != 1
                or root.find(f'.//{tag(SAML, "EncryptedAssertion")}') is not None):
            raise SamlError('The SAML response must contain exactly one assertion.')
        assertion = assertions[0]
        self.verify_signature(root, assertion)

        now = datetime.now(timezone.utc)
        if assertion.get('Version') != '2.0' or text_of(assertion, tag(SAML, 'Issuer')) != IDP_ENTITY:
            raise SamlError('The assertion comes from an untrusted issuer.')
        conditions = one(assertion, tag(SAML, 'Conditions'))
        if not (parse_instant(conditions.get('NotBefore')) - SKEW <= now
                < parse_instant(conditions.get('NotOnOrAfter')) + SKEW):
            raise SamlError('The assertion is not valid at this time.')
        audiences = [item.text for item in conditions.iter(tag(SAML, 'Audience'))]
        if SP_ENTITY not in audiences:
            raise SamlError('The assertion was issued for a different service provider.')
        subject = one(assertion, tag(SAML, 'Subject'))
        confirmation = one(subject, tag(SAML, 'SubjectConfirmation'))
        details = one(confirmation, tag(SAML, 'SubjectConfirmationData'))
        if (confirmation.get('Method') != BEARER or details.get('Recipient') != acs
                or details.get('InResponseTo') != request_id
                or parse_instant(details.get('NotOnOrAfter')) + SKEW <= now):
            raise SamlError('The assertion subject confirmation is not valid.')
        one(assertion, tag(SAML, 'AuthnStatement'))
        name_id = one(subject, tag(SAML, 'NameID'))
        if name_id.get('Format') != EMAIL_FORMAT:
            raise SamlError('The assertion uses an unsupported name identifier.')
        email = text_of(subject, tag(SAML, 'NameID'))

        assertion_id = assertion.get('ID')
        expiry = time.monotonic() + ASSERTION_LIFETIME.total_seconds() + 2 * SKEW.total_seconds()
        with self.lock:
            now_mono = time.monotonic()
            self.used = {key: value for key, value in self.used.items() if value > now_mono}
            if assertion_id in self.used:
                raise SamlError('This assertion has already been used.')
            self.used[assertion_id] = expiry
        return email

    def verify_signature(self, root, assertion):
        signatures = list(root.iter(tag(DS, 'Signature')))
        direct = assertion.findall(tag(DS, 'Signature'))
        if len(signatures) != 1 or len(direct) != 1:
            raise SamlError('The assertion must carry exactly one enveloped signature.')
        signature = direct[0]
        signed_info = one(signature, tag(DS, 'SignedInfo'))
        if (one(signed_info, tag(DS, 'CanonicalizationMethod')).get('Algorithm') != C14N
                or one(signed_info, tag(DS, 'SignatureMethod')).get('Algorithm') != RSA_SHA256):
            raise SamlError('The assertion uses an unsupported signature algorithm.')
        assertion_id = assertion.get('ID') or ''
        reference = one(signed_info, tag(DS, 'Reference'))
        if not assertion_id or reference.get('URI') != '#' + assertion_id:
            raise SamlError('The signature does not cover the assertion.')
        if sum(1 for element in root.iter() if element.get('ID') == assertion_id) != 1:
            raise SamlError('The assertion ID is not unique.')
        transforms = [item.get('Algorithm') for item in
                      one(reference, tag(DS, 'Transforms')).findall(tag(DS, 'Transform'))]
        if (transforms != [ENVELOPED, C14N]
                or one(reference, tag(DS, 'DigestMethod')).get('Algorithm') != SHA256):
            raise SamlError('The assertion uses unsupported signature transforms.')
        try:
            expected = base64.b64decode(text_of(reference, tag(DS, 'DigestValue')), validate=True)
            value = base64.b64decode(text_of(signature, tag(DS, 'SignatureValue')), validate=True)
        except ValueError as exc:
            raise SamlError('The assertion signature is malformed.') from exc
        unsigned = copy.deepcopy(assertion)
        unsigned.remove(unsigned.find(tag(DS, 'Signature')))
        if not hmac.compare_digest(hashlib.sha256(canonical(unsigned)).digest(), expected):
            raise SamlError('The assertion was modified after it was signed.')
        try:
            # KeyInfo is ignored on purpose: only the certificate from the IdP metadata is trusted.
            self.idp_key.verify(value, canonical(signed_info), padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature as exc:
            raise SamlError('The assertion signature is not from the trusted identity provider.') from exc
