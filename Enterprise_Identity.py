"""Fictive workforce directory and the internal single sign-on service for the enterprise lab.

Meridian Dynamics is the simulated enterprise (IT, HR and Sales). Corvane Logistics is the
external partner company: its workers have federated accounts here and sign in through their
own SAML 2.0 identity provider, never with a Meridian password.
"""
import base64
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from Enterprise_Store import derive

ORGANIZATION = 'Meridian Dynamics'
PARTNER_ORGANIZATION = 'Corvane Logistics'
SSO_SECONDS = 8 * 60 * 60
MAX_SSO_SESSIONS = 512
MAX_FAILURES = 5
LOCKOUT_SECONDS = 30


@dataclass(frozen=True)
class Worker:
    email: str
    name: str
    title: str
    workspace: str

    @property
    def initials(self):
        parts = self.name.split()
        return (parts[0][0] + (parts[-1][0] if len(parts) > 1 else '')).upper()

    @property
    def federated(self):
        return self.workspace == 'partner'

    def profile(self):
        return {'email': self.email, 'name': self.name, 'title': self.title,
                'workspace': self.workspace, 'initials': self.initials,
                'organization': PARTNER_ORGANIZATION if self.federated else ORGANIZATION,
                # Icons8 picture when Fetch_Icons.py has downloaded it; the UI shows initials otherwise.
                'icon': icon_url(self)}


ICON_DIR = Path(__file__).resolve().with_name('enterprise_ui') / 'icons'


def icon_url(worker):
    handle = worker.email.split('@')[0]
    return f'/icons/{handle}.png' if (ICON_DIR / f'{handle}.png').is_file() else None


def _people(domain, workspace, rows):
    return tuple(Worker(f'{handle}@{domain}', name, title, workspace) for handle, name, title in rows)


INTERNAL = 'meridian-dynamics.example'
PARTNER = 'corvane-logistics.example'
WORKERS = (
    *_people(INTERNAL, 'it', (
        ('priya.raman', 'Priya Raman', 'IT Operations Lead'),
        ('tomas.herrera', 'Tomás Herrera', 'Systems Engineer'),
        ('hannah.becker', 'Hannah Becker', 'Service Desk Analyst'),
        ('kwame.mensah', 'Kwame Mensah', 'Network Engineer'),
        ('lucas.moreau', 'Lucas Moreau', 'Security Analyst'),
        ('mei.chen', 'Mei Chen', 'Endpoint Specialist'),
    )),
    *_people(INTERNAL, 'hr', (
        ('sofia.lindgren', 'Sofia Lindgren', 'HR Director'),
        ('daniel.okafor', 'Daniel Okafor', 'HR Business Partner'),
        ('aisha.rahman', 'Aisha Rahman', 'Payroll Specialist'),
        ('jonas.weber', 'Jonas Weber', 'Talent Acquisition Partner'),
        ('elena.rossi', 'Elena Rossi', 'People Operations Coordinator'),
    )),
    *_people(INTERNAL, 'sales', (
        ('marcus.reid', 'Marcus Reid', 'Head of Sales'),
        ('camille.dubois', 'Camille Dubois', 'Senior Account Executive'),
        ('ravi.patel', 'Ravi Patel', 'Account Executive'),
        ('nora.kowalski', 'Nora Kowalski', 'Sales Development Representative'),
        ('diego.alvarez', 'Diego Alvarez', 'Customer Success Manager'),
        ('yuki.tanaka', 'Yuki Tanaka', 'Sales Operations Analyst'),
    )),
    *_people(PARTNER, 'partner', (
        ('ingrid.halvorsen', 'Ingrid Halvorsen', 'Partner Account Manager'),
        ('samuel.adeyemi', 'Samuel Adeyemi', 'Integration Engineer'),
        ('lea.fischer', 'Lea Fischer', 'Procurement Lead'),
        ('omar.haddad', 'Omar Haddad', 'Logistics Coordinator'),
    )),
)
BY_EMAIL = {worker.email: worker for worker in WORKERS}


def lab_password(secret, label):
    """A readable 80-bit password derived from a lab secret, e.g. 'k3vq-7d2m-xa4p-c9tn'."""
    text = base64.b32encode(derive(secret, label, 10)).decode('ascii').lower()
    return '-'.join(text[i:i + 4] for i in range(0, 16, 4))


@dataclass(frozen=True)
class SsoSession:
    worker: Worker
    method: str
    expires: float
    authenticated: float = 0.0


class SingleSignOn:
    """Meridian's internal identity provider: one sign-in, shared by every tab through a cookie."""

    def __init__(self, master):
        self.secret = derive(master, 'internal-idp')
        self.sessions = {}
        self.failures = {}
        self.lock = threading.Lock()

    def password(self, worker):
        return lab_password(self.secret, f'password:{worker.email}')

    def check_password(self, email, password):
        """Return the internal worker for a correct password, None otherwise, or raise PermissionError
        while the account is briefly locked after repeated failures."""
        worker = BY_EMAIL.get(email)
        now = time.monotonic()
        with self.lock:
            count, until = self.failures.get(email, (0, 0))
            if until > now:
                raise PermissionError('Too many attempts. Wait 30 seconds and try again.')
        expected = self.password(worker) if worker and not worker.federated else secrets.token_hex(8)
        if hmac.compare_digest(expected.encode(), password.encode()) and worker and not worker.federated:
            with self.lock:
                self.failures.pop(email, None)
            return worker
        with self.lock:
            count += 1
            self.failures[email] = (0, now + LOCKOUT_SECONDS) if count >= MAX_FAILURES else (count, 0)
            if len(self.failures) > 4096:
                self.failures.clear()
        return None

    def start(self, worker, method):
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self.lock:
            self.sessions = {key: value for key, value in self.sessions.items() if value.expires > now}
            if len(self.sessions) >= MAX_SSO_SESSIONS:
                raise OverflowError('Too many single sign-on sessions')
            self.sessions[token] = SsoSession(worker, method, now + SSO_SECONDS, now)
        return token

    def lookup(self, token):
        with self.lock:
            session = self.sessions.get(token or '')
            if session is not None and session.expires > time.monotonic():
                return session
            self.sessions.pop(token or '', None)
        return None

    def end(self, token):
        with self.lock:
            self.sessions.pop(token or '', None)
