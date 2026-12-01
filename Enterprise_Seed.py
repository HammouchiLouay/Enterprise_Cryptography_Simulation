"""Fictive history for the enterprise lab, written once into a new or older database.

Everything is invented: people come from Enterprise_Identity, customers and employees named
here are fictional, and timestamps are placed in the weeks before the first start.
"""
from datetime import datetime, timedelta, timezone
from uuid import uuid4

SEED_SCOPE = 'meta:seed'
SEED_VERSION = 'v1'

IT, HR, SALES = 'it', 'hr', 'sales'


def _mail(handle, partner=False):
    return f'{handle}@{"corvane-logistics" if partner else "meridian-dynamics"}.example'


# (days ago created, days ago updated, title, owner, category, status, created_by, updated_by)
RECORDS = {
    IT: [
        (41, 39, 'Replace core switch in server room B', 'Kwame Mensah', 'Maintenance', 'Resolved', 'kwame.mensah', 'kwame.mensah'),
        (33, 30, 'Phishing report: fake invoice from "Corvane Billing"', 'Lucas Moreau', 'Incident', 'Resolved', 'hannah.becker', 'lucas.moreau'),
        (28, 27, 'New laptop for Jonas Weber', 'Mei Chen', 'Service request', 'Resolved', 'hannah.becker', 'mei.chen'),
        (24, 20, 'Quarterly patch window for finance servers', 'Tomás Herrera', 'Maintenance', 'Resolved', 'priya.raman', 'tomas.herrera'),
        (19, 6, 'SFTP feed to Corvane Logistics fails at 02:00', 'Tomás Herrera', 'Incident', 'Investigating', 'kwame.mensah', 'tomas.herrera'),
        (15, 14, 'Grant CRM reporting access to Yuki Tanaka', 'Hannah Becker', 'Service request', 'Resolved', 'hannah.becker', 'hannah.becker'),
        (12, 3, 'VPN drops for the Lyon sales office', 'Kwame Mensah', 'Incident', 'Investigating', 'hannah.becker', 'kwame.mensah'),
        (9, 9, 'Renew TLS certificate for the partner gateway', 'Lucas Moreau', 'Maintenance', 'Open', 'priya.raman', 'priya.raman'),
        (7, 2, 'Onboarding kit for two new HR hires', 'Mei Chen', 'Service request', 'Investigating', 'elena.rossi', 'mei.chen'),
        (5, 5, 'Printer on floor 3 jams on duplex jobs', 'Hannah Becker', 'Incident', 'Open', 'hannah.becker', 'hannah.becker'),
        (3, 1, 'Multi-factor prompts looping for Sales tablets', 'Lucas Moreau', 'Incident', 'Investigating', 'nora.kowalski', 'lucas.moreau'),
        (1, 1, 'Decommission legacy file server FS-02', 'Tomás Herrera', 'Maintenance', 'Open', 'priya.raman', 'priya.raman'),
    ],
    HR: [
        (45, 38, 'Onboarding: Jonas Weber, Talent Acquisition', 'Jonas Weber', 'Onboarding', 'Completed', 'elena.rossi', 'elena.rossi'),
        (36, 35, 'Payroll correction for September overtime', 'Hannah Becker', 'Payroll', 'Completed', 'aisha.rahman', 'aisha.rahman'),
        (30, 29, 'Parental leave: Ravi Patel', 'Ravi Patel', 'Leave', 'Completed', 'daniel.okafor', 'daniel.okafor'),
        (22, 18, 'Annual salary review cycle (Sales)', 'Marcus Reid', 'Payroll', 'Completed', 'sofia.lindgren', 'aisha.rahman'),
        (17, 10, 'Onboarding: Amira Celik, Data Analyst', 'Amira Celik', 'Onboarding', 'In review', 'jonas.weber', 'elena.rossi'),
        (14, 13, 'Sick leave: Tomás Herrera (3 days)', 'Tomás Herrera', 'Leave', 'Completed', 'daniel.okafor', 'daniel.okafor'),
        (11, 4, 'Relocation allowance for Camille Dubois', 'Camille Dubois', 'Payroll', 'In review', 'daniel.okafor', 'aisha.rahman'),
        (8, 8, 'Onboarding: Felix Brandt, Network Technician', 'Felix Brandt', 'Onboarding', 'New', 'jonas.weber', 'jonas.weber'),
        (6, 2, 'Holiday request: Kwame Mensah, 22 Dec to 2 Jan', 'Kwame Mensah', 'Leave', 'In review', 'kwame.mensah', 'daniel.okafor'),
        (4, 4, 'Commission payout for Q3 closed deals', 'Sales team', 'Payroll', 'New', 'marcus.reid', 'marcus.reid'),
        (2, 1, 'Exit interview: Paul Verhoeven, Logistics', 'Paul Verhoeven', 'Leave', 'New', 'sofia.lindgren', 'sofia.lindgren'),
    ],
    SALES: [
        (52, 40, 'Brightwater Health: three-year platform deal', 'Brightwater Health', 'New business', 'Closed', 'camille.dubois', 'camille.dubois'),
        (44, 31, 'Kestrel Foods renewal with price uplift', 'Kestrel Foods', 'Renewal', 'Closed', 'diego.alvarez', 'diego.alvarez'),
        (35, 12, 'Corvane Logistics: tracking API expansion', 'Corvane Logistics', 'Expansion', 'Negotiation', 'ravi.patel', 'ravi.patel'),
        (29, 26, 'Alder & Finch Architects: 40 seats', 'Alder & Finch Architects', 'New business', 'Closed', 'nora.kowalski', 'camille.dubois'),
        (23, 9, 'Novaterra Energy: field service pilot', 'Novaterra Energy', 'New business', 'Negotiation', 'nora.kowalski', 'marcus.reid'),
        (18, 18, 'Halden Municipal Library: inbound demo request', 'Halden Municipal Library', 'New business', 'Lead', 'nora.kowalski', 'nora.kowalski'),
        (16, 5, 'Kestrel Foods: add the Lyon warehouse', 'Kestrel Foods', 'Expansion', 'Negotiation', 'diego.alvarez', 'diego.alvarez'),
        (13, 11, 'Orchid Dental Group renewal', 'Orchid Dental Group', 'Renewal', 'Closed', 'diego.alvarez', 'yuki.tanaka'),
        (10, 10, 'Silverline Robotics: inbound trial', 'Silverline Robotics', 'New business', 'Lead', 'nora.kowalski', 'nora.kowalski'),
        (6, 3, 'Brightwater Health: analytics add-on', 'Brightwater Health', 'Expansion', 'Lead', 'camille.dubois', 'camille.dubois'),
        (4, 2, 'Pinecrest University renewal (multi-campus)', 'Pinecrest University', 'Renewal', 'Negotiation', 'ravi.patel', 'ravi.patel'),
        (1, 1, 'Marlow Shipping: referral from Corvane', 'Marlow Shipping', 'New business', 'Lead', 'ravi.patel', 'ravi.patel'),
    ],
}

# Channel peers, then (days ago, minutes into that day after 08:00, author handle, partner?, text)
CHATS = [
    (('it', 'it'), [
        (12, 35, 'hannah.becker', False, 'Lyon office says the VPN drops every 20 minutes. Ticket is in the queue.'),
        (12, 52, 'kwame.mensah', False, 'Taking it. Looks like the tunnel rekey timer on their branch firewall.'),
        (9, 80, 'priya.raman', False, 'Reminder: partner gateway certificate expires soon. Lucas, can you own the renewal?'),
        (9, 95, 'lucas.moreau', False, 'On it. I will schedule it outside Corvane shipping hours.'),
        (3, 20, 'lucas.moreau', False, 'MFA loop on Sales tablets reproduced. Old authenticator app version.'),
        (1, 15, 'tomas.herrera', False, 'FS-02 data is fully migrated. Decommission ticket is open for Friday.'),
    ]),
    (('hr', 'hr'), [
        (17, 60, 'jonas.weber', False, 'Amira signed! Start date is the 1st. Elena, can you kick off onboarding?'),
        (17, 75, 'elena.rossi', False, 'Done. Equipment request goes to IT today.'),
        (11, 40, 'aisha.rahman', False, 'Camille\'s relocation allowance needs Sofia\'s approval before payroll cut-off.'),
        (11, 90, 'sofia.lindgren', False, 'Approved in principle. Please attach the signed policy acknowledgement.'),
        (2, 30, 'daniel.okafor', False, 'Kwame\'s holiday overlaps with Tomás. Checking IT cover with Priya.'),
    ]),
    (('sales', 'sales'), [
        (23, 45, 'nora.kowalski', False, 'Novaterra booked a pilot call. Handing over to Marcus for pricing.'),
        (16, 70, 'diego.alvarez', False, 'Kestrel wants to add the Lyon warehouse. Expansion opportunity created.'),
        (6, 25, 'camille.dubois', False, 'Brightwater asked about the analytics add-on. Logged as a lead.'),
        (4, 55, 'marcus.reid', False, 'Pinecrest renewal: hold the multi-campus discount at 12% max.'),
        (1, 20, 'ravi.patel', False, 'Corvane referred Marlow Shipping to us. Intro call next Tuesday.'),
    ]),
    (('hr', 'it'), [
        (17, 80, 'elena.rossi', False, 'New starter Amira Celik on the 1st: laptop, badge and accounts please.'),
        (17, 110, 'mei.chen', False, 'Laptop imaged and ready. Accounts will be live the day before.'),
        (7, 45, 'elena.rossi', False, 'Two more HR hires next month. Same kit as Amira.'),
        (7, 60, 'mei.chen', False, 'Noted. Ticket created and assigned to me.'),
    ]),
    (('it', 'sales'), [
        (15, 30, 'yuki.tanaka', False, 'Could I get read access to the CRM reporting schema?'),
        (15, 50, 'hannah.becker', False, 'Granted. Please sign out and back in to pick up the new role.'),
        (3, 15, 'nora.kowalski', False, 'Our tablets keep asking for MFA again and again since this morning.'),
        (3, 40, 'lucas.moreau', False, 'Known issue. Update the authenticator app from the company portal, then retry.'),
    ]),
    (('hr', 'sales'), [
        (22, 50, 'sofia.lindgren', False, 'Salary review for Sales is open. Marcus, ratings by the 15th please.'),
        (21, 85, 'marcus.reid', False, 'Submitted. Two promotions flagged for discussion.'),
        (4, 35, 'marcus.reid', False, 'Q3 commission sheet is in. Can payroll include it this month?'),
        (4, 70, 'aisha.rahman', False, 'Yes, if the sheet is approved before Thursday.'),
    ]),
    (('it', 'partner'), [
        (19, 25, 'samuel.adeyemi', True, 'Our 02:00 SFTP pull from your gateway timed out again last night.'),
        (19, 60, 'tomas.herrera', False, 'Thanks Samuel. We see the session reset on our side. Investigating.'),
        (6, 40, 'tomas.herrera', False, 'Could you share the source IP range of your new data centre?'),
        (6, 95, 'samuel.adeyemi', True, 'Sent via the secure portal. It is a /28 in the 198.51.100.0 range.'),
        (2, 20, 'lucas.moreau', False, 'Heads-up: we renew the gateway certificate next week. No action needed for SAML sign-in.'),
    ]),
    (('hr', 'partner'), [
        (26, 45, 'lea.fischer', True, 'Could you confirm the contractor agreement for our two on-site drivers?'),
        (25, 30, 'daniel.okafor', False, 'Confirmed. Badges are valid until the end of the quarter.'),
        (2, 50, 'omar.haddad', True, 'Paul Verhoeven is leaving us. Please remove his site access at Meridian.'),
        (2, 75, 'sofia.lindgren', False, 'Thanks Omar. Exit process started and IT has been informed.'),
    ]),
    (('partner', 'sales'), [
        (35, 40, 'ingrid.halvorsen', True, 'We would like to extend the tracking API to our Nordic hubs.'),
        (34, 70, 'ravi.patel', False, 'Great news. I will send a proposal with volume pricing.'),
        (12, 30, 'lea.fischer', True, 'Procurement reviewed the proposal. Can you do annual billing?'),
        (12, 65, 'ravi.patel', False, 'Yes. Updated quote with annual billing is attached in the portal.'),
        (1, 25, 'ingrid.halvorsen', True, 'Introduced you to Marlow Shipping. They need parcel tracking too.'),
    ]),
]


def seed(store, routes_for):
    """Write the fictive history once. `routes_for` maps a workspace to its routes."""
    if store.read(SEED_SCOPE, 1):
        return False
    today = datetime.now(timezone.utc).replace(hour=8, minute=0, second=0, microsecond=0)

    def at(days, minutes=0):
        return (today - timedelta(days=days) + timedelta(minutes=minutes)).isoformat(timespec='seconds')

    for workspace, rows in RECORDS.items():
        route = next(route for route in routes_for(workspace) if route.peer is None)
        for created, updated, title, owner, category, status, creator, updater in rows:
            item = str(uuid4())
            value = {'id': item, 'title': title, 'owner': owner, 'category': category, 'status': status,
                     'version': 1 if created == updated else 3, 'operation': str(uuid4()),
                     'created': at(created, 60), 'updated': at(updated, 240),
                     'created_by': _mail(creator), 'updated_by': _mail(updater)}
            store.change(route.scope, route.level, item, lambda previous, value=value: previous or value)

    for (first, second), messages in CHATS:
        route = next(route for route in routes_for(first) if route.peer == second)
        for days, minutes, handle, partner, text in sorted(messages, key=lambda m: (-m[0], m[1])):
            author_workspace = 'partner' if partner else (first if _workspace_of(handle) == first else second)
            item = str(uuid4())
            value = {'id': item, 'sender': author_workspace,
                     'recipient': second if author_workspace == first else first,
                     'author': _mail(handle, partner), 'message': text, 'created': at(days, minutes)}
            store.change(route.scope, route.level, item, lambda previous, value=value: previous or value)
    store.change(SEED_SCOPE, 1, SEED_VERSION, lambda previous: previous or {'seeded': at(0)})
    return True


def _workspace_of(handle):
    from Enterprise_Identity import BY_EMAIL
    return BY_EMAIL[_mail(handle)].workspace
