"""Meridian Secure Workspace: one launcher for Windows and Raspberry Pi OS (any Linux desktop works too).

It looks for a Meridian hub on the local network (mDNS / DNS-SD, see Hub_Discovery.py):
  * a hub is found   -> open the workspace from that hub;
  * no hub is found  -> this machine becomes the hub (TLS 1.3 on port 55443, announced on the LAN)
                        and opens the workspace from itself.
The workspace opens as its own app window (Edge, Chrome or Chromium in --app mode) with the hub's
public key pinned, so no certificate warning appears and no other certificate is accepted.
The Android app does the same, so all three platforms run the identical interface.

  python Meridian_App.py                 # automatic (what Start_Enterprise.bat / start_meridian.sh run)
  python Meridian_App.py --hub           # always run the hub here
  python Meridian_App.py --join          # never run a hub here, only connect
  python Meridian_App.py --address 192.168.1.20 --pin <hub key pin>   # no discovery
  python Meridian_App.py --install-shortcut   # add a desktop / start-menu shortcut
"""
import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
PORT = 55443
APP_NAME = 'Meridian Secure Workspace'


def data_dir():
    if os.name == 'nt':
        base = Path(os.environ.get('LOCALAPPDATA', Path.home() / 'AppData' / 'Local'))
        return base / 'MeridianWorkspace'
    return Path(os.environ.get('XDG_DATA_HOME', Path.home() / '.local' / 'share')) / 'meridian-workspace'


# ---------- Trust on first use ----------

def known_hubs_file():
    return data_dir() / 'known_hubs.json'


def load_known():
    try:
        return json.loads(known_hubs_file().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}


def remember(name, pin):
    known = load_known()
    known[name] = pin
    known_hubs_file().parent.mkdir(parents=True, exist_ok=True)
    known_hubs_file().write_text(json.dumps(known, indent=2), encoding='utf-8')


def check_trust(hub, assume_yes):
    """Accept a hub whose key matches what we saw before; ask once for a new hub; refuse a changed key."""
    known = load_known().get(hub['name'])
    if known == hub['pin']:
        return True
    if known is not None:
        print(f'\nWARNING: "{hub["name"]}" now presents a different key.\n'
              f'  remembered {known}\n  announced  {hub["pin"]}\n'
              'Someone may be impersonating the hub. Refusing to connect. If the hub key was replaced on '
              f'purpose, delete its entry from {known_hubs_file()} and try again.')
        return False
    print(f'\nNew hub: {hub["name"]} at {hub["address"]}:{hub["port"]}\n  key pin {hub["pin"]}\n'
          'Compare this pin with the one the hub printed when it started.')
    if not assume_yes:
        try:
            if input('Trust this hub? [Y/n] ').strip().lower() not in ('', 'y', 'yes'):
                return False
        except EOFError:
            return False
    remember(hub['name'], hub['pin'])
    return True


# ---------- App window ----------

def find_browser():
    candidates = []
    if os.name == 'nt':
        roots = [os.environ.get(name) for name in ('PROGRAMFILES(X86)', 'PROGRAMFILES', 'LOCALAPPDATA')]
        for root in filter(None, roots):
            candidates += [Path(root) / 'Microsoft/Edge/Application/msedge.exe',
                           Path(root) / 'Google/Chrome/Application/chrome.exe',
                           Path(root) / 'Chromium/Application/chrome.exe']
    elif platform.system() == 'Darwin':
        candidates += [Path('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'),
                       Path('/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge'),
                       Path('/Applications/Chromium.app/Contents/MacOS/Chromium')]
    for name in ('chromium-browser', 'chromium', 'google-chrome', 'google-chrome-stable', 'microsoft-edge'):
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))
    return next((str(path) for path in candidates if path.exists()), None)


def open_window(url, pin, kiosk=False):
    browser = find_browser()
    if browser is None:
        print('No Edge, Chrome or Chromium found, so the workspace opens in the default browser.\n'
              'That browser will warn about the self-signed hub certificate once.')
        webbrowser.open(url)
        return None
    profile = data_dir() / 'window-profile'
    profile.mkdir(parents=True, exist_ok=True)
    # --ignore-certificate-errors-spki-list accepts ONLY a certificate carrying this exact public key;
    # Chromium honours it only together with a dedicated --user-data-dir, so normal browsing is unaffected.
    args = [browser, f'--app={url}', f'--user-data-dir={profile}', f'--ignore-certificate-errors-spki-list={pin}',
            '--no-first-run', '--no-default-browser-check', '--disable-features=Translate',
            '--window-size=1280,860', f'--class={APP_NAME}']
    if kiosk:
        args.append('--kiosk')
    return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ---------- Hub ----------

def wait_for_port(port, process, seconds=25):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def run_hub(args):
    from Hub_Setup import prepare
    from enterprise_client import certificate_spki_pin
    cert, key = prepare(HERE / 'certs' / 'lan')
    try:
        from Fetch_Icons import fetch
        fetch(timeout=5, quiet=True)  # Worker pictures; offline hubs simply keep the initials.
    except Exception as exc:  # noqa: BLE001 - icons are cosmetic and must never stop the hub
        print(f'Worker icons unavailable ({exc}); initials are shown instead.')
    pin = certificate_spki_pin(cert)
    command = [sys.executable, str(HERE / 'Enterprise_App.py'), '--host', '0.0.0.0', '--port', str(args.port),
               '--cert', str(cert), '--key-file', str(key), '--advertise']
    if not args.no_presets:
        command.append('--presets')
    print('Starting the hub on this machine (first start may take a few seconds)...')
    if os.name == 'nt':
        print('If Windows Firewall asks, allow Python on PRIVATE networks so phones and the Pi can connect.')
    hub = subprocess.Popen(command, cwd=HERE)
    try:
        if not wait_for_port(args.port, hub):
            print('The hub did not start. See the message above.')
            return 1
        if not args.no_window:
            open_window(f'https://localhost:{args.port}/', pin, args.kiosk)
        return hub.wait()
    except KeyboardInterrupt:
        return 0
    finally:
        if hub.poll() is None:
            hub.terminate()
            try:
                hub.wait(5)
            except subprocess.TimeoutExpired:
                hub.kill()


def choose(hubs):
    known = load_known()
    trusted = [hub for hub in hubs if known.get(hub['name']) == hub['pin']]
    if len(hubs) == 1:
        return hubs[0]
    if len(trusted) == 1:
        return trusted[0]
    print('Several Meridian hubs are on this network:')
    for number, hub in enumerate(hubs, 1):
        print(f'  {number}. {hub["name"]} ({hub["address"]})' + ('  [trusted]' if hub in trusted else ''))
    while True:
        try:
            answer = input('Connect to which one? ').strip()
        except EOFError:
            return None
        if answer.isdigit() and 1 <= int(answer) <= len(hubs):
            return hubs[int(answer) - 1]


def join(args, hub):
    url = f'https://{hub["address"]}:{hub["port"]}/'
    print(f'Opening {APP_NAME} from {hub["name"]} ({url})')
    window = open_window(url, hub['pin'], args.kiosk)
    if window is not None:
        window.wait()
    return 0


def install_shortcut():
    if os.name == 'nt':
        target = HERE / 'Start_Enterprise.bat'
        script = ('$s=(New-Object -ComObject WScript.Shell).CreateShortcut('
                  f'[Environment]::GetFolderPath("Desktop")+"\\{APP_NAME}.lnk");'
                  f'$s.TargetPath="{target}";$s.WorkingDirectory="{HERE}";$s.WindowStyle=7;$s.Save()')
        subprocess.run(['powershell', '-NoProfile', '-Command', script], check=True)
        print(f'Added "{APP_NAME}" to the desktop.')
        return
    entry = (f'[Desktop Entry]\nType=Application\nName={APP_NAME}\nComment=Encrypted IT, HR, Sales and partner '
             f'workspace\nExec={HERE / "start_meridian.sh"}\nPath={HERE}\nTerminal=true\nIcon=security-high\n'
             'Categories=Network;Office;\n')
    for folder in (Path.home() / '.local/share/applications', Path.home() / 'Desktop'):
        if folder.is_dir() or folder.name == 'applications':
            folder.mkdir(parents=True, exist_ok=True)
            path = folder / 'meridian-workspace.desktop'
            path.write_text(entry, encoding='utf-8')
            path.chmod(0o755)
            print(f'Added {path}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    role = parser.add_mutually_exclusive_group()
    role.add_argument('--hub', action='store_true', help='Run the hub on this machine without searching first.')
    role.add_argument('--join', action='store_true', help='Only connect to a hub; never start one here.')
    parser.add_argument('--address', help='Connect to this hub address (skips discovery); needs --pin.')
    parser.add_argument('--pin', help='Hub key pin printed by the hub.')
    parser.add_argument('--port', type=int, default=PORT)
    parser.add_argument('--search-seconds', type=float, default=3.0)
    parser.add_argument('--no-presets', action='store_true',
                        help='Hide the one-click presentation presets (and their passwords) on this hub.')
    parser.add_argument('--no-window', action='store_true', help='Run the hub without opening a window.')
    parser.add_argument('--kiosk', action='store_true', help='Full-screen window (handy on a Pi touchscreen).')
    parser.add_argument('--yes', action='store_true', help='Trust a newly discovered hub without asking.')
    parser.add_argument('--install-shortcut', action='store_true')
    args = parser.parse_args()
    os.chdir(HERE)

    if args.install_shortcut:
        install_shortcut()
        return 0
    if args.address:
        if not args.pin:
            parser.error('--address needs --pin (the hub prints it when it starts).')
        from enterprise_client import normalize_pin
        host, _, port = args.address.partition(':')
        return join(args, {'name': host, 'address': host, 'port': int(port or args.port),
                           'pin': normalize_pin(args.pin)})
    if args.hub:
        return run_hub(args)

    try:
        from Hub_Discovery import discover
        print('Looking for a Meridian hub on this network...')
        hubs = discover(args.search_seconds, first=False)
    except (ImportError, OSError) as exc:
        print(f'Automatic discovery is unavailable ({exc}).')
        hubs = []
    machine = socket.gethostname().split('.')[0]
    for hub in hubs:
        if hub['machine'] == machine:
            hub['address'] = 'localhost'  # A hub already runs here: no need to leave the machine.
    if hubs:
        hub = choose(hubs)
        if hub is None or not check_trust(hub, args.yes):
            return 1
        return join(args, hub)
    if args.join:
        print('No hub found. Start Start_Enterprise.bat / start_meridian.sh on the hub machine first, or use '
              '--address and --pin.')
        return 1
    print('No hub found, so this machine becomes the hub.')
    return run_hub(args)


if __name__ == '__main__':
    sys.exit(main())
