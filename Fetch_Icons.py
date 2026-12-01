"""Download each worker's profile icon from Icons8 into enterprise_ui/icons/ (not committed to git).

enterprise_ui/icon_choices.json maps a worker handle (the part of the email before @) to an Icons8
icon in the "Color" style, e.g. {"sofia.lindgren": "businesswoman"}. The files are fetched as the free
100 px PNGs and served by the hub. Icons8's free licence requires a link to icons8.com (the sign-in
page and the partner IdP show "Worker icons by Icons8") and forbids redistributing the files, so
they stay out of the public repository; every hub downloads its own copy.

  python Fetch_Icons.py            # fetch the missing icons
  python Fetch_Icons.py --force    # fetch them all again
"""
import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

UI = Path(__file__).resolve().with_name('enterprise_ui')
CHOICES = UI / 'icon_choices.json'
FOLDER = UI / 'icons'
URL = 'https://img.icons8.com/color/100/{name}.png'
PNG = b'\x89PNG\r\n\x1a\n'


def fetch(force=False, timeout=10, quiet=False):
    choices = json.loads(CHOICES.read_text(encoding='utf-8'))
    FOLDER.mkdir(exist_ok=True)
    fetched, failed = 0, []
    for handle, name in sorted(choices.items()):
        if not re.fullmatch(r'[a-z]+\.[a-z]+', handle) or not re.fullmatch(r'[a-z0-9-]+(--v\d+)?', name):
            failed.append(f'{handle}: invalid entry')
            continue
        target = FOLDER / f'{handle}.png'
        if target.exists() and not force:
            continue
        try:
            request = urllib.request.Request(URL.format(name=name), headers={'User-Agent': 'MeridianLab/1.0'})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read(500_000)
            if not data.startswith(PNG):
                raise ValueError('not a PNG')
            target.write_bytes(data)
            fetched += 1
        except (OSError, ValueError) as exc:
            failed.append(f'{handle} ({name}): {exc}')
    if not quiet or failed:
        print(f'Worker icons: {fetched} downloaded, {len(list(FOLDER.glob("*.png")))} available. Icons by Icons8 (https://icons8.com).')
        for line in failed:
            print('  could not fetch', line)
    return not failed


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--force', action='store_true')
    sys.exit(0 if fetch(parser.parse_args().force) else 1)
