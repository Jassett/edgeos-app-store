#!/usr/bin/env python3
"""Build a reproducible Technitium adapter. The vendor binaries are downloaded separately."""
import hashlib
import io
from pathlib import Path
import re
import stat
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FILES = ('__main__.py', 'manager.py', 'policy.py', 'supervisor.py', 'worker.py', 'lan.py')


def build(root=ROOT):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_STORED) as archive:
        for name in FILES:
            path = root / ('gateway' if name == 'lan.py' else 'beta/technitium') / name
            if not path.is_file() or path.resolve() != path:
                raise ValueError('Missing or redirected adapter source')
            data = path.read_bytes()
            compile(data, name, 'exec')
            entry = zipfile.ZipInfo(name, (2026, 12, 21, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(entry, data)
    with zipfile.ZipFile(output, 'r') as archive:
        version, = re.findall(r"^VERSION = '(0\.1\.\d+-beta\.[1-9]\d*)'$",
                              archive.read('policy.py').decode(), re.M)
        if archive.testzip() or archive.namelist() != list(FILES):
            raise ValueError('Invalid beta archive')
    body = output.getvalue()
    return 'UniFi-Technitium-' + version + '.zip', body, hashlib.sha256(body).hexdigest()


def write(directory):
    name, body, pin = build()
    directory.mkdir(exist_ok=True)
    for filename, data in ((name, body), (name + '.sha256', f'{pin}  {name}\n'.encode())):
        dest = directory / filename
        if dest.is_symlink() or (dest.exists() and dest.read_bytes() != data):
            raise ValueError('A different beta already exists. Use a new version.')
        if not dest.exists():
            with dest.open('xb') as f:
                f.write(data)
    print(pin, name)


if __name__ == '__main__':
    write(ROOT / 'dist-beta')
