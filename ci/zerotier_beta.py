"""Verify an opt-in adapter independently of the stable release workflow."""
import argparse
import io
from pathlib import Path
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify as ci
from beta_assets import published
from gateway import updates
from tools import build_zerotier_beta as builder


def sources():
    name, body, pin = builder.build()
    number = name.removeprefix('UniFi-ZeroTier-').removesuffix('.zip')
    ci.require(updates.ZEROTIER_BETAS.get(number) == pin, 'Review and pin the new beta before publishing')
    ci.require(len(body) <= 256*1024, 'Beta adapter exceeds the installer limit')
    with zipfile.ZipFile(io.BytesIO(body)) as z:
        ci.require(z.namelist() == ['__main__.py','manager.py','policy.py','worker.py'],
                   'Unexpected adapter files')
    _, files = ci.pack.collect(ci.ROOT)
    ci.require(not any(k.startswith('beta/') or k.endswith(('pasta','zerotier-one','.deb'))
                       for k in files), 'Keep beta code and binaries out of the store ZIP')
    return 'zerotier-v'+number, {name:body, name+'.sha256':(pin+'  '+name+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--published')
    args = parser.parse_args()
    tag, expected = sources()
    if args.published:
        ci.require(args.published==tag, 'Tag does not match the reviewed ZeroTier beta')
        published(tag, expected, ci.api)
    print(tag+' verified')
