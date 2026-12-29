"""Verify the separate Technitium DNS beta against the store that accepts it."""
import argparse
import io
from pathlib import Path
import sys
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
import verify as ci
from gateway import updates
from tools import build_technitium_beta as builder
from beta_assets import published


def sources():
    name, body, pin = builder.build()
    number = name.removeprefix('UniFi-Technitium-').removesuffix('.zip')
    ci.require(updates.TECHNITIUM_BETAS.get(number) == pin, 'Review and pin the new Technitium beta before publishing')
    ci.require(len(body) <= 256*1024, 'Technitium beta exceeds the installer limit')
    with zipfile.ZipFile(io.BytesIO(body)) as z:
        ci.require(z.namelist()==['__main__.py','manager.py','policy.py','supervisor.py','worker.py','lan.py'],
                   'Unexpected adapter files')
        ci.require(z.read('lan.py') == (ci.ROOT/'gateway/lan.py').read_bytes(),
                   'DNS policy differs from the verified store')
    _, files = ci.pack.collect(ci.ROOT)
    ci.require(not any(k.startswith('beta/') or k.endswith(('dotnet','pasta','.dll','.deb','.tgz'))
                       for k in files), 'Keep beta code and binaries out of the store ZIP')
    return 'technitium-v'+number, {name:body, name+'.sha256':(pin+'  '+name+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--published')
    args = parser.parse_args()
    tag, expected = sources()
    if args.published:
        ci.require(args.published==tag, 'Tag does not match the reviewed Technitium beta')
        published(tag, expected, ci.api)
    print(tag+' verified')
