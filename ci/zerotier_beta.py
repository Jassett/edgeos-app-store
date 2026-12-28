"""Verify an opt-in adapter independently of the stable release workflow."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify as ci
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


def published(tag, expected, api):
    row = json.loads(api('/releases/tags/'+tag, False))
    ci.require(row.get('draft') is False and row.get('prerelease') is True and row.get('tag_name')==tag,
               'This tag must be a public pre-release')
    ci.require(isinstance(row.get('body'),str) and row['body'].strip(), 'Missing beta notes')
    ci.require(sorted(a['name'] for a in row['assets']) == sorted(expected), 'Unexpected beta assets')
    for asset in row['assets']:
        filename = asset['name']
        data = expected[filename]
        url = ci.notes.REPO+'/releases/download/'+tag+'/'+filename
        ci.require(asset['state']=='uploaded' and asset['browser_download_url']==url
                   and asset['size']==len(data) and asset['digest']=='sha256:'+hashlib.sha256(data).hexdigest(),
                   'Mismatch in beta asset metadata')
        ci.require(api('/releases/assets/'+str(int(asset['id'])), True)==data,
                   'Published beta differs from the tagged source')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--published')
    args = parser.parse_args()
    tag, expected = sources()
    if args.published:
        ci.require(args.published==tag, 'Tag does not match the reviewed ZeroTier beta')
        published(tag, expected, ci.api)
    print(tag+' verified')
