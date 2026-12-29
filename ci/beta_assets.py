"""Verify each opt-in beta against its own public pre-release and exact binaries."""
import hashlib
import json

import verify as ci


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
