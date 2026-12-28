"""Install and control a separate, opt-in adapter. No package scripts or host routes."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import time

from policy import VERSION, Refused, device, identifier, layout, require

STORE = Path('/data/ucg-fiber')
ROOT = STORE / 'beta-zerotier'
RUNTIME = Path('/run')
PROXY = Path('/usr/lib/systemd/systemd-socket-proxyd')
# The ARM64 executables are fetched from the publisher, never redistributed.
# Pins cover both the signed repository artifact and the extracted program.
PACKAGES = {
    'zerotier-one': (
        'https://download.zerotier.com/debian/bookworm/pool/main/z/zerotier-one/zerotier-one_1.16.2_arm64.deb',
        'f301d9dac63fad57e8efe90d1221e740ece7e2c70ebda1684915fd7cb00cdc54',
        './usr/sbin/zerotier-one',
        'f1931b2b15e980e8472d86f8fb08265e3822c83477aaba81ee8d34e79407f8b9'),
    'pasta': (
        'https://deb.debian.org/debian/pool/main/p/passt/passt_0.0~git20250503.587980c-2+deb13u1_arm64.deb',
        '0135054dc9ce4509553f25d6dfb8121679b5476a825be5bad0f296bfc092ce87',
        './usr/bin/passt',
        '5837a842019f1d81bca9404d2652a03778b198b15653d067221d343368d1e2ae'),
}
SECRET = re.compile(r'[0-9a-f]{10}:0:[0-9a-f]{128}:[0-9a-f]{128}')
BASIC = ['DynamicUser=yes', 'NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'PrivateTmp=yes',
         'ProtectSystem=strict', 'ProtectHome=yes', 'ProtectKernelModules=yes', 'ProtectControlGroups=yes',
         'LockPersonality=yes', 'RestrictSUIDSGID=yes', 'UMask=0077', 'TasksMax=48', 'LimitCORE=0',
         'MemoryMax=128M', 'CPUQuota=100%', 'CPUQuotaPeriodSec=10ms',
         'KillMode=control-group', 'TimeoutStopSec=10s']
STATES = ('connecting', 'approval', 'private-only', 'address', 'ready', 'changed', 'denied')


def run(*cmd, timeout=15):
    return sp.run(cmd, check=True, stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=timeout).stdout.decode()


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as f:
        for part in iter(lambda: f.read(262144), b''):
            value.update(part)
    return value.hexdigest()


def trusted(path, directory=False, public=False):
    mode = stat.S_ISDIR if directory else stat.S_ISREG
    try:
        s = path.lstat()
        return mode(s.st_mode) and not s.st_uid and not (s.st_mode & (0o022 if public else 0o077)) and (
            directory or s.st_nlink == 1)
    except FileNotFoundError:
        return False


def opted_in():
    current = STORE / 'current'
    require(os.geteuid() == 0 and trusted(STORE, True) and trusted(STORE / 'owner')
            and (STORE / 'owner').read_bytes() == b'# ucg-fiber-tools v1\n'
            and current.is_symlink() and re.fullmatch(r'rel\.[a-zA-Z0-9]+', os.readlink(current))
            and trusted(STORE / os.readlink(current), directory=True, public=True)
            and trusted(STORE / 'enabled')
            and trusted(STORE / 'beta-releases') and not os.path.lexists(STORE / 'pending')
            and not os.path.lexists(STORE / 'site-dns'), 'Enable beta releases on an active store first.')
    require(platform.machine() in ('aarch64', 'arm64') and
            re.sub('[^A-Z0-9]', '', run('ubnt-device-info', 'model').upper()).removeprefix('UNIFI')
            in ('UCGFIBER', 'CLOUDGATEWAYFIBER'), 'This beta requires a UCG Fiber.')


def write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def properties(values):
    return [word for value in [*BASIC, *values] for word in ('-p', value)]


def read_config():
    require(trusted(ROOT, True) and trusted(ROOT / 'settings.json') and
            trusted(ROOT / 'instance') and trusted(ROOT / 'identity.secret')
            and (ROOT / 'settings.json').stat().st_size <= 2048
            and (ROOT / 'identity.secret').stat().st_size <= 320
            and SECRET.fullmatch((ROOT / 'identity.secret').read_text()), 'Check the saved beta files.')
    item = json.loads((ROOT / 'settings.json').read_text())
    require(set(item) == {'instance', 'network', 'access', 'revision', 'active'}
            and re.fullmatch('[0-9a-f]{16}', item['instance'])
            and (ROOT / 'instance').read_text() == item['instance']
            and re.fullmatch('[0-9a-f]{16}', item['revision']) and type(item['active']) is bool,
            'Invalid beta settings.')
    identifier(item['network'], 16)
    link = item['access']
    if link is not None:
        require(isinstance(link, dict) and set(link) == {'peer', 'target', 'port', 'bridge', 'lan', 'via'},
                'Invalid device settings.')
        device(link['peer'], link['target'], link['port'])
    # The store can suspend a member even if its archive needs repair. Do not
    # restore an earlier permission just because the user re-enabled betas.
    paused = ROOT / 'suspended'
    if os.path.lexists(paused):
        require(trusted(paused) and paused.stat().st_size == 16
                and re.fullmatch('[0-9a-f]{16}', paused.read_text()), 'Check the saved pause state.')
        item.update(active=False, revision=paused.read_text())
    return item


def preflight():
    required = ('ip', 'unshare', 'setpriv', 'iptables-legacy-restore', 'dpkg-deb', 'curl', 'systemd-run')
    require(all(shutil.which(x) for x in required) and Path('/dev/net/tun').is_char_device(),
            'Missing user namespace, TAP or packet filtering tools.')
    require(not any(os.path.lexists(x) for x in ('/var/lib/zerotier-one', '/etc/zerotier-one',
            '/usr/sbin/zerotier-one', '/usr/local/sbin/zerotier-one', '/run/zerotier-one.pid'))
            and not any(re.fullmatch('zt[a-z0-9]+', dev['ifname'])
                        for dev in json.loads(run('ip', '-j', 'link', 'show'))),
            'An existing ZeroTier installation must be managed separately.')
    libc = os.confstr('CS_GNU_LIBC_VERSION').split()[-1].split('.')
    require(tuple(map(int, libc[:2])) >= (2, 38), 'This beta needs glibc 2.38 or later.')
    available = next((int(s.split()[1]) for s in Path('/proc/meminfo').read_text().splitlines()
                      if s.startswith('MemAvailable:')), 0)
    require(available >= 256*1024 and shutil.disk_usage(STORE).free >= 96*1024**2,
            'Allow 256 MiB of available RAM and 96 MiB of free space.')
    # This isolated process has no capabilities on the gateway.
    run('systemd-run', '--quiet', '--collect', '--wait', '--pipe', *properties([]),
        '/usr/bin/unshare', '--map-root-user', '--net', '/bin/true')


def fetch(root, name):
    url, pin, member, expected = PACKAGES[name]
    archive = root / (name + '.deb')
    run('curl', '-q', '--proto', '=https', '--proto-redir', '=https', '--noproxy', '*',
        '-fsSL', '--max-filesize', '4194304', '--connect-timeout', '10', '--max-time', '90',
        '--retry', '1', '-o', archive, url, timeout=190)
    require(0 < archive.stat().st_size <= 4194304 and digest(archive) == pin, 'Vendor package changed.')
    path = root / name
    # Streaming read of exactly one regular member. Never extract upstream paths.
    with sp.Popen(['dpkg-deb', '--fsys-tarfile', archive], stdout=sp.PIPE, stderr=sp.DEVNULL) as proc:
        with tarfile.open(fileobj=proc.stdout, mode='r|') as content:
            for info in content:
                if info.name == member:
                    require(info.isfile() and 0 < info.size <= 16*1024**2, 'Unexpected vendor executable.')
                    with content.extractfile(info) as inp, path.open('xb') as out:
                        shutil.copyfileobj(inp, out)
        proc.stdout.close()
        require(proc.wait(timeout=12) == 0 and path.is_file() and digest(path) == expected,
                'Vendor executable checksum mismatch.')
    path.chmod(0o755)
    archive.unlink()


def create_identity(agent):
    # A bind mount may leave a zero-byte target on the host. Keep every mount
    # inside this unit's private runtime directory so systemd removes it on exit.
    name = 'uas-zt-key-' + secrets.token_hex(8)
    target = f'/run/{name}/zerotier-one'
    props = properties(['PrivateNetwork=yes', 'RuntimeDirectory=' + name,
                        'RuntimeDirectoryMode=0700', 'RuntimeMaxSec=55',
                        f'BindReadOnlyPaths={agent}:{target}'])
    # The secret travels only through the private pipe.
    result = run('systemd-run', '--quiet', '--pipe', '--wait', '--collect', *props,
                 '/usr/bin/env', target, '-i', 'generate', timeout=60).strip()
    require(SECRET.fullmatch(result), 'Could not create a private ZeroTier identity.')
    return result


def install(network):
    opted_in()
    identifier(network, 16)
    require(not os.path.lexists(ROOT), 'ZeroTier is already installed.')
    preflight()
    with tempfile.TemporaryDirectory(prefix='.zt-install.', dir=STORE) as temp:
        folder = Path(temp)
        for name in PACKAGES:
            fetch(folder, name)
        identity = create_identity(folder / 'zerotier-one')
        write(folder / 'identity.secret', identity.encode())
        shutil.copyfile(sys.argv[0], folder / 'adapter.zip')
        (folder / 'adapter.zip').chmod(0o644)
        item = dict(instance=secrets.token_hex(8), network=network, access=None,
                    revision=secrets.token_hex(8), active=False)
        write(folder / 'instance', item['instance'].encode())
        write(folder / 'settings.json', encode(item))
        opted_in()
        require(not os.path.lexists(ROOT), 'Installation changed. Reopen ZeroTier.')
        folder.rename(ROOT)
    try:
        change(item, True, None)
    except BaseException:
        stop(item)
        shutil.rmtree(ROOT)
        raise


def service(item):
    return 'uas-zt-' + item['instance']


def active(item):
    name = service(item)
    found = run('systemctl', 'show', name + '.service', '-p',
                'LoadState,ActiveState,Transient,Description,RuntimeDirectory')
    state = dict(line.split('=', 1) for line in found.splitlines() if '=' in line)
    if state.get('LoadState') == 'not-found':
        return False
    require(state.get('Transient') == 'yes' and state.get('RuntimeDirectory') == name and
            state.get('Description') == 'UniFi App Store ZeroTier beta ' + item['instance'],
            'A different unit owns the beta service name.')
    return state.get('ActiveState') != 'inactive'


def stop(item):
    if active(item):
        run('systemctl', 'stop', service(item) + '.service', timeout=18)
    require(not active(item), 'ZeroTier is still running.')


def lans(link):
    # Check gateway, broadcast, ambiguous, tunnel and routed destinations before a change.
    rows = json.loads(run('ip', '-j', '-4', 'address', 'show'))
    routes = json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all'))
    nets, bridge, lan = layout(rows, routes, link)
    if link:
        picked, = json.loads(run('ip', '-j', '-4', 'route', 'get', link['target']))
        require(picked.get('dev') == bridge and not picked.get('gateway') and
                (link.get('bridge', bridge), link.get('lan', lan)) == (bridge, lan),
                'The destination is no longer directly on the selected LAN.')
    return nets, bridge, lan


def report(item):
    import ipaddress as ip
    node = identifier((ROOT / 'identity.secret').read_text().partition(':')[0], 10)
    result = dict(installed=True, version=VERSION, node=node, network=item['network'],
                  revision=item['revision'], access=item['access'], state='paused', ip='')
    if not item['active']:
        return result
    if not active(item):
        result['state'] = 'stopped'
        return result
    result['state'] = 'connecting'
    path = RUNTIME / service(item) / 'status'
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return result
            data = json.loads(f.read(2048))
        if (data.get('revision') == item['revision'] and data.get('state') in STATES
                and 0 <= time.monotonic() - data['time'] <= 25):
            result['state'] = data['state']
            if data['state'] == 'ready':
                result['ip'] = str(ip.IPv4Address(data['ip']))
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    return result


def launch(item):
    opted_in()
    require(item['active'] and not active(item), 'Check the active beta first.')
    if item['access']:
        # Host root is intentionally unmapped inside the isolated worker.
        require(trusted(PROXY, public=True) and os.access(PROXY, os.X_OK),
                'LAN sharing requires the systemd socket proxy.')
    for name, spec in PACKAGES.items():
        require(trusted(ROOT / name, public=True) and digest(ROOT / name) == spec[-1], 'Beta executable has changed.')
    lans(item['access'])
    name = service(item)
    tools = f'/run/{name}/tools'
    props = properties([
        'RuntimeDirectory=' + name, 'RuntimeDirectoryMode=0700', 'WorkingDirectory=/run/' + name,
        'DevicePolicy=closed', 'DeviceAllow=/dev/net/tun rw',
        'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET',
        'InaccessiblePaths=-/run/ucg-fiber -/run/ucgf-stopliga -/var/lib/netbird -/etc/netbird',
        *[f'BindReadOnlyPaths={ROOT / f}:{tools}/{f}' for f in (*PACKAGES, 'adapter.zip')],
        *[f'LoadCredential={f}:{ROOT / f}' for f in ('identity.secret', 'settings.json')],
    ])
    run('systemd-run', '--quiet', '--collect', '--service-type=exec', '--unit=' + name,
        '--description=UniFi App Store ZeroTier beta ' + item['instance'], *props,
        '/usr/bin/unshare', '--map-root-user', '/usr/bin/python3', '-ISB',
        tools + '/adapter.zip', 'worker')
    until = time.monotonic() + 15
    while time.monotonic() < until:
        if (RUNTIME / name / 'status').is_file():
            require(active(item), 'The isolated agent stopped during setup.')
            return
        time.sleep(0.25)
        if not active(item):
            break
    raise Refused('Could not start the isolated agent. Check user namespaces, TAP and firewall support.')


def change(item, enabled, link):
    if enabled:
        opted_in()
        preflight()
        lans(link)
    updated = dict(item, active=enabled, access=link, revision=secrets.token_hex(8))
    # Write a disabled record before stopping. Interrupted access changes fail closed.
    write(ROOT / 'settings.json', encode(dict(updated, active=False)))
    stop(item)
    (ROOT / 'suspended').unlink(missing_ok=True)
    if enabled:
        try:
            write(ROOT / 'settings.json', encode(updated))
            launch(updated)
        except BaseException:
            write(ROOT / 'settings.json', encode(dict(updated, active=False)))
            stop(updated)
            raise
    return updated


def dispatch(args):
    if args[0] == 'install' and len(args) == 2:
        install(args[1])
        return report(read_config())
    opted_in()
    try:
        item = read_config()
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
        if args == ['info'] and trusted(ROOT, True) and trusted(ROOT / 'instance'):
            return dict(installed=True, damaged=True, instance=identifier_instance())
        raise
    op = args[0]
    if args == ['recover']:
        if item['active'] and not active(item):
            preflight()
            launch(item)
        return
    if args == ['info']:
        return report(item)
    require(len(args) >= 2 and args[1] == item['revision'], 'Settings changed. Reopen ZeroTier.')
    if op in ('pause', 'resume', 'clear', 'remove') and len(args) == 2:
        if op == 'remove':
            change(item, False, None)
            shutil.rmtree(ROOT)
            return dict(installed=False)
        if op == 'clear':
            # Revoke first, even if a fresh connection is not possible.
            updated = change(item, False, None)
            if item['active']:
                updated = change(updated, True, None)
        else:
            updated = change(item, op == 'resume', item['access'])
        return report(updated)
    if op == 'allow' and len(args) == 5:
        live = report(item)
        require(live['state'] == 'ready', 'Approve the gateway and check its private IPv4 address first.')
        link = device(*args[2:])
        require(link['peer'] != live['node'], 'Choose a different member.')
        _, bridge, lan = lans(link)
        updated = change(item, True, dict(link, bridge=bridge, lan=lan, via=live['ip']))
        return report(updated)
    raise Refused('Unknown ZeroTier action.')


def identifier_instance():
    path = ROOT / 'instance'
    require(path.stat().st_size == 16 and re.fullmatch('[0-9a-f]{16}', path.read_text()),
            'Check the beta instance.')
    return path.read_text()


def main(args):
    try:
        value = dispatch(args)
        if value is not None:
            print(encode(value).decode())
    except Refused as exc:
        sys.exit('ZeroTier · ' + str(exc))
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError,
            sp.SubprocessError, tarfile.TarError):
        sys.exit('ZeroTier · Check connectivity, available resources and the saved beta files.')
