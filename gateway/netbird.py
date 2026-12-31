"""NetBird lifecycle. The controller owns routes and policies. No host DNS or route writes."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path('/data/ucg-fiber')
CONFIG = ROOT / 'apps/netbird.json'
STATE = ROOT / 'nb'
UNIT = 'ucgf-app-netbird.service'
BINARY = ROOT / 'current/netbird'
PRIVATE = Path('/run/ucgf-netbird')
USER = 65534
CLOUD = 'https://api.netbird.io:443'
PORTS = (
    ('127.0.0.1', 11080, socket.SOCK_STREAM),
    ('0.0.0.0', 51831, socket.SOCK_DGRAM),
    ('127.0.0.1', 15053, socket.SOCK_STREAM),
    ('127.0.0.1', 15053, socket.SOCK_DGRAM),
)
CONFLICT = 'Another NetBird installation or preview exists. Leave it in place until you have local access.'


class Refused(ValueError):
    """Only these messages are safe for the console."""


def require(ok, message):
    if not ok:
        raise Refused(message)


def management_url(raw):
    message = 'Enter a trusted HTTPS server such as https://netbird.example.org with an optional port.'
    require(isinstance(raw, str) and 0 < len(raw) <= 300 and raw.isascii() and raw.isprintable()
            and not any(c in raw for c in ' @?#%\\'), message)
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise Refused(message) from None
    require(parts.scheme == 'https' and host and parts.path in ('', '/')
            and (port is None or 1 <= port <= 65535), message)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        require(len(host) <= 253 and not re.fullmatch(r'[.0-9]+', host)
                and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', item)
                        for item in host.split('.')), message)
    else:
        require(not (address.is_unspecified or address.is_multicast or address.is_link_local
                     or address.is_loopback or getattr(address, 'ipv4_mapped', None)), message)
        if address.version == 6:
            host = '[' + host + ']'
    authority = host + (f':{port}' if port is not None else '')
    require(parts.netloc.lower() == authority, message)
    return 'https://' + host + ':' + str(port or 443)


def setup_key(raw):
    require(isinstance(raw, str) and re.fullmatch('[a-zA-Z0-9._-]{8,256}', raw),
            'Use a valid one-off NetBird setup key.')
    return raw


def check_ports():
    for ip, port, kind in PORTS:
        with socket.socket(socket.AF_INET, kind) as probe:
            try:
                if kind == socket.SOCK_STREAM:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind((ip, port))
                if kind == socket.SOCK_STREAM:
                    probe.listen(1)
            except OSError:
                raise Refused(f'Port {port} is busy. The existing listener was left alone.') from None


def conflicts():
    for name in ('/run/netbird.sock', '/run/uas-netbird-preview', '/var/lib/netbird/default.json',
                 '/etc/netbird/config.json'):
        require(not os.path.lexists(name), CONFLICT)
    for unit in ('netbird', 'uas-netbird-preview'):
        state = sp.run(['systemctl', 'is-active', unit], capture_output=True, timeout=5, text=True)
        require(state.stdout.strip() in ('inactive', 'unknown', 'failed'), CONFLICT)
    for entry in Path('/proc').glob('[0-9]*/comm'):
        try:
            if entry.read_bytes().strip() == b'netbird' and (entry.parent/'ns/net').samefile('/proc/self/ns/net'):
                raise Refused(CONFLICT)
        except (FileNotFoundError, ProcessLookupError):
            pass
    check_ports()


def read(path, limit, owner=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        s = os.fstat(stream.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_size <= limit
                and (owner is None or (s.st_uid == owner and not s.st_mode & 0o077 and s.st_nlink == 1)),
                'Check NetBird file ownership and permissions.')
        data = stream.read(limit + 1)
        require(len(data) <= limit, 'Unexpected NetBird settings size.')
        return json.loads(data)


def settings(path):
    item = read(path, 2048)
    if item is None:
        return None
    message = 'Invalid NetBird settings. Check the saved profile.'
    require(isinstance(item, dict) and set(item) == {'server', 'routing', 'state', 'revision'}
            and item['state'] in ('linking', 'ready', 'paused')
            and type(item['routing']) is bool and isinstance(item['revision'], str)
            and re.fullmatch('[a-f0-9]{32}', item['revision'])
            and management_url(item['server']) == item['server'], message)
    return item


def write(value):
    with tempfile.NamedTemporaryFile('w', dir=CONFIG.parent, delete=False) as f:
        json.dump(value, f, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, CONFIG)


def verify_state():
    s = STATE.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == USER and stat.S_IMODE(s.st_mode) == 0o700,
            'Invalid NetBird state directory. No changes were made.')


def guard(profile, routing, server):
    """Never start a saved profile with broader permissions than the selected role."""
    flags = dict(DisableClientRoutes=True, DisableServerRoutes=not routing, DisableDNS=True,
                 BlockInbound=not routing, ServerSSHAllowed=False, ServerVNCAllowed=False,
                 RemoteJobsAllowed=False, NetworkMonitor=False)
    require(isinstance(profile, dict) and all(profile.get(k) is value for k, value in flags.items())
            and profile.get('WgPort') == 51831 and profile.get('CustomDNSAddress') == '127.0.0.1:15053'
            and not profile.get('DisableFirewall') and not profile.get('DisableAutoConnect')
            and not profile.get('LocalMetricsEnabled'),
            'Unexpected NetBird permissions. Pause and check the profile.')
    url = profile.get('ManagementURL')
    require(isinstance(url, dict) and url.get('Scheme') == 'https'
            and isinstance(url.get('Host'), str)
            and not any(value for field, value in url.items() if field not in ('Host', 'Scheme'))
            and management_url('https://' + url['Host']) == server,
            'NetBird management server changed. Check the profile.')


def validate_profile(item, root=STATE):
    guard(read(root/'default.json', 256*1024, USER), item['routing'], item['server'])


def start(item):
    require(os.geteuid() == USER and os.getegid() == USER and Path.cwd() == PRIVATE,
            'NetBird must run in its private service.')
    if not item or item['state'] == 'paused':
        return
    pending = item['state'] == 'linking'
    # A power loss or a killed terminal must not resume an unconfirmed enrollment.
    if pending and os.path.lexists(PRIVATE/'default.json'):
        return
    if not pending:
        validate_profile(item, PRIVATE)
    sock = PRIVATE/'client.sock'
    if os.path.lexists(sock):
        require(stat.S_ISSOCK(sock.lstat().st_mode), 'Unexpected NetBird control socket.')
        sock.unlink()
    args = ['/run/ucgf-netbird-client', '--daemon-addr', 'unix://'+str(sock), '--log-file', 'console',
            '--log-level', 'error', 'service', 'run', '--config', str(PRIVATE/'default.json'),
            '--disable-profiles', '--disable-update-notifications']
    if pending:
        args = ['/usr/bin/timeout', '--kill-after=3', '65', *args]
    os.execv(args[0], args)


def system(action):
    sp.run(['systemctl', action, UNIT], check=True, timeout=32, stdout=sp.DEVNULL, stderr=sp.DEVNULL)


def cli(*args, key=None, timeout=6):
    sock = STATE/'client.sock'
    s = sock.lstat()
    require(stat.S_ISSOCK(s.st_mode) and s.st_uid == USER, 'Unexpected NetBird control socket.')
    # The setup key is read directly from the pipe. Never put it in argv, the environment or a file.
    env = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME='/run', NB_DISABLE_SSH_CONFIG='true',
               GOMAXPROCS='2', GOMEMLIMIT='48MiB')
    command = [str(BINARY), '--daemon-addr', 'unix://' + str(sock), '--log-file', 'console',
               '--log-level', 'error', *args]
    if key is not None:
        command += ['--setup-key-file', '/dev/stdin']
    result = sp.run(command, input=key.encode() if key else b'', env=env, stdout=sp.PIPE,
                    stderr=sp.DEVNULL, timeout=timeout)
    require(result.returncode == 0, 'NetBird could not complete the request. Check the server, certificate and key.')
    return result.stdout


def connected(*, for_display=False):
    data = json.loads(cli('status', '--json'))
    linked = data['management']['connected']
    require(type(linked) is bool, 'Invalid NetBird connection status.')
    state = data.get('daemonStatus')
    if state in ('NeedsLogin', 'LoginFailed', 'SessionExpired', 'Disconnected', 'Idle'):
        linked = False
    if for_display and linked:
        # Management can accept enrollment before the signal stream is ready.
        # Keep that login check independent of the live connection display.
        require('daemonStatus' not in data or state in ('Connected', 'Connecting'),
                'Invalid NetBird daemon status.')
        signal = data['signal']['connected'] if 'signal' in data else True
        require(type(signal) is bool, 'Invalid NetBird signal status.')
        with socket.create_connection(('127.0.0.1', 11080), timeout=1):
            linked = state != 'Connecting' and signal
    # Some clients omit counters until peers have been discovered.
    peers = data.get('peers')
    count = peers.get('connected') if isinstance(peers, dict) else None
    if type(count) is not int or count < 0:
        count = None
    return linked, state, count


def wait_ready(*, online=False):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        try:
            linked = connected()[0]
            if not online or linked:
                return
        except (OSError, ValueError, sp.SubprocessError, KeyError, TypeError):
            pass
        time.sleep(.25)
    raise Refused('NetBird did not connect. Check the server, peer approval and setup key.')


def info(item):
    reply = dict(state='unlinked', revision='', routing=False, server='', status='Not linked')
    if not item:
        return reply
    reply.update(item)
    if item['state'] == 'paused':
        reply['status'] = 'Paused'
    elif item['state'] == 'linking':
        reply['status'] = 'Setup interrupted'
    else:
        reply['status'] = 'Unavailable'
        try:
            validate_profile(item)
            ok, state, count = connected(for_display=True)
            if ok:
                reply['status'] = 'Connected'
                reply['peers'] = count
            elif state in ('NeedsLogin', 'LoginFailed', 'SessionExpired'):
                reply['status'] = 'Check sign-in or approval'
            else:
                reply['status'] = 'Reconnecting'
        except (OSError, ValueError, KeyError, TypeError, sp.SubprocessError):
            pass
    return reply


def reset():
    system('stop')
    verify_state()
    write(None)
    require(shutil.rmtree.avoids_symlink_attacks, 'This platform cannot safely remove the peer.')
    shutil.rmtree(STATE)
    STATE.mkdir(mode=0o700)
    os.chown(STATE, USER, USER)
    system('start')


def enroll(server, routing, key):
    conflicts()
    require(not any(STATE.iterdir()), 'Peer files already exist. Clear the previous local profile first.')
    item = dict(server=server, routing=routing, state='linking', revision=secrets.token_hex(16))
    write(item)
    try:
        system('restart')
        wait_ready()
        cli('up', '--no-browser', '--management-url', server, '--hostname', 'unifi-gateway',
            '--disable-client-routes', '--disable-dns', '--allow-server-ssh=false',
            '--allow-server-vnc=false', '--allow-remote-jobs=false', '--network-monitor=false',
            '--wireguard-port', '51831', '--dns-resolver-address', '127.0.0.1:15053',
            '--disable-server-routes='+str(not routing).lower(), '--block-inbound='+str(not routing).lower(),
            key=key, timeout=35)
        wait_ready(online=True)
        validate_profile(item)
    except BaseException:
        reset()
        raise
    item['state'] = 'ready'
    write(item)
    system('restart')
    wait_ready(online=True)
    return info(item)


def commit_profile(profile):
    # The daemon is stopped. Replace only this private profile, never a symlink.
    with tempfile.NamedTemporaryFile('w', dir=STATE, delete=False) as f:
        json.dump(profile, f)
        os.fchown(f.fileno(), USER, USER)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, STATE/'default.json')


def change_role(old):
    """Update the two native policy flags together and keep the peer identity."""
    require(old and old['state'] == 'ready', 'Resume NetBird before changing its role.')
    validate_profile(old)
    system('stop')
    before = None
    try:
        verify_state()
        conflicts()
        before = read(STATE/'default.json', 256*1024, USER)
        guard(before, old['routing'], old['server'])
        item = dict(old, routing=not old['routing'], revision=secrets.token_hex(16))
        commit_profile(dict(before, DisableServerRoutes=old['routing'], BlockInbound=old['routing']))
        write(item)
        system('start')
        wait_ready()
        validate_profile(item)
    except BaseException:
        system('stop')
        if before is not None:
            commit_profile(before)
        write(old)
        system('start')
        raise
    return info(item)


def request(action, old, req):
    require(isinstance(req, dict) and req.get('revision') == (old['revision'] if old else ''),
            'NetBird changed. Reopen its menu.')
    if action == 'link':
        require(not old and set(req) == {'revision','server','routing','key'}
                and type(req['routing']) is bool, 'Check NetBird setup or clear the previous peer.')
        return enroll(management_url(req['server']), req['routing'], setup_key(req['key']))
    require(old and set(req) == {'revision'}, 'Open NetBird settings again.')
    if action == 'role':
        return change_role(old)
    if action == 'clear':
        reset()
        return info(None)
    require((action, old['state']) in (('pause', 'ready'), ('resume', 'paused')),
            'Reopen NetBird and check its current state.')
    if action == 'resume':
        conflicts()
        validate_profile(old)
    item = dict(old, state='paused' if action == 'pause' else 'ready', revision=secrets.token_hex(16))
    write(item)
    try:
        system('restart')
        if action == 'resume':
            wait_ready()
    except BaseException:
        if action == 'resume':
            write(old)
            system('restart')
        raise
    return info(item)


def trial():
    """Smoke-test a fresh daemon in the installer's private, loopback-only namespace."""
    root = Path.cwd()
    client = root / 'netbird'
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        folder = Path(tmp)
        sock = folder / 'client.sock'
        env = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME=tmp,
                   NB_STATE_DIR=tmp, NB_RUNTIME_DIR=tmp, NB_USE_NETSTACK_MODE='true',
                   NB_ENABLE_LOCAL_FORWARDING='false', NB_DISABLE_SSH_CONFIG='true',
                   NB_DISABLE_NAT_MAPPER='true', NB_DISABLE_EBPF_WG_PROXY='true',
                   NB_SOCKS5_LISTENER_ADDRESS='127.0.0.1', NB_SOCKS5_LISTENER_PORT='11080',
                   GOMAXPROCS='2', GOMEMLIMIT='48MiB')
        command = [str(client), '--daemon-addr', 'unix://'+str(sock), '--log-file', 'console',
                   '--log-level', 'error']
        args = [*command, 'service', 'run', '--config', str(folder/'default.json'),
                '--disable-profiles', '--disable-update-notifications']
        with sp.Popen(args, env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL) as process:
            try:
                for _ in range(40):
                    if process.poll() is not None:
                        break
                    if sock.is_socket():
                        status = sp.run([*command, 'status', '--json'], env=env, capture_output=True, timeout=4)
                        if status.returncode == 0:
                            data = json.loads(status.stdout)
                            require(data['management']['connected'] is False
                                    and data['daemonStatus'] == 'NeedsLogin',
                                    'Expected a new NetBird peer.')
                            return
                    time.sleep(.2)
                raise Refused('The isolated NetBird check failed. No account was linked.')
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except sp.TimeoutExpired:
                    process.kill()


def main(args):
    action = args[0]
    if action == 'trial':
        trial()
        return
    if action == 'run':
        start(settings(Path(args[1])))
        return
    if action in ('--check', 'install'):
        settings(Path(args[1]))
        if action == 'install':
            conflicts()
        return
    verify_state()
    item = settings(CONFIG)
    if action == 'startup':
        if item and item['state'] != 'paused':
            conflicts()
        return
    if action == 'health':
        if item and item['state'] == 'ready':
            validate_profile(item)
            wait_ready()
        return
    if action == 'status':
        print('NetBird · ' + info(item)['status'])
        return
    if action == 'info':
        result = info(item)
    else:
        data = sys.stdin.buffer.read(2049)
        require(len(data) <= 2048, 'Invalid NetBird request.')
        result = request(action, item, json.loads(data))
    print(json.dumps(result))


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main(sys.argv[1:])
    except Refused as exc:
        sys.exit('NetBird · '+str(exc))
    except (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, sp.SubprocessError):
        sys.exit('NetBird · Check the service, local peer files and network connection.')
