"""One private user namespace and one private network. No changes to the host stack."""
import ctypes
import http.client
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess as sp
import sys
import time

from manager import PROXY, lans, run
from policy import OPTIONS, PRIVATE, TRANSIT, Refused, peer_mac, require, selected_address

TOOLS = Path.cwd() / 'tools'
STATE = Path('member')
NS = Path('/proc/self/ns/net')
# Only public UDP endpoints may be contacted by the transport. No local peer
# discovery, UPnP, private controller, loopback mapping or TCP fallback.
NON_PUBLIC = (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
    '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
    '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
)


def write_status(item, state, address=''):
    data = dict(state=state, ip=address, revision=item['revision'], time=time.monotonic())
    path = Path('.status')
    path.write_text(json.dumps(data))
    path.replace('status')


def uplink():
    row, = json.loads(run('ip', '-j', '-4', 'route', 'get', '1.1.1.1'))
    name = row['dev']
    require(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', name)
            and not name.startswith(('lo', 'zt', 'tailscale', 'tun', 'wg', 'wt')),
            'No supported Internet route.')
    return name


def empty_network(interfaces, routes):
    """Some UniFi kernels create dormant tunnel devices in every new network."""
    defaults = {'ip_vti0': 'vti', 'ip6_vti0': 'vti6', 'ip6tnl0': 'ip6tnl'}
    names = set()
    for row in interfaces:
        name = row.get('ifname')
        flags = row.get('flags', [])
        if (name in names or row.get('operstate') != 'DOWN' or row.get('addr_info') != []
                or 'UP' in flags or 'LOWER_UP' in flags or 'master' in row):
            return False
        if name == 'lo':
            if row.get('ifindex') != 1 or 'LOOPBACK' not in flags:
                return False
        elif name not in defaults or row.get('linkinfo', {}).get('info_kind') != defaults[name]:
            return False
        names.add(name)
    return 'lo' in names and routes == []


def transport_ready():
    # Older gateway kernels may not have a main table until pasta adds the
    # first address. Dump all tables and wait for the expected private route.
    routes = json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all'))
    return any(r.get('dst') == 'default' and r.get('dev') == 'underlay'
               and r.get('table', 'main') in ('main', 254)
               and r.get('gateway') == str(TRANSIT[1]) for r in routes)


def isolate(interface):
    # The service starts with DynamicUser and an empty host capability set.
    # Refuse to touch sysctls or filters outside a second, fresh network namespace.
    mapping = Path('/proc/self/uid_map').read_text().split()
    require(len(mapping) == 3 and mapping[0] == '0' and int(mapping[1]) > 0 and mapping[2] == '1'
            and os.geteuid() == 0, 'Private user namespace required.')
    original = NS.stat().st_ino
    parent = os.getpid()
    read, write = os.pipe()
    pid = os.fork()
    if not pid:
        try:
            os.close(write)
            if os.read(read, 1) != b'1' or os.getppid() != parent:
                os._exit(1)
            os.close(read)
            # UID 0 maps only to the dynamic, unprivileged user on the gateway.
            # No inbound port mapping. The host sees ordinary outbound sockets.
            args = [str(TOOLS / 'pasta'), '--runas', '0:0', '--netns', f'/proc/{parent}/ns/net',
                    '--no-netns-quit', '-i', interface, '-f', '-q', '-4', '--no-map-gw',
                    '-t', 'none', '-u', 'none', '-T', 'none', '-U', 'none', '--no-dhcp',
                    '--no-ndp', '--no-dhcpv6', '-a', str(TRANSIT[2]), '-g', str(TRANSIT[1]),
                    '-D', 'none', '-S', 'none', '-n', '30', '-I', 'underlay', '--config-net', '-m', '1500']
            # Some gateway kernels lack close_range. Drop the inherited route
            # watcher and any other non-standard descriptors before exec.
            os.closerange(3, max(map(int, os.listdir('/proc/self/fd'))) + 1)
            os.execv(args[0], args)
        finally:
            os._exit(1)
    os.close(read)
    try:
        # CLONE_NEWNET. os.unshare is not present on Python 3.9 through 3.11.
        require(ctypes.CDLL(None).unshare(0x40000000) == 0 and NS.stat().st_ino != original,
                'Cannot isolate the network.')
        require(empty_network(json.loads(run('ip', '-j', '-d', 'addr', 'show')),
                              json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all'))),
                'Expected an empty private network.')
        for part in ('default', 'all'):
            Path('/proc/sys/net/ipv6/conf', part, 'disable_ipv6').write_text('1')
        Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
        os.environ['XTABLES_LOCKFILE'] = str(Path.cwd() / 'xtables.lock')
        apply_rules(rules(()))
        os.write(write, b'1')
    finally:
        os.close(write)
    for _ in range(50):
        if transport_ready():
            return pid
        time.sleep(0.08)
    raise Refused('Private transport not available.')


def tcp_relay(link):
    """Wait for one private listener. The destination comes only from the saved grant."""
    sender, receiver = socket.socketpair()
    pid = os.fork()
    if pid:
        receiver.close()
        return pid, sender
    try:
        sender.close()
        message, descriptors, flags, _ = socket.recv_fds(receiver, 1, 1)
        if message != b'T' or len(descriptors) != 1 or flags & socket.MSG_CTRUNC:
            os._exit(1)
        receiver.close()
        fd = descriptors[0]
        if fd != 3:
            os.dup2(fd, 3)
            os.close(fd)
        os.set_inheritable(3, True)
        os.execve(PROXY, [str(PROXY), '--connections-max=32', link['target'] + ':' + link['port']],
                  {'LISTEN_FDS':'1', 'LISTEN_PID':str(os.getpid())})
    finally:
        os._exit(1)


def tcp_listener(sender, address):
    # The socket stays in the isolated namespace even after the relay receives
    # it. The host side never listens. Use kernel TCP flow control on both legs.
    with sender, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        # Bound each accepted stream before the handshake. Otherwise 32 idle
        # readers can cause TCP autotuning to consume most of the service budget.
        for option in (socket.SO_SNDBUF, socket.SO_RCVBUF):
            server.setsockopt(socket.SOL_SOCKET, option, 128 * 1024)
        server.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1220)
        server.bind((str(address), 0))
        server.listen(32)
        port = server.getsockname()[1]
        require(socket.send_fds(sender, [b'T'], [server.fileno()]) == 1, 'Cannot pass the private listener.')
        return port


def rules(local, endpoint=None, link=None, network=None, listener=None):
    """Replace only the disposable namespace tables. The policy starts closed."""
    table = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT DROP [0:0]',
             '-A INPUT -i lo -j ACCEPT', '-A OUTPUT -o lo -j ACCEPT',
             '-A INPUT -i underlay -p udp --dport 9993 -j ACCEPT']
    for net in (*NON_PUBLIC, *local):
        table.append(f'-A OUTPUT -o underlay -d {net} -j DROP')
    table.append('-A OUTPUT -o underlay -p udp --sport 9993 -j ACCEPT')
    nat = ['*nat', ':PREROUTING ACCEPT [0:0]', ':INPUT ACCEPT [0:0]',
           ':OUTPUT ACCEPT [0:0]', ':POSTROUTING ACCEPT [0:0]']
    if endpoint:
        dev, addr = endpoint
        table.extend([
            f'-A INPUT -i {dev} -s {addr.network} -d {addr.ip} -p icmp --icmp-type echo-request -j ACCEPT',
            f'-A OUTPUT -o {dev} -d {addr.network} -p icmp --icmp-type echo-reply -j ACCEPT',
        ])
        if link:
            mac = peer_mac(network, link['peer'])
            target, port = link['target'], link['port']
            require(type(listener) is int and 1024 <= listener <= 65535, 'No private listener.')
            source = f'-i {dev} -m mac --mac-source {mac} -s {addr.network}'
            table.extend([
                f'-A INPUT {source} -d {addr.ip} -p tcp --dport {listener} -m conntrack'
                f' --ctorigdst {target} --ctorigdstport {port} -j ACCEPT',
                f'-A OUTPUT -o {dev} -s {addr.ip} -d {addr.network} -p tcp --sport {listener}'
                ' -m conntrack --ctstate ESTABLISHED -j ACCEPT',
                f'-A FORWARD {source} -o underlay -d {target} -p udp --dport {port} -j ACCEPT',
                f'-A FORWARD -i underlay -o {dev} -s {target} -d {addr.network} -p udp'
                f' --sport {port} -m conntrack --ctstate ESTABLISHED -j ACCEPT',
            ])
            nat.extend([
                f'-A PREROUTING {source} -d {target} -p tcp --dport {port} -j REDIRECT --to-ports {listener}',
                f'-A POSTROUTING -o underlay -s {addr.network} -d {target} -p udp --dport {port} -j MASQUERADE',
            ])
    return '\n'.join([*table, 'COMMIT', *nat, 'COMMIT', ''])


def apply_rules(data):
    sp.run(['iptables-legacy-restore', '-w', '3'], input=data, text=True, timeout=6, check=True)


def api(path, body=None):
    # An explicit loopback connection never follows a redirect or uses proxy settings.
    token = (STATE / 'authtoken.secret').read_text().strip()
    connection = http.client.HTTPConnection('127.0.0.1', 9993, timeout=2)
    try:
        connection.request('GET' if body is None else 'POST', path,
                           None if body is None else json.dumps(body).encode(),
                           {'X-ZT1-AUTH': token, 'Content-Type': 'application/json'})
        response = connection.getresponse()
        require(response.status == 200, 'Agent unavailable.')
        data = response.read(128*1024 + 1)
        require(len(data) <= 128*1024, 'Agent response too large.')
        return json.loads(data)
    finally:
        connection.close()


def start_agent(item, credentials):
    STATE.mkdir(mode=0o700)
    identity = (credentials / 'identity.secret').read_text()
    (STATE / 'identity.secret').write_text(identity)
    (STATE / 'local.conf').write_text(json.dumps({'settings': {
        'portMappingEnabled': False, 'allowSecondaryPort': False, 'allowTcpFallbackRelay': False,
        'allowManagementFrom': ['127.0.0.1/32'], 'primaryPort': 9993}}))
    networks = STATE / 'networks.d'
    networks.mkdir(mode=0o700)
    (networks / (item['network'] + '.local.conf')).write_text(''.join(k+'=0\n' for k in OPTIONS))
    child = sp.Popen(['setpriv', '--bounding-set=-all,+net_admin', '--inh-caps=-all', '--no-new-privs',
                      TOOLS / 'zerotier-one', '-U', STATE.absolute()],
                     stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    for _ in range(80):
        require(child.poll() is None, 'ZeroTier stopped.')
        try:
            response = api('/status')
            require(response.get('address') == identity[:10], 'Incorrect agent identity.')
            break
        except (ConnectionError, FileNotFoundError):
            time.sleep(0.1)
    else:
        raise Refused('Agent did not start.')
    api('/network/' + item['network'], OPTIONS)
    return child


def inspect(network, blocked, link=None):
    rows = api('/network')
    require(isinstance(rows, list) and len(rows) == 1 and rows[0].get('id') == network,
            'Unexpected network membership.')
    row = rows[0]
    if row.get('status') == 'ACCESS_DENIED':
        return 'approval', None
    if row.get('status') != 'OK':
        return 'connecting', None
    if row.get('type') != 'PRIVATE':
        return 'private-only', None
    try:
        endpoint = selected_address(row, network, blocked)
    except ValueError:
        return 'address', None
    if link and str(endpoint[1].ip) != link['via']:
        return 'changed', None
    return 'ready', endpoint


def watch_links():
    # Keep one read-only route notification socket opened before isolating the worker.
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, socket.NETLINK_ROUTE)
    s.bind((0, 0x01 | 0x10 | 0x40))  # link, IPv4 interface address and route
    return s


def changed(packet, index, targets):
    """Stop forwarding if the selected LAN goes away or its route changes."""
    offset = 0
    while offset < len(packet):
        size, kind, _, _, _ = struct.unpack_from('=IHHII', packet, offset)
        require(16 <= size <= len(packet)-offset, 'Truncated route event.')
        body = packet[offset+16:offset+size]
        offset += (size+3) & ~3
        if kind in (16, 17):  # RTM_NEWLINK / RTM_DELLINK
            _, _, _, dev, flags, _ = struct.unpack_from('=BBHiII', body)
            if dev == index and (kind == 17 or not flags & 1):
                return True
        if kind not in (20, 21, 24, 25) or body[0] != socket.AF_INET:
            continue
        address = kind in (20, 21)
        pos = 8 if address else 12
        if not address and body[1] == 0:
            continue
        while pos < len(body):
            length, key = struct.unpack_from('=HH', body, pos)
            require(4 <= length <= len(body)-pos, 'Invalid route event.')
            if key == 1 or (address and key == 2):
                net = ip.IPv4Network((body[pos+4:pos+length], body[1]), strict=False)
                if any(net.overlaps(target) for target in targets):
                    return True
            pos += (length+3) & ~3
    return False


def supervise():
    credentials = Path(os.environ['CREDENTIALS_DIRECTORY'])
    item = json.loads((credentials / 'settings.json').read_text())
    require(item['active'], 'Paused.')
    link, network = item['access'], item['network']
    listener = watch_links()
    nets, bridge, _ = lans(link)
    index = socket.if_nametoindex(bridge) if link else 0
    local = [str(ip.IPv4Address(v['local'])) for row in json.loads(run('ip', '-j', '-4', 'addr'))
             for v in row['addr_info'] if v['family'] == 'inet']
    blocked = [ip.IPv4Network(n) for n in nets]
    relay, sender = tcp_relay(link) if link else (None, None)
    transport = isolate(uplink())
    apply_rules(rules(local))
    agent = start_agent(item, credentials)
    previous = None
    while agent.poll() is None and not os.waitpid(transport, os.WNOHANG)[0]:
        require(not relay or not os.waitpid(relay, os.WNOHANG)[0], 'The private TCP relay stopped.')
        state, endpoint = inspect(network, blocked, link)
        if endpoint != previous:
            apply_rules(rules(local))
            if previous:
                # A changed or revoked assignment needs a clean namespace and conntrack.
                write_status(item, state if endpoint is None else 'changed')
                raise Refused('ZeroTier assignment changed.')
            if endpoint:
                dev, addr = endpoint
                run('ip', 'addr', 'add', str(addr), 'dev', dev)
                run('ip', 'link', 'set', dev, 'up')
                port = tcp_listener(sender, addr.ip) if link else None
                apply_rules(rules(local, endpoint, link, network, port))
            previous = endpoint
        write_status(item, state, str(endpoint[1].ip) if endpoint else '')
        # While awaiting approval the controller subnet is unknown. A new
        # private route can invalidate the snapshot taken before isolation.
        targets = [endpoint[1].network] if endpoint else list(PRIVATE)
        if link:
            targets.append(ip.IPv4Network(link['target']))
        deadline = time.monotonic() + (8 if endpoint else 2)
        while time.monotonic() < deadline:
            if not select.select([listener], [], [], max(0, deadline - time.monotonic()))[0]:
                break
            packet, _, flags, source = listener.recvmsg(65536)
            if source[0] == 0 and (flags & socket.MSG_TRUNC or changed(packet, index, targets)):
                raise Refused('The network changed. Check the saved LAN access.')
    raise Refused('The isolated service stopped.')
