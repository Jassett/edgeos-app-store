"""Small, strict wire format for the ZeroTier beta. No account credentials."""
import ipaddress as ip
import re

VERSION = '0.1.0-beta.3'
PRIVATE = tuple(map(ip.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
TRANSIT = ip.IPv4Network('172.31.255.248/30')
OPTIONS = dict(allowDNS=False, allowDefault=False, allowGlobal=False, allowManaged=False)


class Refused(ValueError):
    """Only these fixed messages can be sent to a terminal."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def identifier(value, size):
    require(isinstance(value, str) and re.fullmatch('[a-f0-9]{%s}' % size, value)
            and int(value, 16) and not value.startswith('ff'), 'Invalid ZeroTier ID.')
    return value


def private_ip(value):
    try:
        addr = ip.IPv4Address(value)
    except ValueError:
        raise Refused('Enter a private IPv4 address.') from None
    require(isinstance(value, str) and str(addr) == value and any(addr in p for p in PRIVATE)
            and addr not in TRANSIT, 'Enter a private IPv4 address outside the transit range.')
    return addr


def device(peer, target, port):
    identifier(peer, 10)
    private_ip(target)
    require(isinstance(port, str) and re.fullmatch('[1-9][0-9]{0,4}', port) and int(port) <= 65535,
            'Enter a service port from 1 to 65535.')
    return dict(peer=peer, target=target, port=port)


def peer_mac(network, node):
    """Standard non-bridged peer MAC, from ZeroTier One 1.16.2 node/MAC.hpp."""
    raw = bytes.fromhex(identifier(network, 16))
    first = (raw[-1] & 254) | 2
    tail = bytes(a ^ b for a, b in zip(bytes.fromhex(identifier(node, 10)), raw[-2:-7:-1]))
    return (bytes([0x32 if first == 0x52 else first]) + tail).hex(':')


def selected_address(row, network, lans):
    """Use one unambiguous IPv4 assignment. Never import routes or DNS."""
    require(isinstance(row, dict) and row.get('id') == network and row.get('type') == 'PRIVATE'
            and row.get('status') == 'OK' and all(row.get(k) is False for k in OPTIONS),
            'Use an approved private network without managed settings.')
    name = row.get('portDeviceName')
    require(isinstance(name, str) and re.fullmatch('zt[a-z0-9]{1,13}', name),
            'Unexpected ZeroTier interface.')
    values = row.get('assignedAddresses')
    require(isinstance(values, list) and 1 <= len(values) <= 32 and
            all(isinstance(s, str) and '/' in s and len(s) <= 64 for s in values),
            'Assign one private IPv4 address in ZeroTier Central.')
    assigned = [ip.ip_interface(s) for s in values]
    choices = [c for c in assigned if c.version == 4]
    require(len(choices) == 1, 'Assign one private IPv4 address in ZeroTier Central.')
    addr = choices[0]
    net = addr.network
    require(any(net.subnet_of(p) for p in PRIVATE) and net.prefixlen <= 30
            and addr.ip not in (net.network_address, net.broadcast_address)
            and not any(net.overlaps(n) for n in (TRANSIT, *lans)),
            'Use a distinct private ZeroTier IPv4 subnet.')
    return name, addr


def layout(addresses, routes, link):
    """Pin one directly connected LAN host. Never target a router or VPN interface."""
    local = set()
    networks = []
    for row in addresses:
        for record in row.get('addr_info', []):
            if record.get('family') != 'inet':
                continue
            addr = ip.IPv4Interface(f"{record['local']}/{record['prefixlen']}")
            local.add(addr.ip)
            if record.get('scope') == 'global':
                networks.append((row['ifname'], addr.network))
    blocked = {str(n) for _, n in networks}
    for r in routes:
        dst = r.get('dst', 'default')
        if dst != 'default' and r.get('type', 'unicast') == 'unicast':
            net = ip.IPv4Network(dst)
            if any(net.subnet_of(p) for p in PRIVATE):
                blocked.add(str(net))
    require(len(blocked) <= 1024, 'Too many local routes for this beta.')
    if link:
        addr = private_ip(link['target'])
        matches = [(dev, net) for dev, net in networks if addr in net]
        require(addr not in local and len(matches) == 1, 'Choose one directly connected LAN device.')
        dev, net = matches[0]
        require(re.fullmatch('br[0-9]{1,5}', dev) and net.prefixlen <= 30
                and addr not in (net.network_address, net.broadcast_address)
                and any(net.subnet_of(p) for p in PRIVATE), 'Choose a device on a private UniFi LAN.')
        return sorted(blocked), dev, str(net)
    return sorted(blocked), '', ''
