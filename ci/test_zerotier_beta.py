"""Verify the separate beta without a controller, credentials or privileges."""
from copy import deepcopy
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

import zerotier_beta as check

sys.path.insert(0, str(check.ci.ROOT / 'beta/zerotier'))
import manager
import policy
import worker

NETWORK = '0123456789abcdef'
PEER = '123456789a'
ASSIGNMENT = '192.168.241.8/24'
ROW = dict(id=NETWORK, type='PRIVATE', status='OK', portDeviceName='ztlab1',
           assignedAddresses=[ASSIGNMENT], **policy.OPTIONS)
LINK = dict(peer=PEER, port='8123', target='10.1.2.3', via='192.168.241.8')


class Archive(unittest.TestCase):
    def test_deterministic_separate_archive_and_pin(self):
        tag, expected = check.sources()
        name, body, pin = check.builder.build()
        self.assertEqual('zerotier-v' + policy.VERSION, tag)
        self.assertEqual(expected[name], body)
        self.assertEqual(hashlib.sha256(body).hexdigest(), pin)
        with patch.object(check.updates, 'ZEROTIER_BETAS', {}), self.assertRaises(ValueError):
            check.sources()

    def test_only_exact_prerelease_assets(self):
        tag, expected = check.sources()
        assets = [dict(id=i, name=k, state='uploaded', size=len(v),
                       digest='sha256:' + hashlib.sha256(v).hexdigest(),
                       browser_download_url=check.ci.notes.REPO + '/releases/download/' + tag + '/' + k)
                  for i, (k, v) in enumerate(expected.items())]
        base = dict(tag_name=tag, prerelease=True, draft=False, body='Test notes', assets=assets)
        row = deepcopy(base)

        def api(path, binary):
            if not binary:
                self.assertEqual('/releases/tags/' + tag, path)
                return json.dumps(row)
            return list(expected.values())[int(path.split('/')[-1])]

        check.published(tag, expected, api)
        for change in (dict(prerelease=False), dict(draft=True), dict(body=' '),
                       dict(tag_name='v1.8.0'), dict(assets=assets[1:])):
            row = dict(base, **change)
            with self.assertRaises(ValueError):
                check.published(tag, expected, api)
        for change in (dict(digest='sha256:'+'0'*64), dict(id=1), dict(state='replaced'),
                       dict(browser_download_url='https://example.org/other.zip')):
            row = deepcopy(base)
            row['assets'][0].update(change)
            with self.assertRaises(ValueError):
                check.published(tag, expected, api)


class Policy(unittest.TestCase):
    def test_exact_peer_and_service(self):
        self.assertEqual(policy.peer_mac(NETWORK, PEER), 'ee:df:9f:df:1f:df')
        self.assertTrue(policy.peer_mac(NETWORK[:-2] + '52', PEER).startswith('32:'))
        for bad in ('', 'ff00000000', '0'*10, PEER+'\n', '42'*6, '0;exit'):
            with self.assertRaises(ValueError):
                policy.device(bad, LINK['target'], '443')
        for bad in ('0','65536','-1','1/2','080','443 -j ACCEPT',443):
            with self.assertRaises(ValueError):
                policy.device(PEER, LINK['target'], bad)
        for target in ('0.0.0.0', '8.8.8.8', '127.1.2.3', '100.64.1.1', '224.0.0.1',
                       '172.31.255.250', '198.18.1.1', '10.0.0.1/32', 'fe80::4'):
            with self.assertRaises(ValueError):
                policy.device(PEER, target, '443')

    def test_only_one_approved_private_address(self):
        expected = 'ztlab1', ip.ip_interface(ASSIGNMENT)
        self.assertEqual(policy.selected_address(ROW, NETWORK, []), expected)
        self.assertEqual(policy.selected_address(dict(ROW, assignedAddresses=[ASSIGNMENT,'fd00::a/64']),
                                                 NETWORK, []), expected)
        for change in (dict(id='1'*16), dict(type='PUBLIC'), dict(status='ACCESS_DENIED'),
                       dict(portDeviceName='br0'), dict(portDeviceName='zt0 -j ACCEPT'),
                       *({k:True} for k in policy.OPTIONS)):
            with self.assertRaises(ValueError):
                policy.selected_address(dict(ROW, **change), NETWORK, [])
        for values in ([], [ASSIGNMENT]*2, ['10.0.0.1/7'], ['10.1.2.255/24'], ['10.2.1.0/24'],
                       ['172.31.255.20/24'], ['8.8.8.7/24'], ['fd00::1/64'], ['10.2.1.8/32']):
            with self.assertRaises(ValueError):
                policy.selected_address(dict(ROW, assignedAddresses=values), NETWORK, [])
        with self.assertRaises(ValueError):
            policy.selected_address(ROW, NETWORK, [ip.ip_network('192.168.241.122/32')])

    def test_local_attached_device_only(self):
        lan = dict(ifname='br5',addr_info=[dict(family='inet',local='10.1.2.1',prefixlen=24,scope='global')])
        routes = [dict(dst='default'), dict(dst='172.18.14.0/24')]
        networks, bridge, subnet = policy.layout([lan], routes, LINK)
        self.assertEqual((bridge,subnet),('br5','10.1.2.0/24'))
        self.assertIn('172.18.14.0/24', networks)
        for target in ('10.1.2.0','10.1.2.1','10.1.2.255','10.12.3.4'):
            with self.assertRaises(ValueError):
                policy.layout([lan], routes, dict(LINK, target=target))
        for rows in ([lan,lan], [dict(lan, ifname='tailscale0')], [dict(lan,ifname='eth0')]):
            with self.assertRaises(ValueError):
                policy.layout(rows,routes,LINK)

    def test_policy_is_closed_before_authorization(self):
        for endpoint in (None, policy.selected_address(ROW, NETWORK, [])):
            rules = worker.rules(['198.51.100.3'], endpoint)
            self.assertIn(':FORWARD DROP', rules)
            self.assertNotIn('-A FORWARD', rules)
            self.assertNotIn('MASQUERADE', rules)
            self.assertIn('-d 198.51.100.3 -j DROP', rules)
        for invalid in (None, -1, 0, '1199', 65536):
            with self.assertRaises(policy.Refused):
                worker.rules([], endpoint, LINK, NETWORK, invalid)
        table = worker.rules([], endpoint, LINK, NETWORK, 41120)
        forward = [line for line in table.splitlines() if line.startswith('-A FORWARD -i ztlab1')]
        self.assertEqual(len(forward), 1)
        self.assertIn('-o underlay -d 10.1.2.3 -p udp --dport 8123 -j ACCEPT', forward[0])
        ingress, = [line for line in table.splitlines() if line.startswith('-A PREROUTING -i ztlab1')]
        self.assertIn('-d 10.1.2.3 -p tcp --dport 8123 -j REDIRECT --to-ports 41120', ingress)
        allow, = [line for line in table.splitlines() if line.startswith('-A INPUT -i ztlab1') and '-p tcp' in line]
        self.assertIn('-d 192.168.241.8 -p tcp --dport 41120', allow)
        self.assertIn('--ctorigdst 10.1.2.3 --ctorigdstport 8123 -j ACCEPT', allow)
        for line in (forward[0],ingress,allow):
            self.assertIn('--mac-source '+policy.peer_mac(NETWORK,PEER), line)
        self.assertEqual(table.count('--ctstate ESTABLISHED'), 2)

    @unittest.skipUnless(sys.platform == 'linux', 'Descriptor passing on Linux')
    def test_listener_passes_one_local_socket(self):
        a, b = socket.socketpair()
        with a, b:
            port = worker.tcp_listener(a, '127.0.0.1')
            message, fds, _, _ = socket.recv_fds(b, 1, 1)
            self.assertEqual((message, len(fds)), (b'T', 1))
            with socket.socket(fileno=fds[0]) as listener:
                self.assertEqual(listener.getsockname(),('127.0.0.1', port))
                self.assertTrue(listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN))
                self.assertEqual(listener.getsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG),1220)
                for option in (socket.SO_SNDBUF, socket.SO_RCVBUF):
                    self.assertLessEqual(listener.getsockopt(socket.SOL_SOCKET, option), 256*1024)

    @unittest.skipUnless(sys.platform == 'linux' and manager.PROXY.is_file(), 'Linux systemd socket proxy')
    def test_relay_transfers_both_directions_on_loopback(self):
        with socket.create_server(('127.0.0.1', 0)) as service:
            service.settimeout(4)
            pid, sender = worker.tcp_relay(dict(target='127.0.0.1',port=str(service.getsockname()[1])))
            try:
                port = worker.tcp_listener(sender,'127.0.0.1')
                with socket.create_connection(('127.0.0.1', port), timeout=4) as member:
                    member.sendall(b'hello')
                    connection, _ = service.accept()
                    with connection:
                        connection.settimeout(4)
                        self.assertEqual(connection.recv(5, socket.MSG_WAITALL), b'hello')
                        connection.sendall(b'world')
                        self.assertEqual(member.recv(5, socket.MSG_WAITALL), b'world')
            finally:
                sender.close()
                if not os.waitpid(pid, os.WNOHANG)[0]:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)

    def test_public_revoked_ambiguous_and_reassigned(self):
        for row, expected in ((dict(ROW,type='PUBLIC'),'private-only'),
                              (dict(ROW,status='ACCESS_DENIED'),'approval'),
                              (dict(ROW,assignedAddresses=[]),'address'),
                              (dict(ROW,assignedAddresses=['192.168.241.9/24']),'changed')):
            with patch.object(worker,'api',return_value=[row]):
                self.assertEqual(worker.inspect(NETWORK,[],LINK), (expected,None))
        for rows in ([], [ROW,ROW], [dict(ROW,id='a'*16)]):
            with patch.object(worker,'api',return_value=rows), self.assertRaises(ValueError):
                worker.inspect(NETWORK, [], LINK)

    def test_no_host_namespace_modification(self):
        for mapping in ('0 0 4294967295', '0 0 1', '0 1000 2', '1 1000 1', ''):
            with patch.object(Path,'read_text',return_value=mapping), patch.object(os,'fork') as fork:
                with self.assertRaises(policy.Refused):
                    worker.isolate('wan')
                fork.assert_not_called()

    def test_only_dormant_kernel_tunnels_in_a_fresh_namespace(self):
        lo = dict(ifname='lo', ifindex=1, flags=['LOOPBACK'], operstate='DOWN', addr_info=[])
        tunnels = [dict(ifname=dev, flags=['NOARP'], operstate='DOWN', addr_info=[],
                        linkinfo=dict(info_kind=kind)) for dev, kind in
                   [('ip_vti0','vti'), ('ip6_vti0','vti6'), ('ip6tnl0','ip6tnl')]]
        for count in range(4):
            self.assertTrue(worker.empty_network([lo, *tunnels[:count]], []))
        for device in [lo, *tunnels]:
            for change in (dict(operstate='UP'), dict(flags=['UP']), dict(master='br0'),
                           dict(addr_info=[dict(local='10.1.1.1')]), dict(ifname='br0')):
                rows = [dict(row, **change) if row is device else row for row in [lo, *tunnels]]
                self.assertFalse(worker.empty_network(rows, []))
        self.assertFalse(worker.empty_network([lo, dict(tunnels[0],linkinfo={'info_kind':'veth'})], []))
        self.assertFalse(worker.empty_network([lo,lo], []))
        self.assertFalse(worker.empty_network(tunnels, []))
        self.assertFalse(worker.empty_network([lo], [{'dst': 'default'}]))

    def test_transport_waits_for_the_private_gateway_on_an_empty_kernel_table(self):
        route=dict(dst='default', dev='underlay', gateway=str(policy.TRANSIT[1]))
        for rows, expected in (([],False), ([dict(route,dev='other')],False),
                               ([dict(route,gateway='192.0.2.1')],False),
                               ([dict(route,table=100)],False), ([route],True),
                               ([dict(route,table='main')],True)):
            with patch.object(worker,'run',return_value=json.dumps(rows)) as run:
                self.assertEqual(worker.transport_ready(), expected)
                run.assert_called_once_with('ip','-j','-4','route','show','table','all')

    def test_route_notifications(self):
        def msg(kind, payload):
            return struct.pack('=IHHII',len(payload)+16,kind,0,0,0) + payload
        def route(address, size=32):
            return msg(24,bytes([socket.AF_INET,size])+bytes(10)+struct.pack('=HH',8,1)+socket.inet_aton(address))
        targets = [ip.ip_network(LINK['target'])]
        other = route('10.1.3.0',24)
        self.assertFalse(worker.changed(other,1,targets))
        self.assertTrue(worker.changed(other+route('10.1.2.0',24),1,targets))
        self.assertTrue(worker.changed(msg(17,struct.pack('=BBHiII',0,0,0,1,0,0)),1,targets))
        with self.assertRaises(ValueError):
            worker.changed(other[:-1],1,targets)


class Manager(unittest.TestCase):
    def test_identity_helper_mounts_only_inside_a_temporary_runtime_directory(self):
        secret = 'a'*10 + ':0:' + 'b'*128 + ':' + 'c'*128
        with patch.object(manager, 'run', return_value=secret) as command:
            self.assertEqual(manager.create_identity('/tmp/agent'), secret)
        args = command.call_args.args
        name, = (x.split('=', 1)[1] for x in args if x.startswith('RuntimeDirectory='))
        self.assertRegex(name, r'^uas-zt-key-[0-9a-f]{16}$')
        self.assertIn('RuntimeDirectoryMode=0700', args)
        self.assertIn('PrivateNetwork=yes', args)
        self.assertIn(f'BindReadOnlyPaths=/tmp/agent:/run/{name}/zerotier-one', args)
        self.assertIn(f'/run/{name}/zerotier-one', args)
        self.assertNotIn(secret, ' '.join(args))

    def test_worker_mounts_belong_to_its_runtime_directory(self):
        item = dict(active=True, access=None, instance='d'*16)
        with patch.object(manager, 'opted_in'), patch.object(manager, 'active', side_effect=[False, True]), \
                patch.object(manager, 'trusted', return_value=True), patch.object(manager, 'lans'), \
                patch.object(manager, 'digest', side_effect=lambda p: manager.PACKAGES[p.name][-1]), \
                patch.object(Path, 'is_file', return_value=True), patch.object(manager, 'run') as command:
            manager.launch(item)
        args = command.call_args.args
        name = manager.service(item)
        self.assertIn('RuntimeDirectory=' + name, args)
        self.assertIn('WorkingDirectory=/run/' + name, args)
        binds = {x.split(':', 1)[1] for x in args if x.startswith('BindReadOnlyPaths=')}
        self.assertEqual(binds, {f'/run/{name}/tools/{f}' for f in (*manager.PACKAGES, 'adapter.zip')})
        self.assertIn(f'/run/{name}/tools/adapter.zip', args)
        self.assertEqual(worker.TOOLS, Path.cwd() / 'tools')

    def test_pause_even_when_restart_is_impossible(self):
        item = dict(active=True, access=LINK, revision='1'*16)
        with tempfile.TemporaryDirectory() as root, patch.object(manager,'ROOT',Path(root)), \
                patch.object(manager,'opted_in'), patch.object(manager,'read_config',return_value=item), \
                patch.object(manager,'stop') as stop, patch.object(manager,'preflight',side_effect=policy.Refused('low')):
            with self.assertRaises(policy.Refused):
                manager.dispatch(['clear',item['revision']])
            stop.assert_called_once_with(item)
            saved = json.loads((Path(root)/'settings.json').read_text())
            self.assertFalse(saved['active'])
            self.assertIsNone(saved['access'])
            self.assertNotEqual(item['revision'],saved['revision'])

    def test_missing_opt_in_never_downloads(self):
        with tempfile.TemporaryDirectory() as root, patch.object(manager,'STORE',Path(root)), \
                patch.object(manager,'fetch') as fetch, patch.object(manager,'run') as command:
            with self.assertRaises(policy.Refused):
                manager.install(NETWORK)
            fetch.assert_not_called()
            command.assert_not_called()
