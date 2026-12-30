"""Cross-check discovery, preflight and runtime using local fixtures only."""
import ipaddress as ip
import json
from pathlib import Path
import socket
import shutil
import tempfile
import subprocess as sp
import threading
import unittest
from unittest.mock import Mock, patch

from gateway import netbird as nb, stopliga as sl, ts_options as ts

LAN = 'UBIOS_LAN_LOCAL_USER'
HOOK = '-A UBIOS_INPUT_USER_HOOK '
ADDRESSES = [('br0', '10.73.0.1/16')]
OVERLAP = ADDRESSES + [('br7', '10.73.7.1/24')]


class RouteChecks(unittest.TestCase):
    def zones(self, rules):
        with patch.object(ts, 'run', side_effect=['br0 10.73.0.1/16', rules]):
            return ts.read_lans()[1]

    def test_metadata_position_does_not_change_zone_identity(self):
        jump = ['-i br0', '-j ' + LAN]
        for position in range(3):
            parts = jump.copy()
            parts.insert(position, '-m comment --comment "Home LAN"')
            rule = HOOK + ' '.join(parts)
            with self.subTest(position=position):
                self.assertEqual(self.zones(rule).get('br0'), LAN)
                self.assertIsNone(self.zones(rule + '\n' + HOOK + '-i br0 -j UBIOS_WAN_LOCAL_USER').get('br0'))
                self.assertFalse(self.zones(rule + ' -p udp'))
                self.assertFalse(self.zones(rule.replace('br0', 'br+')))

    def test_only_unique_lans_are_advertised(self):
        with patch.object(ts, 'read_lans', return_value=(OVERLAP, {'br0': LAN})):
            with self.assertRaises(ValueError):
                ts.connected([ip.ip_network('10.73.0.0/16')])
        with patch.object(ts, 'read_lans', return_value=(ADDRESSES, {'br0': LAN})):
            ts.connected([ip.ip_network('10.73.0.0/16')])

    def test_route_encodings_and_overlapping_transit_networks(self):
        row = dict(dev='br0', dst='172.31.0.0/24', gateway='10.73.0.2')
        expected = {row['dst']: '10.73.0.2@br0'}
        for table, protocol in [('main', 'static'), (254, 4), ('254', '4'), ('254', '3')]:
            with self.subTest(table=table, protocol=protocol):
                self.assertEqual(ts.route_choices([dict(row, table=table, protocol=protocol)],
                                                  ADDRESSES, {'br0': LAN}), expected)
        for change in (dict(table='1254'), dict(protocol='42'), dict(flags=['linkdown'])):
            self.assertFalse(ts.route_choices([dict(row, **change)], ADDRESSES, {'br0': LAN}))
        self.assertFalse(ts.route_choices([row], OVERLAP, {'br0': LAN}))


class AppRecords(unittest.TestCase):
    def test_vpn_requires_positive_evidence(self):
        api = Mock()
        for fields, good in [({}, False), ({'state': 'unknown'}, False),
                             ({'enabled': True, 'status': 'NOT_CONNECTED'}, False),
                             ({'enabled': True, 'state': 'off'}, False),
                             ({'enabled': True}, True), ({'status': 'Connected'}, True)]:
            api.records.return_value = [dict(_id='vpn1', purpose='vpn-client', **fields)]
            with self.subTest(fields=fields):
                self.assertEqual(sl.vpn_clients(api, 'default')['vpn1']['available'], good)

    def test_device_choices_must_be_valid_unicast_clients(self):
        api = Mock()
        api.records.return_value = [dict(mac=m) for m in ['02:AA:BB:CC:DD:EE', '00:00:00:00:00:00',
                                                           'ff:ff:ff:ff:ff:ff', '01:00:5e:00:00:01']]
        self.assertEqual(list(sl.clients(api, 'default')), ['02:aa:bb:cc:dd:ee'])

    def test_optional_peer_counters_do_not_change_link_state(self):
        for peers in (None, {}, {'connected': 'bad'}, {'connected': -1}, {'connected': True}):
            data = {'management': {'connected': True}, 'peers': peers}
            with self.subTest(peers=peers), patch.object(nb, 'cli', return_value=json.dumps(data)), \
                    patch.object(nb, 'validate_profile'), patch.object(nb.socket, 'create_connection'):
                info = nb.info({'state': 'ready'})
                self.assertEqual(info['status'], 'Connected')
                self.assertIsNone(info['peers'])

    def test_expired_login_is_not_ready(self):
        data = dict(management={'connected': True}, daemonStatus='SessionExpired', peers={'connected': 2})
        with patch.object(nb, 'cli', return_value=json.dumps(data)):
            self.assertFalse(nb.connected()[0])


class ManagerDNS(unittest.TestCase):
    def probe(self, transform, allow=False, tcp=False):
        script = (Path(__file__).resolve().parents[1] / 'gateway/manage').read_text()
        start = script.index('dns_check() {')
        script = script[start:script.index('\n}', start) + 2]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as server:
            server.settimeout(4)
            server.bind(('127.0.0.1', 0))
            if tcp:
                server.listen(1)
            def answer(query):
                value = b'\x7f\0\0\1' if allow else bytes(4)
                packet = query[:2]+b'\x81\x80\0\1\0\1'+bytes(4)+query[12:]+b'\xc0\x0c\0\1\0\1'+bytes(4)+b'\0\4'+value
                return transform(packet)
            def serve():
                if tcp:
                    conn, _ = server.accept()
                    with conn, conn.makefile('rb') as stream:
                        conn.settimeout(3)
                        out = answer(stream.read(int.from_bytes(stream.read(2), 'big')))
                        conn.sendall(len(out).to_bytes(2, 'big') + out)
                else:
                    query, addr = server.recvfrom(1024)
                    server.sendto(answer(query), addr)
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            result = sp.run(['bash', '-c', script + '\nDNS_PORT=$1; dns_check "$2" "$3" "$4"', '_',
                             str(server.getsockname()[1]), 'tcp' if tcp else 'udp',
                             'allow' if allow else 'block', '7f000001' if allow else '00000000'],
                            timeout=6, capture_output=True)
            thread.join(5)
            self.assertFalse(thread.is_alive())
            return result.returncode == 0

    @unittest.skipUnless(shutil.which('timeout'), 'requires timeout')
    def test_answer_must_belong_to_our_question(self):
        for tcp in (False, True):
            for allow in (False, True):
                self.assertTrue(self.probe(lambda b: b, allow, tcp))
                self.assertTrue(self.probe(lambda b: b.replace(b'\xc0\x0c', b[12:-20]), allow, tcp))
            for change in (lambda b: b.replace(b'healthcheck', b'otherdomain'),
                           lambda b: b[:2]+b'\x83'+b[3:], lambda b: b[:2]+b'\x89'+b[3:],
                           lambda b: b[:-4]+b'\1\2\3\4\0\4'+bytes(4),
                           lambda b: b.replace(b'\xc0\x0c', b'\xc0\x0e')):
                with self.subTest(tcp=tcp, line=change.__code__.co_firstlineno):
                    self.assertFalse(self.probe(change, tcp=tcp))


class TailStatus(unittest.TestCase):
    def test_only_root_backend_state_is_used_regardless_of_formatting(self):
        script = (Path(__file__).resolve().parents[1] / 'gateway/manage').read_text()
        start = script.index('\nstate() {') + 1
        script = script[start:script.index('\n}', start) + 2]
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(Path(tmp)/'ts.sock'))
            command = Path(tmp)/'tailscale'
            command.write_text('#!/bin/sh\nprintf "%s\\n" "$PAYLOAD"\n')
            command.chmod(0o700)
            for body, expected in [('{"BackendState":"Running"}','Running'),
                                   ('{\n\t"BackendState": "NeedsLogin"\n}','NeedsLogin'),
                                   ('{"Peer": {\n  "BackendState": "Running"\n}}',''),
                                   ('{\n "BackendState": "Running"\n','')]:
                with self.subTest(body=body):
                    run = sp.run(['bash','-c',script+'\ntimeout(){ shift; "$@"; }\nC=$1; SOCK=$1/ts.sock; export PAYLOAD=$2; state',
                                  '_',tmp,body],timeout=6,capture_output=True,text=True)
                    self.assertEqual(run.stdout.strip(), expected)


class ModeChecks(unittest.TestCase):
    def test_only_top_level_fields_determine_each_apps_menu(self):
        script = (Path(__file__).resolve().parents[1] / 'gateway/manage').read_text()
        start = script.index('app_modes() {')
        script = script[start:script.index('\n}', start) + 2]
        script += '''
D=$1; APPS=netbird+stopliga+movistar
has_nb(){ return 0; }
app_modes "$2"
'''
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)/'apps'
            root.mkdir()
            def read(features=' movistar '):
                output = sp.check_output(['bash', '-eu', '-c', script, '_', tmp, features], timeout=6, text=True)
                return dict(x.split('=', 1) for x in output.splitlines())
            def write(netbird, stopliga, movistar):
                for app, raw in zip(('netbird', 'stopliga', 'movistar'), (netbird, stopliga, movistar)):
                    (root/(app+'.json')).write_text(raw)
            write('{"state":"paused"}', ' null \n', '{\n  "active": {"parent": "eth3"}\n}')
            self.assertEqual(read(), dict(UCG_NETBIRD='paused', UCG_STOPLIGA='empty', UCG_MOVISTAR='active'))
            write('{"nested": {"state": "ready"}}', '{}', '{"parent":"eth3"}')
            self.assertEqual(read(), dict(UCG_NETBIRD='invalid', UCG_STOPLIGA='invalid', UCG_MOVISTAR='saved'))
            config = dict(site='default', vpn='vpn', pin='a'*64, clients=[], isp='', existing=None)
            saved = json.dumps(dict(active=config, key='local-test-credential'))
            self.assertEqual(sl.settings(saved)['active'], config)
            write('null', saved, '{')
            self.assertEqual(read(), dict(UCG_NETBIRD='unlinked', UCG_STOPLIGA='active', UCG_MOVISTAR='invalid'))
            for malformed in (config, dict(active=config), dict(active=None, key='x'),
                              dict(active={}, key='x'), dict(active=config, key=None)):
                write('null', json.dumps(malformed), '{')
                self.assertEqual(read()['UCG_STOPLIGA'], 'invalid')
            (root/'movistar.json').unlink()
            (root/'movistar.json').symlink_to(root/'netbird.json')
            self.assertEqual(read()['UCG_MOVISTAR'], 'invalid')
            self.assertEqual(read('')['UCG_MOVISTAR'], 'legacy')
