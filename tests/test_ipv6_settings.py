"""Private, offline IPv6 transitions against synthetic AdGuard profiles."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gateway import lan
from profile_import import merge
import ucg


LAN=dict(dev='br0',addr='10.24.0.1/24',src='10.24.0.0/24',zone='UBIOS_LAN_LOCAL_USER')
OTHER=dict(dev='br23',addr='172.22.23.1/24',src='172.22.23.0/24',zone='UBIOS_LAN_LOCAL_USER')
V6=dict(dev='br0',address='fdab:1234:5678:9::1/64')
OTHER6=dict(dev='br23',address='fdab:1234:5678:23::1/64')
PLAN=json.dumps([V6])
# Reduced from AdGuard Home 1.0.3 output. Nested and unrelated IPv6 values must survive.
CANONICAL=b"""http:
  address: 127.0.0.1:13000
users: []
dns:
  edns_client_subnet:
    custom_ip: ""
    enabled: false
    use_custom: false
  pending_requests:
    enabled: true
  bind_hosts:
    - 127.0.0.1
    - 10.24.0.1
  trusted_proxies:
    - 127.0.0.0/8
    - ::1/128
  allowed_clients:
    - 127.0.0.1/32
    - 10.24.0.0/24
  disallowed_clients: []
  upstream_dns:
    - 127.0.0.1:40599
  port: 1053
  aaaa_disabled: false
  serve_plain_dns: true
  use_dns64: false
  use_private_ptr_resolvers: false
dhcp:
  enabled: false
user_rules:
  - '||dns-healthcheck.test^'
schema_version: 35
"""


class IPv6Settings(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        root=patch.object(lan,'D',self.root)
        root.start()
        self.addCleanup(root.stop)
        self.config=self.root/'agh/AdGuardHome.yaml'
        self.config.parent.mkdir()
        self.config.write_bytes(CANONICAL)
        self.scope=self.root/'lan6.json'
        self.journal=self.root/'ipv6-pending'
        self.rows=self.root/'lan.json'
        self.rows.write_text(json.dumps([LAN]))
        (self.root/'address').write_text(LAN['addr']+'\n')
        (self.root/'ports.conf').write_text('1053 13000 13443\n')

    def apply(self,plan=PLAN):
        lan.ipv6_settings('stage',plan)
        lan.ipv6_settings('commit')

    def reject(self,plan=PLAN):
        before=self.config.read_bytes()
        with self.assertRaises(ValueError) as err:
            lan.ipv6_settings('stage',plan)
        self.assertNotIn('private-example',str(err.exception))
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.config.read_bytes(),before)

    def test_check_is_read_only_and_stage_uses_private_files(self):
        for command,want in [('check','no'),('stage','yes'),('commit','no')]:
            lan.ipv6_settings(command,*([PLAN] if command!='commit' else []))
            with redirect_stdout(io.StringIO()) as out:
                lan.ipv6_settings('pending')
            self.assertEqual(out.getvalue().strip(),want)
            if command=='check':
                self.assertEqual(self.config.read_bytes(),CANONICAL)
                self.assertFalse(self.scope.exists())
            elif command=='stage':
                for path in (self.config,self.journal,self.scope):
                    self.assertEqual(path.stat().st_mode&0o777,0o600)
                with self.assertRaises(ValueError):
                    lan.ipv6_settings('stage','[]')
        # Match ipv6-auto output exactly to avoid needless service restarts.
        self.assertEqual(self.scope.read_text(),json.dumps([V6],separators=(',',':')))

    def test_round_trip_canonical_flow_and_crlf(self):
        fresh=ucg.config('sample',ucg.lan(LAN['addr']),trial=True)
        for raw in (CANONICAL,fresh,CANONICAL.replace(b'\n',b'\r\n'),fresh.rstrip()):
            with self.subTest(size=len(raw)):
                self.config.write_bytes(raw)
                self.apply()
                edited=self.config.read_bytes()
                self.assertIn(b'fdab:1234:5678:9::1',edited)
                self.assertIn(b'fdab:1234:5678:9::/64',edited)
                self.apply()
                self.assertEqual(edited,self.config.read_bytes())
                self.apply('[]')
                self.assertEqual(self.config.read_bytes(),raw)
                self.assertFalse(self.scope.exists())

    def test_pre_bind_verify_is_read_only_and_checks_both_profiles(self):
        def verify():
            with patch.object(lan,'write_private',side_effect=AssertionError('unexpected settings write')):
                lan.main('ipv6-settings','verify')
        verify()
        lan.ipv6_settings('stage',PLAN)
        staged=self.config.read_bytes()
        saved=self.journal.read_bytes()
        scope=self.scope.read_bytes()
        verify()
        self.assertEqual(self.journal.read_bytes(),saved)
        self.config.write_bytes(CANONICAL)
        self.scope.unlink()
        with self.assertRaises(ValueError):
            verify()  # A valid old profile is still not the staged candidate.
        self.scope.write_bytes(scope)
        self.config.write_bytes(staged)
        lan.ipv6_settings('commit')
        verify()
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.config.read_bytes(),staged)
        self.assertEqual(self.scope.read_bytes(),scope)
        for bad in (staged.replace(b'fdab:1234:5678:9::1',b'::'),
                    staged.replace(b'fdab:1234:5678:9::/64',b'::/0')):
            self.config.write_bytes(bad)
            with self.assertRaises(ValueError):
                verify()
        self.config.write_bytes(staged)
        self.rows.write_text(json.dumps([dict(LAN,src='10.24.0.12/32')]))
        with self.assertRaises(ValueError):
            verify()
        self.rows.unlink()
        lan.ipv6_settings('stage','[]')
        verify()
        lan.ipv6_settings('commit')
        verify()

    def test_sync_may_only_narrow_an_unrestricted_client_list(self):
        for scope in (None,PLAN.encode()):
            with self.subTest(scope=scope):
                if scope:self.apply()
                original=self.config.read_bytes()
                start=original.index(b'  allowed_clients:')
                end=original.index(b'  disallowed_clients:')
                empty=original[:start]+b'  allowed_clients: []\n'+original[end:]
                changed=lan._ag6_patch(empty,scope,scope,restore_empty=True)
                self.assertEqual(changed[:start],empty[:start])
                self.assertEqual(changed[changed.index(b'  disallowed_clients:'):],original[end:])
                self.assertEqual(lan._ag6_patch(changed,scope,scope),changed)
                with self.assertRaises(ValueError):lan._ag6_patch(empty,scope,scope)
                for bad in (empty.replace(b'allowed_clients: []',b'allowed_clients: ["10.24.0.4/32"]',1),
                            empty.replace(b'disallowed_clients: []',b'disallowed_clients: ["10.24.0.4/32"]'),
                            empty.replace(b'    - 10.24.0.1\n',b'    - 0.0.0.0\n')):
                    with self.assertRaises(ValueError):lan._ag6_patch(bad,scope,scope,restore_empty=True)

    def test_sync_respects_single_device_and_refuses_incompatible_ipv6_before_stop(self):
        (self.root/'allowed-dns').write_text('10.24.0.42/32\n')
        synced=CANONICAL.replace(b'  allowed_clients:\n    - 127.0.0.1/32\n    - 10.24.0.0/24',b'  allowed_clients: []')
        data=synced.replace(lan.PROBE_RULE.encode(),b'||remote.test^')+b'querylog:\n  ignored: []\nstatistics:\n  ignored: []\n'
        fixed,restricted=lan.probe_settings(data)
        self.assertTrue(restricted)
        self.assertIn(b'10.24.0.42/32',fixed)
        self.assertNotIn(b'10.24.0.0/24',fixed)
        self.assertIn(b'||remote.test^',fixed)
        self.assertEqual(lan.probe_settings(fixed),(fixed,False))
        (self.root/'allowed-dns').unlink()
        self.apply()
        self.config.write_bytes(data)
        with patch.object(lan,'service_action') as service:
            for mode in ({'preview':True},{'repair':True}):
                with self.assertRaisesRegex(ValueError,'dns.accessLists'):
                    lan.migrate_probe(self.config,**mode)
            service.assert_not_called()
        self.assertEqual(self.config.read_bytes(),data)

    def test_json_import_preserves_other_client_and_profile_settings(self):
        profile=dict(filters=[dict(id=11,url='https://example.test/a',name='custom',enabled=True)],
                     user_rules=['||ads.example^'],filtering=dict(rewrites=[dict(domain='demo.test',answer='192.0.2.1')]))
        # Include the imported JSON form even on systems without a YAML reader.
        base=dict(schema_version=35,users=[dict(name='admin',password='sample')],
                  clients=dict(persistent=[dict(name='desk',ids=['10.24.0.11'])]),
                  dns=dict(bind_hosts=['127.0.0.1','10.24.0.1'],port=1053,
                           allowed_clients=['127.0.0.1/32',LAN['src']],upstream_dns=['127.0.0.1:40599']),
                  user_rules=['||dns-healthcheck.test^'])
        expected=json.loads(merge(json.dumps(base),profile))
        self.config.write_text(json.dumps(expected))
        self.apply()
        active=json.loads(self.config.read_bytes())
        self.assertEqual(active['dns'].pop('bind_hosts'),expected['dns'].pop('bind_hosts')+['::1','fdab:1234:5678:9::1'])
        self.assertEqual(active['dns'].pop('allowed_clients'),expected['dns'].pop('allowed_clients')+['::1/128','fdab:1234:5678:9::/64'])
        self.assertEqual(active,expected)

    def test_add_application_selecting_only_secondary_network(self):
        (self.root/'extra-lans').write_text(OTHER['addr']+'\n')
        (self.root/'allowed-dns').write_text(OTHER['src']+'\n')
        self.rows.write_text(json.dumps([OTHER]))
        first=ucg.config('sample',ucg.lan(LAN['addr']),extra=[ucg.lan(OTHER['addr'])],origins=[OTHER['src']])
        self.config.write_bytes(first)
        self.reject()
        self.apply(json.dumps([OTHER6]))
        self.assertNotIn(b'fdab:1234:5678:9::',self.config.read_bytes())
        self.assertIn(b'fdab:1234:5678:23::/64',self.config.read_bytes())
        self.rows.unlink()
        self.apply('[]')
        self.assertEqual(self.config.read_bytes(),first)

    def test_multiple_shared_targets_and_renumbering(self):
        (self.root/'extra-lans').write_text(OTHER['addr'])
        self.rows.write_text(json.dumps([dict(row,target='10.24.0.1') for row in (LAN,OTHER)]))
        first=ucg.config('sample',ucg.lan(LAN['addr']),extra=[ucg.lan(OTHER['addr'])])
        self.config.write_bytes(first)
        self.apply(json.dumps([V6,OTHER6]))
        self.assertEqual(self.config.read_bytes().count(b'::1/128'),1)
        self.apply(json.dumps([dict(V6,address='2a02:1234:5678:a::1/64')]))
        raw=self.config.read_bytes()
        self.assertIn(b'2a02:1234:5678:a::1',raw)
        self.assertIn(b'2a02:1234:5678:a::/64',raw)
        self.assertNotIn(b'fdab:1234:5678:9::',raw)
        self.assertNotIn(b'fdab:1234:5678:23::',raw)
        self.apply('[]')
        self.assertEqual(self.config.read_bytes(),first)

    def test_refuse_unowned_or_unsupported_configuration(self):
        cases=[(b'10.24.0.1\n',b'0.0.0.0\n'),(b'10.24.0.0/24',b'0.0.0.0/0'),
               (b'10.24.0.0/24',b'10.24.0.0/24\n    - ::/0'),(b'port: 1053',b'port: 53'),
               (b'aaaa_disabled: false',b'aaaa_disabled: true'),(b'use_dns64: false',b'use_dns64: true'),
               (b'serve_plain_dns: true',b'serve_plain_dns: false'),(b'clients: []',b'clients: ["private-example"]'),
               (b'  port: 1053',b'  port: 1053\n  port: 1053'),(b'dns:\n',b'dns:\ndns:\n'),
               (b'  bind_hosts:',b'  "bind_hosts": []\n  bind_hosts:'),(b'  bind_hosts:',b'  <<: *dns\n  bind_hosts:'),
               (b'schema_version: 35',b'schema_version: 34')]
        for old,new in cases:
            with self.subTest(change=new):
                self.config.write_bytes(CANONICAL.replace(old,new,1))
                self.reject()
        self.config.write_text('{"dns":{},"dns":{"private-example":true},"schema_version":35}')
        self.reject()

    def test_refuse_arbitrary_scope_or_per_device_expansion(self):
        for plan in ('{}','null','[null]',json.dumps([V6,V6]),json.dumps([OTHER6]),
                     PLAN.replace('"br0"','"br0","dev":"br0"'),PLAN.replace('/64','/56'),
                     PLAN.replace('fdab:1234:5678:9','fe80'),PLAN.replace('::1','::1%br0')):
            with self.subTest(plan=plan):
                self.reject(plan)
        self.rows.write_text(json.dumps([dict(LAN,src='10.24.0.12/32')]))
        self.reject()
        self.rows.write_text(json.dumps([dict(LAN,zone='UBIOS_GUEST_LOCAL_USER')]))
        self.reject()
        self.rows.write_text(json.dumps([LAN]))
        (self.root/'allowed-dns').write_text('10.24.0.12/32')
        self.config.write_bytes(ucg.config('sample',ucg.lan(LAN['addr']),origins=['10.24.0.12']))
        self.reject()

    def test_encrypted_listeners_cannot_inherit_new_addresses(self):
        extra=b'tls:\n  enabled: true\n  port_dns_over_tls: 8853\n'
        self.config.write_bytes(CANONICAL+extra)
        self.reject()
        obj=dict(schema_version=35,tls=dict(enabled=True,port_dns_over_quic=8853),
                 dns=dict(bind_hosts=['127.0.0.1','10.24.0.1'],port=1053,
                          allowed_clients=['127.0.0.1/32',LAN['src']]))
        self.config.write_text(json.dumps(obj))
        self.reject()
        self.config.write_bytes(CANONICAL+extra.replace(b'true',b'false'))
        self.apply()
        current=self.config.read_bytes().replace(b'enabled: false\n  port_dns',b'enabled: true\n  port_dns')
        current=current.replace(b'disallowed_clients: []',b'disallowed_clients:\n    - 10.24.0.71')
        self.config.write_bytes(current)
        with self.assertRaises(ValueError):
            lan.ipv6_settings('verify')
        self.apply('[]')
        self.assertIn(extra,self.config.read_bytes())
        self.assertIn(b'10.24.0.71',self.config.read_bytes())

    def test_no_follow_and_no_hardlinks(self):
        victim=self.root/'elsewhere'
        victim.write_bytes(CANONICAL)
        self.config.unlink()
        self.config.symlink_to(victim)
        self.reject()
        self.config.unlink()
        os.link(victim,self.config)
        self.reject()
        self.config.unlink()
        self.config.write_bytes(CANONICAL)
        self.scope.symlink_to(self.root/'missing')
        self.reject()
        self.scope.unlink()
        self.journal.symlink_to(victim)
        with self.assertRaises(ValueError):
            lan.ipv6_settings('stage',PLAN)
        self.assertEqual(victim.read_bytes(),CANONICAL)

    def test_power_loss_after_each_durable_step_in_both_directions(self):
        sync=lan.sync_dir
        for plan in (PLAN,'[]'):
            for stop in (1,2,3):
                with self.subTest(plan=plan,step=stop):
                    initial=self.config.read_bytes()
                    scope=self.scope.read_bytes() if self.scope.exists() else None
                    count=0
                    def interrupted(folder):
                        nonlocal count
                        sync(folder)
                        count+=1
                        if count==stop:raise InterruptedError()
                    with patch.object(lan,'sync_dir',side_effect=interrupted),self.assertRaises(ValueError):
                        lan.ipv6_settings('stage',plan)
                    self.assertTrue(self.journal.exists())
                    if stop<3:
                        with self.assertRaises(ValueError):
                            lan.ipv6_settings('commit')
                    lan.ipv6_settings('recover')
                    lan.ipv6_settings('recover')
                    self.assertEqual(self.config.read_bytes(),initial)
                    self.assertEqual(self.scope.read_bytes() if self.scope.exists() else None,scope)
                    self.assertFalse(self.journal.exists())
            self.apply(plan)

    def test_rollback_preserves_unrelated_changes_and_refuses_unknown_scope(self):
        lan.ipv6_settings('stage',PLAN)
        updated=self.config.read_bytes().replace(b'40599',b'40600')
        self.config.write_bytes(updated.replace(b'10.24.0.0/24',b'10.24.0.3/32'))
        with self.assertRaises(ValueError):
            lan.ipv6_settings('rollback')
        self.assertTrue(self.journal.exists())
        self.config.write_bytes(updated)
        lan.ipv6_settings('rollback')
        self.assertEqual(self.config.read_bytes(),CANONICAL.replace(b'40599',b'40600'))
        self.assertFalse(self.scope.exists())

    def test_corrupt_backup_or_unrecognized_active_plan(self):
        lan.ipv6_settings('stage',PLAN)
        saved=self.journal.read_bytes()
        active=self.config.read_bytes()
        self.journal.write_bytes(saved[:-1]+b'!')
        with self.assertRaises(ValueError):
            lan.ipv6_settings('recover')
        self.journal.write_bytes(saved)
        self.scope.write_text(json.dumps([OTHER6]))
        with self.assertRaises(ValueError):
            lan.ipv6_settings('recover')
        self.assertTrue(self.journal.exists())
        self.assertEqual(self.config.read_bytes(),active)


if __name__=='__main__':
    unittest.main()
