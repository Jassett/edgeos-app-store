"""Preserve local AdGuard preferences on upgrades."""
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import call, patch

from gateway import lan
import ucg

CONFIG="""dns:
  ratelimit: 0
querylog:
  ignored:
    - private.test
    - 'another.test'
  enabled: false
  ignored_enabled: true
statistics:
  ignored: []
  enabled: true
  ignored_enabled: false
user_rules:
  - '||dns-healthcheck.test^'
"""


class FilterCheck(unittest.TestCase):
    def check_reply(self, fragments, *, tcp=True):
        with patch.object(lan.os,'urandom',return_value=b'ID'),patch.object(lan.socket,'socket') as factory:
            sock=factory.return_value.__enter__.return_value
            sock.recv.side_effect=fragments
            lan.probe('127.0.0.1',1053,tcp)

    answer=(b'ID\x81\x80\0\1\0\1\0\0\0\0\x0fdns-healthcheck\x04test\0\0\1\0\1'
            b'\xc0\x0c\0\1\0\1\0\0\0\1\0\4\0\0\0\0')

    def test_fragmented_dns_answer_and_length(self):
        a=self.answer
        self.check_reply([b'\0',bytes([len(a)]),a[:7],a[7:34],a[34:]])
        self.check_reply([a],tcp=False)

    def test_short_or_truncated_answers_cannot_confirm_filtering(self):
        a=self.answer
        for reply in ([b'\0',b''],[b'\0\x37',a,b''],[b'\xff\xff']):
            with self.assertRaises(ValueError):
                self.check_reply(reply)
        with self.assertRaises(ValueError):
            self.check_reply([a[:2]+b'\x83'+a[3:]],tcp=False)

    def test_slow_fragments_share_the_original_read_deadline(self):
        with patch.object(lan.time,'monotonic',side_effect=[0,0.1,1.1,1.4]), \
                self.assertRaisesRegex(ValueError,'timed out'):
            self.check_reply([b'\0',b'\x36',self.answer])


class QuietProbe(unittest.TestCase):
    def setUp(self):
        # Never inspect a real installation when these tests run on a gateway.
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=patch.object(lan,'D',Path(tmp.name))
        root.start()
        self.addCleanup(root.stop)

    def test_seeded_ignore_list_and_last_line_without_newline(self):
        raw=('user_rules:\n'+'  - ||example.test^\n'*5000+
             'querylog:\n  ignored: [dns-healthcheck.test]\nstatistics:\n  enabled: true')
        new=lan.quiet_probe(raw)
        self.assertEqual(new.count(lan.PROBE_NAME),3)
        self.assertEqual(new.count(lan.PROBE_RULE),1)
        self.assertEqual(new.count('||example.test^'),5000)
        self.assertIn('  enabled: true\n  ignored_enabled: true\n',new)
        self.assertEqual(lan.quiet_probe(new),new)

    def test_duplicate_or_ambiguous_sections_leave_config_untouched(self):
        for extra in ('querylog: {}\n','statistics:\n','querylog: &alias\n'):
            with self.assertRaises(ValueError):lan.quiet_probe(CONFIG+extra)

    def test_upgrade_legacy_name(self):
        old=CONFIG.replace('dns-healthcheck.test','ucg-block.test').replace('private.test','ucg-block.test')
        new=lan.quiet_probe(old)
        self.assertNotIn('ucg-block.test',new)
        self.assertEqual(new.count('dns-healthcheck.test'),3)
        self.assertIn("'||dns-healthcheck.test^'",new)
        self.assertEqual(lan.quiet_probe(new),new)

    def test_seed(self):
        for trial in (False,True):
            raw=ucg.config('',trial=trial).decode()
            self.assertEqual(raw.count('  ignored: [dns-healthcheck.test]'),2)
            self.assertEqual(raw.count('  ignored_enabled: true'),2)
            self.assertIn("'||dns-healthcheck.test^'",raw)

    def test_upgrade(self):
        expected=CONFIG.replace('  ignored: []','  ignored:').replace('  ignored:\n','  ignored:\n    - dns-healthcheck.test\n')
        expected=expected.replace('ignored_enabled: false','ignored_enabled: true')
        self.assertEqual(lan.quiet_probe(CONFIG),expected)
        self.assertEqual(lan.quiet_probe(expected),expected)

    def test_missing_fields(self):
        raw='querylog:\n  enabled: false\nstatistics:\n  enabled: false\n'
        result=lan.quiet_probe(raw)
        self.assertEqual(result.count('ignored_enabled: true'),2)
        self.assertEqual(result.count('  enabled: false'),2)

    def test_json(self):
        raw=json.dumps(dict(querylog=dict(ignored=['keep.test']),statistics=dict(enabled=False)))
        cfg=json.loads(lan.quiet_probe(raw))
        self.assertEqual(cfg['querylog']['ignored'],['keep.test','dns-healthcheck.test'])
        self.assertEqual(cfg['statistics'],dict(enabled=False,ignored_enabled=True,ignored=['dns-healthcheck.test']))
        self.assertEqual(json.loads(lan.quiet_probe(json.dumps(cfg))),cfg)

    def test_safe_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'config'
            path.write_text(CONFIG)
            lan.migrate_probe(path)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            ino=path.stat().st_ino
            lan.migrate_probe(path)
            self.assertEqual(path.stat().st_ino,ino)
            link=Path(tmp)/'link'
            link.symlink_to(path)
            with self.assertRaises(ValueError):lan.migrate_probe(link)
            for raw in ('invalid',CONFIG.replace('ignored: []','ignored: [other.test]'),
                        CONFIG.replace('statistics:','statistics:\n  ignored: []')):
                path.write_text(raw)
                with self.assertRaises(ValueError):lan.migrate_probe(path)
                self.assertEqual(path.read_text(),raw)

    def test_update_plan_reads_without_rewriting_or_restarting(self):
        path=lan.D/'agh/AdGuardHome.yaml'
        path.parent.mkdir()
        good=lan.quiet_probe(CONFIG)
        with patch.object(lan,'service_action') as service,patch.object(lan,'write_private') as write:
            for body,expected in [(good,'keep'),(good.replace(lan.PROBE_RULE,'||sync.test^'),'migrate'),
                                  (CONFIG,'migrate')]:
                path.write_text(body)
                prior=path.stat()
                with patch('builtins.print') as report:
                    lan.main('probe-plan')
                    report.assert_called_once_with(expected)
                self.assertEqual(path.read_text(),body)
                self.assertEqual(path.stat().st_mtime_ns,prior.st_mtime_ns)
                self.assertEqual(list(path.parent.iterdir()),[path])
            path.write_text('invalid')
            with self.assertRaises(ValueError):lan.main('probe-plan')
            service.assert_not_called()
            write.assert_not_called()

    def test_sync_rule_recovery_preserves_access_other_rules_and_quiet_lists(self):
        prefix="dns:\n  allowed_clients:\n    - 127.0.0.1/32\n    - ::1/128\n"
        quiet=lan.quiet_probe(CONFIG)
        prefix+=quiet[quiet.index('querylog:'):quiet.index('user_rules:')]
        for old in ("user_rules:\n  - '||remote.test^'\n  - '@@||important.test^'\n",
                    "user_rules: []\n", "user_rules: null\n", "user_rules:\n", ""):
            with self.subTest(old=old):
                raw=prefix+old+"schema_version: 35\n"
                updated=lan.quiet_probe(raw)
                self.assertEqual(updated.count(lan.PROBE_RULE),1)
                self.assertTrue(updated.startswith(prefix))
                self.assertIn("schema_version: 35\n",updated)
                if 'remote.test' in raw:self.assertIn(old.split('\n',1)[1],updated)
                self.assertEqual(lan.quiet_probe(updated),updated)

    def test_sync_json_recovery_and_conflicts(self):
        for rules in [[],['||remote.test^'],[lan.PROBE_RULE]]:
            data=dict(user_rules=rules,dns={'allowed_clients':['::1/128']})
            new=json.loads(lan.quiet_probe(json.dumps(data)))
            self.assertEqual(new['user_rules'].count(lan.PROBE_RULE),1)
            self.assertEqual(new['dns'],data['dns'])
            self.assertTrue(all(r in new['user_rules'] for r in rules))
        for bad in (None,42,{},[None],['@@||DNS-Healthcheck.test^']):
            with self.assertRaises(ValueError):lan.quiet_probe(json.dumps(dict(user_rules=bad)))
        for bad in (CONFIG+"user_rules: []\n",CONFIG.replace('||','@@||'),
                    CONFIG.replace('user_rules:',"user_rules: &custom"),CONFIG.replace('user_rules:',"'user_rules':")):
            with self.assertRaises(ValueError):lan.quiet_probe(bad)

    def test_repair_only_restarts_changed_resolver_and_rejects_races(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(lan,'command',return_value='active'), \
             patch.object(lan,'config_valid') as valid, patch.object(lan,'service_action') as service:
            path=Path(tmp)/'AdGuardHome.yaml'
            raw=CONFIG.replace(lan.PROBE_RULE,'||remote.test^')
            path.write_text(raw)
            valid.return_value=False
            with self.assertRaises(ValueError):lan.migrate_probe(path,repair=True)
            service.assert_not_called()
            self.assertEqual(path.read_text(),raw)
            valid.return_value=True
            def race(action):
                if action=='stop':path.write_text(raw+'# changed\n')
            service.side_effect=race
            with self.assertRaisesRegex(ValueError,'settings changed'):lan.migrate_probe(path,repair=True)
            self.assertEqual(path.read_text(),raw+'# changed\n')
            self.assertEqual(service.call_args_list,[call('stop'),call('start')])
            service.reset_mock()
            service.side_effect=None
            lan.migrate_probe(path,repair=True)
            ino=path.stat().st_ino
            lan.migrate_probe(path,repair=True)
            self.assertEqual(path.stat().st_ino,ino)
            self.assertEqual(service.call_args_list,[call('stop'),call('start')])
            self.assertEqual(path.read_text(),lan.quiet_probe(raw+'# changed\n'))
            self.assertEqual(list(path.parent.iterdir()),[path])

    def test_repair_restores_previous_file_if_start_fails(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(lan,'command',return_value='active'), \
             patch.object(lan,'config_valid',return_value=True), patch.object(lan,'service_action') as service:
            path=Path(tmp)/'AdGuardHome.yaml'
            raw=CONFIG.replace(lan.PROBE_RULE,'||remote.test^')
            path.write_text(raw)
            service.side_effect=[None,sp.CalledProcessError(1,'start'),None]
            with self.assertRaises(sp.CalledProcessError):lan.migrate_probe(path,repair=True)
            self.assertEqual(path.read_text(),raw)
            self.assertEqual(service.call_args_list,[call('stop'),call('start'),call('start')])


class CheckDiagnostics(unittest.TestCase):
    def health(self,http='401',failed_protocol='',backend='Running'):
        script=(ucg.GATEWAY/'manage').read_text()
        functions=script[script.index('check() {\n    if [[ $TEST = 1 ]]'):script.index('external_rules() {')]
        shell="""set -eu
TEST=0 C=/test D=/unused HTTP_PORT=13444 APPS=both
has_ts(){ return 0; }
has_ag(){ return 0; }
has_nb(){ return 1; }
log(){ echo "$*"; }
selected_units(){ :; }
sleep(){ :; }
curl(){ echo "$web_status"; }
dns_check(){ [[ $1 != "$failed" ]]; }
state(){ echo "$ts_state"; }
web_status=$1 failed=$2 ts_state=$3
"""
        return sp.run(['bash','-c',shell+functions+'\ncheck','test',http,failed_protocol,backend],
                      capture_output=True,text=True,timeout=5)

    def test_expected_401_is_never_reported_as_the_failure(self):
        self.assertEqual(self.health().returncode,0)
        for proto in ('tcp','udp'):
            result=self.health(failed_protocol=proto)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('DNS blocking failed over '+proto.upper(),result.stderr)
            self.assertIn(lan.PROBE_RULE,result.stderr)
            self.assertNotIn('401',result.stderr)
            self.assertNotIn('Tailscale Running',result.stderr)
        result=self.health(http='200')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('dashboard HTTP 200',result.stderr)
        self.assertNotIn(lan.PROBE_RULE,result.stderr)
        result=self.health(backend='Starting')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('Tailscale Starting',result.stderr)
        self.assertNotIn('dashboard',result.stderr)
