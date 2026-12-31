"""DNS transition and cold-start checks, with no network or service access."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gateway import lan
from test_ipv6_policy import GLOBAL, Firewall, LAN, address, bridge, record


class DNSRecovery(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d=Path(tmp.name)
        self.scope=self.d/'lan.json'
        self.v6=self.d/'lan6.json'
        self.deferred=self.d/'ipv6-deferred'
        self.rows=[dict(dev='br0',addr='10.22.0.1/24',src='10.22.0.0/24',zone=LAN)]
        self.saved=json.dumps(self.rows).encode()
        self.scope.write_bytes(self.saved)
        self.v6.write_text(json.dumps([record()]))
        (self.d/'ports.conf').write_text('1053 13000 13443\n')
        self.fw=Firewall()
        self.mock(lan,'D',self.d)
        self.mock(lan,'FILE',self.scope)
        self.mock(lan,'command',side_effect=self.fw.command)
        self.live=self.mock(lan,'available',return_value=[['br0','10.22.0.1/24']])
        self.mock(lan.sp,'run',side_effect=self.fw.flow)
        self.mock(lan.socket,'socket',side_effect=AssertionError('No real sockets'))

    def mock(self,*args,**kwargs):
        hook=patch.object(*args,**kwargs)
        self.addCleanup(hook.stop)
        return hook.start()

    def plan(self):
        with redirect_stdout(io.StringIO()) as buff:lan.main('ipv6-resume','plan')
        return json.loads(buff.getvalue()) if buff.getvalue() else None

    def defer(self):
        lan.main('ipv6-resume','defer')
        self.assertEqual(self.deferred.stat().st_mode & 0o777,0o600)
        self.v6.unlink()

    def selection(self,action,*args):
        with redirect_stdout(io.StringIO()) as buff:lan.main('ipv6-'+action,*args)
        return json.loads(buff.getvalue())

    def test_apply_cannot_discard_a_temporarily_unavailable_network(self):
        for deferred in (False,True):
            with self.subTest(deferred=deferred):
                if deferred:self.defer()
                self.fw.links=[bridge()]
                row=self.selection('info')['networks'][0]
                self.assertIs(row['waiting'],True)
                self.assertIs(row['enabled'],not deferred)
                self.assertEqual(self.selection('auto'),[])
                with self.assertRaisesRegex(ValueError,'saved IPv6 network'):
                    self.selection('auto','apply')
                self.fw.links=[bridge(address(GLOBAL))]
                self.fw.listen(GLOBAL,53)
                row=self.selection('info')['networks'][0]
                self.assertFalse(row.get('waiting'))
                self.assertEqual(self.selection('auto','apply'),[record(GLOBAL)])
                self.assertEqual(self.plan(),[record(GLOBAL)])
        self.assertFalse(self.fw.changes)

    def test_edit_another_lan_does_not_forget_a_previous_selection(self):
        other=dict(dev='br7',addr='10.22.7.1/24',src='10.22.7.0/24',zone=LAN)
        self.fw.links=[bridge(),bridge(address(GLOBAL),dev='br7')]
        self.live.return_value.append(['br7',other['addr']])
        self.fw.rules['filter'][lan.HOOK].append(['-i','br7','-j',LAN])
        self.fw.listen(GLOBAL,53)
        for deferred in (False,True):
            with self.subTest(deferred=deferred):
                if deferred:self.defer()
                lan.main('dns-journal','begin')
                self.scope.write_text(json.dumps([*self.rows,other]))
                with self.assertRaisesRegex(ValueError,'saved IPv6 network'):
                    self.selection('auto','edit')
                # Removing the old LAN or testing one IPv4 client is explicit.
                for rows in ([other],[dict(self.rows[0],src='10.22.0.8/32'),other]):
                    self.scope.write_text(json.dumps(rows))
                    self.assertEqual(self.selection('auto','edit'),[record(GLOBAL,'br7')])
                lan.main('dns-journal','restore')
                self.assertEqual(self.scope.read_bytes(),self.saved)
        self.assertFalse(self.fw.changes)

    def test_invalid_manual_plan_and_changed_selection_are_rejected(self):
        self.defer()
        for args in (('disable',),('edit','apply')):
            with self.assertRaises(ValueError):self.selection('auto',*args)
        self.scope.write_text(json.dumps([dict(self.rows[0],src='10.22.0.8/32')]))
        with self.assertRaisesRegex(ValueError,'different LAN selection'):
            self.selection('auto','apply')
        self.scope.write_text('[]')
        with self.assertRaises(ValueError):self.selection('auto','apply')
        self.assertTrue(self.deferred.is_file())

    def test_edit_preflight_checks_existing_and_deferred_networks_without_writes(self):
        check=self.mock(lan,'plan',return_value=self.rows)
        for deferred in (False,True):
            with self.subTest(deferred=deferred):
                if deferred:self.defer()
                self.fw.links=[bridge()]
                with self.assertRaisesRegex(ValueError,'saved IPv6 network'):
                    self.selection('edit-check','network')
                self.fw.links=[bridge(address())]
                self.assertEqual(self.selection('edit-check','network'),[record()])
                self.assertEqual(self.scope.read_bytes(),self.saved)
                self.assertFalse((self.d/'dns-previous').exists())
                self.assertFalse(self.fw.changes)
        self.assertEqual(check.call_count,4)

    def test_resume_only_when_same_network_has_returned(self):
        self.defer()
        self.fw.links=[bridge()]
        self.assertIsNone(self.plan())
        self.fw.links=[bridge(address())]
        self.assertEqual(self.plan(),[record()])
        self.scope.write_text(json.dumps([dict(self.rows[0],src='10.22.0.3/32')]))
        self.assertIsNone(self.plan())
        self.assertEqual(self.fw.changes,[])

    def test_resume_requires_all_saved_devices_and_never_adopts_more(self):
        other=dict(dev='br7',addr='10.22.7.1/24',src='10.22.7.0/24',zone=LAN)
        self.scope.write_text(json.dumps([*self.rows,other]))
        self.fw.links.append(bridge(address(GLOBAL),dev='br7'))
        self.live.return_value.append(['br7',other['addr']])
        self.fw.rules['filter'][lan.HOOK].append(['-i','br7','-j',LAN])
        self.fw.listen(GLOBAL,53)
        self.defer()
        self.assertEqual(self.plan(),[record()])
        self.v6.write_text(json.dumps([record(),record(GLOBAL,'br7')]))
        self.defer()
        self.fw.links=self.fw.links[:1]
        self.assertIsNone(self.plan())
        self.assertEqual(self.fw.changes,[])

    def test_renumber_only_previously_selected_bridge(self):
        self.assertIsNone(self.plan())
        self.fw.links=[bridge(address(GLOBAL,dynamic=True,preferred_life_time=1200,valid_life_time=1800))]
        self.assertIsNone(self.plan())
        self.fw.listen(GLOBAL,53)
        self.assertEqual(self.plan(),[record(GLOBAL)])
        self.fw.routes=[dict(dst='default',dev='br0')]
        self.assertIsNone(self.plan())
        self.assertEqual(self.fw.changes,[])

    def test_retry_only_when_an_address_is_absent_after_rollback(self):
        self.defer()
        self.fw.sockets.clear()
        before=self.deferred.read_bytes()
        for links,routes,missing in [([bridge()],[],True),([],[],True),
                ([bridge(address())],[],False),
                ([bridge(address(GLOBAL,dynamic=True))],[],False),
                ([bridge(address())],[dict(dst='default',dev='br0')],False)]:
            self.fw.links=links
            self.fw.routes=routes
            with redirect_stdout(io.StringIO()) as buff:lan.main('ipv6-resume','missing')
            self.assertEqual(buff.getvalue(),'yes\n' if missing else '')
            self.assertEqual(before,self.deferred.read_bytes())
        self.assertFalse(self.fw.changes)

    def test_deferred_cleanup_works_after_dns_off_and_runs_only_once(self):
        self.defer()
        self.scope.unlink()
        cleanup=self.mock(lan,'ipv6_cleanup')
        for _ in range(2):lan.main('ipv6-resume','cleanup')
        cleanup.assert_called_once_with([record()],1053,guards=True)
        self.assertIs(json.loads(self.deferred.read_bytes())[-1],True)

    def test_deferred_record_requires_same_port_and_no_links(self):
        self.defer()
        (self.d/'ports.conf').write_text('1153 13000 13443\n')
        for action in ['plan','cleanup']:
            with self.assertRaises(ValueError):lan.main('ipv6-resume',action)
        self.deferred.unlink()
        self.deferred.symlink_to(self.scope)
        with self.assertRaises(OSError):self.plan()
        self.assertFalse(self.fw.changes)

    def test_lan_selection_survives_interrupted_edit(self):
        for case in ('restore','finish'):
            with self.subTest(case=case):
                self.scope.write_bytes(self.saved)
                lan.main('dns-journal','begin')
                record_file=self.d/'dns-previous'
                self.assertEqual(record_file.read_bytes(),self.saved)
                self.assertEqual(record_file.stat().st_mode & 0o777,0o600)
                with self.assertRaises(ValueError):lan.main('dns-journal','begin')
                changed=json.dumps([dict(self.rows[0],src='10.22.0.1/32')]).encode()
                self.scope.write_bytes(changed)
                if case=='finish':
                    with patch.object(lan,'ipv6_settings') as verify:
                        lan.main('dns-journal','accept')
                        verify.assert_called_once_with('verify')
                lan.main('dns-journal',case)
                self.assertEqual(self.scope.read_bytes(),self.saved if case=='restore' else changed)
                self.assertFalse(record_file.exists() or (self.d/'dns-accepted').exists())

    def test_no_commit_marker_on_invalid_profile(self):
        with self.assertRaises(ValueError):lan.main('dns-journal','accept')
        self.assertFalse((self.d/'dns-accepted').exists())

    def test_no_redirect_or_overwrite_from_untrusted_recovery_state(self):
        for name in ('dns-previous','dns-accepted'):
            link=self.d/name
            link.symlink_to(self.scope)
            for op in ('begin','accept','finish','restore'):
                with self.subTest(name=name,op=op),self.assertRaises(ValueError):
                    lan.main('dns-journal',op)
            self.assertEqual(self.scope.read_bytes(),self.saved)
            link.unlink()
        prior=self.d/'dns-previous'
        prior.write_text('[{}]')
        prior.chmod(0o600)
        with self.assertRaises(ValueError):lan.main('dns-journal','restore')
        self.assertEqual(self.scope.read_bytes(),self.saved)

    def test_missing_protection_requests_an_asynchronous_guarded_restart(self):
        def command(*args,**kwargs):
            if args[0]=='systemctl':
                calls.append(args)
                return ''
            return self.fw.command(*args,**kwargs)
        calls=[]
        self.mock(lan,'command',side_effect=command)
        self.mock(lan,'check_policy')
        self.mock(lan,'healthy')
        self.mock(lan.time,'sleep',side_effect=AssertionError('Should exit after requesting restart'))
        self.fw.fail=lambda table,action,*args: table=='filter' and action=='-I'
        with redirect_stdout(io.StringIO()):
            lan.main('watch')
        self.assertEqual(calls,[('systemctl','--no-block','try-restart','ucgf-adguard.service')])
        self.assertFalse(self.fw.targets)

    def test_repaired_guards_do_not_restart_the_resolver(self):
        lan.main('ipv6-guard')
        self.assertFalse(lan.ipv6_guard_recovery([record()],1053))

    def test_private_dns_worker_refuses_real_network(self):
        with patch.object(lan.os,'geteuid',return_value=0),patch.object(lan.sp,'Popen') as child:
            with self.assertRaises(ValueError):lan.main('ipv6-worker','0')
            child.assert_not_called()


if __name__=='__main__':unittest.main()
