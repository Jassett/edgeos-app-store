"""Exercise the same sign-in boundaries used locally and over SSH. No accounts required."""
import contextlib
import getpass
import io
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import Mock,call,patch

from gateway import ts_options as ts
from test_options import isolate_routes,current,facts,prefs,HOST
import ucg
import wizard as w

A='https://coord.example.test'
B='https://other.example.test:8443'
KEY=b'hskey-auth-'+b'x'*77


class Origins(unittest.TestCase):
    def test_https_origins(self):
        for raw,want in [('https://Coord.Example.test:443/',A),(B,B),
                         ('https://[fd00:0::1]:8443/','https://[fd00::1]:8443'),
                         ('https://172.18.0.4','https://172.18.0.4'),
                         ('https://login.tailscale.com/',ts.OFFICIAL)]:
            self.assertEqual(ts.control_server(raw),want)

    def test_no_tokens_paths_or_ambiguous_origins(self):
        for raw in [False,None,{},'','http://host','//host',A+'?token=redacted',A+'/#a',A+'/register/secret',
                    A+'//',A+'\n',A+':0',A+':-1',A+':65536',A+':00443','https://user:pw@example.test',
                    'https://other.tailscale.com','https://[::]','https://[fe80::1%25lo]',
                    'https://[::ffff:127.0.0.1]','https://[]','https://[127.0.0.1]','https://-host',
                    'https://host..test','https://999.1.1.1','https://host%2fother','https://host\\@user',
                    'https://'+64*'a'+'.test','https://x\t.test',A+'\x1b[2J']:
            with self.subTest(raw=raw),self.assertRaisesRegex(ValueError,'HTTPS|Tailscale') as ctx:
                ts.control_server(raw)
            self.assertNotIn('secret',str(ctx.exception))

    def test_private_cli_output_and_links(self):
        self.assertIsNone(ts.sign_in_link(b'Debug output before a URL',A))
        link=A+'/register/example'
        self.assertEqual(ts.sign_in_link(('\t'+link+'\r').encode(),A),link)
        explicit=A+':443/register/test'
        self.assertEqual(ts.sign_in_link(explicit.encode(),A),explicit)
        self.assertEqual(ts.sign_in_link(b'https://login.tailscale.com/a/test',ts.OFFICIAL),
                         'https://login.tailscale.com/a/test')
        for target in [B+'/register/example',A+'.invalid/register/test',A+'/register/\x1b[2J',A+'@other.test/']:
            with self.assertRaises(ValueError):ts.sign_in_link(target.encode(),A)

    def test_public_projection_and_client_validation(self):
        old=current()
        self.assertEqual(ucg.ts_info(json.dumps(old)),old)
        for raw,expected in [('',ts.OFFICIAL),(A,A),(B+'/',B)]:
            data=ts.public('Running',prefs(ControlURL=raw,Persist={'token':'private'}))
            self.assertEqual(data,dict(old,control_url=expected))
            self.assertEqual(ucg.ts_info(json.dumps(data)),data)
        for bad in (None,A+'/api',A+'?key=redacted','http://localhost'):
            with self.assertRaises(ValueError):ts.public('Running',prefs(ControlURL=bad))
            with self.assertRaises(ValueError):ucg.ts_info(json.dumps(dict(old,control_url=bad)))

    def test_only_headscale_preauth_keys(self):
        for key in [KEY,b'0'*48]:
            self.assertEqual(ts.headscale_key(key),key)
        for key in [b'',b'file:/etc/hosts',b'x'*48,b'tskey-client-'+b'x'*32,
                    b'hskey-api-'+b'x'*47,KEY+b'\n',KEY*4,KEY+b' evil',KEY+b'\x00']:
            with self.assertRaises(ValueError) as ctx:ts.headscale_key(key)
            self.assertNotIn('xxxx',str(ctx.exception))

    def test_hidden_input_is_mandatory(self):
        with patch.object(getpass,'getpass',side_effect=getpass.GetPassWarning()),self.assertRaisesRegex(
                ValueError,'hidden input'):
            ucg.read_headscale_key()
        with patch.object(getpass,'getpass',return_value=''),self.assertRaisesRegex(ValueError,'canceled'):
            ucg.read_headscale_key()

    def test_shipping_key_on_stdin_only(self):
        for dest in [[],['ssh','gateway']]:
            with patch.object(getpass,'getpass',return_value=KEY.decode()),patch.object(ucg,'execute') as go:
                ucg.main(['login','--login-server',B,'--preauth-key','--hostname','device'],connection=dest)
                go.assert_called_once_with(dest,'ts-enroll',['device',B,'key','new'],data=KEY)
                self.assertNotIn(KEY.decode(),repr(go.call_args.args))

    def test_invalid_key_target_cannot_prompt_or_connect(self):
        for args in [[],['--login-server','tailscale'],['--login-server','http://host'],
                     ['--login-server',B,'--switch-from',B+'/']]:
            with patch.object(ucg,'execute') as go,patch.object(ucg,'read_headscale_key') as read:
                with self.assertRaises(ValueError):ucg.main(['login','--preauth-key',*args])
                read.assert_not_called()
                go.assert_not_called()


class Switching(unittest.TestCase):
    def setUp(self):
        isolate_routes(self)
        self.before=current(control_url=A,incoming=True,exit_node=True,subnets=['10.24.0.0/23'])
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        marker=patch.object(ts,'SWITCH',Path(tmp.name)/'pending-profile')
        marker.start()
        self.addCleanup(marker.stop)
        for name,value in [('info',self.before),('check_tls',None),('selected_profile','ab12'),
                           ('sign_in',None),('wait',None),('ts','')]:
            patcher=patch.object(ts,name,return_value=value)
            setattr(self,name,patcher.start())
            self.addCleanup(patcher.stop)

    def test_explicit_mode_and_server_required(self):
        for previous in ['new',B,'https://different.test']:
            with self.assertRaises(ValueError):ts.enroll('device',B,'link',previous)
        self.info.return_value=dict(self.before,protected=False)
        with self.assertRaises(ValueError):ts.enroll('device',B,'link',A)
        self.check_tls.assert_not_called()
        self.sign_in.assert_not_called()
        self.ts.assert_not_called()

    def test_no_changes_on_untrusted_certificate_or_missing_profile(self):
        self.check_tls.side_effect=ValueError('not trusted')
        with self.assertRaisesRegex(ValueError,'not trusted'):ts.enroll('device',B,'link',A)
        self.selected_profile.side_effect=ValueError('no profile')
        with self.assertRaisesRegex(ValueError,'no profile'):ts.enroll('device',B,'link',A)
        self.sign_in.assert_not_called()
        self.ts.assert_not_called()

    def test_change_never_inherits_routes(self):
        with contextlib.redirect_stdout(io.StringIO()):
            ts.enroll('device',B,'link',A)
        self.sign_in.assert_called_once_with('device',B,None,False)
        self.wait.assert_called_once_with(current(hostname='device',control_url=B))
        self.ts.assert_called_once_with('set','--auto-update=false')

    def test_interrupt_failure_and_timeout_restore_named_profile(self):
        for exc in (KeyboardInterrupt(),ValueError('not linked'),sp.TimeoutExpired([],1)):
            self.sign_in.side_effect=exc
            with self.assertRaisesRegex(ValueError,'Previous profile restored'):
                ts.enroll('device',B,'link',A)
            self.ts.assert_called_with('switch','ab12',timeout=30)
            self.wait.assert_called_with(self.before)
        self.assertNotIn('logout',str(self.ts.call_args_list))

    def test_rollback_must_be_verified(self):
        self.sign_in.side_effect=ValueError('cannot sign in')
        self.wait.side_effect=ValueError('bad previous profile')
        with self.assertRaisesRegex(ValueError,'confirm recovery'):
            ts.enroll('device',B,'link',A)

    def test_avoid_sharing_on_different_server(self):
        with self.assertRaisesRegex(ValueError,'Control server changed'):
            ts.change('ts-options','10.24.0.0/23','true','true','gateway',B)
        self.ts.assert_not_called()

    def test_partial_switch_uses_only_a_native_id(self):
        ts.begin_switch('ab12')
        self.assertEqual(ts.SWITCH.read_bytes(),b'ab12')
        self.assertFalse(ts.SWITCH.stat().st_mode&0o077)
        with self.assertRaises(FileExistsError):ts.begin_switch('fe00')
        with self.assertRaisesRegex(ValueError,'interrupted'):ts.enroll('device',B,'link',A)
        self.ts.assert_not_called()
        ts.recover_profile()
        self.ts.assert_called_once_with('switch','ab12',timeout=30)
        self.assertFalse(ts.SWITCH.exists())

    def test_bad_marker_cannot_switch_accounts(self):
        for contents in ('','--help','abcd\n','0123'*10):
            ts.SWITCH.write_text(contents)
            with self.assertRaises(ValueError):ts.recover_profile()
        self.ts.assert_not_called()


class Wizard(unittest.TestCase):
    def setUp(self):
        self.output=io.StringIO()
        log=contextlib.redirect_stdout(self.output)
        log.__enter__()
        self.addCleanup(log.__exit__,None,None,None)

    def test_initial_selector_official_by_default(self):
        with patch.object(w.selector,'reserved_rows',4),patch.object(w.selector,'keyboard',
             return_value=contextlib.nullcontext(1)),patch.object(w.selector,'read_command',side_effect=['TAB','']):
            self.assertEqual(w.sharing_options(facts(),w.initial_node(),installing=True),w.initial_node())
        self.assertIn('Control server · Tailscale',self.output.getvalue())

    def test_keyboard_setup_both_methods_and_no_key_in_plan(self):
        for method in (1,2):
            with patch.object(w.selector,'reserved_rows',4),patch.object(w.selector,'keyboard',
                 return_value=contextlib.nullcontext(1)),patch.object(w.selector,'read_command',
                 side_effect=['TAB','UP','SPACE','TAB','']),patch.object(w,'choice',side_effect=[2,method]), \
                 patch.object(w,'ask',side_effect=['http://invalid',A+'/']),patch.object(getpass,'getpass') as secret:
                step=w.TailscaleStep.collect('tailscale',facts(),HOST,w.REGISTRY)
                step.show()
                self.assertEqual(step.advanced,dict(w.initial_node(),control_url=A,use_key=method==2))
                secret.assert_not_called()
            self.assertIn('Use an HTTPS server',self.output.getvalue())
            self.assertIn('Control server · Headscale',self.output.getvalue())

    def test_unlinked_defaults_can_still_connect(self):
        run=Mock(return_value=w.initial_node())
        with patch.object(w.selector,'reserved_rows',4),patch.object(w,'sharing_options',return_value=w.initial_node()), \
             patch.object(w,'actions',side_effect=[True,False]):
            w.tailscale(run,facts(),HOST,existing=True)
        self.assertEqual(run.call_args_list,[call('ts-info'),call('login','--hostname','unifi-gateway')])

    def test_key_login_and_approval_instructions(self):
        desired=dict(w.initial_node(),control_url=A,use_key=True,subnets=['10.24.0.0/23'],incoming=True,exit_node=True)
        live=dict(desired,state='Running')
        del live['use_key']
        run=Mock(side_effect=[None,None,dict(settings=live,online=True,primary=[],exit_ready=False)])
        with patch.object(w.selector,'reserved_rows',4),patch.object(w,'actions',return_value=False):
            w.apply_ts_proposal(run,facts(),desired,True)
        self.assertEqual(run.call_args_list[0],call('login','--hostname','unifi-gateway','--login-server',A,'--preauth-key'))
        self.assertIn('--expect-server',run.call_args_list[1].args)
        text=self.output.getvalue()
        self.assertIn('headscale nodes approve-routes',' '.join(text.split()))
        self.assertNotIn(w.MACHINES,text)
        self.assertNotIn('Approve the link',text)

    def test_confirm_then_return_to_official(self):
        previous=current(control_url=A,subnets=['10.24.0.0/23'],incoming=True)
        run=Mock(return_value=previous)
        with patch.object(w,'choice',side_effect=[6,1]),patch.object(w,'actions',return_value=False):
            w.tailscale(run,facts(),HOST,True)
        run.assert_called_once_with('ts-info')
        with patch.object(w,'control_options',return_value={}),patch.object(w,'actions',return_value=True), \
             patch.object(w,'approval_check') as check:
            w.change_control(run,previous)
        run.assert_called_with('login','--hostname','gateway','--login-server','tailscale','--switch-from',A)
        self.assertEqual(check.call_args.args[1],dict(w.initial_node(),hostname='gateway'))

    def test_no_followup_write_if_key_entry_was_canceled(self):
        wanted=dict(w.initial_node(),control_url=A,use_key=True,incoming=True,exit_node=True)
        run=Mock(side_effect=ValueError('Sign-in canceled.'))
        w.apply_ts_proposal(run,facts(),wanted,True)
        self.assertEqual(run.call_count,1)
        self.assertIn('Sign-in canceled',self.output.getvalue())

    def test_fresh_no_sharing_menu_checks_immediately(self):
        wanted=dict(w.initial_node(),control_url=A)
        live=dict(wanted,state='Running')
        run=Mock(side_effect=[None,dict(settings=live,online=True,primary=[],exit_ready=False)])
        with patch.object(w.selector,'reserved_rows',3),patch.object(w,'actions') as action:
            w.apply_ts_proposal(run,facts(),wanted,True)
        action.assert_not_called()
        self.assertEqual([x.args[0] for x in run.call_args_list],['login','ts-check'])
        self.assertIn('Connected.',self.output.getvalue())

    def test_official_link_cannot_advertise_to_different_profile(self):
        run=Mock(side_effect=[None,current(control_url=A)])
        with patch.object(w.selector,'reserved_rows',3),patch.object(w,'actions',return_value=True):
            w.apply_ts_proposal(run,facts(),dict(w.initial_node(),incoming=True,exit_node=True),True)
        self.assertEqual([x.args[0] for x in run.call_args_list],['login','ts-info'])
        self.assertIn('Control server changed',self.output.getvalue())
