"""Installable betas keep an independent gate on the screen, gateway and download."""
from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

import compat
from gateway import updates as up
import ucg
import wizard as w

ROOT = Path(__file__).resolve().parents[1]
NETWORK = '0123456789abcdef'
PEER = '123456789a'
BASE = 'UCG_MODEL=UCGFIBER\nUCG_ARCH=arm64\nUCG_EXISTS=1\nUCG_BUSY=\nUCG_NETWORK=11.1.65\nUCG_OS=6.1.12\n'
VERSION, PIN = next(iter(up.ZEROTIER_BETAS.items()))


def facts(enabled='1', installed='0'):
    return compat.Facts.parse(BASE+'UCG_BETA_RELEASES='+enabled+'\nUCG_ZEROTIER_BETA='+installed)


def status(**kwargs):
    return dict(dict(installed=True, state='ready', network=NETWORK, node='0123456789',
                     revision='abcdef0123456789', version=VERSION, ip='192.168.248.16', access=None), **kwargs)


class Menu(unittest.TestCase):
    def test_only_the_enabled_separate_menu(self):
        for value in (facts('0'), facts('0','1'), facts('0','unknown')):
            self.assertIsNone(w.store_actions(value, True)[':betas'][1])
        for reading in ('2','0\nUCG_ZEROTIER_BETA=1',''):
            self.assertNotIn('ZeroTier',str(w.store_actions(facts(installed=reading),True)))
        for flag, text in [('0','Available'),('1','Installed')]:
            menu=w.store_actions(facts(installed=flag),True)[':betas'][1]
            self.assertIn(('ZeroTier · '+text,'beta-zerotier','zerotier'),menu)
        for change in (dict(custom=True),dict(saved_only=True),dict(arch='amd64'),dict(model='UX7')):
            self.assertNotIn(':betas',w.store_actions(replace(facts(),**change),False))
        self.assertNotIn('zerotier',compat.REGISTRY.keys)
        self.assertNotIn('zerotier',compat.APP_TEMPLATES)
        self.assertNotIn('zerotier',up.NAMES)
        self.assertNotIn('zerotier',w.available_apps(facts()))
        for profile in ('zerotier','adguard+zerotier','netbird+zerotier'):
            with self.assertRaises(ValueError):
                compat.REGISTRY.members(profile)
            with self.assertRaises(ValueError):
                w.addition_key('add:'+profile, facts())
        with self.assertRaises(ValueError):
            compat.Registry(builtins=(*compat.BUILTINS,compat.BETA_APPS['zerotier']))

    def test_direct_wizard_calls_before_opt_in_or_on_older_store(self):
        with patch.object(sp,'check_output') as run, redirect_stdout(io.StringIO()):
            for f in (facts('0'),facts(installed='unknown'),replace(facts(),model='UX7')):
                with self.assertRaises(ValueError):
                    w.beta_menu([],f,'beta-zerotier','zerotier')
            run.assert_not_called()

    def test_cancel_install_or_go_back(self):
        for answer in ('','q',NETWORK):
            output=io.StringIO()
            with (patch.object(w,'zerotier_call',side_effect=[dict(installed=False),dict(version=VERSION,digest=PIN)]) as call,
                  patch.object(w,'ask',return_value=answer),patch.object(w,'actions',return_value=False) as confirm,
                  redirect_stdout(output)):
                w.beta_menu([],facts(),'beta-zerotier','zerotier')
                self.assertEqual(call.call_count,2)
                if answer==NETWORK:confirm.assert_called_once_with('Install beta',safe_default=True)
                else:confirm.assert_not_called()

    def test_authorize_share_pause_and_delete(self):
        link=dict(target='192.168.48.12',peer=PEER,port='8123')
        answers=['bad',NETWORK.upper(),PEER,link['target'],'65536',link['port']]
        out=io.StringIO()
        with (patch.object(w,'zerotier_call',side_effect=[
                dict(installed=False),dict(version=VERSION,digest=PIN),status(state='approval',ip=''),
                status(),status(access=link),status(),status(state='paused'),status(),dict(installed=False)]) as call,
              patch.object(w,'ask',side_effect=answers),patch.object(w,'actions',return_value=True),
              patch.object(w,'choice',side_effect=[1,2,2,3,2,4]),redirect_stdout(out)):
            w.beta_menu([],facts(),'beta-zerotier','zerotier')
        self.assertEqual([c.args[1] for c in call.call_args_list],
                         ['info','check','install','info','allow','clear','pause','resume','remove'])
        self.assertEqual(call.call_args_list[2].args[2:],(VERSION,PIN,NETWORK))
        self.assertEqual(call.call_args_list[4].args[3:],(PEER,link['target'],link['port']))
        for label in ('Waiting for approval','Member ID','192.168.48.12/32','192.168.248.16','ZeroTier removed'):
            self.assertIn(label,out.getvalue())

    def test_offline_info_does_not_fetch_any_release(self):
        with patch.object(sp,'check_output',return_value=json.dumps(status())) as run:
            self.assertEqual(w.zerotier_call([],'info')['state'],'ready')
            self.assertEqual(run.call_args.args[0],[ucg.REMOTE,'beta-zerotier','info'])
            run.return_value=json.dumps(status(node='\x1b[31m'))
            with self.assertRaises(ValueError):w.zerotier_call([],'info')

    def test_disable_tells_user_about_pause(self):
        out=io.StringIO()
        with redirect_stdout(out),patch.object(w,'actions',return_value=True),patch.object(ucg,'execute') as run:
            w.beta_menu([],facts(installed='1'),'betas','')
            run.assert_called_once_with([],'beta-off')
        self.assertIn('ZeroTier will pause',out.getvalue())

    def test_damaged_identity_needs_explicit_removal(self):
        broken=dict(installed=True,damaged=True,instance='abc0123456789def')
        for answer in (False,True):
            with (patch.object(w,'zerotier_call',side_effect=[broken,dict(installed=False)]) as call,
                  patch.object(w,'actions',return_value=answer) as confirm, redirect_stdout(io.StringIO())):
                w.zerotier_menu([])
                confirm.assert_called_once_with('Remove damaged beta',safe_default=True,danger=True)
                self.assertEqual(call.call_count,1+int(answer))
                if answer:call.assert_called_with([],'discard',broken['instance'])


class Channel(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.flag=self.root/'beta-releases'
        (self.root/'enabled').touch()
        for key in ('D','C'):
            p=patch.object(up,key,self.root if key=='D' else self.root/'current')
            p.start()
            self.addCleanup(p.stop)

    def test_opt_out_blocks_all_downloads_and_start_paths(self):
        with patch.object(up,'get') as get, patch.object(sp,'run') as run:
            for cmd in ('check','install','info','allow','clear','pause','resume','remove','recover','discard'):
                with self.assertRaises(ValueError):up.zerotier_beta('arm64','UCGFIBER',cmd)
            for path in ('site-dns','pending'):
                self.flag.touch()
                (self.root/path).touch()
                with self.assertRaises(ValueError):up.zerotier_beta('arm64','UCGFIBER','check')
                (self.root/path).unlink()
            self.flag.unlink()
            self.flag.symlink_to(self.root/'enabled')
            with self.assertRaises(ValueError):up.zerotier_beta('arm64','UCGFIBER','check')
            get.assert_not_called()
            run.assert_not_called()

    def test_suspend_never_runs_the_beta_or_stops_a_different_unit(self):
        instance='1234567890abcdef'
        unit='uas-zt-'+instance
        missing='LoadState=not-found\n'
        own=('LoadState=loaded\nTransient=yes\nRuntimeDirectory='+unit+'\nActiveState=active\n'
             'Description=UniFi App Store ZeroTier beta '+instance+'\n')
        with patch.object(sp,'run') as command,patch.object(sp,'check_output') as status:
            for changed in (own.replace('yes','no'),own.replace('RuntimeDirectory=','Other='),
                            own.replace('ZeroTier','Another'), ''):
                status.return_value=changed
                with self.assertRaises(ValueError):up.zerotier_suspend(self.root,instance)
            command.assert_not_called()
            status.side_effect=[own,missing]
            up.zerotier_suspend(self.root,instance)
            command.assert_called_once_with(['systemctl','stop',unit+'.service'],check=True,timeout=18)
            self.assertRegex((self.root/'suspended').read_text(),'^[a-f0-9]{16}$')

    def test_untrusted_or_redirected_beta_cannot_be_removed(self):
        self.flag.touch()
        folder=self.root/'beta-zerotier'
        folder.symlink_to(self.root, target_is_directory=True)
        with patch.object(sp,'run') as command,patch.object(sp,'check_output') as status:
            for action in ('info','suspend','discard','recover'):
                with self.assertRaises(ValueError):up.zerotier_beta('arm64','UCGFIBER',action)
            command.assert_not_called()
            status.assert_not_called()
        self.assertTrue(self.flag.exists())

    def test_preview_and_vendor_commands_never_install_a_beta(self):
        self.flag.touch()
        with patch.object(up,'get') as get,patch.object(sp,'run') as run:
            for cmd in ('beta-check','beta-run'):
                with self.assertRaises(ValueError):up.beta(cmd,'arm64','UCGFIBER','zerotier')
            for arch,model in [('arm','UCGFIBER'),('amd64','UCGFIBER'),('arm64','UX7')]:
                with self.assertRaises(ValueError):up.zerotier_beta(arch,model,'check')
            with self.assertRaises(ValueError):up.check('apply','zerotier')
            get.assert_not_called()
            run.assert_not_called()

    def test_only_the_reviewed_build_can_start_after_confirmation(self):
        self.flag.touch()
        with patch.object(up,'beta_info') as info,patch.object(up,'download_release') as download,patch.object(sp,'run') as run:
            for args,result in [((VERSION,PIN,NETWORK),None),
                                ((VERSION,'d'*64,NETWORK),(VERSION,PIN,'asset',{})),
                                ((VERSION,PIN,NETWORK),(VERSION,'b'*64,'asset',{})),
                                ((VERSION,PIN,'bad id'),(VERSION,PIN,'asset',{}))]:
                info.return_value=result
                with self.assertRaises(ValueError):up.zerotier_beta('arm64','UCGFIBER','install',*args)
            download.assert_not_called()
            run.assert_not_called()
            package=self.root/'payload'
            package.write_bytes(b'wrong archive')
            download.return_value=package
            with self.assertRaises(ValueError):
                up.zerotier_beta('arm64','UCGFIBER','install',VERSION,PIN,NETWORK)
            with patch.object(up,'sha',return_value=PIN):
                def disabled(*a,**kw):
                    self.flag.unlink()
                    return package
                download.side_effect=disabled
                with self.assertRaises(ValueError):
                    up.zerotier_beta('arm64','UCGFIBER','install',VERSION,PIN,NETWORK)
                run.assert_not_called()
                self.flag.touch()
                download.side_effect=None
                up.zerotier_beta('arm64','UCGFIBER','install',VERSION,PIN,NETWORK)
                self.assertEqual(run.call_args.args[0][-2:], ['install',NETWORK])

    def test_stable_release_list_does_not_select_an_adapter(self):
        rows=[dict(draft=False,prerelease=False,tag_name='v1.8.0')]
        for kind in (False,True):
            rows.append(dict(draft=False,prerelease=kind,tag_name='zerotier-v'+VERSION))
        with patch.object(up,'get',return_value=json.dumps(rows)):
            self.assertEqual(up.release_info()['tag_name'],'v1.8.0')

    def test_legacy_manager_cannot_receive_zerotier_as_an_addition(self):
        src=(ROOT/'gateway/manage').read_text()
        (self.root/'components').write_text('zerotier\n')
        p=sp.run(['bash','-s','--','add'],cwd=self.root,text=True,input=src,capture_output=True)
        self.assertNotEqual(p.returncode,0)
        self.assertIn('beta store',p.stderr)
