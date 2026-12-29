"""The regular store only knows the opt-in Technitium protocol and its approved digest."""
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

HOST = '192.168.65.1'
LAN = HOST+'/24'
OTHER = '172.26.5.1/24'
TAG, PIN = next(iter(up.TECHNITIUM_BETAS.items()))
REV = 'a0b1c2d3e4f50617'
BASE = """UCG_MODEL=UCGFIBER
UCG_ARCH=arm64
UCG_EXISTS=1
UCG_BUSY=
UCG_NETWORK=11.1.65
UCG_OS=6.1.12
UCG_LAN=br0 192.168.65.1/24
UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER
UCG_LAN=br5 172.26.5.1/24
UCG_ZONE=br5 UBIOS_CUSTOM5_LOCAL_USER
UCG_LAN=br6 172.26.6.1/24
UCG_ZONE=br6 UBIOS_GUEST_LOCAL_USER
UCG_APPS=tailscale
"""


def facts(flag='1', installed='0'):
    return compat.Facts.parse(BASE+'UCG_BETA_CATALOG='+flag+'\nUCG_TECHNITIUM_BETA='+installed)


def status(**changes):
    return dict(dict(installed=True, state='filtering', networks=[LAN,OTHER], ipv6=['fd25:1::1/64'],
                     ipv4State='filtering', ipv6State='filtering', certificate='c'*64,
                     version=TAG, revision=REV), **changes)


class Menu(unittest.TestCase):
    def test_only_a_supported_manager_can_run_the_app(self):
        for state in (facts(installed='2'), facts(installed='1\nUCG_TECHNITIUM_BETA=0'),
                      replace(facts(), model='UX7'), replace(facts(),arch='amd64'),
                      replace(facts(),saved_only=True), replace(facts(),custom=True)):
            self.assertNotIn('Technitium', str(w.store_actions(state, False)))
            with self.assertRaises(ValueError), patch.object(sp,'check_output') as execute, redirect_stdout(io.StringIO()):
                w.beta_menu([],state,'beta-technitium','technitium',HOST)
            execute.assert_not_called()
        for value in ('0','1'):
            self.assertEqual(w.visible_betas(facts(installed=value))['technitium'].name,'Technitium DNS')
        for catalog in (compat.REGISTRY.keys,compat.APP_TEMPLATES,up.NAMES,w.available_apps(facts())):
            self.assertNotIn('technitium', catalog)
        for key in ('technitium','adguard+technitium','tailscale+technitium'):
            with self.assertRaises(ValueError):compat.REGISTRY.members(key)
            with self.assertRaises(ValueError):w.addition_key('add:'+key,facts())
        with self.assertRaises(ValueError):
            compat.Registry(builtins=(*compat.BUILTINS,compat.BETA_APPS['technitium']))

    def test_adguard_retains_ownership_without_prompt_or_download(self):
        output=io.StringIO()
        with (redirect_stdout(output), patch.object(w,'actions') as confirm,
              patch.object(w,'technitium_call',return_value=dict(installed=False,occupied=True)) as remote):
            w.beta_menu([],facts(),'beta-technitium','technitium',HOST)
        remote.assert_called_once_with([],'info')
        confirm.assert_not_called()
        self.assertIn('AdGuard is managing DNS',output.getvalue())

    def test_cancel_or_missing_primary_never_installs(self):
        for selections,answers in (([None],[]), ([[1],None],[True]), ([[0]],[False])):
            with (patch.object(w,'technitium_call',side_effect=[
                        dict(installed=False,occupied=False),dict(version=TAG,digest=PIN)]) as remote,
                  patch.object(w.selector,'network_picker',side_effect=selections) as pick,
                  patch.object(w,'actions',side_effect=answers), patch.object(w,'show_dhcp'),
                  redirect_stdout(io.StringIO())):
                w.technitium_menu([],facts(),HOST)
                self.assertEqual(pick.call_args.kwargs['initial'], [0])
                self.assertEqual(len(pick.call_args.args[0]),2)
                self.assertNotIn('172.26.6',str(pick.call_args))
                self.assertEqual([c.args[1] for c in remote.call_args_list],['info','check'])

    def test_install_status_pause_resume_remove(self):
        output=io.StringIO()
        password='Qz'*14
        with (patch.object(w,'technitium_call',side_effect=[
                    dict(installed=False,occupied=False),dict(version=TAG,digest=PIN),
                    status(password=password,memory={'used':85,'limit':192}), status(), status(state='paused'), status(), dict(installed=False)]) as call,
              patch.object(w.selector,'network_picker',return_value=[0,1]),
              patch.object(w,'choice',side_effect=[2,1,3,3,4]),
              patch.object(w,'show_dhcp') as dhcp, redirect_stdout(output),
              patch.object(w,'actions',return_value=True) as confirm):
            w.beta_menu([],facts(),'beta-technitium','technitium',HOST)
        self.assertEqual([c.args[1] for c in call.call_args_list],
                         ['info','check','install','info','pause','resume','remove'])
        self.assertEqual(call.call_args_list[2].args[2:],(TAG,PIN,LAN,OTHER))
        self.assertTrue(all(c.args[2]==REV for c in call.call_args_list[4:]))
        self.assertEqual(dhcp.call_count,2)
        self.assertTrue(all(c.kwargs['app']=='Technitium DNS' for c in dhcp.call_args_list))
        confirm.assert_any_call('Remove',safe_default=True,danger=True)
        for text in ('https://'+HOST+':15443/', 'admin','Technitium removed','IPv6 DNS','Paused','192 MiB limit'):
            self.assertIn(text,output.getvalue())
        self.assertEqual(output.getvalue().count(password),1)

    def test_bad_reply_never_reaches_display(self):
        with patch.object(sp,'check_output',return_value=json.dumps(status())) as execute:
            self.assertEqual(w.technitium_call([],'info')['state'],'filtering')
            self.assertEqual(execute.call_args.args[0],[ucg.REMOTE,'beta-technitium','info'])
            for changes in (dict(version='stable'),dict(networks=[LAN,LAN]),dict(networks=['8.8.8.8/24']),
                            dict(memory={'used':True,'limit':192}),dict(memory={'limit':128}),
                            dict(revision='a'*15),dict(certificate='\x1b[0m'),dict(ipv4State='online'),
                            dict(ipv6=['fe80::1%br0/64']),dict(ipv6=['::1/128']),dict(state='unsafe')):
                execute.return_value=json.dumps(status(**changes))
                with self.assertRaises(ValueError):w.technitium_call([],'info')
            execute.return_value=json.dumps(status(password='weak'))
            with self.assertRaises(ValueError):w.technitium_call([],'install')

    def test_damaged_app_removal_requires_consent(self):
        output=io.StringIO()
        with (patch.object(ucg,'execute') as run,patch.object(w,'actions',return_value=False),
              patch.object(w,'technitium_call',return_value=dict(installed=True,damaged=True,instance=REV)) as remote,
              redirect_stdout(output)):
            w.technitium_menu([],facts(installed='1'),HOST)
        self.assertIn('also deletes its DNS settings',output.getvalue())
        remote.assert_called_once_with([],'info')
        run.assert_not_called()


class Channel(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        patcher=patch.object(up,'D',self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.flag=self.root/'beta-releases'
        (self.root/'enabled').touch()
        self.adapter=self.root/'beta-technitium'

    def gateway(self,*args):
        return up.technitium_beta('arm64','UCGFIBER',*args)

    def test_info_is_local_and_no_action_is_implied(self):
        with patch.object(up,'get') as fetch, patch.object(sp,'run') as command:
            with redirect_stdout(io.StringIO()) as out:self.gateway('info')
            self.assertFalse(json.loads(out.getvalue())['installed'])
            self.assertFalse(self.flag.exists())
            for op in ('install','resume','recover','remove','discard'):
                with self.assertRaises(ValueError):self.gateway(op)
            self.flag.symlink_to(self.root/'enabled')
            with self.assertRaises(ValueError):self.gateway('check')
            self.flag.unlink()
            self.flag.touch()
            with self.assertRaises(ValueError):up.technitium_beta('arm64','UX7','info')
            for path in ('pending','site-dns'):
                (self.root/path).touch()
                with self.assertRaises(ValueError):self.gateway('info')
                (self.root/path).unlink()
            fetch.assert_not_called()
            command.assert_not_called()

    def test_block_conflicting_or_interrupted_dns_changes(self):
        self.flag.touch()
        with patch.object(up,'get') as fetch, patch.object(sp,'run') as command:
            for name in ('scope','lan.json','lan6.json','tsdns.json','dns-previous','dns-accepted','ipv6-pending'):
                with self.subTest(name=name):
                    p=self.root/name
                    p.touch()
                    output=io.StringIO()
                    with redirect_stdout(output):self.gateway('info')
                    self.assertTrue(json.loads(output.getvalue())['occupied'])
                    with self.assertRaises(ValueError):self.gateway('install',TAG,PIN,LAN)
                    p.unlink()
            fetch.assert_not_called()
            command.assert_not_called()

    def test_reject_stale_pin_wrong_package_and_duplicate_networks(self):
        self.flag.touch()
        with (patch.object(up,'beta_info',return_value=(TAG,PIN,'beta.zip',{})) as info,
              patch.object(up,'download_release') as download,patch.object(sp,'run') as command):
            for args in ((TAG,PIN), (TAG,PIN,LAN,LAN), (TAG,PIN,'bad'),(TAG,'b'*64,LAN)):
                with self.assertRaises(ValueError):self.gateway('install',*args)
            info.return_value=(TAG,'b'*64,'beta.zip',{})
            with self.assertRaises(ValueError):self.gateway('check')
            download.assert_not_called()
            info.return_value=(TAG,PIN,'beta.zip',{})
            damaged=self.root/'damaged.zip'
            damaged.write_bytes(b'wrong')
            download.return_value=damaged
            with self.assertRaises(ValueError):self.gateway('install',TAG,PIN,LAN)
            command.assert_not_called()

    def test_symlink_and_false_owner_never_valid_for_removal(self):
        self.flag.touch()
        self.adapter.symlink_to(self.root, target_is_directory=True)
        with patch.object(sp,'run') as command:
            for op in (('remove',REV),('suspend',),('discard',REV)):
                with self.assertRaises(ValueError):self.gateway(*op)
            command.assert_not_called()

    def test_check_pinned_copies_once_and_detect_mismatched_valid_versions(self):
        self.adapter.mkdir()
        archive=self.adapter/'adapter.zip'
        rescue=self.adapter/'recovery.zip'
        archive.write_bytes(b'current')
        rescue.write_bytes(b'previous')
        pins={TAG:up.sha(archive),'previous':up.sha(rescue)}
        with patch.object(up,'beta_owner',return_value=REV),patch.object(up,'run_adapter') as run, \
                patch.object(Path,'stat',autospec=True,side_effect=self.root_stat), \
                patch.dict(up.TECHNITIUM_BETAS,pins,clear=True),patch.object(up,'sha',wraps=up.sha) as digest:
            with redirect_stdout(io.StringIO()) as out:self.gateway('info')
            self.assertTrue(json.loads(out.getvalue())['damaged'])
            run.assert_not_called()
            rescue.write_bytes(b'current')
            digest.reset_mock()
            self.gateway('info')
            run.assert_called_once()
            self.assertEqual([c.args[0] for c in digest.call_args_list],[archive,rescue])

    def test_only_reviewed_recovery_copy_may_suspend_after_damage(self):
        self.adapter.mkdir()
        (self.adapter/'adapter.zip').write_bytes(b'broken')
        rescue=self.adapter/'recovery.zip'
        rescue.write_bytes(b'known')
        with (patch.object(up,'beta_owner',return_value=REV),patch.object(sp,'run') as command,
              patch.object(Path,'stat',autospec=True,side_effect=self.root_stat),
              patch.dict(up.TECHNITIUM_BETAS, {TAG: up.sha(rescue)},clear=True)):
            self.gateway('suspend')
            self.assertEqual(command.call_args.args[0][-2:],[rescue,'suspend'])
            rescue.write_bytes(b'changed')
            with self.assertRaises(ValueError):self.gateway('suspend')
            self.assertEqual(command.call_count,1)

    _stat = Path.stat

    @staticmethod
    def root_stat(p,*a,**kw):
        import os
        st=Channel._stat(p,*a,**kw)
        return os.stat_result((*st[:4],0,*st[5:])) if p.name in ('recovery.zip','adapter.zip') else st


if __name__ == '__main__':
    unittest.main()
