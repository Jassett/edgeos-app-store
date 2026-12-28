"""Opt-in temporary apps must not become store installs or scheduled updates."""
from contextlib import redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

import compat
from gateway import updates as up
import wizard as w

ROOT = Path(__file__).resolve().parents[1]
APP = compat.BETA_APPS['netbird']
NUMBER = '0.1.0-beta.1'
BODY = b'temporary preview'
PIN = hashlib.sha256(BODY).hexdigest()


def release(number=NUMBER):
    tag = 'netbird-v'+number
    name = 'UniFi-NetBird-'+number+'.zip'
    check = f'{PIN}  {name}\n'.encode()
    assets = [dict(name=n, size=len(b), state='uploaded',
                   browser_download_url=f'https://github.com/{up.REPOSITORY}/releases/download/{tag}/{n}',
                   digest='sha256:'+hashlib.sha256(b).hexdigest())
              for n,b in ((name,BODY),(name+'.sha256',check))]
    return dict(tag_name=tag, prerelease=True, draft=False, assets=assets)


def gateway(flag='0'):
    return compat.Facts.parse('UCG_MODEL=UCGFIBER\nUCG_ARCH=arm64\nUCG_EXISTS=1\nUCG_BUSY=\n'
                              'UCG_OS=6.0.19\nUCG_NETWORK=11.1.65\nUCG_UNIFIED_UPDATES=1\n'
                              'UCG_MANAGER_AUTO=1\nUCG_APP_AUTO=1\nUCG_CAN_ADD=1\n'
                              +('UCG_BETA_RELEASES='+flag if flag is not None else ''))


class Catalog(unittest.TestCase):
    def test_opt_in_and_supported_model(self):
        facts = gateway()
        self.assertEqual(w.store_actions(facts,True)[':betas'][0],'Beta releases · Off')
        for other in (gateway(None),gateway('1\nUCG_BETA_RELEASES=0'),gateway('unknown'),
                      replace(facts,arch='arm'),replace(facts,model='UX7'),
                      replace(facts,custom=True),replace(facts,saved_only=True)):
            self.assertNotIn(':betas',w.store_actions(other,True))
        self.assertNotIn('netbird',compat.REGISTRY.keys)
        with self.assertRaises(ValueError):compat.REGISTRY.members('netbird')
        self.assertNotIn('netbird',w.available_apps(facts))

    def test_catalog_does_not_consult_github(self):
        for flag,selection,action in [('0',':betas','betas'),('1','netbird','beta')]:
            facts = gateway(flag)
            with self.subTest(flag=flag), patch.object(w.selector,'catalog',return_value=selection) as catalog, \
                    patch.object(sp,'check_output') as remote:
                self.assertEqual(w.maintenance_choice(facts,True,False)[1],action)
                remote.assert_not_called()
                self.assertEqual(catalog.call_args.kwargs['states'].get('netbird'),'Beta' if flag=='1' else None)
                self.assertTrue(facts.automatic)
                self.assertEqual(catalog.call_args.kwargs['tools'][':automatic'],'Automatic updates · On')

    def test_switch_and_cancel_never_start_or_change_updates(self):
        for flag,commit in [('0',False),('0',True),('1',True)]:
            with patch.object(w,'actions',return_value=commit),patch.object(w.ucg,'execute') as run, \
                    redirect_stdout(io.StringIO()):
                w.beta_menu([],gateway(flag),'betas','')
                if commit:run.assert_called_once_with([],'beta-on' if flag=='0' else 'beta-off')
                else:run.assert_not_called()

    def test_confirmation_and_remote_tty(self):
        for ssh in ([],['ssh','-p','22','root@gateway']):
            for details,ok in [('none',True),('bad',True),(NUMBER+' '+PIN,False),(NUMBER+' '+PIN,True)]:
                with self.subTest(details=details,ok=ok),redirect_stdout(io.StringIO()), \
                        patch.object(sp,'check_output',return_value=details), \
                        patch.object(w,'actions',return_value=ok) as confirm,patch.object(w.ucg,'execute') as run:
                    w.beta_menu(ssh,gateway('1'),'beta','netbird')
                    if details.endswith(PIN):
                        confirm.assert_called_once_with('Run beta',safe_default=True)
                    else:confirm.assert_not_called()
                    if ok and details.endswith(PIN):
                        tty=['ssh','-t',*ssh[1:]] if ssh else []
                        run.assert_called_once_with(tty,'beta-run',('netbird',NUMBER,PIN))
                    else:run.assert_not_called()


class Releases(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.store=self.root/'store'
        self.store.mkdir()
        (self.store/'enabled').touch()
        (self.store/'rel.test').mkdir()
        (self.store/'current').symlink_to('rel.test')
        self.flag=self.store/'beta-releases'
        p=patch.object(up,'D',self.store)
        p.start()
        self.addCleanup(p.stop)

    def test_real_preference_survives_menu_reopen_and_never_touches_stable_flags(self):
        src=(ROOT/'gateway/manage').read_text().replace('D=/data/ucg-fiber\n','D=$PWD\n')
        src=src.replace('exec 9>/run/ucg-fiber.lock','exec 9>"$D/menu.lock"').replace('flock "${options[@]}" 9','true')
        (self.store/'owner').write_text('# ucg-fiber-tools v1\n')
        (self.store/'manager-auto').touch()
        def toggle(action,success=True):
            result=sp.run(['bash','-s','--',action],input=src,text=True,cwd=self.store,
                          timeout=5,capture_output=True)
            self.assertEqual(result.returncode==0,success,result.stderr)
            self.assertTrue((self.store/'manager-auto').exists())
            self.assertFalse((self.store/'autoupdate').exists())
        for action in ('beta-on','beta-on','beta-off','beta-off'):
            toggle(action)
            self.assertEqual(up.beta_enabled(),action=='beta-on')
        self.flag.symlink_to(self.store/'manager-auto')
        toggle('beta-on',False)
        self.assertFalse(up.beta_enabled())
        toggle('beta-off')
        (self.store/'pending').touch()
        toggle('beta-on',False)

    def test_installation_change_during_recovery_aborts_the_write(self):
        src=(ROOT/'gateway/manage').read_text().replace('D=/data/ucg-fiber\n','D=$PWD\n')
        src=src.replace('exec 9>/run/ucg-fiber.lock','exec 9>"$D/menu.lock"')
        src=src.replace('flock "${options[@]}" 9','ln -sfn rel.replaced "$C"')
        (self.store/'owner').write_text('# ucg-fiber-tools v1\n')
        (self.store/'rel.replaced').mkdir()
        for op in ('beta-on','beta-off'):
            (self.store/'current').unlink()
            (self.store/'current').symlink_to('rel.test')
            if op=='beta-off':self.flag.touch()
            result=sp.run(['bash','-s','--',op],input=src,text=True,cwd=self.store,
                          timeout=5,capture_output=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('Store changed',result.stderr)
            self.assertEqual(self.flag.exists(),op=='beta-off')

    def test_newest_matching_beta_only_and_stable_channel_unchanged(self):
        stable=dict(tag_name='v1.7.10',prerelease=False,draft=False)
        excluded=[stable,dict(release(),draft=True),dict(release(),prerelease=False),
                  dict(release(),tag_name='other-v0.1.0-beta.1'),release('0.2.0-beta.2'),
                  release('0.1.0-beta.01'),release('0.1.0-beta.1/download'),release('0.1.9-rc.3')]
        self.flag.touch()
        with patch.object(up,'get',return_value=json.dumps(excluded).encode()):
            self.assertIsNone(up.beta_info(APP))
        rows=excluded+[release('0.1.0-beta.2'),release('0.1.0-beta.10'),release()]
        with patch.object(up,'get',return_value=json.dumps(rows).encode()):
            self.assertEqual(up.beta_info(APP)[0],'0.1.0-beta.10')
            self.assertEqual(up.release_info(),stable)
            self.assertIsNone(up.release_info(True))
        with patch.object(up,'get',return_value=json.dumps([release(),release()]).encode()):
            with self.assertRaises(ValueError):up.beta_info(APP)

    def test_disabled_unknown_and_stale(self):
        with patch.object(up,'get') as fetch:
            with self.assertRaises(ValueError):up.beta('beta-check','arm64','UCGFIBER','netbird')
            self.flag.touch()
            for model,key in [('UX7','netbird'),('UCGFIBER','other')]:
                with self.assertRaises(ValueError):up.beta('beta-check','arm64',model,key)
            fetch.assert_not_called()
        for rows in ([],[release('0.1.0-beta.2')],[release()]):
            with patch.object(up,'get',return_value=json.dumps(rows).encode()) as fetch, self.assertRaises(ValueError):
                up.beta('beta-run','arm64','UCGFIBER','netbird',NUMBER,'a'*64)
            fetch.assert_called_once_with(up.RELEASES)

    def test_verify_files_and_cleanup_before_and_after_sandbox(self):
        self.flag.touch()
        for case in ('valid','bad-check','bad-zip','wrong-url','disabled','stopped'):
            row=release()
            if case=='wrong-url':row['assets'][0]['browser_download_url']='https://example.org/beta'
            def download(url,path=None,maximum=None):
                if url==up.RELEASES:return json.dumps([row]).encode()
                self.assertTrue(url.startswith('https://github.com/jcastro/unifi-app-store/releases/download/netbird-v'))
                if url.endswith('.sha256'):
                    path.write_bytes(b'bad' if case=='bad-check' else f'{PIN}  {path.stem}\n'.encode())
                else:
                    if case=='disabled':self.flag.unlink()
                    path.write_bytes(b'corrupted preview' if case=='bad-zip' else BODY)
            def run(bundle):
                self.assertEqual(bundle.read_bytes(),BODY)
                self.assertEqual(bundle.parent.stat().st_mode & 0o077,0)
                if case=='stopped':raise ValueError('Stopped')
            self.flag.touch()
            with self.subTest(case=case),patch.object(up,'get',side_effect=download), \
                    patch.object(up,'netbird_sandbox',side_effect=run) as sandbox,patch.object(up,'netbird_ready'), \
                    patch.object(up.sys,'stdin',new=io.StringIO()) as stdin,patch.object(up.sys,'stdout',new=io.StringIO()) as stdout:
                stdin.isatty=stdout.isatty=lambda:True
                args=('beta-run','arm64','UCGFIBER','netbird',NUMBER,PIN)
                if case=='valid':up.beta(*args)
                else:
                    with self.assertRaises(ValueError):up.beta(*args)
                self.assertEqual(sandbox.call_count,int(case in ('valid','stopped')))
                self.assertEqual(list(self.root.iterdir()),[self.store])

    def test_only_the_sandbox_runs_the_preview(self):
        with patch.object(sp,'run',return_value=sp.CompletedProcess([],0)) as run:
            up.netbird_sandbox(Path('/data/example/preview.zip'))
        cmd=run.call_args.args[0]
        self.assertEqual(cmd[0],'systemd-run')
        self.assertEqual(cmd[-4:],['/usr/bin/python3','-IBu','/tmp/uas-test.zip','--session'])
        for option in ('DynamicUser=yes','CapabilityBoundingSet=','MemoryMax=176M','RuntimeMaxSec=3600s',
                       'ProtectSystem=strict','NoNewPrivileges=yes','--collect','--pty','--wait'):
            self.assertIn(option,cmd)
