"""One app catalog keeps beta downloads out of stable installs and scheduled updates."""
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
APP = compat.BETA_APPS['store']
NUMBER = '1.8.0-beta.1'
BODY = b'temporary preview'
PIN = hashlib.sha256(BODY).hexdigest()


def release(number=NUMBER,key='store',product='App-Store'):
    tag = key+'-v'+number
    name = 'UniFi-'+product+'-'+number+'.zip'
    check = f'{PIN}  {name}\n'.encode()
    assets = [dict(name=n, size=len(b), state='uploaded',
                   browser_download_url=f'https://github.com/{up.REPOSITORY}/releases/download/{tag}/{n}',
                   digest='sha256:'+hashlib.sha256(b).hexdigest())
              for n,b in ((name,BODY),(name+'.sha256',check))]
    return dict(tag_name=tag, prerelease=True, draft=False, assets=assets)


def gateway(flag='1'):
    return compat.Facts.parse('UCG_MODEL=UCGFIBER\nUCG_ARCH=arm64\nUCG_EXISTS=1\nUCG_BUSY=\n'
                              'UCG_OS=6.0.19\nUCG_NETWORK=11.1.65\nUCG_UNIFIED_UPDATES=1\n'
                              'UCG_MANAGER_AUTO=1\nUCG_APP_AUTO=1\nUCG_CAN_ADD=1\n'
                              'UCG_TECHNITIUM_BETA=0\nUCG_ZEROTIER_BETA=1\n'
                              +('UCG_BETA_CATALOG='+flag if flag is not None else ''))


class Catalog(unittest.TestCase):
    def test_one_catalog_with_unchanged_stable_ids_and_no_preview(self):
        facts=gateway()
        with (w.navigation(),patch.object(w.selector,'catalog',side_effect=['zerotier','technitium',None]) as pick,
              patch.object(w,'choice') as choose,patch.object(sp,'check_output') as remote,
              redirect_stdout(io.StringIO())):
            for key in ('zerotier','technitium'):
                self.assertEqual(w.maintenance_choice(facts,True,False)[1:],('beta-'+key,key))
            self.assertEqual(w.maintenance_choice(facts,True,False)[1],'exit')
            choose.assert_not_called()
            remote.assert_not_called()
        self.assertEqual([call.kwargs['initial'] for call in pick.call_args_list][1:],['zerotier','technitium'])
        self.assertEqual([app.key for app in pick.call_args.args[1]],[*compat.REGISTRY.keys,'technitium','zerotier'])
        options=pick.call_args.kwargs
        self.assertEqual(options['states']['technitium'],'Beta')
        self.assertEqual(options['states']['zerotier'],'Beta · Installed')
        self.assertEqual(options['tools'][':automatic'],'Automatic updates · On')
        self.assertNotIn(':betas',options['tools'])
        self.assertIn('netbird',w.available_apps(facts))
        self.assertFalse(set(w.BETA_MENUS).intersection(w.available_apps(facts)))

    def test_beta_search_names_shortcuts_and_narrow_terminal(self):
        facts=gateway()
        for typed,expected in [('6','technitium'),('7','zerotier'),('Technitium DNS','technitium'),('ZeroTier','zerotier')]:
            with patch('builtins.input',side_effect=['/beta',typed]),redirect_stdout(io.StringIO()) as out:
                self.assertEqual(w.maintenance_choice(facts,False,False)[2],expected)
                self.assertNotIn('Beta releases',out.getvalue())
                self.assertNotIn('Store and installer',out.getvalue())
        picker=w.selector.Selection(compat.BUILTINS+tuple(w.visible_betas(facts).values()),compat.BUNDLES)
        picker.single=True
        picker.states={'technitium':'Beta · Installed','zerotier':'Beta'}
        picker.update('/beta',10)
        self.assertEqual(picker.matches(),['technitium','zerotier'])
        for width in (28,32,40,52,80,120):
            rows,_=w.selector.draw(picker,lambda text,tone:text,True,width,22,'')
            for name in ('Technitium','ZeroTier'):
                row=next(row for row in rows if name in row)
                self.assertLessEqual(len(row),width)
                self.assertIn('Beta',row)
                if name=='Technitium':self.assertRegex(row,'Installed|✓')

    def test_unsupported_ambiguous_and_old_managers_do_not_install(self):
        facts=gateway()
        for field in ('0','1\nUCG_BETA_CATALOG=0','unknown',None):
            other=gateway(field)
            self.assertFalse(other.beta_catalog)
            with redirect_stdout(io.StringIO()),patch.object(w,'zerotier_call') as zt:
                w.beta_menu([],other,'beta-zerotier','zerotier')
                zt.assert_not_called()
        for other in (replace(facts,arch='arm'),replace(facts,model='UX7'),
                      replace(facts,custom=True),replace(facts,saved_only=True)):
            self.assertFalse(w.visible_betas(other))
            self.assertNotIn(':betas',w.store_actions(other,True))
        for key in ('store','', 'unknown','adguard'):
            with self.assertRaises(ValueError):w.beta_menu([],facts,'beta-'+key,key)

    def test_new_install_requires_independent_confirmation_and_no_sibling(self):
        base=replace(gateway(),apps=compat.STORE_ONLY,zerotier_beta='available',link=('yes','yes','route','dns'))
        fresh=replace(base,existing=False)
        for key in w.BETA_MENUS:
            with patch('builtins.input',return_value=key),redirect_stdout(io.StringIO()):
                self.assertEqual(w.catalog(betas=w.visible_betas(fresh)),key)
            for accept in (False,True):
                with (patch.object(w,'actions',return_value=accept) as confirm,patch.object(w,'beta_menu') as menu,
                      patch.object(w.ucg,'main',return_value=base) as run,redirect_stdout(io.StringIO())):
                    self.assertEqual(w.first_beta([],run,fresh,key,'192.168.56.1'),'again')
                    confirm.assert_called_once_with('Install store',safe_default=True)
                    if accept:
                        self.assertEqual([item.args[0] for item in run.call_args_list],['install','doctor'])
                        menu.assert_called_once_with([],base,'beta-'+key,key,'192.168.56.1')
                    else:
                        run.assert_not_called()
                        menu.assert_not_called()

    def test_only_stable_app_can_be_removed_without_deleting_betas(self):
        facts=replace(gateway(),apps='adguard',remove_one=True)
        actions=w.app_actions('adguard',facts,False)
        self.assertIn('remove-app',[row[1] for row in actions])
        self.assertNotIn('purge',[row[1] for row in actions])
        empty=replace(facts,apps=compat.STORE_ONLY)
        self.assertEqual(w.available_apps(empty),list(compat.REGISTRY.keys))
        self.assertIn(':maintenance',w.store_actions(replace(empty,saved_only=True),True))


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

    def test_legacy_preference_commands_cannot_change_apps_or_updates(self):
        src=(ROOT/'gateway/manage').read_text().replace('D=/data/ucg-fiber\n','D=$PWD\n')
        (self.store/'owner').write_text('# ucg-fiber-tools v1\n')
        (self.store/'manager-auto').touch()
        for cmd in ('beta-on','beta-off'):
            result=sp.run(['bash','-s','--',cmd],input=src,text=True,cwd=self.store,timeout=5,capture_output=True)
            self.assertNotEqual(result.returncode,0)
            self.assertFalse(self.flag.exists())
            self.assertTrue((self.store/'manager-auto').exists())
            self.assertFalse((self.store/'autoupdate').exists())

    def test_store_only_schedule_never_requests_a_beta_or_vendor_release(self):
        release=self.store/'rel.test'
        for key in ('manager-auto','autoupdate','beta-releases'):
            (self.store/key).touch()
        (self.store/'beta-zerotier').mkdir()
        (release/'components').write_text(compat.STORE_ONLY+'\n')
        (release/'versions').write_text('UniFi Gateway 1.8.4 · arm64\n')
        (release/'architecture').write_text('arm64\n')
        (release/'manage').write_text('test')
        up.refresh_manifest(release,['components','versions','architecture','manage'])
        with (patch.object(up,'C',self.store/'current'),patch.object(up,'get') as fetch,
              patch.object(up,'metadata') as vendor,redirect_stdout(io.StringIO()) as out):
            self.assertEqual(up.schedule(),'manager')
            up.check('check')
            self.assertIn('No stable apps',out.getvalue())
            with self.assertRaises(ValueError):up.check('check','zerotier')
            fetch.assert_not_called()
            vendor.assert_not_called()

    def test_existing_paused_app_and_failed_install_do_not_enable_recovery(self):
        root=self.store/'beta-technitium'
        root.mkdir()
        with patch.object(up,'beta_owner'),patch.object(sp,'run') as command:
            with self.assertRaises(ValueError):up.run_adapter('test','install',[],None)
            command.assert_not_called()
            (root/'suspended').touch()
            def check(*args,**kwargs):
                self.assertEqual(self.flag.stat().st_mode & 0o777,0o600)
            command.side_effect=check
            up.run_adapter('test','info',[],None)
            self.assertFalse(self.flag.exists())
            command.side_effect=sp.CalledProcessError(1,'test')
            with self.assertRaises(sp.CalledProcessError):up.run_adapter('test','install',[],None)
            self.assertFalse(self.flag.exists())
            command.side_effect=check
            up.run_adapter('test','install',[],None)
            self.assertTrue(self.flag.exists())
            self.assertTrue((root/'suspended').exists())
            self.assertFalse((self.store/'manager-auto').exists())
            marker=up.adapter_marker()
            up.release_adapter_marker(marker)
            self.assertTrue(self.flag.exists())
            (root/'suspended').unlink()
            root.rmdir()
            up.release_adapter_marker(marker)
            self.assertFalse(self.flag.exists())

    def test_installation_change_during_recovery_aborts_the_write(self):
        src=(ROOT/'gateway/manage').read_text().replace('D=/data/ucg-fiber\n','D=$PWD\n')
        src=src.replace('exec 9>/run/ucg-fiber.lock','exec 9>"$D/menu.lock"')
        src=src.replace('flock "${options[@]}" 9','ln -sfn rel.replaced "$C"')
        (self.store/'owner').write_text('# ucg-fiber-tools v1\n')
        (self.store/'rel.replaced').mkdir()
        for op in ('beta-technitium','beta-zerotier'):
            (self.store/'current').unlink()
            (self.store/'current').symlink_to('rel.test')
            result=sp.run(['bash','-s','--',op,'info'],input=src,text=True,cwd=self.store,
                          timeout=5,capture_output=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('Store changed',result.stderr)
            self.assertFalse(self.flag.exists())

    def test_newest_matching_beta_only_and_stable_channel_unchanged(self):
        stable=dict(tag_name='v1.7.10',prerelease=False,draft=False)
        excluded=[stable,dict(release(),draft=True),dict(release(),prerelease=False),
                  dict(release(),tag_name='other-v1.8.0-beta.1'),release('1.9.0-beta.2'),
                  release('1.8.0-beta.01'),release('1.8.0-beta.1/download'),release('1.8.9-rc.3')]
        with patch.object(up,'get',return_value=json.dumps(excluded).encode()):
            self.assertIsNone(up.beta_info(APP))
        rows=excluded+[release('1.8.0-beta.2'),release('1.8.0-beta.10'),release()]
        with patch.object(up,'get',return_value=json.dumps(rows).encode()):
            self.assertEqual(up.beta_info(APP)[0],'1.8.0-beta.10')
            self.assertEqual(up.release_info(),stable)
        with patch.object(up,'get',return_value=json.dumps([release(),release()]).encode()):
            with self.assertRaises(ValueError):up.beta_info(APP)

    def test_disabled_unknown_and_stale(self):
        with patch.object(up,'get') as fetch:
            (self.store/'enabled').unlink()
            with self.assertRaises(ValueError):up.beta('beta-check','arm64','UCGFIBER','store')
            (self.store/'enabled').touch()
            for model,key in [('UX7','store'),('UCGFIBER','netbird'),('UCGFIBER','other')]:
                with self.assertRaises(ValueError):up.beta('beta-check','arm64',model,key)
            fetch.assert_not_called()
        for rows in ([],[release('1.8.0-beta.2')],[release()]):
            with patch.object(up,'get',return_value=json.dumps(rows).encode()) as fetch, self.assertRaises(ValueError):
                up.beta('beta-run','arm64','UCGFIBER','store',NUMBER,'a'*64)
            fetch.assert_called_once_with(up.RELEASES)

    def test_verify_files_and_cleanup_before_and_after_sandbox(self):
        self.flag.touch()
        original=tempfile.TemporaryDirectory
        def scratch(*,prefix,dir):
            self.assertEqual(dir,'/run')
            return original(prefix=prefix,dir=self.root)
        for case in ('valid','bad-check','bad-zip','wrong-url','disabled','stopped'):
            row=release()
            if case=='wrong-url':row['assets'][0]['browser_download_url']='https://example.org/beta'
            def download(url,path=None,maximum=None):
                if url==up.RELEASES:return json.dumps([row]).encode()
                self.assertTrue(url.startswith('https://github.com/Jassett/edgeos-app-store/releases/download/store-v'))
                if url.endswith('.sha256'):
                    path.write_bytes(b'bad' if case=='bad-check' else f'{PIN}  {path.stem}\n'.encode())
                else:
                    if case=='disabled':(self.store/'enabled').unlink()
                    path.write_bytes(b'corrupted preview' if case=='bad-zip' else BODY)
            def run(bundle):
                self.assertEqual(bundle.read_bytes(),BODY)
                self.assertEqual(bundle.parent.stat().st_mode & 0o077,0)
                if case=='stopped':raise ValueError('Stopped')
            (self.store/'enabled').touch()
            with self.subTest(case=case),patch.object(up,'get',side_effect=download), \
                    patch.object(up,'store_sandbox',side_effect=run) as sandbox,patch.object(up,'store_preview_ready'), \
                    patch.object(up.tempfile,'TemporaryDirectory',side_effect=scratch), \
                    patch.object(up.sys,'stdin',new=io.StringIO()) as stdin,patch.object(up.sys,'stdout',new=io.StringIO()) as stdout:
                stdin.isatty=stdout.isatty=lambda:True
                args=('beta-run','arm64','UCGFIBER','store',NUMBER,PIN)
                if case=='valid':up.beta(*args)
                else:
                    with self.assertRaises(ValueError):up.beta(*args)
                self.assertEqual(sandbox.call_count,int(case in ('valid','stopped')))
                self.assertEqual(list(self.root.iterdir()),[self.store])

    def test_only_the_sandbox_runs_the_preview(self):
        with patch.object(sp,'run',return_value=sp.CompletedProcess([],0)) as run:
            up.store_sandbox(Path('/data/example/preview.zip'))
        cmd=run.call_args.args[0]
        self.assertEqual(cmd[0],'systemd-run')
        self.assertEqual(cmd[-4:],['/usr/bin/python3','-IBu','/tmp/uas-test.zip','--session'])
        for option in ('DynamicUser=yes','CapabilityBoundingSet=','MemoryMax=64M','RuntimeMaxSec=900s','PrivateNetwork=yes',
                       'ProtectSystem=strict','NoNewPrivileges=yes','--collect','--pty','--wait'):
            self.assertIn(option,cmd)

    def test_store_betas_are_independent_even_with_incorrect_release_flags(self):
        stable=dict(tag_name='v1.7.10',prerelease=False,draft=False)
        store=compat.BETA_APPS['store']
        valid=release('1.8.3-beta.2','store','App-Store')
        newer=release('1.8.3-beta.10','store','App-Store')
        old=release('0.1.0-beta.1','netbird','NetBird')
        others=[old,dict(newer,prerelease=False),dict(valid,draft=True),
                dict(valid,tag_name='v1.8.3-beta.2'),dict(valid,tag_name='store-v1.8.3'),
                dict(valid,tag_name='store-v1.8.4-beta.03'),dict(valid,tag_name='store-v2.0.0-beta.1')]
        self.flag.touch()
        with patch.object(up,'get',return_value=json.dumps(others)):
            self.assertIsNone(up.beta_info(store))
            self.assertIsNone(up.release_info())
        with patch.object(up,'get',return_value=json.dumps([newer,valid,stable,old])):
            self.assertEqual(up.beta_info(store)[:3],('1.8.3-beta.10',PIN,'UniFi-App-Store-1.8.3-beta.10.zip'))
            self.assertEqual(up.release_info(),stable)
        with patch.object(up,'get') as fetch:
            with self.assertRaises(ValueError):up.manager('manager-preview')
            for invalid in [newer,dict(stable,prerelease=True),dict(stable,draft=True)]:
                with self.assertRaises(ValueError):up.download_manager(invalid,self.root)
            fetch.assert_not_called()
        self.assertNotIn('manager-preview',(ROOT/'gateway/manage').read_text())

    def test_store_preview_is_unprivileged_offline_and_cleans_up(self):
        self.flag.touch()
        row=release('1.8.3-beta.2','store','App-Store')
        def check(cmd,check):
            self.assertFalse(check)
            for item in ['--unit=uas-store-preview','PrivateNetwork=yes','MemoryMax=64M',
                         'RuntimeMaxSec=900s','SystemCallFilter=~@network-io','DynamicUser=yes',
                         'NoNewPrivileges=yes','CapabilityBoundingSet=','ProtectSystem=strict']:
                self.assertIn(item,cmd)
            self.assertTrue(any(x.startswith('InaccessiblePaths=/data ') for x in cmd))
            self.assertNotIn('--unit=uas-netbird-preview',cmd)
            self.assertEqual(cmd[-4:],['/usr/bin/python3','-IBu','/tmp/uas-test.zip','--session'])
            return sp.CompletedProcess(cmd,0)
        def download(url,path=None,maximum=None):
            if url==up.RELEASES:return json.dumps([row]).encode()
            self.assertIn('/store-v1.8.3-beta.2/',url)
            path.write_bytes(f'{PIN}  {path.stem}\n'.encode() if url.endswith('.sha256') else BODY)
        original=tempfile.TemporaryDirectory
        def scratch(*,prefix,dir):
            self.assertEqual(dir,'/run')
            return original(prefix=prefix,dir=self.root)
        with patch.object(up.tempfile,'TemporaryDirectory',side_effect=scratch), \
                patch.object(up,'store_preview_ready'),patch.object(up,'get',side_effect=download), \
                patch.object(sp,'run',side_effect=check) as launch, \
                patch.object(up.sys,'stdin') as stdin,patch.object(up.sys,'stdout') as stdout:
            stdin.isatty.return_value=stdout.isatty.return_value=True
            up.beta('beta-run','arm64','UCGFIBER','store','1.8.3-beta.2',PIN)
            launch.assert_called_once()
        self.assertEqual(list(self.root.iterdir()),[self.store])

    def test_beta_archive_has_its_own_wizard_and_no_stable_entry_point(self):
        import zipfile
        from tools import build_package as pack
        package,checksum=pack.build_beta(ROOT,self.root,'2')
        self.assertEqual(checksum.read_text().split(),[up.sha(package),package.name])
        with zipfile.ZipFile(package) as bundle:
            self.assertEqual(bundle.read('wizard.py'),(ROOT/'wizard.py').read_bytes())
            self.assertIn('__main__.py',bundle.namelist())
            self.assertTrue(all(k.endswith('.py') for k in bundle.namelist()))
            self.assertNotIn('install.sh',bundle.namelist())
        for n in ('','0','01','../bad','10000'):
            with self.assertRaises(ValueError):pack.build_beta(ROOT,self.root,n)
        result=sp.run([up.sys.executable,'-IB',str(package)],cwd=self.root,capture_output=True,timeout=10)
        self.assertNotEqual(result.returncode,0)
        self.assertIn(b'temporary gateway session',result.stderr)
