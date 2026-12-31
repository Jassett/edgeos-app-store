"""NetBird application, identity, network isolation and update contracts."""
from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import socket
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

import compat
from gateway import netbird as nb
from gateway import updates as up
import ucg
import router
import wizard as w


FACTS=compat.Facts('arm64',{'10.73.0.1/24':['br0']},set(),True,apps='netbird',app_update=True,remove_one=True,can_add=True)
READY=dict(server=nb.CLOUD,state='ready',routing=False,revision='a'*32)
PROFILE=dict(DisableDNS=True,DisableClientRoutes=True,DisableServerRoutes=True,BlockInbound=True,
             ServerSSHAllowed=False,ServerVNCAllowed=False,RemoteJobsAllowed=False,NetworkMonitor=False,
             WgPort=51831,CustomDNSAddress='127.0.0.1:15053',
             ManagementURL=dict(Scheme='https',Host='api.netbird.io:443'))
UNIT=Path(__file__).resolve().parents[1]/'gateway/netbird.service'


class Setup(unittest.TestCase):
    def collect(self,answers,**kwargs):
        with patch.object(w,'choice',side_effect=answers),redirect_stdout(io.StringIO()):
            return w.configure('netbird',FACTS,'',ssh=[],**kwargs)

    def test_existing_app_numbers_and_defaults_are_stable(self):
        self.assertEqual(compat.REGISTRY.keys[:4],('adguard','tailscale','movistar','stopliga'))
        self.assertNotIn('netbird',compat.REGISTRY.members('both'))
        self.assertNotIn('netbird',compat.BETA_APPS)
        self.assertEqual(compat.REGISTRY.settings('netbird',{}),{'netbird':{}})
        self.assertIn('netbird',w.STEPS)
        self.assertTrue(w.vendor_updates('netbird'))

    def test_install_then_private_prompt(self):
        with patch.object(w,'netbird_key') as secret:
            plan=self.collect([1,1])
            self.assertEqual(plan.local_options,['--app-settings','{"netbird":{}}'])
            self.assertEqual(plan.steps['netbird'],w.NetBirdStep(nb.CLOUD,False))
            with redirect_stdout(io.StringIO()),patch.object(w,'actions',return_value=False):
                self.assertFalse(plan.summary())
            secret.assert_not_called()
        with patch.object(w,'ask',return_value='https://controller.example.org'):
            self.assertEqual(self.collect([2,2]).steps['netbird'],w.NetBirdStep('https://controller.example.org:443',True))
        self.assertIsNone(self.collect([4]))
        self.assertIsNone(self.collect([1,3]))
        later=self.collect([3]).steps['netbird']
        with patch.object(w,'netbird_key') as key,redirect_stdout(io.StringIO()):
            later.finish([])
            key.assert_not_called()

    def test_key_never_in_argv_or_summary(self):
        secret='test_'+('K'*16)
        with self.assertRaises(ValueError):compat.REGISTRY.settings('netbird',{'netbird':{'key':secret}})
        for ssh in ([],['ssh','root@gateway']):
            text=io.StringIO()
            status=dict(READY,peers=2,status='Connected')
            with patch('getpass.getpass',return_value=secret),redirect_stdout(text), \
                    patch.object(sp,'run',return_value=sp.CompletedProcess([],0,json.dumps(status).encode(),b'')) as call:
                w.NetBirdStep(nb.CLOUD).finish(ssh)
                self.assertNotIn(secret,str(call.call_args.args))
                self.assertNotIn(secret,text.getvalue())
                self.assertEqual(json.loads(call.call_args.kwargs['input'])['key'],secret)
                self.assertIn('Connected',text.getvalue())

    def test_empty_or_invalid_key_does_not_send_request(self):
        for raw in ('','\x1b','short','credentials with spaces','-flag','a'*257):
            with patch('getpass.getpass',return_value=raw),patch.object(w,'netbird_call') as call, \
                    redirect_stdout(io.StringIO()) as out:
                w.NetBirdStep(nb.CLOUD).finish([])
                call.assert_not_called()
                if len(raw)>1:self.assertNotIn(raw,out.getvalue())

    def test_hidden_input_required(self):
        import getpass
        with patch.object(getpass,'getpass',side_effect=getpass.GetPassWarning()),self.assertRaises(w.AppMenuError), \
                redirect_stdout(io.StringIO()):
            w.netbird_key()

    def test_error_output_filters_untrusted_text(self):
        for body in (b'raw server reply',b'NetBird \xc2\xb7 \x1b[2J',b'NetBird \xc2\xb7 '+b'x'*210):
            with patch.object(sp,'run',return_value=sp.CompletedProcess([],1,b'',body)), \
                    self.assertRaises(w.AppMenuError) as err:
                w.netbird_call([],'info')
            self.assertNotIn(body.decode(),str(err.exception))

    def test_actions_follow_state(self):
        states={'unlinked':['link'],'ready':['info','pause','role','clear'],
                'paused':['info','resume','clear'],'linking':['info','clear'],'invalid':['info']}
        for state,options in states.items():
            f=replace(FACTS,netbird_mode=state)
            self.assertEqual([x[1] for x in w.app_actions('netbird',f,False)],
                             ['netbird-'+s for s in options]+['app-update','purge'])
        self.assertIn('NetBird',[r[0] for r in w.status_summary('NetBird · Connected')])
        self.assertIn(('NetBird','Paused','muted'),w.status_summary('NetBird · Paused'))

    def test_cancel_does_not_change_role_or_peer(self):
        for action in ('pause','role','clear'):
            with redirect_stdout(io.StringIO()),patch.object(w,'netbird_call',return_value=dict(READY,status='Connected',peers=0)) as run, \
                    patch.object(w,'actions',return_value=False) as confirm:
                w.netbird_menu('netbird-'+action,[],FACTS,'')
                run.assert_called_once_with([],'info')
                self.assertTrue(confirm.call_args.kwargs['safe_default'])

    def test_old_automatic_updater_defers_netbird_templates(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)/'current/ui'
            (base/'gateway').mkdir(parents=True)
            for key in compat.BUNDLED_VERSIONS:
                for name in compat.APP_TEMPLATES[key]:(base/'gateway'/name).touch()
            with patch.object(router,'D',Path(d)),patch.object(ucg,'ROOT',base), \
                    patch.object(ucg,'execute',return_value=replace(FACTS,apps='tailscale')), \
                    patch.object(w,'configure',return_value=None) as configure,patch.object(sp,'run') as download, \
                    patch.object(w,'actions',return_value=False) as confirm,redirect_stdout(io.StringIO()):
                router.wizard(True,add='movistar')
                configure.assert_called_once()
                confirm.assert_not_called()
                self.assertEqual(router.wizard(True,add='netbird'),'again')
                download.assert_not_called()
                confirm.return_value=True
                download.side_effect=sp.CalledProcessError(1,'curl')
                self.assertEqual(router.wizard(True,add='netbird'),'again')
                download.assert_called_once_with(['bash',str(base/'install.sh'),'--add','netbird'],check=True)

    def test_requires_arm64(self):
        with self.assertRaises(w.SetupBlocked):w.NetBirdStep.collect('netbird',replace(FACTS,arch='arm'),'',compat.REGISTRY)
        with self.assertRaises(ValueError):ucg.selected_sources('arm','netbird')
        self.assertEqual(set(ucg.selected_sources('arm64','netbird')),{compat.netbird_asset('arm64',compat.NB)[0]})
        self.assertFalse(any('netbird' in key for key in ucg.selected_sources('arm64','both')))


class Protection(unittest.TestCase):
    def test_connection_view_distinguishes_management_from_a_ready_client(self):
        sample=dict(management={'connected':True},peers={'connected':0})
        for fields,expected in [
                ({},'Connected'),({'daemonStatus':'Connected'},'Connected'),
                ({'daemonStatus':'Connecting','signal':{'connected':True}},'Reconnecting'),
                ({'daemonStatus':'Connected','signal':{'connected':False}},'Reconnecting'),
                ({'daemonStatus':'Connected','signal':{'connected':True}},'Connected'),
                ({'daemonStatus':'SessionExpired','signal':{'connected':False}},'Check sign-in or approval'),
                ({'daemonStatus':'Connected','management':{'connected':False}},'Reconnecting'),
                ({'daemonStatus':'unknown'},'Unavailable'),({'daemonStatus':None},'Unavailable'),
                ({'daemonStatus':[]},'Unavailable'),({'signal':None},'Unavailable'),
                ({'signal':{}},'Unavailable'),({'signal':{'connected':1}},'Unavailable')]:
            with self.subTest(fields=fields),patch.object(nb,'validate_profile'), \
                    patch.object(nb,'cli',return_value=json.dumps(dict(sample,**fields))) as cli, \
                    patch.object(nb.socket,'create_connection'):
                reply=nb.info(READY)
                self.assertEqual(reply['status'],expected)
                self.assertEqual('peers' in reply,expected=='Connected')
                cli.assert_called_once_with('status','--json')
        with patch.object(nb,'validate_profile'),patch.object(nb.socket,'create_connection',side_effect=OSError()), \
                patch.object(nb,'cli',return_value=json.dumps(dict(sample,daemonStatus='Connected',signal={'connected':False}))):
            self.assertEqual(nb.info(READY)['status'],'Unavailable')

    def test_slow_signal_during_enrollment_keeps_the_registered_profile(self):
        status=dict(management={'connected':False},daemonStatus='NeedsLogin',signal={'connected':False})
        def cli(*args,**kwargs):
            if args[0]=='up':
                status.update(management={'connected':True},daemonStatus='Connecting')
                return b''
            self.assertEqual(args,('status','--json'))
            return json.dumps(status)
        with tempfile.TemporaryDirectory() as folder,patch.object(nb,'STATE',Path(folder)), \
                patch.object(nb,'CONFIG',Path(folder)/'netbird.json'),patch.object(nb,'conflicts'), \
                patch.object(nb,'validate_profile'),patch.object(nb,'system'),patch.object(nb,'reset') as reset, \
                patch.object(nb,'cli',side_effect=cli),patch.object(nb.socket,'create_connection'), \
                patch.object(nb.time,'monotonic',side_effect=range(100)),patch.object(nb.time,'sleep'):
            reply=nb.enroll('https://controller.example.org:33073',False,'fixture-only')
            self.assertEqual(reply['status'],'Reconnecting')
            saved=nb.settings(nb.CONFIG)
            self.assertEqual(saved['state'],'ready')
            self.assertEqual(saved['revision'],reply['revision'])
            status.update(daemonStatus='Connected',signal={'connected':True})
            self.assertEqual(nb.info(saved)['status'],'Connected')
            self.assertEqual(nb.settings(nb.CONFIG),saved)
            reset.assert_not_called()

    def test_server_is_https_authority_only(self):
        for raw in ('https://portal.example.org', 'https://PORTAL.EXAMPLE.ORG:443/'):
            self.assertEqual(nb.management_url(raw),'https://portal.example.org:443')
        for host in ('10.80.1.1','[2001:db8:1::1]'):
            self.assertEqual(nb.management_url('https://'+host+':33073'),'https://'+host+':33073')
        for addr in ('',None,1,'http://nb.example.org','https://','https://user@domain','https://example.org/a',
                     'https://example.org?x','https://127.0.0.1','https://[::1]','https://[::ffff:127.0.0.1]',
                     'https://[::1','https://example.org:0','https://example.org:65536','https://example.org:',
                     'https://example.org:080','https://example.org\n','https://a%20b','https://x#','https://0',
                     'https://[fe80::1%25eth0]','https://[ff02::1]','https://-bad.test','https://a b'):
            with self.subTest(addr=addr),self.assertRaises(nb.Refused):nb.management_url(addr)

    def test_saved_settings_have_no_secret_field(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/'state'
            for item in (None,READY,dict(READY,state='paused'),dict(READY,state='linking')):
                with patch.object(nb,'CONFIG',config):nb.write(item)
                self.assertEqual(nb.settings(config),item)
                self.assertEqual(config.stat().st_mode & 0o077,0)
            for item in ([],{},dict(READY,revision=''),dict(READY,key='x'),dict(READY,routing=1),dict(READY,state='bad')):
                config.write_text(json.dumps(item))
                with self.assertRaises(nb.Refused):nb.settings(config)
            other=Path(d)/'link'
            other.symlink_to(config)
            with self.assertRaises(OSError):nb.settings(other)

    def test_profile_guard_blocks_unsafe_restarts(self):
        nb.guard(PROFILE,False,nb.CLOUD)
        nb.guard(dict(PROFILE,DisableServerRoutes=False,BlockInbound=False),True,nb.CLOUD)
        for key,val in PROFILE.items():
            if type(val) is not bool:continue
            with self.subTest(key=key),self.assertRaises(nb.Refused):
                nb.guard(dict(PROFILE,**{key:not val}),False,nb.CLOUD)
        for extra in (dict(WgPort=51820),dict(DisableFirewall=True),dict(DisableAutoConnect=True),
                      dict(LocalMetricsEnabled=True),dict(CustomDNSAddress='127.0.0.1:53'),
                      dict(ManagementURL={'Scheme':'https','Host':'other.example.org'}),
                      dict(ManagementURL=dict(PROFILE['ManagementURL'],User={'Username':'other'})),
                      dict(ManagementURL=dict(PROFILE['ManagementURL'],Host=None)),
                      dict(ManagementURL=dict(PROFILE['ManagementURL'],RawQuery='unsafe')),
                      dict(ManagementURL=dict(PROFILE['ManagementURL'],Opaque='other'))):
            with self.assertRaises(nb.Refused):nb.guard(dict(PROFILE,**extra),False,nb.CLOUD)

    def test_stale_menu_and_extra_fields_refused(self):
        for act in ('role','resume','pause','clear','link'):
            for req in ({},{'revision':'b'*32},{'revision':READY['revision'],'other':True},[]):
                with self.assertRaises(nb.Refused):nb.request(act,READY,req)
        with self.assertRaises(nb.Refused):nb.request('resume',READY,{'revision':READY['revision']})
        with self.assertRaises(nb.Refused):nb.request('link',None,dict(server=nb.CLOUD,key='a'*24,revision='',routing=1))

    def test_failed_enrollment_resets_pending_peer(self):
        with patch.object(nb,'STATE') as state,patch.object(nb,'conflicts'),patch.object(nb,'write') as write, \
                patch.object(nb,'system'),patch.object(nb,'wait_ready',side_effect=nb.Refused('test')), \
                patch.object(nb,'reset') as reset,self.assertRaises(nb.Refused):
            state.iterdir.return_value=[]
            nb.enroll(nb.CLOUD,False,'private-lab-key')
        self.assertEqual(write.call_args.args[0]['state'],'linking')
        self.assertNotIn('private-lab-key',str(write.call_args))
        reset.assert_called_once()

    def test_pending_profile_cannot_start_after_interruption(self):
        with tempfile.TemporaryDirectory() as d:
            here=Path(d)
            (here/'default.json').touch()
            with patch.object(nb,'PRIVATE',here),patch.object(Path,'cwd',return_value=here), \
                    patch.object(nb.os,'geteuid',return_value=nb.USER),patch.object(nb.os,'getegid',return_value=nb.USER), \
                    patch.object(nb.os,'execv') as start:
                for item in (None,dict(READY,state='paused'),dict(READY,state='linking')):nb.start(item)
                start.assert_not_called()

    def test_one_way_stdin_only(self):
        with tempfile.TemporaryDirectory() as d,socket.socket(socket.AF_UNIX) as sock:
            state=Path(d)
            sock.bind(str(state/'client.sock'))
            key='private-lab-key'
            with patch.object(nb,'STATE',state),patch.object(nb,'USER',nb.os.getuid()), \
                    patch.object(nb.sp,'run',return_value=sp.CompletedProcess([],0,b'',b'')) as invoke:
                nb.cli('up',key=key)
            argv=invoke.call_args.args[0]
            self.assertEqual(argv[-2:],['--setup-key-file','/dev/stdin'])
            self.assertNotIn(key,str(argv))
            self.assertNotIn(key,str(invoke.call_args.kwargs['env']))
            self.assertEqual(invoke.call_args.kwargs['input'],key.encode())

    def test_service_is_unprivileged_and_uses_userspace(self):
        text=UNIT.read_text()
        for word in ('User=65534','NoNewPrivileges=yes','CapabilityBoundingSet=\n','ProtectSystem=strict',
                     'PrivateDevices=yes','NB_USE_NETSTACK_MODE=true','NB_ENABLE_LOCAL_FORWARDING=false',
                     'NB_SOCKS5_LISTENER_ADDRESS=127.0.0.1','LimitCORE=0','MemoryMax=160M'):
            self.assertIn(word,text)
        self.assertNotIn('CAP_NET_ADMIN',text)


class Updater(unittest.TestCase):
    def test_netbird_uses_the_vendor_schedule(self):
        with tempfile.TemporaryDirectory() as d,patch.object(up,'D',Path(d)),patch.object(up.time,'time',return_value=100000):
            root=Path(d)
            (root/'current').mkdir()
            (root/'current/components').write_text('netbird\n')
            for name in ('manager-auto','autoupdate'):(root/name).touch()
            self.assertEqual(up.schedule(),'both')
            (root/up.MANAGER_LOG).write_text(json.dumps(dict(time=100000,ok=True)))
            self.assertEqual(up.schedule(),'apps')
            (root/'autoupdate').unlink()
            self.assertEqual(up.schedule(),900)

    def test_verified_stable_release_only(self):
        filename,url=compat.netbird_asset('arm64',compat.NB)
        asset=dict(name=filename,state='uploaded',browser_download_url=url,digest='sha256:'+compat.NB_SHA256)
        row=dict(tag_name='v'+compat.NB,draft=False,prerelease=False,assets=[asset])
        with patch.object(up,'get',return_value=json.dumps(row)) as fetch:
            result=up.metadata('netbird','arm64')
            fetch.assert_called_once_with('https://api.github.com/repos/netbirdio/netbird/releases/latest')
            self.assertEqual((result.release,result.pin,result.members),(compat.NB,compat.NB_SHA256,{'netbird':'netbird'}))
        for bad in (dict(row,draft=True),dict(row,prerelease=True),dict(row,tag_name='v1.0.0-beta.1'),
                    dict(row,assets=[asset,asset]),dict(row,assets=[dict(asset,digest='')]),
                    dict(row,assets=[dict(asset,browser_download_url='https://other.example.org/file')])):
            with self.assertRaises(ValueError),patch.object(up,'get',return_value=json.dumps(bad)):
                up.metadata('netbird','arm64')
