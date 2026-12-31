"""Wizard and rule selection tests. No network or privileges."""
import contextlib
import io
import os
import subprocess as sp
import unittest
from pathlib import Path
from unittest.mock import patch, call, Mock

import wizard as w
import ucg
from gateway import lan as dns

HOST="10.30.0.1"
BASE="""UCG_ARCH=arm64
UCG_OS=6.0.19
UCG_NETWORK=11.1.61
UCG_EXISTS=0
UCG_BUSY=53 1053 13443
UCG_APPS=both
UCG_LAN=br0 10.30.0.1/23
UCG_LAN=br22 172.21.9.33/27
UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER
UCG_ZONE=br22 UBIOS_GUEST_LOCAL_USER
UCG_LINK=yes yes route dns
UCG_PEER=10.30.1.34
"""

def facts(text=BASE):
    return ucg.Facts.parse(text)

class Wizard(unittest.TestCase):
    def setUp(self):
        self.out=contextlib.redirect_stdout(io.StringIO())
        self.out.__enter__()
        self.addCleanup(self.out.__exit__,None,None,None)

    def inventory(self, rules, failed=False):
        source=ucg.manager_source().decode()
        # Run the actual discovery functions with an isolated iproute2 and firewall inventory.
        def function(name):
            start=source.index(name+'() {')
            return source[start:source.index('\n}',start)+2]+'\n'
        script=function('lan_records')+function('panel_networks')
        script+=r'''
ip() {
    if [[ $1 == -4 ]]; then
        echo 'default via 10.21.1.254 dev eth4.2@if1 table 42'
    else
        printf '%s\n' '1: br0 inet 10.30.0.1/23' '2: br22@if12 inet 172.21.9.33/27' \
            '3: bond0.30@bond0 inet 10.30.3.1/24' '4: eth4.2 inet 10.21.1.1/24' \
            '5: tlprt0 inet 10.30.5.1/24' '6: wt0 inet 10.30.6.1/24' \
            '7: abc-012345678_9 inet 10.30.7.1/24' '8: abc-012345678_90 inet 10.30.8.1/24'
    fi
}
iptables() {
    [[ $* == '-w 3 -S UBIOS_INPUT_USER_HOOK' ]] || return 2
    printf '%s\n' "$RULES"
    return "$RESULT"
}
panel_networks
'''
        report='\n'.join(line for line in BASE.splitlines() if not line.startswith(('UCG_ZONE=','UCG_LAN=')))
        output=sp.run(['bash','-euo','pipefail','-c',script],check=True,capture_output=True,
                      env=dict(os.environ,RULES=rules,RESULT=str(int(failed))),text=True,timeout=10)
        return facts(report+'\n'+output.stdout)

    def test_zone_comments_before_or_after_the_jump(self):
        hook='-A UBIOS_INPUT_USER_HOOK '
        zone='UBIOS_LAN_LOCAL_USER'
        for parts in ('-m comment --comment "Home LAN" -i br0 -j '+zone,
                      '-i br0 -j '+zone+' -m comment --comment "Home LAN"'):
            self.assertEqual(self.inventory(hook+parts).zones.get('br0'),zone)
            self.assertNotIn('br0',self.inventory(hook+parts+'\n'+hook+'-i br0 -j UBIOS_WAN_LOCAL_USER').zones)
            self.assertNotIn('br0',self.inventory(hook+parts+' -p udp').zones)

    def test_express_7_teleport_keeps_real_networks_available(self):
        rules="""-A UBIOS_INPUT_USER_HOOK -i tlprt+ -m comment --comment 00000001095216670481 -j UBIOS_LAN_LOCAL_USER
-A UBIOS_INPUT_USER_HOOK -i br+ -j UBIOS_LAN_LOCAL_USER
-A UBIOS_INPUT_USER_HOOK -i + -j UBIOS_GUEST_LOCAL_USER
-A UBIOS_INPUT_USER_HOOK -i wg+ -j UBIOS_CUSTOM3_LOCAL_USER
-A UBIOS_INPUT_USER_HOOK -i br0 -m comment --comment "Home LAN" -j UBIOS_LAN_LOCAL_USER
-A UBIOS_INPUT_USER_HOOK -i br22 -j UBIOS_GUEST_LOCAL_USER
-A UBIOS_INPUT_USER_HOOK -i bond0.30 -m comment --comment 00123 -j UBIOS_CUSTOM20_LOCAL_USER
-A UBIOS_INPUT_USER_HOOK -i abc-012345678_9 -j UBIOS_LAN_LOCAL_USER
-A UBIOS_INPUT_USER_HOOK -i abc-012345678_90 -j UBIOS_LAN_LOCAL_USER"""
        result=self.inventory(rules)
        self.assertEqual(result.zones,dict(br0='UBIOS_LAN_LOCAL_USER',br22='UBIOS_GUEST_LOCAL_USER',
            **{'bond0.30':'UBIOS_CUSTOM20_LOCAL_USER','abc-012345678_9':'UBIOS_LAN_LOCAL_USER'}))
        self.assertEqual(set(result.addresses),{'10.30.0.1/23','172.21.9.33/27','10.30.3.1/24','10.30.7.1/24'})
        self.assertEqual(len(w.eligible_lans(result)),4)

    def test_untrusted_or_incomplete_inventory_never_grants_a_zone(self):
        direct='-A UBIOS_INPUT_USER_HOOK -i br0 -j UBIOS_LAN_LOCAL_USER'
        for rules in [direct.replace('br0','br+'),direct.replace('br0','br0+'),
                      direct.replace(' -i ',' ! -i '),direct.replace('HOOK','OTHER'),
                      direct.replace(' -j ',' -m comment --comment "test" -s 10.30.0.1 -j '),
                      direct.replace('br0','br0@if42'),direct.replace('LAN','WAN'),
                      direct+'\n'+direct,direct+'\n'+direct.replace('LAN','WAN')]:
            with self.subTest(rule=rules):
                self.assertFalse(w.eligible_lans(self.inventory(rules)))
        self.assertFalse(self.inventory(direct,failed=True).zones)

    def test_update_menu_has_one_fail_closed_switch(self):
        state=BASE.replace('EXISTS=0','EXISTS=1')+'UCG_UPDATES=1\nUCG_MANAGER_UPDATES=1\nUCG_UNIFIED_UPDATES=1\n'
        for app in (False,True):
            for manager in (False,True):
                with self.subTest(app=app,manager=manager):
                    f=facts(state+('UCG_APP_AUTO=1\n' if app else '')+
                            ('UCG_MANAGER_AUTO=1\n' if manager else ''))
                    tools=w.store_actions(f,True)
                    self.assertEqual(tools[':automatic'],('Automatic updates · '+('On' if app and manager else 'Off'),None))
                    self.assertEqual(list(tools),[':automatic',':status',':maintenance',':exit'])
                    self.assertFalse(any('frequency' in x[0] for x in tools.values()))

    def test_schedule_commands_remain_compatible(self):
        for action in ('manager-on','manager-off','updates-on','updates-off'):
            with self.subTest(action=action),patch.object(ucg,'execute') as execute:
                ucg.main(['--host',HOST,action],connection=[])
                execute.assert_called_once_with([],action,[])

    def test_gateway_input(self):
        self.assertEqual(w.endpoint('10.100.0.1:2222'),('10.100.0.1','2222'))
        self.assertEqual(w.endpoint('172.21.9.33')[1],'22')
        for v in ['1.1.1.1','::1','10.0.0.1:0','bad','10.0.0.1:65536','10.0.0.1:22;env','127.0.0.1']:
            with self.assertRaises(ValueError):w.endpoint(v)

    def test_only_one_device(self):
        with patch('builtins.input',return_value=''):
            opts,scopes=w.adguard_settings(facts(),HOST)
        self.assertEqual(opts,['--lan','10.30.0.1/23','--panel-from','10.30.1.34','--dns-from','10.30.1.34'])
        self.assertEqual(scopes,['10.30.0.1/23=10.30.1.34/32'])

    def test_multiple_networks(self):
        with patch('builtins.input',side_effect=['3','2,1','']):
            opts,scopes=w.adguard_settings(facts(),HOST)
        self.assertIn('--extra-lan',opts)
        self.assertEqual(scopes,['10.30.0.1/23=10.30.0.0/23','172.21.9.33/27=172.21.9.32/27'])

    def test_nothing_opened_for_local_mode(self):
        with patch('builtins.input',side_effect=['4','']):
            opts,scopes=w.adguard_settings(facts(),HOST)
        self.assertIn('--local-dns',opts)
        self.assertEqual(scopes,[])

    def test_duplicate_and_remote_operators(self):
        for text in [BASE.replace('10.30.1.34','10.95.0.3'),BASE+'UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER\n',
                     BASE+'UCG_LAN=br0 10.70.0.1/23\n',BASE.replace('UBIOS_LAN','UBIOS_WAN')]:
            with self.assertRaises(ValueError):w.adguard_settings(facts(text),HOST)

    def test_reject_selection(self):
        nets=w.networks(facts(),HOST)
        for t in ['1,1','2','1,0','1,n','1,2,','']:
            with self.assertRaises(ValueError):w.selection(t,nets)

    def test_cancel_before_trial(self):
        with patch.object(ucg,'main',return_value=facts()) as cli,patch('builtins.input',side_effect=['1','cancel']), \
             patch.object(w.sp,'check_output',return_value=b'{}') as dhcp:
            w.wizard(HOST,'22','adguard',['ssh'])
        dhcp.assert_called_once()
        self.assertIn('dhcp-dns',dhcp.call_args.args[0][-1])
        self.assertEqual([x.args[0][6] for x in cli.call_args_list],['doctor','plan'])

    def test_no_adguard_credentials_for_tailscale(self):
        with patch.object(ucg,'execute',return_value=facts()),patch.object(ucg,'package') as pack, \
             patch.object(ucg,'upload'),patch.object(ucg,'credentials') as password:
            ucg.main(['--host',HOST,'--apps','tailscale','install'])
            password.assert_not_called()
            self.assertIsNone(pack.call_args.args[1])
            self.assertEqual(pack.call_args.kwargs['apps'],'tailscale')
            self.assertFalse(pack.call_args.kwargs['seed'])

    def test_tailscale_flow_no_panel_or_dns(self):
        with patch.object(ucg,'main',return_value=facts()) as cli,patch('builtins.input',side_effect=['','1']), \
            patch.object(w,'wizard_status') as status, \
            patch.object(w,'verify_https') as panel,patch.object(w,'enable_dns') as dns_on:
            w.wizard(HOST,'2222','tailscale',['ssh'])
        status.assert_called_once_with(['ssh'],preparing=True)
        panel.assert_not_called()
        dns_on.assert_not_called()
        acts=[x.args[0][6:] for x in cli.call_args_list]
        self.assertIn(['login','--hostname','unifi-gateway'],acts)
        self.assertIn(['trial'],acts)
        self.assertIn(['install'],acts)
        self.assertNotIn(['updates-on'],acts)
        self.assertNotIn(['manager-on'],acts)
        self.assertNotIn(['routes'],acts)

    def test_update_preserves_installed_selection(self):
        before=facts(BASE.replace('EXISTS=0','EXISTS=1').replace('APPS=both','APPS=adguard'))
        with patch.object(ucg,'execute',return_value=before),patch.object(ucg,'package') as pack,patch.object(ucg,'upload'):
            ucg.main(['--host',HOST,'update'])
        self.assertEqual(pack.call_args.kwargs['apps'],'adguard')

    def test_existing_site_protected(self):
        prev=facts(BASE.replace('EXISTS=0','EXISTS=1')+'UCG_CUSTOM=1\n')
        with patch.object(ucg,'execute',return_value=prev),patch.object(ucg,'upload') as send:
            with self.assertRaises(ValueError):ucg.main(['--host',HOST,'update'])
            send.assert_not_called()

    def test_only_requested_binaries(self):
        for arch in ucg.PLATFORMS:
            for apps,names in [('tailscale',{'tailscale','tailscaled'}),('adguard',{'AdGuardHome'}),
                               ('both',{'tailscale','tailscaled','AdGuardHome'})]:
                got={x for _,_,m in ucg.selected_sources(arch,apps).values() for x in m}
                self.assertEqual(got,names)

    def test_invalid_args_before_ssh(self):
        with patch.object(ucg,'execute') as ssh:
            for args in [['--apps','tailscale','install','--four-lists'],
                         ['lan-on','--scope','10.7.0.1/24=10.7.2.33'],
                         ['lan-on','--scope','10.7.0.1/24=10.7.0.1'],
                         ['lan-on','--scope','10.7.0.1/24=10.7.0.8','--scope','10.7.0.1/25=10.7.0.7']]:
                with self.assertRaises(ValueError):ucg.main(args)
            ssh.assert_not_called()

    def test_site_manager_guard(self):
        for changed in ['unknown yes route dns','yes unknown route dns','yes yes altered dns','yes yes route altered']:
            with self.assertRaises(RuntimeError):w.ensure_link(facts(),facts(BASE.replace('yes yes route dns',changed)))
        w.ensure_link(facts(),facts())

    def test_dns_rollback_if_site_manager_changes(self):
        scopes=['10.30.0.1/23=10.30.1.34/32']
        with patch.object(ucg,'execute',return_value='a'*64) as ssh,patch.object(w,'probe'),patch.object(w,'check_domain'):
            with self.assertRaises(RuntimeError):
                w.enable_dns([],HOST,scopes,facts(),lambda:facts(BASE.replace('yes yes','unknown yes')))
        checked=['--confirmed-links=br0:UBIOS_LAN_LOCAL_USER',*scopes]
        self.assertEqual(ssh.call_args_list,[call([],'lan-preview',checked),
                         call([],'lan-on',['--resume-from=none',*checked]),call([],'lan-finish',['cancel','none','a'*64])])

    def test_ssh_setup_keeps_the_links_shown_before_the_installation(self):
        state=facts()
        scopes=['--shared-listener','10.30.0.1/23=10.30.1.34/32','172.21.9.33/27=172.21.9.32/27']
        remote=['ssh','gateway']
        expected=['--confirmed-links=br0:UBIOS_LAN_LOCAL_USER,br22:UBIOS_GUEST_LOCAL_USER',*scopes]
        with patch.object(ucg,'execute',return_value='b'*64) as execute,patch.object(w,'probe'),patch.object(w,'check_domain'), \
                patch.object(w,'show_dhcp') as dhcp:
            w.enable_dns(remote,HOST,scopes,state,facts)
            self.assertEqual(execute.call_args_list,[call(remote,'lan-preview',expected),
                             call(remote,'lan-on',['--resume-from=none',*expected]),
                             call(remote,'lan-finish',['keep','none','b'*64])])
            dhcp.assert_called_once_with(remote,scopes)
            execute.reset_mock()
            state.zones.clear()
            with self.assertRaisesRegex(ValueError,'interfaces and zones'):
                w.enable_dns(remote,HOST,scopes,state,facts)
            execute.assert_not_called()

    def test_dns_rollback_if_upstream_blocked(self):
        with patch.object(ucg,'execute',return_value='c'*64) as ssh,patch.object(w,'probe'),patch.object(w,'check_domain',side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):w.enable_dns([],HOST,['10.30.0.1/23=10.30.0.0/23'],facts(),facts)
            self.assertEqual(ssh.call_args,call([],'lan-finish',['cancel','none','c'*64]))

    def test_initial_dns_revision_is_required_once_and_never_displayed(self):
        marker=b'UCG_DNS_REVISION='+b'c'*64+b'\n'
        for ssh in ([],['ssh','gateway']):
            for output,rc in [(marker,0),(b'',0),(marker*2,0),(marker[:-4],0),(marker,255)]:
                proc=sp.CompletedProcess([],rc,b'Checking DNS\n'+output)
                with self.subTest(ssh=ssh,output=output,rc=rc),contextlib.redirect_stdout(io.StringIO()) as out, \
                        patch.object(sp,'run',return_value=proc) as run:
                    args=(ssh,'lan-on',['--resume-from=none','scope'])
                    if rc:
                        with self.assertRaises(sp.CalledProcessError) as err:ucg.execute(*args)
                        self.assertEqual(err.exception.returncode,255)
                    elif output!=marker:
                        with self.assertRaises(ValueError):ucg.execute(*args)
                    else:self.assertEqual(ucg.execute(*args),'c'*64)
                    self.assertEqual(out.getvalue(),'Checking DNS\n')
                    run.assert_called_once()

    def test_empty_or_blocked_address(self):
        with patch.object(w.socket,'socket') as sock:
            server=sock.return_value.__enter__.return_value
            def answer(addr):
                ask=server.sendall.call_args.args[0]
                return ask[:2]+b'\x81\x80\0\1\0\1\0\0\0\0'+ask[12:]+b'\xc0\x0c\0\1\0\1\0\0\0\x0a\0\4'+addr
            for addr in [b'\0\0\0\0',b'\x7f\0\0\1',b'']:
                server.recv.side_effect=lambda n:answer(addr)
                with self.assertRaises(ValueError):w.check_domain(HOST,'example.org')
            server.recv.side_effect=lambda n:answer(b'\xc0\0\2\x7b')
            w.check_domain(HOST,'example.org')

    def test_upstream_requires_a_complete_answer_for_the_requested_name(self):
        with patch.object(w.socket,'socket') as sock:
            server=sock.return_value.__enter__.return_value
            def answer(flags=b'\x81\x80',owner=b'\xc0\x0c',alias=b'',count=1):
                ask=server.sendall.call_args.args[0]
                header=ask[:2]+flags+b'\0\1'+count.to_bytes(2,'big')+bytes(4)
                return header+ask[12:]+alias+owner+b'\0\1\0\1'+bytes(4)+b'\0\4\xc0\0\2\x7b'
            other=b'\x03cdn\xc0\x0c'
            cname=b'\xc0\x0c\0\5\0\1'+bytes(4)+b'\0\6'+other
            for changes in (dict(flags=b'\x83\x80'),dict(flags=b'\x89\x80'),dict(owner=other),
                            dict(owner=b'\xc0\xff'),dict(owner=b'\xc0\x1d'),dict(count=2),
                            dict(alias=cname,owner=b'\x03bad\xc0\x0c',count=2)):
                server.recv.side_effect=lambda n:answer(**changes)
                with self.subTest(changes=changes),self.assertRaises(ValueError):
                    w.check_domain(HOST,'example.org')
            for owner in (other,b'\xc0\x29'):
                server.recv.side_effect=lambda n:answer(alias=cname,owner=owner,count=2)
                w.check_domain(HOST,'example.org')

    def test_reject_bad_list_before_install(self):
        def fake_curl(argv,check):
            Path(argv[-2]).write_bytes(b'<html>'+b'X\n'*2000)
        with patch.object(ucg.sp,'run',side_effect=fake_curl) as curl:
            with self.assertRaises(ValueError):ucg.seed_list(987654321,None)
            curl.assert_not_called()
            with self.assertRaises(ValueError):ucg.seed_list(1,None)

class DNSPolicy(unittest.TestCase):
    entry={'dev':'br22','addr':'172.21.9.33/27','src':'172.21.9.32/27','zone':'UBIOS_GUEST_LOCAL_USER'}
    def test_reject_non_lan(self):
        for field,value in [('dev','br22;id'),('zone','UBIOS_WAN_LOCAL_USER'),('addr','1.1.1.1/24'),
                            ('src','0.0.0.0/0'),('src','172.21.9.33/32')]:
            with self.assertRaises(ValueError):dns.parse_row(dict(self.entry,**{field:value}))

    def test_preserve_native_dns_and_guest_fences(self):
        allow,redirect=dns.actions(self.entry,'tcp',1054)
        self.assertIn('--ctorigdstport',allow[2])
        self.assertEqual(allow[2][allow[2].index('--ctorigdstport')+1],'53')
        self.assertIn('172.21.9.33/32',allow[2])
        self.assertIn('172.21.9.33:1054',redirect[2])
        # A real empty table still lists the policy of each built-in chain.
        with patch.object(dns,'ipt',return_value='-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n') as ipt:
            dns.ensure(redirect)
            self.assertEqual(ipt.call_args_list[0],call('nat','-S'))
            self.assertEqual(ipt.call_args.args[:3],('nat','-A','PREROUTING'))

    def test_unreadable_firewall_inventory_never_authorizes_a_new_rule(self):
        _,redirect=dns.actions(self.entry,'udp',1054)
        for output in ('',' \t\n'):
            with self.subTest(output=output),patch.object(dns,'ipt',return_value=output) as ipt:
                with self.assertRaisesRegex(ValueError,'Empty firewall listing'):
                    dns.ensure(redirect)
                ipt.assert_called_once_with('nat','-S')

    def test_default_block_before_dns(self):
        deny='-m set --match-set UBIOS_blocked_clients_abc src -j DROP'.split()
        permit='-p udp -m udp --dport 53 -j ACCEPT'.split()
        with patch.object(dns,'rules',return_value=[deny,permit,['-j','DROP']]):
            self.assertEqual(dns.privilege('x','udp'),3)
        for rows in [[['-j','DROP'],permit],[['-p','udp','--dport','53','-j','REJECT'],permit],[]]:
            with patch.object(dns,'rules',return_value=rows),self.assertRaises(ValueError):dns.privilege('x','udp')

    def test_ambiguous_interface(self):
        with patch.object(dns,'rules',return_value=[['-i','br22','-j',self.entry['zone']]]*2):
            with self.assertRaises(ValueError):dns.zone('br22')

    def test_only_loopback_can_health_check_private_pilot(self):
        lines='\n'.join(f'{p} x x x 172.21.9.33:1054' for p in dns.PROTOS)
        with patch.object(dns,'command',return_value=lines),patch.object(dns,'probe') as probe:
            dns.healthy([self.entry],1054)
            self.assertEqual(probe.call_args_list,[call('127.0.0.1',1054,False),call('127.0.0.1',1054,True)])

    def test_unknown_boot_version_skips_services(self):
        for name in ('adguard','tailscale','dns'):
            unit=(ucg.GATEWAY/(name+'.service')).read_text()
            prefix='+' if name in ('adguard','tailscale') else ''
            self.assertIn('ExecCondition='+prefix+'/data/ucg-fiber/current/manage startup '+name,unit)
            self.assertNotIn('ExecStart=+',unit)
            if prefix:
                self.assertIn('ProtectSystem=strict',unit)
                self.assertIn('CapabilityBoundingSet=\n',unit)
            self.assertNotIn(r'\n',unit)

class GuidedSetup(unittest.TestCase):
    def setUp(self):
        self.out=io.StringIO()
        capture=contextlib.redirect_stdout(self.out)
        capture.__enter__()
        self.addCleanup(capture.__exit__,None,None,None)

    def prepare(self,apps,answers,site=None):
        f=site or facts()
        f.apps=apps
        with patch('builtins.input',side_effect=answers) as prompts, \
             patch.object(ucg,'main') as action,patch.object(ucg,'execute') as execute:
            plan=w.configure(apps,f,HOST)
            self.assertEqual(prompts.call_count,len(answers))
            action.assert_not_called()
            execute.assert_not_called()
        return plan

    def test_enter_once_per_app(self):
        p=self.prepare('both',['',''])
        self.assertEqual(p.scopes,['10.30.0.1/23=10.30.0.0/23','172.21.9.33/27=172.21.9.32/27'])
        self.assertEqual(p.options[2:4],['--panel-from','local'])
        self.assertEqual(p.link_name,'unifi-gateway')
        self.assertIsNone(p.advanced)
        text=self.out.getvalue()
        self.assertRegex(text,r'AdGuard Home +App 1 of 2')
        self.assertRegex(text,r'Tailscale +App 2 of 2')
        self.assertLess(text.index('AdGuard Home'),text.index('Tailscale'))
        for extra in ('Allow incoming','Share any','Network numbers','E1, E2'):
            self.assertNotIn(extra,text)
        run=Mock()
        p.link(run,facts())
        run.assert_called_once_with('login','--hostname','unifi-gateway')

    def test_dns_subset_does_not_restrict_panel(self):
        p=self.prepare('adguard',['2'])
        self.assertEqual(p.scopes,['172.21.9.33/27=172.21.9.32/27'])
        self.assertEqual(p.options,['--lan','10.30.0.1/23','--panel-from','local','--extra-lan','172.21.9.33/27','--dns-from','172.21.9.32/27'])
        self.assertIn('App setup',self.out.getvalue())
        self.assertNotIn('Tailscale',self.out.getvalue())

    def test_only_tailscale_can_stay_unlinked(self):
        p=self.prepare('tailscale',['1'])
        run=Mock()
        p.link(run,facts())
        run.assert_not_called()
        self.assertEqual((p.options,p.scopes),([],[]))
        self.assertIn('App setup',self.out.getvalue())
        self.assertNotIn('AdGuard',self.out.getvalue())

    def test_advanced_multi_network_with_private_panel(self):
        p=self.prepare('adguard',['a','3','2,1',''])
        self.assertEqual(len(p.scopes),2)
        self.assertIn('--extra-lan',p.options)
        self.assertEqual(p.options[p.options.index('--panel-from')+1],'10.30.1.34')
        self.assertIn('AdGuard Home · Advanced',self.out.getvalue())

    def test_advanced_panel_and_local_dns(self):
        p=self.prepare('adguard',['a','4','1'])
        self.assertIn('--local-dns',p.options)
        self.assertIn('10.30.0.0/23',p.options)
        self.assertFalse(p.scopes)

    def test_large_lan_cannot_be_enabled_by_mistake(self):
        f=facts()
        f.addresses={'10.30.0.1/15':['br0']}
        p=self.prepare('adguard',['2','1',''],f)
        self.assertEqual(p.scopes,['10.30.0.1/15=10.30.1.34/32'])

    def test_advanced_proposal_is_inert_until_accepted(self):
        p=self.prepare('both',['','3','router-test','2','2','1','2','1'])
        run=Mock()
        with patch('builtins.input',return_value=''):
            self.assertFalse(p.summary())
        self.assertIn('10.30.0.0/23',self.out.getvalue())
        self.assertIn('Internet access · yes',self.out.getvalue())
        with patch('builtins.input',return_value='1'):
            self.assertTrue(p.summary())
        p.link(run,facts())
        self.assertEqual(run.call_args_list,[
            call('login','--hostname','router-test'),
            call('ts-options','--hostname','router-test','--allow-incoming','--exit-node','--subnet','10.30.0.0/23')])

    def test_cancel_advanced_aborts_before_trial(self):
        with patch.object(ucg,'main',return_value=facts()) as go, \
             patch('builtins.input',side_effect=['','3','','2','1','2','']):
            w.wizard(HOST,'22','both',['ssh'])
        self.assertEqual([x.args[0][-1] for x in go.call_args_list],['doctor'])

    def test_blank_does_not_confirm_installation(self):
        with patch.object(ucg,'main',return_value=facts()) as go, \
             patch.object(w.sp,'check_output',return_value=b'{}') as dhcp, \
             patch('builtins.input',side_effect=['','','']):
            w.wizard(HOST,'22','both',['ssh'])
        dhcp.assert_called_once()
        self.assertIn('dhcp-dns',dhcp.call_args.args[0][-1])
        self.assertEqual([x.args[0][6] for x in go.call_args_list],['doctor','plan'])

    def test_preview_has_no_external_effects(self):
        for keys in (['1','','1'],['2','','1'],['1,2','q'],
                     ['1','3','3','1,2','1,E3','1'],
                     ['2','3','','2','2','1','2','1','1']):
            with self.subTest(keys=keys),patch('builtins.input',side_effect=keys), \
                 patch.object(w,'session') as ssh,patch.object(ucg,'main') as run, \
                 patch.object(w,'ts_login') as login,patch.object(ucg,'execute') as execute:
                w.main(['--demo-wizard'])
                for action in (ssh,run,login,execute):action.assert_not_called()
        self.assertEqual(self.out.getvalue().count('Preview complete'),5)
        self.assertNotIn('Password ·',self.out.getvalue())

    def test_brief_mode_keeps_failures_and_restores_output(self):
        with ucg.interactive(brief=True):
            ucg.report(('lan','br0'),'routine')
            ucg.report(('lan','br0'),'problem',force=True)
            ucg.report('site','warning')
        ucg.report(('lan','br0'),'normal')
        self.assertEqual(self.out.getvalue().splitlines(),['problem','warning','normal'])

if __name__=='__main__':unittest.main()
