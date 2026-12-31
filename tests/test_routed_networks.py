"""Private routed networks must never become implicit LANs or follow another router."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from gateway import ts_options as ts
import ucg
import wizard as w

LAN='192.168.10.0/24'
DEST='192.168.50.0/24'
PATH='192.168.10.2@br0'
PATHS={DEST:PATH}
ROW=dict(dst=DEST,dev='br0',gateway='192.168.10.2',protocol='static',flags=[])
ADDR=[('br0','192.168.10.1/24')]
ZONES={'br0':'UBIOS_LAN_LOCAL_USER'}
PLAN=dict(server=ts.OFFICIAL,profile='abcd',paths=PATHS)
NODE=dict(w.initial_node(),state='Running',incoming=True,exit_node=True,
          control_url=ts.OFFICIAL,subnets=[LAN,DEST])


class ServiceAliases(unittest.TestCase):
    """The same service IP must not hide a real LAN or become a router."""
    host='192.168.10.77'
    names='br0 192.168.10.1/24\n'
    policy='-A UBIOS_INPUT_USER_HOOK -i br0 -j UBIOS_LAN_LOCAL_USER\n'

    @staticmethod
    def link(dev,kind,host,prefix,**fields):
        record=dict(family='inet',local=host,prefixlen=prefix,scope='global')
        return dict(ifname=dev,linkinfo={'info_kind':kind},addr_info=[record],**fields)

    def setUp(self):
        self.owner=self.link('br0','bridge','192.168.10.1',24)
        self.aux=self.link('svc0','dummy',self.host,32,flags=['UP','NOARP'])
        self.names+='svc0 '+self.host+'/32\n'

    def trial(self,listing,snapshot,*,ok=True,subnet=LAN,policy=None):
        from gateway import lan
        with patch.object(ts,'run',side_effect=[listing,policy or self.policy]), \
                patch.object(lan,'command',side_effect=[snapshot]),patch.object(ts,'ts') as changed, \
                patch.object(ts,'load_routes',return_value=None):
            if ok:ts.validate_node(dict(NODE,protected=True,subnets=[subnet]))
            else:
                with self.assertRaises(ValueError):
                    ts.validate_node(dict(NODE,protected=True,subnets=[subnet]))
            changed.assert_not_called()

    def test_device_guard_recovery_accepts_only_verified_auxiliary_hosts(self):
        mac=dict(self.aux,linkinfo={'info_kind':'macvlan'},link='br0',flags=['UP'])
        for alias in (self.aux,mac):
            for subnet in (LAN,'192.168.10.128/25','192.168.10.2/32'):
                for records in (self.names,''.join(reversed(self.names.splitlines(True)))):
                    with self.subTest(alias=alias['linkinfo'],subnet=subnet,records=records):
                        self.trial(records,json.dumps([alias,self.owner]),subnet=subnet)
            self.trial(self.names,json.dumps([self.owner,alias]),ok=False,subnet=self.host+'/32')
        self.trial(self.names.replace('svc0','br0'),AssertionError('no extra read'))
        self.trial(self.names.replace('svc0','br0'),AssertionError('no extra read'),ok=False,subnet=self.host+'/32')

    def test_unverified_or_ambiguous_hosts_cannot_clear_a_warning(self):
        for other in (dict(self.aux,master='br0'),dict(self.aux,link='br0'),dict(self.aux,flags=['UP']),
                      dict(self.aux,flags=['NOARP']),dict(self.aux,link_netnsid=7),
                      dict(self.aux,linkinfo={'info_kind':'veth'}),dict(self.aux,addr_info=[]),
                      dict(self.aux,addr_info=[dict(self.aux['addr_info'][0],peer='192.168.10.78')])):
            self.trial(self.names,json.dumps([self.owner,other]),ok=False)
        for snapshot in ('bad json','[]',RuntimeError('ip unavailable'),json.dumps([self.owner,self.aux,
                         self.link('tlprt0','wireguard','192.168.10.97',28)])):
            self.trial(self.names,snapshot,ok=False)
        for extra in ('br1 192.168.10.249/25\n','br0 192.168.30.1/24\n',
                      'br0 192.168.10.77/32\n','svc0 192.168.10.78/32\n'):
            self.trial(self.names+extra,json.dumps([self.owner,self.aux]),ok=False)
        for invalid in ('192.168.10.0','192.168.10.1','192.168.10.255'):
            self.trial(self.names.replace('svc0','br0').replace(self.host,invalid),'[]',ok=False)
        for rules in (self.policy*2,self.policy.replace('_LAN','_WAN'),self.policy.replace('br0','br+')):
            self.trial(self.names,json.dumps([self.owner,self.aux]),ok=False,policy=rules)

    def test_retains_real_next_hop_and_prevents_using_a_local_host_as_one(self):
        from gateway import lan
        for service in ('svc0','br0'):
            records=self.names.replace('svc0',service)
            with patch.object(ts,'run',side_effect=[records,self.policy]), \
                    patch.object(lan,'command',return_value=json.dumps([self.owner,self.aux])):
                live,zones=ts.read_lans()
            self.assertEqual(ts.route_choices([ROW],live,zones),PATHS)
            self.assertEqual(ts.route_choices([dict(ROW,gateway=self.host)],live,zones),{})
            self.assertEqual(ts.route_choices([dict(ROW,dst=self.host)],live,zones),{})
            self.assertEqual(ts.route_choices([ROW],live+[('br2','192.168.10.100/25')],zones),{})

    def test_no_assumption_on_route_change_or_loss_of_owner(self):
        from gateway import lan
        results=[json.dumps([self.owner,self.aux]),json.dumps([self.owner]),json.dumps([self.owner,self.aux])]
        with patch.object(ts,'run',side_effect=[self.names,self.policy]*3),patch.object(lan,'command',side_effect=results):
            for expected in (PATHS,{},PATHS):
                self.assertEqual(ts.route_choices([ROW],*ts.read_lans()),expected)

    def test_picker_does_not_offer_local_next_hops_or_ambiguous_networks(self):
        # The doctor's ordinary LAN view intentionally omits host addresses.
        # Tailscale still needs them to check direct LANs and next hops.
        other='192.168.51.0/24'
        table=json.dumps([ROW,dict(ROW,dst=other,gateway=self.host)])
        for label,listing,links,allowed in (
            ('same',self.names.replace('svc0','br0'),None,True),
            ('dummy',self.names,[self.owner,self.aux],True),
            ('duplicate',self.names+'br0 '+self.host+'/32\n',None,False),
            ('bridge',self.names,[self.owner,dict(self.aux,linkinfo={'info_kind':'bridge'})],False),
            ('unavailable',self.names,ValueError('bad metadata'),False)):
            data=('UCG_ARCH=arm64\nUCG_OS=5.2.17\nUCG_NETWORK=10.6.111\nUCG_BUSY=\nUCG_EXISTS=1\n'
                  'UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER\nUCG_TS_ROUTED=1\n'+
                  ''.join('UCG_LAN='+row+'\n' for row in listing.splitlines()))
            transport=['ssh','fixture']
            def read(cmd,**kwargs):
                self.assertEqual(cmd[:-1],transport)
                if cmd[-1]=='ip -4 -j route show table all':return table
                self.assertEqual(cmd[-1],'ip -j -d -4 addr show scope global')
                if isinstance(links,Exception):raise links
                self.assertIsNotNone(links)
                return json.dumps(links)
            with self.subTest(label=label),contextlib.redirect_stdout(io.StringIO()), \
                    patch.object(ucg.sp,'run',return_value=Mock(returncode=0,stdout=data.encode())), \
                    patch.object(ucg.sp,'check_output',side_effect=read) as live:
                facts=ucg.execute(transport,'doctor')
                live.assert_not_called()
                with patch.object(w.selector,'keyboard',return_value=contextlib.nullcontext(1)), \
                        patch.object(w.selector,'viewport',return_value=(138,40)), \
                        patch.object(w.selector,'read_command',return_value='q'), \
                        contextlib.redirect_stdout(io.StringIO()) as out:
                    w.sharing_options(facts,w.initial_node(),installing=True)
                self.assertEqual('Share '+LAN in out.getvalue(),allowed)
                self.assertEqual('Share '+DEST in out.getvalue(),allowed)
                self.assertNotIn('Share '+other,out.getvalue())
                self.assertEqual(live.call_count,1+int(links is not None))
                self.assertEqual(w.eligible_lans(facts),[ucg.lan('192.168.10.1/24')])

    def test_only_standalone_hosts_need_link_metadata(self):
        from gateway import lan
        inline=self.names.replace('svc0','br0')
        for listing in (self.names.splitlines()[0],inline,inline+'br0 192.168.10.8/32\n'):
            with self.subTest(listing=listing),patch.object(ts,'run',side_effect=[listing,self.policy]), \
                    patch.object(lan,'service_hosts',side_effect=AssertionError('unexpected host lookup')):
                records,zones=ts.read_lans()
                self.assertEqual(ts.route_choices([ROW],records,zones),PATHS)
                if '/32' in listing:
                    self.assertEqual(ts.route_choices([dict(ROW,gateway=self.host)],records,zones),{})
        mixed=inline+'svc0 192.168.10.8/32\n'
        with patch.object(ts,'run',side_effect=[mixed,self.policy]), \
                patch.object(lan,'service_hosts',side_effect=lambda rows: rows) as verify:
            live,zones=ts.read_lans()
            verify.assert_called_once_with(live)
            self.assertEqual(ts.route_choices([ROW],live,zones),{})


class RouteTable(unittest.TestCase):
    def choices(self,*rows,addresses=ADDR,zones=ZONES):
        return ts.route_choices(list(rows),addresses,zones)

    def test_explicit_static_only(self):
        for proto in ('boot','static',3,4):
            self.assertEqual(self.choices(dict(ROW,protocol=proto)),PATHS)
        self.assertEqual(self.choices(dict(ROW,dst='192.168.50.7')),{'192.168.50.7/32':PATH})

    def test_ambiguous_or_ineligible(self):
        cases=[dict(dst=s) for s in ('default','0.0.0.0/0','100.64.1.0/24','203.0.113.0/24',
                                    '10.0.0.0/8','192.168.10.128/25','192.168.0.0/16')]
        cases.extend(dict(gateway=v) for v in ('192.168.10.1','192.168.10.0','192.168.10.255','192.168.11.2'))
        cases.extend([dict(type='blackhole'),dict(type='unreachable'),dict(flags=['linkdown']),
                      dict(dev='wg0'),dict(table=42),dict(protocol='ospf'),dict(protocol='dhcp'),
                      dict(nhid=5),dict(nexthops=[ROW]),dict(encap='mpls')])
        for change in cases:
            with self.subTest(change=change):
                self.assertFalse(self.choices(dict(ROW,**change)))
        for zone in (None,'UBIOS_GUEST_LOCAL_USER','UBIOS_WAN_LOCAL_USER'):
            self.assertFalse(self.choices(ROW,zones={'br0':zone}))
        for extra in [('br0','192.168.20.1/24'),('br1','192.168.10.4/24')]:
            self.assertFalse(self.choices(ROW,addresses=ADDR+[extra]))
        self.assertFalse(self.choices(ROW,ROW))
        self.assertFalse(self.choices(ROW,dict(dst='192.168.50.64/26',dev='wg0')))

    def check_path(self,actual,rules=None):
        data=[json.dumps([ROW,dict(ROW,table=201)]),json.dumps(rules or []),json.dumps(actual)]
        with patch.object(ts,'run',side_effect=data),patch.object(ts,'read_lans',return_value=(ADDR,ZONES)):
            return ts.available(PATHS)

    def test_route_changed_since_discovery(self):
        for change in (dict(protocol='bgp'), dict(protocol='dhcp'), dict(nexthops=[ROW]),
                       dict(nhid=5), dict(encap='mpls'), dict(via={}), dict(multipath=[])):
            with self.subTest(change=change):
                self.assertFalse(self.check_path([dict(ROW,**change)]))
        for actual in (None, {}, [None], [ROW, ROW], [{}], [dict(ROW, dst=1)]):
            self.assertFalse(self.check_path(actual))
        self.assertEqual(self.check_path([dict(ROW,protocol=4,table=254)]),{DEST})

    def test_local_next_hop_on_a_device_outside_the_lan_inventory(self):
        # A VPN address is absent from the list of shareable LANs.
        host=dict(type='local',dst=ROW['gateway'],table='local',dev='wg0',scope='host')
        for rows in ([host,ROW],[ROW,host],[ROW,dict(host,table=255,dst=ROW['gateway']+'/32')]):
            with self.subTest(rows=rows),patch.object(ts,'read_lans',return_value=(ADDR,ZONES)), \
                    patch.object(ts,'run',side_effect=[json.dumps(rows),'[]',json.dumps([ROW])]):
                self.assertFalse(self.choices(*rows))
                self.assertFalse(ts.available(PATHS))
        self.assertEqual(self.choices(ROW,dict(host,dst='192.168.10.3')),PATHS)
        self.assertEqual(self.choices(ROW,dict(host,table=201)),PATHS)
        self.assertEqual(self.check_path([ROW]),{DEST})

    def test_prefix_boundaries_and_same_start(self):
        wider = dict(ROW,dst='192.168.50.0/23')
        after = dict(dst='192.168.51.0/32')
        before = dict(dst='192.168.49.255/32')
        for rows in ([wider, ROW, after, before], [after, before, ROW, wider]):
            self.assertEqual(self.choices(*rows),PATHS)
        for exception in ('192.168.50.0/25','192.168.50.0','192.168.50.255','192.168.50.0/24'):
            self.assertFalse(self.choices(ROW,dict(dst=exception,table='local',type='local')))
            self.assertFalse(self.choices(dict(dst=exception,type='blackhole'),ROW))
            self.assertEqual(self.choices(ROW,dict(dst=exception,table=205)),PATHS)

    def test_large_route_table_limits(self):
        rows = [dict(ROW,dst=f'10.24.{i}.0/24') for i in reversed(range(256))]
        result = self.choices(*rows)
        self.assertEqual(list(result),[r['dst'] for r in rows])
        self.assertEqual(self.choices(*rows,rows[0]),dict(list(result.items())[1:]))
        with self.assertRaisesRegex(ValueError,'Too many routed'):
            self.choices(*rows,ROW)
        with self.assertRaisesRegex(ValueError,'Cannot verify'):
            ts.route_choices([ROW]*16385,ADDR,ZONES)

    def test_policy_override_and_inactive_table(self):
        self.assertEqual(self.check_path([ROW]),{DEST})
        for row in [dict(ROW,table=201),dict(ROW,gateway='192.168.10.3'),dict(ROW,dev='br1'),
                    dict(ROW,dst='default'),dict(ROW,flags=['dead'])]:
            self.assertFalse(self.check_path([row]))
        self.assertFalse(self.check_path([ROW],[{'dst':'192.168.50.128/25'}]))
        self.assertFalse(self.check_path([]))

    def test_write_confirmation_has_one_deadline_even_on_an_older_client(self):
        clock=[0.]
        calls=[]
        prefs=dict(Hostname='node',ShieldsUp=False,RouteAll=False,RunSSH=False,NetfilterMode=0,
                   ControlURL=ts.OFFICIAL,AdvertiseRoutes=[LAN,DEST,'::/0','0.0.0.0/0'])
        node=ts.public('Running',prefs)
        def run(*args,timeout=12):
            op=args[2]
            calls.append((op,timeout))
            clock[0]+=.8
            if '--peers=false' in args:raise ValueError('older client')
            if op=='status':return json.dumps(dict(BackendState='Running'))
            if op=='debug':return json.dumps(prefs)
            if op=='switch':return json.dumps([dict(id='abcd',selected=True)])
            self.fail('unexpected write')
        with patch.object(ts,'run',side_effect=run),patch.object(ts.time,'monotonic',side_effect=lambda:clock[0]), \
                patch.object(ts,'available',return_value=set()),self.assertRaises(ValueError):
            ts.refresh_routes(node,PLAN)
        self.assertEqual([op for op,_ in calls],['switch','status','status','debug','switch'])
        self.assertAlmostEqual(calls[1][1],3)
        self.assertAlmostEqual(calls[-1][1],.6)

    def test_slow_unconfirmed_withdrawal_cannot_consume_the_recovery_window(self):
        clock=[0.]
        def delay(seconds):
            clock[0]+=seconds
        def stalled(deadline=None):
            # Two reads just short of their individual 12-second timeouts.
            delay(23.3 if deadline is None else min(23.3,deadline-clock[0]))
            return NODE
        with patch.object(ts,'selected_profile',return_value='abcd'),patch.object(ts,'ts') as changed, \
                patch.object(ts,'info',side_effect=stalled),patch.object(ts.time,'sleep',side_effect=delay), \
                patch.object(ts.time,'monotonic',side_effect=lambda:clock[0]),self.assertRaises(ValueError):
            ts.refresh_routes(NODE,PLAN,withdraw=True)
        changed.assert_called_once_with('set','--advertise-routes='+LAN)
        self.assertLessEqual(clock[0],40)
        with patch.object(ts,'run') as read:
            ts.ts('status',deadline=ts.time.monotonic()+40)
            self.assertLessEqual(read.call_args.kwargs.get('timeout',12),12)


class AutoSharing(unittest.TestCase):
    def setUp(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.folder=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(ts,'ROUTED',self.folder/'routed.json'))
        self.profile=stack.enter_context(patch.object(ts,'selected_profile',return_value='abcd'))
        self.node=stack.enter_context(patch.object(ts,'info',return_value=NODE))
        self.live=stack.enter_context(patch.object(ts,'available',return_value=set()))
        self.command=stack.enter_context(patch.object(ts,'ts'))
        self.wait=stack.enter_context(patch.object(ts,'wait',side_effect=lambda n,**limits:n))
        self.watcher=stack.enter_context(patch.object(ts,'ensure_watch'))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def test_only_one_route_disappears_then_returns(self):
        other='192.168.51.0/24'
        plan=dict(PLAN,paths={**PATHS,other:PATH})
        self.live.return_value={other}
        self.node.return_value=dict(NODE,subnets=[LAN,DEST,other])
        partial=ts.refresh_routes(self.node.return_value,plan)
        self.command.assert_called_once_with('set','--advertise-routes='+LAN+','+other)
        self.assertTrue(partial['exit_node'])
        self.node.return_value=partial
        self.node.reset_mock()
        ts.refresh_routes(partial,plan)
        self.node.assert_not_called()
        self.assertEqual(self.command.call_count,1)
        self.live.return_value={DEST,other}
        self.assertEqual(ts.refresh_routes(partial,plan)['subnets'],[LAN,DEST,other])

    def test_invalid_inventory_withdraws_only_managed_networks(self):
        self.live.side_effect=ValueError('bad route response')
        self.assertEqual(ts.refresh_routes(NODE,PLAN)['subnets'],[LAN])
        self.command.assert_called_once_with('set','--advertise-routes='+LAN)

    def test_rollback_keeps_direct_access_when_routed_inventory_fails(self):
        ts.save_routes(PLAN)
        restored=dict(NODE,subnets=[LAN])
        self.node.side_effect=lambda **kw:restored if self.command.call_count==2 else NODE
        for error in (ValueError('invalid route data'),OSError(),ts.sp.TimeoutExpired('ip',12)):
            self.command.reset_mock()
            self.live.side_effect=error
            self.wait.side_effect=[ValueError('readback unavailable'),None]
            with self.subTest(error=type(error)),patch.object(ts,'read_lans',return_value=(ADDR,ZONES)):
                with self.assertRaisesRegex(ValueError,'routed networks remain withdrawn'):
                    ts.change('routes','','false')
                self.assertEqual([call.args[0] for call in self.command.call_args_list],['set','set'])
                self.assertEqual(self.command.call_args.args,
                                 ('set',*ts.args_for(NODE['hostname'],[LAN],True,True)))
                self.wait.assert_called_with(restored)
                self.assertEqual(ts.load_routes(),PLAN)
        # A later watcher pass can restore the selected path without another edit.
        self.live.side_effect=None
        self.live.return_value={DEST}
        self.node.side_effect=None
        self.node.return_value=restored
        self.wait.side_effect=lambda n,**limits:n
        self.assertEqual(ts.refresh_routes(restored,ts.load_routes()),NODE)

    def test_rollback_still_requires_a_verified_direct_lan(self):
        ts.save_routes(PLAN)
        self.live.side_effect=OSError()
        self.wait.side_effect=[ValueError('readback unavailable'),None]
        with patch.object(ts,'read_lans',return_value=([],{})),self.assertRaisesRegex(ValueError,'paused'):
            ts.change('routes','','false')
        self.assertEqual([call.args[0] for call in self.command.call_args_list],['set','down'])
        self.wait.assert_called_with({'state':'Stopped'})
        self.assertEqual(ts.load_routes(),PLAN)

    def test_external_edits_abort_recovery_before_restore_or_pause(self):
        ts.save_routes(PLAN)
        self.live.side_effect=OSError('inventory unavailable')
        for edit in (dict(hostname='operator'),dict(protected=False),dict(state='Stopped'),
                     dict(incoming=False,exit_node=False,subnets=[]),dict(subnets=[DEST])):
            for lans in (ADDR,[]):
                self.command.reset_mock()
                self.wait.side_effect=[ValueError('first read failed'),None]
                self.node.side_effect=lambda **kw:dict(NODE,**edit) if self.command.called else NODE
                with self.subTest(edit=edit,lans=lans),patch.object(ts,'read_lans',return_value=(lans,ZONES)):
                    with self.assertRaises(ts.RouteContextChanged):
                        ts.change('ts-options','','true','true','requested',ts.OFFICIAL)
                    self.assertEqual([c.args[0] for c in self.command.call_args_list],['set'])
                    self.assertEqual(ts.load_routes(),PLAN)

    def test_profile_switch_during_initial_settings_read_cannot_remove_routes(self):
        ts.save_routes(PLAN)
        for second in (NODE,dict(NODE,hostname='other',incoming=False,exit_node=False,subnets=[])):
            self.profile.return_value='abcd'
            def snapshot(**limits):
                if self.profile.return_value=='abcd':
                    self.profile.return_value='feed'
                    return NODE
                return second
            self.node.side_effect=snapshot
            with self.subTest(second=second),self.assertRaises(ts.RouteContextChanged):
                ts.change('routes','','false')
            self.command.assert_not_called()
            self.assertEqual(ts.load_routes(),PLAN)

    def test_foreign_selection_does_not_block_independent_local_preferences(self):
        ts.save_routes(PLAN)
        self.profile.return_value='feed'
        old=dict(NODE,incoming=False,exit_node=False,subnets=[])
        self.node.side_effect=lambda **kw:dict(NODE,subnets=[]) if self.command.called else old
        ts.change('routes','','true')
        self.assertEqual(self.command.call_count,1)
        self.assertEqual(ts.load_routes(),PLAN)

    def test_withdrawal_keeps_previous_selection_if_readback_switches_accounts(self):
        wanted=dict(NODE,subnets=[],incoming=False,exit_node=False)
        for profile in ('feed','abcd'):
            ts.save_routes(PLAN)
            self.command.reset_mock()
            self.profile.return_value='abcd'
            self.node.side_effect=lambda **kw:wanted if self.command.called else NODE
            def readback(expected):
                self.profile.return_value=profile
                return expected
            self.wait.side_effect=readback
            with self.subTest(profile=profile):
                if profile=='feed':
                    with self.assertRaises(ts.RouteContextChanged):ts.change('routes','','false')
                    self.assertEqual(ts.load_routes(),PLAN)
                else:
                    ts.change('routes','','false')
                    self.assertIsNone(ts.load_routes())
                self.assertEqual([c.args[0] for c in self.command.call_args_list],['set'])

    def test_missing_control_server_cannot_clear_a_saved_selection(self):
        ts.save_routes(PLAN)
        self.node.return_value={k:v for k,v in NODE.items() if k!='control_url'}
        with self.assertRaises(ts.RouteContextChanged):ts.change('routes','','false')
        self.command.assert_not_called()
        self.assertEqual(ts.load_routes(),PLAN)

    def test_rollback_can_confirm_requested_state_but_not_another_account(self):
        ts.save_routes(PLAN)
        self.live.side_effect=OSError('inventory unavailable')
        wanted=dict(NODE,subnets=[],incoming=False,exit_node=False)
        restored=dict(NODE,subnets=[LAN])
        for profile in ('abcd','feed'):
            self.command.reset_mock()
            self.profile.return_value='abcd'
            self.node.side_effect=lambda **kw:(NODE,wanted,restored)[self.command.call_count]
            def readback(expected):
                if self.command.call_count==1:raise ValueError('first read failed')
                self.profile.return_value=profile
                return expected
            self.wait.side_effect=readback
            with self.subTest(profile=profile),patch.object(ts,'read_lans',return_value=(ADDR,ZONES)):
                error='routed networks remain withdrawn' if profile=='abcd' else 'active profile'
                with self.assertRaisesRegex(ValueError,error):ts.change('routes','','false')
                self.assertEqual([c.args[0] for c in self.command.call_args_list],['set','set'])
                self.assertEqual(ts.load_routes(),PLAN)

    def test_rollback_does_not_activate_saved_paths_with_incoming_disabled(self):
        ts.save_routes(PLAN)
        old=dict(NODE,incoming=False,exit_node=False,subnets=[])
        self.node.return_value=old
        self.live.return_value={DEST}
        self.wait.side_effect=[ValueError('readback unavailable'),None]
        with self.assertRaisesRegex(ValueError,'Previous settings restored'):
            ts.change('routes','','true')
        self.live.assert_not_called()
        self.assertEqual(self.command.call_args.args,
                         ('set',*ts.args_for(old['hostname'],[],False,False)))
        self.wait.assert_called_with(old)
        self.assertEqual(ts.load_routes(),PLAN)

    def test_boot_withdrawal_checks_ownership_without_waiting_for_inventory(self):
        self.live.side_effect=self.node.side_effect=AssertionError('unexpected probe')
        self.profile.side_effect=['feed','abcd']
        self.assertEqual(ts.refresh_routes(NODE,PLAN,withdraw=True),NODE)
        self.command.assert_not_called()
        self.assertEqual(ts.refresh_routes(NODE,PLAN,withdraw=True)['subnets'],[LAN])
        self.command.assert_called_once_with('set','--advertise-routes='+LAN)

    def test_activity_counts_confirmed_routes_after_an_external_conflict(self):
        other='192.168.51.0/24'
        plan=dict(PLAN,paths={**PATHS,other:PATH})
        self.live.return_value={DEST,other}
        self.node.return_value=dict(NODE,subnets=[LAN,DEST,'192.168.51.0/25'])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result=ts.refresh_routes(self.node.return_value,plan)
        self.assertEqual(result['subnets'],[LAN,'192.168.51.0/25'])
        self.assertIn('active 0 of 2',out.getvalue())

    def test_refresh_rechecks_profile_and_independent_changes_before_writing(self):
        cur=dict(NODE,subnets=[LAN])
        self.live.return_value={DEST}
        self.node.return_value=cur
        for profile in ('feed',ValueError('unavailable')):
            with self.subTest(profile=profile),self.assertRaises(ValueError):
                self.profile.side_effect=['abcd',profile]
                ts.refresh_routes(cur,PLAN)
        self.profile.side_effect=None
        extra='192.168.40.0/24'
        for change in (dict(subnets=[LAN,extra]),dict(control_url='https://control.example.test'),
                       dict(protected=False),dict(incoming=False),dict(state='Stopped')):
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.node.return_value=dict(cur,**change)
                ts.refresh_routes(cur,PLAN)
        self.command.assert_not_called()
        self.wait.assert_not_called()
        self.node.return_value=dict(cur,subnets=[LAN,extra])
        retry=ts.refresh_routes(self.node.return_value,PLAN)
        self.assertEqual(retry['subnets'],[LAN,extra,DEST])
        self.assertTrue(retry['exit_node'])

    def test_profile_switch_during_manual_review_does_not_save_or_share(self):
        self.node.return_value=dict(NODE,subnets=[])
        def lookup(paths):
            self.profile.return_value='feed'
            return set(paths)
        self.live.side_effect=lookup
        with self.assertRaises(ValueError):
            ts.change('ts-options',DEST,'true','true','home',ts.OFFICIAL,json.dumps(PATHS))
        self.assertFalse(ts.ROUTED.exists())
        self.command.assert_not_called()

    def test_resume_only_operates_on_the_profile_that_owns_the_routes(self):
        ts.save_routes(PLAN)
        self.node.return_value=dict(NODE,state='Stopped')
        self.wait.side_effect=ValueError('unconfirmed')
        for phase,expected in [('lookup',[]),('up',['up']),('set',['up','set'])]:
            def switch(action,*args,**kwargs):
                if phase==action:self.profile.return_value='feed'
            def lookup(paths):
                switch('lookup')
                return set(paths)
            self.command.reset_mock()
            self.command.side_effect=switch
            self.profile.return_value='abcd'
            self.live.side_effect=lookup
            with self.subTest(phase=phase),patch.object(ts,'read_lans',return_value=(ADDR,ZONES)):
                with self.assertRaisesRegex(ValueError,'profile'):ts.change('ts-resume')
                self.assertEqual([c.args[0] for c in self.command.call_args_list],expected)
                self.assertEqual(ts.load_routes(),PLAN)

    def test_recovery_never_restores_or_pauses_a_different_profile(self):
        ts.save_routes(PLAN)
        for phase,count in [('confirmation',1),('lookup',1),('failed lookup',1),('pause',2)]:
            def lookup(paths):
                if phase in ('lookup','failed lookup'):self.profile.return_value='feed'
                if phase=='failed lookup':raise OSError()
                return set(paths)
            def unconfirmed(expected):
                if phase=='confirmation' or (phase=='pause' and self.command.call_count==2):
                    self.profile.return_value='feed'
                raise ValueError('unconfirmed')
            self.command.reset_mock()
            self.profile.return_value='abcd'
            self.live.side_effect=lookup
            self.wait.side_effect=unconfirmed
            with self.subTest(phase=phase),patch.object(ts,'read_lans',return_value=(ADDR,ZONES)):
                with self.assertRaisesRegex(ValueError,'profile'):ts.change('routes','','false')
                self.assertEqual(self.command.call_count,count)
                self.assertEqual(ts.load_routes(),PLAN)

    def test_no_transfer_to_another_account(self):
        ts.save_routes(PLAN)
        self.assertEqual(ts.load_routes(),PLAN)
        self.assertEqual(ts.ROUTED.stat().st_mode & 0o777,0o600)
        for profile,server in [('beef',ts.OFFICIAL),('abcd','https://control.example.test')]:
            self.profile.return_value=profile
            node=dict(NODE,control_url=server)
            self.assertEqual(ts.saved_info(node),node)
            self.assertEqual(ts.refresh_routes(node,PLAN),node)
        self.command.assert_not_called()

    def test_no_watcher_without_explicit_selection(self):
        ts.validate_node(dict(NODE,subnets=[]))
        self.watcher.assert_not_called()
        self.command.assert_not_called()
        self.profile.assert_not_called()

    def test_reject_changed_route_before_save(self):
        with patch.object(ts,'info',return_value=dict(NODE,subnets=[])),self.assertRaisesRegex(ValueError,'route changed'):
            ts.change('ts-options',DEST,'true','true','home',ts.OFFICIAL,json.dumps(PATHS))
        self.assertFalse(ts.ROUTED.exists())
        self.watcher.assert_not_called()
        self.command.assert_not_called()

    def test_persist_pending_selection_and_forget(self):
        ts.save_routes(PLAN)
        cur=dict(NODE,subnets=[])
        with patch.object(ts,'info',return_value=cur):
            ts.change('ts-options',DEST,'true','true',cur['hostname'],ts.OFFICIAL,json.dumps(PATHS))
            self.assertEqual(ts.saved_info(cur)['routed'],PATHS)
            ts.change('ts-options','','true','true',cur['hostname'],ts.OFFICIAL)
        self.assertIsNone(ts.load_routes())
        self.command.assert_not_called()

    def test_rejected_application_restores_saved_selection(self):
        ts.save_routes(PLAN)
        self.command.side_effect=ValueError('rejected')
        with patch.object(ts,'info',return_value=NODE),self.assertRaisesRegex(ValueError,'Previous settings verified'):
            ts.change('routes','','false')
        self.assertEqual(ts.load_routes(),PLAN)

    def test_restart_job_is_reused_and_unrelated_services_ignored(self):
        for state,job,expected in [('inactive','72',True),('active','0',True),('inactive','0',False)]:
            data=f'Transient=yes\nExecStart={ts.C}/ts_options.py watch-routes\nActiveState={state}\nJob={job}'
            with patch.object(ts,'run',return_value=data):
                self.assertEqual(ts.running_watch(),expected)
            with patch.object(ts,'run',return_value=data.replace('Transient=yes','Transient=no')):
                self.assertFalse(ts.running_watch())

    def test_routing_is_not_implied_by_a_local_selection(self):
        facts=ucg.Facts('arm64',{},set(),True,routed_choices=lambda:PATHS)
        self.assertEqual(w.routed_options(facts,NODE),{})
        self.assertEqual(w.routed_options(facts,dict(NODE,routed=PATHS)),PATHS)

    def test_cli_binds_to_reviewed_path(self):
        args=['ts-options','--allow-incoming','--subnet',DEST,'--via',DEST+'='+PATH]
        with patch.object(ucg,'execute') as execute:
            ucg.main(args,connection=[])
            sent=execute.call_args.args[2]
            self.assertEqual(json.loads(sent[-1]),PATHS)
            self.assertEqual(sent[-2],ts.OFFICIAL)
            with self.assertRaises(ValueError):ucg.main(args+args[-2:],connection=[])
            with self.assertRaises(ValueError):ucg.main(args[:2]+args[-2:],connection=[])

    def test_strict_settings(self):
        for bad in [{DEST:'192.168.10.2@br 0'}, {DEST:'192.168.10.2@br0;'}, {'default':PATH},
                    {DEST:'203.0.113.1@br0'}, {DEST:False},'oops']:
            with self.assertRaises(ValueError):ucg.ts_info(json.dumps(dict(NODE,routed=bad)))
        self.assertEqual(ucg.ts_info(json.dumps(dict(NODE,routed=PATHS)))['routed'],PATHS)


class Wizard(unittest.TestCase):
    def test_text_sharing_is_independent_of_the_management_lan(self):
        extra='192.168.11.1/24'
        facts=ucg.Facts('arm64',{'192.168.10.1/24':['br0'],extra:['br1'],'10.0.0.1/8':['br2']},set(),True,
                        zones={d:'UBIOS_LAN_LOCAL_USER' for d in ('br0','br1','br2')})
        # A conflicting host prevents advertising the primary, but not another LAN.
        records=[('br0','192.168.10.1/24'),('br0','192.168.10.1/32'),('br1',extra),('br2','10.0.0.1/8')]
        facts.sharing_view=lambda:ucg.sharing_view([],facts,records)
        node=dict(NODE,subnets=[LAN])
        with patch.object(w.selector,'reserved_rows',0),patch.object(w,'node_name',return_value='gateway'), \
                patch.object(w,'yn',side_effect=[True,True,False]), \
                patch.object(ucg.sp,'check_output',return_value='[]'), \
                patch('builtins.input',side_effect=['','1']) as choices, \
                patch.object(w,'confirm_sharing',side_effect=lambda wanted,*a:wanted), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            result=w.ts_proposal(facts,'192.168.10.1',node,False)
        self.assertEqual(choices.call_count,2)
        self.assertIn('Some saved networks are unavailable',out.getvalue())
        self.assertNotIn('AdGuard',out.getvalue())
        self.assertNotIn('10.0.0.0/8',out.getvalue())
        self.assertEqual(result['subnets'],['192.168.11.0/24'])

    def test_text_no_sharing_does_not_read_route_or_link_state(self):
        facts=ucg.Facts('arm64',{},set(),True,sharing_view=Mock(side_effect=AssertionError))
        with patch.object(w.selector,'reserved_rows',0),patch.object(w,'node_name',return_value='gateway'), \
                patch.object(w,'yn',side_effect=[True,False,False]), \
                patch.object(w,'confirm_sharing',side_effect=lambda wanted,*a:wanted), \
                contextlib.redirect_stdout(io.StringIO()):
            result=w.ts_proposal(facts,'192.168.10.1',dict(NODE,routed=PATHS),False)
        facts.sharing_view.assert_not_called()
        self.assertNotIn('routed',result)
        self.assertEqual(result['subnets'],[])

    def test_incomplete_records_only_withhold_unconfirmed_sharing_options(self):
        data=('UCG_ARCH=arm64\nUCG_OS=5.2.17\nUCG_NETWORK=10.6.111\nUCG_BUSY=\nUCG_EXISTS=1\n'
              'UCG_ZONE=br0 UBIOS_LAN_LOCAL_USER\nUCG_TS_ROUTED=1\nUCG_LAN=br0 192.168.10.1/24\n'
              'UCG_LAN=br0 192.168.10.20/32\nUCG_LAN=br1 invalid record\n')
        with patch.object(ucg.sp,'run',return_value=Mock(returncode=0,stdout=data.encode())), \
                contextlib.redirect_stdout(io.StringIO()):
            facts=ucg.execute([],'doctor')
            view=facts.sharing_view()
        self.assertFalse(w.eligible_lans(view))
        self.assertIsNone(view.routed_choices)
        self.assertEqual(w.eligible_lans(facts),[ucg.lan('192.168.10.1/24')])

    def options(self,keys,info=None):
        facts=ucg.Facts('arm64',{'192.168.10.1/24':['br0']},set(),False,zones=ZONES,
                        routed_choices=lambda:dict(PATHS))
        with patch.object(w.selector,'reserved_rows',4),patch.object(w.selector,'keyboard',return_value=contextlib.nullcontext(1)), \
             patch.object(w.selector,'read_command',side_effect=keys),contextlib.redirect_stdout(io.StringIO()) as out:
            result=w.sharing_options(facts,info or w.initial_node(),installing=info is None)
        self.assertEqual(list(facts.addresses),['192.168.10.1/24'])
        return result,out.getvalue()

    def test_off_by_default_install_and_configure(self):
        self.assertEqual(self.options(['TAB',''])[0],w.initial_node())
        new,text=self.options(['DOWN','DOWN','SPACE','TAB',''])
        self.assertIn('via 192.168.10.2',text)
        self.assertEqual(new['subnets'],[DEST])
        self.assertEqual(new['routed'],PATHS)
        self.assertTrue(new['incoming'])
        saved,text=self.options(['TAB',''],dict(NODE,subnets=[LAN],routed=PATHS))
        self.assertEqual(saved['subnets'],[LAN,DEST])
        run=Mock()
        with contextlib.redirect_stdout(io.StringIO()):w.apply_ts_proposal(run,None,saved,False)
        self.assertIn(DEST+'='+PATH,run.call_args.args)
        changed,_=self.options(['DOWN','SPACE','TAB',''],dict(NODE,routed=PATHS))
        self.assertEqual(changed['subnets'],[LAN])
        self.assertNotIn('routed',changed)
