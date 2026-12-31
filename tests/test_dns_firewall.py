"""DNS admission checks with synthetic UniFi tables. Never read or edit live rules."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gateway import lan


INTERNAL='UBIOS_LAN_LOCAL_USER'
CUSTOM='UBIOS_CUSTOM4_LOCAL_USER'
ALLOW='-j ACCEPT'


def network(i):
    return dict(dev=f'br{i}',addr=f'10.93.{i}.1/24',src=f'10.93.{i}.0/24',
                zone=INTERNAL if i==0 else CUSTOM)


class FirewallTests(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root=Path(directory.name)
        self.rows=[network(i) for i in range(6)]
        self.live=[(r['dev'],r['addr']) for r in self.rows]
        self.policy={CUSTOM:[ALLOW],INTERNAL:[ALLOW]}
        # A missing set must fail closed without contacting the host firewall.
        cmd=patch.object(lan,'command',side_effect=RuntimeError('No such set'))
        cmd.start()
        self.addCleanup(cmd.stop)
        for key,value in [('D',root),('FILE',root/'lan.json'),
                          ('available',lambda:self.live),('ipt',self.iptables)]:
            p=patch.object(lan,key,value)
            p.start()
            self.addCleanup(p.stop)

    def test_changed_interfaces_rejected_before_first_write(self):
        lan.check_policy(self.rows[:1],1054,live=self.live+[('br80','172.29.2.1/24')])
        for extra,reason in [(('br0','172.29.2.1/24'),'Multiple LAN addresses'),
                             (('br80','10.93.0.65/26'),'overlaps another interface')]:
            with self.subTest(extra=extra),self.assertRaisesRegex(ValueError,reason+'.*br0'):
                lan.check_policy(self.rows[:1],1054,live=self.live+[extra])

    def test_four_custom_lans_with_local_host_addresses_and_no_primary(self):
        # A local /32 on the bridge cannot be chosen as a gateway by the menu.
        # The preview and watcher must inspect the same LANs as the picker.
        self.rows=[network(i) for i in (0,2,3,4,6)]
        selected=self.rows[1:]
        (lan.D/'address').write_text(self.rows[0]['addr'])
        (lan.D/'extra-lans').write_text('\n'.join(r['addr'] for r in selected))
        (lan.D/'allowed-dns').write_text('\n'.join(r['src'] for r in self.rows))
        args=[r['addr']+'='+r['src'] for r in selected]
        self.live=[[r['dev'],r['addr']] for r in self.rows]
        aliases=[[r['dev'],r['addr'].replace('.1/24','.253/32')] for r in self.rows]
        for listing in (aliases+self.live,self.live+aliases,self.live):
            with self.subTest(listing=listing),patch.object(lan,'available',return_value=listing):
                self.assertEqual(lan.plan(args),selected)
                lan.check_policy(selected,1054)
                self.assertEqual(lan.plan(args[:1]),selected[:1])
                with self.assertRaises(ValueError):lan.plan([aliases[1][1]+'='+selected[0]['src']])
        self.policy[CUSTOM]=['-p tcp --dport 53 -j DROP',ALLOW]
        with self.assertRaisesRegex(ValueError,'TCP DNS deny policy.*br2'):
            lan.check_policy(selected,1054,live=self.live+aliases,apply=True)

    def test_local_host_address_never_masks_a_conflict_or_zone_change(self):
        row=network(2)
        host=('br2','10.93.2.19/32')
        live=self.live+[host]
        lan.check_policy([dict(row,src='10.93.2.20/32')],1054,live=live)
        with self.assertRaisesRegex(ValueError,'client.*br2'):
            lan.check_policy([dict(row,src=host[1])],1054,live=live,apply=True)
        for extra in [('br2',row['addr']),('br2','10.93.2.1/32'),('br2','10.93.2.91/24'),
                      ('br2','10.93.2.9/31'),('br2','10.93.2.0/32'),('br2','10.93.2.255/32'),
                      ('br20',row['addr']),('br20',host[1]),('br20','10.93.2.1/32'),
                      ('br20','10.93.2.49/28'),('br2','10.93.2.23')]:
            with self.subTest(extra=extra),self.assertRaises(ValueError):
                lan.check_policy([row],1054,live=live+[extra],apply=True)
        with self.assertRaisesRegex(ValueError,'gateway.*br2'):
            lan.check_policy([row],1054,live=[host],apply=True)
        with self.assertRaisesRegex(ValueError,'firewall zone.*br2'):
            lan.check_policy([dict(row,zone=INTERNAL)],1054,live=live,apply=True)

    def iptables(self,table,*args,**kwargs):
        if args[0]=='-C' and kwargs.get('absent'):return None
        self.assertEqual(args[0],'-S','preflight must never change firewall rules')
        if table=='nat':return '-A PREROUTING -j UBIOS_PREROUTING_JUMP\n'
        self.assertEqual(table,'filter')
        entries=[(lan.HOOK,f"-i {r['dev']} -j {r['zone']}") for r in self.rows]
        entries.extend((zone,rule) for zone,rules in self.policy.items() for rule in rules)
        return ''.join(f'-A {chain} {rule}\n' for chain,rule in entries
                       if len(args)==1 or chain==args[1])

    def test_only_exact_local_interface_bindings_qualify_for_dns(self):
        for dev in ('br2','br20','br4094','lan-2','br_lan','eth0.41','bond0.30','a'*15):
            for zone in (INTERNAL,'UBIOS_CUSTOM123_LOCAL_USER','UBIOS_GUEST_LOCAL_USER'):
                with self.subTest(dev=dev,zone=zone):
                    row=dict(network(2),dev=dev,zone=zone)
                    self.rows=[row]
                    self.policy={zone:[ALLOW]}
                    lan.check_policy([row],1053,live=[(dev,row['addr']),(dev,'10.93.2.12/32')])
        for dev in ('', 'br+', '+', 'br2@if8', 'br 2', 'br/2', 'a'*16, '.', '..'):
            with self.subTest(dev=dev),self.assertRaises(ValueError):
                lan.zone(dev,[['-i',dev,'-j',INTERNAL]])

    def test_prefix_order_and_comments_do_not_confuse_br2_and_br20(self):
        def jump(dev,zone):
            return ['-i',dev,'-j',zone]
        wan='UBIOS_WAN_LOCAL_USER'
        direct=jump('br2',CUSTOM)
        for prefix in ('br20','br20+','br12+','tlprt+','wgclt+','wgsts+','eth0.2','bond0+'):
            self.assertEqual(lan.zone('br2',[jump(prefix,wan),direct]),CUSTOM)
        self.assertEqual(lan.zone('br2',[direct,jump('br+',wan)]),CUSTOM)
        self.assertEqual(lan.zone('br2',[jump('br+',CUSTOM),direct]),CUSTOM)
        for earlier in (jump('br+',wan),jump('br2+',INTERNAL),jump('+',INTERNAL),
                        ['-i','br2','-p','udp','-j',wan],['!','-i','br0','-j',wan],
                        ['-j','RETURN'],direct):
            with self.subTest(earlier=earlier),self.assertRaises(ValueError):
                lan.zone('br2',[earlier,direct])
        for bad in ([jump('br+',INTERNAL)], [jump('br2',wan)], [jump('br2','UBIOS_VPN_LOCAL_USER')],
                    [jump('br20',CUSTOM)], [direct,jump('br2',INTERNAL)]):
            with self.assertRaises(ValueError):lan.zone('br2',bad)
        for comment in ('"Guest Wi-Fi 2"','"-i br2 -j UBIOS_WAN_LOCAL_USER"','"Cámara · 1"'):
            lines=[lan.tokens(f'-A {lan.HOOK} -i br2 -m comment --comment {comment} -j {CUSTOM}')]
            self.assertEqual(lan.zone('br2',lan.rules('filter',lan.HOOK,lines)),CUSTOM)

    def test_client_selectors_remain_ahead_of_both_grants(self):
        row=self.rows[0]
        for kind,flags in [('hash:mac','src'),('hash:ip','src'),('hash:net','src'),
                           ('bitmap:ip','src'),('hash:ip,mac','src,src'),
                           ('bitmap:ip,mac','src,src'),('hash:ip,ip','src,dst'),
                           ('hash:net,net','src,dst')]:
            with self.subTest(kind=kind),patch.object(lan,'command',return_value=f'Name: group_2\nType: {kind}\n') as cmd:
                for proto in ('tcp','udp'):
                    rule=f'-m set --match-set group_2 {flags} -m conntrack --ctstate NEW -j DROP'
                    entries=[rule.split(),f'-p {proto} --dport 53 -j ACCEPT'.split(),['-j','DROP']]
                    self.assertEqual(lan.dns_access(row,lan.parse_row(row),1053,proto,entries),3)
                cmd.assert_called_with('ipset','list','group_2','-terse')
        mac='-m mac --mac-source 02:00:00:ba:be:12'
        self.policy[INTERNAL]=[mac+' -j DROP',ALLOW]
        lan.check_policy(self.rows,1053)
        with patch.object(lan,'set_type',return_value='hash:ip'):
            self.policy[INTERNAL]=[mac+' -m set --match-set group_2 dst -j DROP',ALLOW]
            lan.check_policy(self.rows,1053)
            changed=dict(row,target='10.93.1.1')
            with self.assertRaisesRegex(ValueError,'DNS deny'):
                lan.dns_access(changed,lan.parse_row(changed),1053,'udp')

    def test_unverified_guard_selectors_never_grant_dns_or_leak_details(self):
        key='test_group_35'
        for output in ('', 'Name: other\nType: hash:ip\n',f'Name: {key}\nType: bitmap:port\n',
                       f'Name: {key}\nType: hash:ip,port\n',f'Name: {key}\nType: hash:ip\nType: hash:mac\n'):
            with self.subTest(output=output),patch.object(lan,'command',return_value=output):
                self.policy[INTERNAL]=[f'-m set --match-set {key} src -j DROP',ALLOW]
                with self.assertRaisesRegex(ValueError,'address set') as failure:
                    lan.check_policy(self.rows[:1],1053)
                self.assertNotIn(key,str(failure.exception))
        with patch.object(lan,'command',side_effect=RuntimeError) as cmd:
            for name in ('-help','..','invalid/key','a'*32):
                self.assertEqual(lan.set_type(name),'')
            cmd.assert_not_called()
            self.assertEqual(lan.set_type(key),'')
        mac='-m mac --mac-source 02:00:00:ba:be:12'
        for rule in (mac+' -p tcp --dport 53',mac+' -p udp --dport 1053',
                     mac+' -m conntrack --ctstate DNAT','! '+mac,mac[:-1]):
            self.policy[INTERNAL]=[rule+' -j DROP',ALLOW]
            with self.assertRaisesRegex(ValueError,'MAC') as failure:
                lan.check_policy(self.rows[:1],1053)
            self.assertNotIn('02:00:',str(failure.exception))

    def test_internal_custom_and_all_six(self):
        self.policy[INTERNAL]=[
            '-m set --match-set UBIOS_quarantine src -j NFLOG',
            '-m set --match-set UBIOS_quarantine src -m comment --comment "device guard" -j DROP',
            '-s 10.93.7.0/24 -j DROP','-i br3+ -j DROP','-d 10.93.1.1/32 -j DROP',
            '-p tcp -m tcp --dport 443 -j REJECT --reject-with tcp-reset',
            '-p udp -m multiport --dports 10:52,54:1053,1055 -j DROP',
            '-p icmp -j DROP',ALLOW]
        for rows in (self.rows[1:2],self.rows[:1],self.rows):
            lan.check_policy(rows,1054)

    def test_internal_fourth_rule_keeps_client_quarantine_in_place(self):
        guard = '-m set --match-set UBIOS_isolation src'
        first = ['-m set --match-set UBIOS_blocked src -j NFLOG',
                 '-m set --match-set UBIOS_blocked src -j DROP',guard+' -j NFLOG']
        for rule in (guard+' -m state --state NEW -j DROP',
                     '-i br0 '+guard+' -m conntrack --ctstate NEW,ESTABLISHED -j DROP',
                     '-m state --state NEW '+guard+' -j REJECT --reject-with icmp-port-unreachable',
                     guard+' -p tcp -j REJECT --reject-with tcp-reset',
                     guard+' -p tcp -m tcp --dport 443 -j DROP'):
            with self.subTest(rule=rule):
                self.policy[INTERNAL]=first+[rule,ALLOW]
                for rows in (self.rows[:1],self.rows[1:2],self.rows):
                    lan.check_policy(rows,1054)
        # A scoped grant must be inserted after all guards, never above them.
        entries=[r.split() for r in first+[guard+' -m state --state NEW -j DROP',
                                           '-p udp --dport 53 -j ACCEPT','-j DROP']]
        row=self.rows[0]
        self.assertEqual(lan.dns_access(row,lan.parse_row(row),1054,'udp',entries),6)

    def test_guard_does_not_exempt_port_destination_or_ambiguous_policies(self):
        guard='-m set --match-set UBIOS_isolation src'
        for rule in (guard+' -p udp --dport 53 -j DROP',guard+' -p tcp --dport 1054 -j DROP',
                     guard+' -d 10.93.0.1 -j DROP',guard+' -m conntrack --ctstate DNAT -j DROP',
                     guard+' -m state --state NEW,INVALID2 -j DROP',guard+' -m state --state -j DROP',
                     guard+' -m state ! --state NEW -j DROP',guard+' -j USER_DENY',
                     guard+' -m set --match-set UBIOS_permitted dst -j DROP',
                     guard+' -m state --state NEW -m state --state NEW -j DROP',
                     '-m set --match-set UBIOS_q src,dst -m state --state NEW -j DROP',
                     '-m set --match-set UBIOS_q dst -m state --state NEW -j DROP',
                     '-m set ! --match-set UBIOS_q src -j DROP',
                     '-m state --state NEW -j DROP','-m comment --comment "Device Guard" -j DROP'):
            self.policy[INTERNAL]=['-j LOG']*3+[rule,ALLOW]
            with self.subTest(rule=rule),self.assertRaisesRegex(ValueError,'deny policy.*br0.*rule 4'):
                lan.check_policy(self.rows,1054,apply=True)

    def test_a_real_or_uncertain_deny_blocks_the_entire_selection_before_writes(self):
        for rule in ('-j DROP','-p 6 --dport 53 -j DROP','-p 17 --dport 1054 -j REJECT',
                     '-p tcp -m multiport --dports 443,1054:1200 -j DROP',
                     '-p udp --dport 1:53 -j DROP','-i br+ -j DROP','-s 10.93.5.33 -j DROP',
                     '-d 10.93.5.1 -j REJECT','-m set --match-set UBIOS_dynamic dst -j DROP',
                     '-m set --match-set UBIOS_q src -p tcp --dport 53 -j DROP',
                     '-m set --match-set external src -j DROP','! -s 10.93.9.0/24 -j DROP',
                     '-p tcp -m tcp ! --dport 443 -j DROP','-m unknown --dport 443 -j DROP',
                     '-p udp -m multiport --dports 8,foo -j DROP','-p tcp --dport 99:2 -j DROP',
                     '-p tcp --dport 65536 -j DROP','-p udp --dport 80 --dport 443 -j DROP',
                     '-p tcp --dport -j DROP','-j FOREIGN','-g CUSTOM','-j RETURN'):
            with self.subTest(rule=rule):
                self.policy[CUSTOM]=[rule,ALLOW]
                with self.assertRaisesRegex(ValueError,'deny policy.*rule 1'):
                    lan.check_policy(self.rows,1054,apply=True)

    def test_single_client_and_shared_listener(self):
        self.policy[INTERNAL]=['-s 10.93.0.7/32 -j DROP',ALLOW]
        lan.check_policy([dict(self.rows[0],src='10.93.0.8/32')],1054)
        with self.assertRaisesRegex(ValueError,'deny policy'):lan.check_policy(self.rows,1054)
        self.policy[INTERNAL]=[ALLOW]
        (lan.D/'address').write_text(self.rows[0]['addr'])
        shared=[dict(r,target='10.93.0.1') for r in self.rows]
        for destination in ('10.93.0.1','10.93.5.1'):
            self.policy[CUSTOM]=[f'-d {destination} -j DROP',ALLOW]
            with self.assertRaisesRegex(ValueError,'deny policy'):
                lan.check_policy(shared,1054,apply=True)

    def test_only_equivalent_direct_dns_grants_are_accepted(self):
        for proto,num in [('udp','17'),('tcp','6')]:
            for spec in (f'-p {num} --dport 53',f'-p {proto} -m {proto} --destination-port 53',
                         f'-p {proto} -m multiport --dports 53'):
                with self.subTest(spec=spec):
                    self.assertEqual(lan.privilege(INTERNAL,proto,[(spec+' -j ACCEPT').split()]),2)
            for spec in (f'-p {proto} -m tcp --dport 52',f'-p {proto} -m multiport --dports 53,5353',
                         f'-p {proto} -s 10.93.0.0/24 --dport 53',f'-p {proto} ! --dport 53',
                         f'-p {proto} -m set --match-set local src --dport 53'):
                with self.subTest(spec=spec),self.assertRaises(ValueError):
                    lan.privilege(INTERNAL,proto,[(spec+' -j ACCEPT').split()])

    def test_no_inferred_grant_or_early_jump(self):
        for grant in ([],['-s 10.93.0.0/24 -j ACCEPT'],['-p udp -m udp --dport 53 -j ACCEPT']):
            self.policy[INTERNAL]=['-p tcp --dport 443 -j DROP']+grant
            with self.assertRaisesRegex(ValueError,'Missing direct'):lan.check_policy(self.rows,1054)
        grants=['-p '+p+' -m '+p+' --dport 53 -j ACCEPT' for p in lan.PROTOS]
        entries=[x.split() for x in ['-p tcp --dport 443 -j DROP',*grants,'-j DROP']]
        row=self.rows[0]
        for i,p in enumerate(lan.PROTOS):
            self.assertEqual(lan.dns_access(row,lan.parse_row(row),1054,p,entries),3+i)

    def test_edit_preflights_new_selection_while_current_networks_stay_active(self):
        old=json.dumps(self.rows[1:2])
        lan.FILE.write_text(old)
        (lan.D/'address').write_text(self.rows[0]['addr'])
        (lan.D/'extra-lans').write_text(' '.join(r['addr'] for r in self.rows[1:]))
        (lan.D/'ports.conf').write_text('1054 13000 13443')
        args=[r['addr']+'='+r['src'] for r in self.rows]
        with patch.object(lan,'check_policy') as active:
            self.policy[INTERNAL]=['-p tcp --dport 1054 -j DROP',ALLOW]
            with self.assertRaisesRegex(ValueError,'TCP DNS deny policy.*br0'):
                lan.main('verify',*args)
            active.assert_called_once_with(self.rows[1:2],1054,verify=True)
            self.policy[INTERNAL]=['-p tcp --dport 443 -j DROP',ALLOW]
            lan.main('verify',*args)
        self.assertEqual(lan.FILE.read_text(),old)
