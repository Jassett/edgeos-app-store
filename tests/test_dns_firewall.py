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
        for key,value in [('D',root),('FILE',root/'lan.json'),
                          ('available',lambda:self.live),('ipt',self.iptables)]:
            p=patch.object(lan,key,value)
            p.start()
            self.addCleanup(p.stop)

    def test_changed_interfaces_rejected_before_first_write(self):
        lan.check_policy(self.rows[:1],1054,live=self.live+[('br80','172.29.2.1/24')])
        for extra in [('br0','172.29.2.1/24'),('br80','10.93.0.65/26')]:
            with self.subTest(extra=extra),self.assertRaisesRegex(ValueError,'LAN or its zone'):
                lan.check_policy(self.rows[:1],1054,live=self.live+[extra])

    def iptables(self,table,*args,**kwargs):
        if args[0]=='-C' and kwargs.get('absent'):return None
        self.assertEqual(args[0],'-S','preflight must never change firewall rules')
        if table=='nat':return '-A PREROUTING -j UBIOS_PREROUTING_JUMP\n'
        self.assertEqual(table,'filter')
        entries=[(lan.HOOK,f"-i {r['dev']} -j {r['zone']}") for r in self.rows]
        entries.extend((zone,rule) for zone,rules in self.policy.items() for rule in rules)
        return ''.join(f'-A {chain} {rule}\n' for chain,rule in entries
                       if len(args)==1 or chain==args[1])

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
