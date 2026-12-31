"""Offline checks for the exact Technitium adapter. No privileges or real DNS traffic."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch, call

import technitium_beta as check

# Each independent beta is a zipapp with its own generic module names.
# Keep these imports separate from the ZeroTier test process.
with patch.dict(sys.modules), patch.object(sys, 'path', [str(check.ci.ROOT/'beta/technitium'),
                                                         str(check.ci.ROOT/'gateway'), *sys.path]):
    for module in ('policy','manager','supervisor','worker','lan'):
        sys.modules.pop(module,None)
    import manager as app
    import policy as p
    import supervisor as watch
    import worker
    import lan

ROW = dict(dev='br5',addr='192.168.65.1/24',src='192.168.65.0/24',zone='UBIOS_LAN_LOCAL_USER')
V6 = dict(dev='br5',address='fdab:12:34::1/64')
OTHER = dict(dev='br7',addr='172.22.66.1/24',src='172.22.66.0/24',zone='UBIOS_CUSTOM7_LOCAL_USER')
ID = '1234567890abcdef'


class Archive(unittest.TestCase):
    def test_exact_package(self):
        tag, assets = check.sources()
        name, body, pin = check.builder.build()
        self.assertEqual('technitium-v'+p.VERSION,tag)
        self.assertEqual(assets[name],body)
        self.assertEqual(hashlib.sha256(body).hexdigest(),pin)
        self.assertEqual((pin+'  '+name+'\n').encode(),assets[name+'.sha256'])

    def test_wrong_tags_stable_releases_and_wrong_bytes(self):
        tag, assets = check.sources()
        def asset(index,entry):
            key, data=entry
            return dict(name=key,id=index,state='uploaded',size=len(data),
                        digest='sha256:'+hashlib.sha256(data).hexdigest(),
                        browser_download_url=check.ci.notes.REPO+'/releases/download/'+tag+'/'+key)
        release=dict(tag_name=tag, prerelease=True, draft=False,body='Beta notes',
                     assets=[asset(*e) for e in enumerate(assets.items())])
        def read(path, binary):
            return list(assets.values())[int(path.split('/')[-1])] if binary else json.dumps(release)
        check.published(tag,assets,read)
        for changes in (dict(prerelease=False),dict(draft=True),dict(tag_name='v1.0.0'),dict(body='')):
            with self.assertRaises(ValueError):
                check.published(tag,assets,lambda *_:json.dumps(dict(release,**changes)))
        with self.assertRaises(ValueError):
            check.published(tag,assets,lambda a,b:b'wrong' if b else read(a,b))

    def test_no_symlinks_or_parent_paths_in_vendor_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            for i,(name,kind) in enumerate((('../outside',tarfile.REGTYPE),('/outside',tarfile.REGTYPE),
                                           ('link',tarfile.SYMTYPE),('fifo',tarfile.FIFOTYPE),
                                           ('hard',tarfile.LNKTYPE))):
                with tarfile.open(folder/'archive','w:gz') as f:
                    item=tarfile.TarInfo(name)
                    item.type=kind
                    f.addfile(item)
                with self.assertRaises(ValueError):
                    app.extract(folder/'archive',folder/str(i))
            self.assertFalse((folder/'outside').exists())

    def test_reserve_memory_for_unifi_and_reject_small_machines(self):
        with patch.object(app,'system_capacity',return_value=(2048,1024)) as memory:
            self.assertEqual(app.capacity(),384)
            memory.return_value=(2048,576)
            self.assertEqual(app.capacity(),272)
            memory.return_value=(2887,573)
            self.assertEqual(app.capacity(),208)
            memory.return_value=(2887,544)
            self.assertEqual(app.capacity(),192)
            for memory.return_value in ((2048,495),(900,900),(4096,617),(2887,543)):
                with self.assertRaises(ValueError):app.capacity()


    def test_capacity_bounded_retries_only_recover_when_the_reserve_fits(self):
        with patch.object(app,'system_capacity',side_effect=[(2887,526),(2887,544)]), \
             patch.object(app.time,'sleep') as sleep:
            self.assertEqual(app.capacity(retry=True),192)
            sleep.assert_called_once_with(2)
        with patch.object(app,'system_capacity',return_value=(2887,543)),patch.object(app.time,'sleep') as sleep:
            with self.assertRaisesRegex(p.Refused,'544 MiB.*543 MiB'):
                app.capacity(retry=True)
            self.assertEqual(sleep.call_count,10)
            sleep.reset_mock()
            with self.assertRaises(p.Refused):
                app.capacity()
            sleep.assert_not_called()
        with patch.object(app,'system_capacity',return_value=(2887,412)),patch.object(app.time,'sleep') as sleep:
            with self.assertRaises(p.Refused):
                app.capacity(retry=True)
            sleep.assert_not_called()

    def test_capacity_respects_parent_limit_and_ignores_swap(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(lan,'SLICE',Path(tmp)), \
             patch.object(lan,'MEMINFO',Path(tmp)/'mem'):
            lan.MEMINFO.write_text("MemTotal: 4194304 kB\nMemAvailable: 3145728 kB\nSwapFree: 9999999 kB\n")
            (lan.SLICE/'memory.max').write_text('max')
            self.assertEqual(app.system_capacity(),(4096,3072))
            (lan.SLICE/'memory.max').write_text(str(2048*lan.MIB))
            (lan.SLICE/'memory.current').write_text(str(1500*lan.MIB))
            self.assertEqual(app.system_capacity(),(2048,548))
            self.assertEqual(app.capacity(),240)
            (lan.SLICE/'memory.current').write_text(str(2000*lan.MIB))
            with self.assertRaises(p.Refused):app.capacity()

    def test_beta_supervisor_owns_only_its_local_probe(self):
        expected = lan.probe
        def verify():
            self.assertIs(lan.probe,p.both)
            raise OSError('exit')
        with patch.object(watch,'watch_loop',side_effect=verify),self.assertRaises(OSError):
            watch.watch()
        self.assertIs(lan.probe,expected)


class Usage(unittest.TestCase):
    def test_only_active_unit_memory_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(lan,'SLICE',Path(tmp)):
            self.assertIsNone(app.memory_usage(ID))
            group=Path(tmp)/(p.unit(ID)+'.service')
            group.mkdir()
            (group/'memory.current').write_text(str(77*lan.MIB+1))
            (group/'memory.max').write_text(str(192*lan.MIB))
            self.assertEqual(app.memory_usage(ID),{'used':78,'limit':192})
            for value in ('max','-5','invalid',str(400*lan.MIB)):
                (group/'memory.max').write_text(value)
                self.assertIsNone(app.memory_usage(ID))


class Scope(unittest.TestCase):
    def test_lan_selection_cannot_include_guest_alias_or_foreign_prefix(self):
        p.selected([ROW,OTHER],[V6])
        for rows,v6 in (([ROW,ROW],[]),([dict(ROW,zone='UBIOS_GUEST_LOCAL_USER')],[]),
                        ([dict(ROW,src='192.168.65.8/32')],[]),([dict(ROW,dev='tun0')],[]),
                        ([dict(ROW,target='192.168.65.1')],[]),([ROW],[dict(V6,dev='br4')]),
                        ([ROW],[dict(V6,address='fd27:dc9:481::1/64')])):
            with self.assertRaises(ValueError):p.selected(rows,v6)

    def test_prefix_delegation_never_expands_a_saved_selection(self):
        with patch.object(lan,'ipv6_inventory') as inventory:
            for address,reason in (('fdab:12:35::1/64','ready'),(V6['address'],'conflict'),('','unavailable')):
                inventory.return_value=dict(networks=[dict(V6,address=address,reason=reason)])
                self.assertEqual(app.restored_ipv6([ROW],[V6]),[])
            inventory.return_value=dict(networks=[dict(V6,reason='ready')])
            self.assertEqual(app.restored_ipv6([ROW],[V6]),[V6])

    def test_no_dns_owner_can_start_both_apps_at_once(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(p,'STORE',Path(tmp)):
            (p.STORE/'lan-paused.json').touch()
            self.assertTrue(p.free_dns())
            for key in ('lan.json','scope','lan6.json','tsdns.json','dns-previous','dns-accepted','ipv6-pending'):
                item=p.STORE/key
                item.symlink_to(p.STORE/'unresolved')
                self.assertFalse(p.free_dns())
                item.unlink()

    def test_only_empty_or_loopback_namespaces(self):
        lo=dict(ifname='lo',ifindex=1,flags=['LOOPBACK'],operstate='DOWN',addr_info=[])
        tunnel=dict(ifname='ip_vti0',flags=[],operstate='DOWN',addr_info=[],linkinfo=dict(info_kind='vti'))
        boot=dict(lo, flags=['LOOPBACK','UP'],operstate='UNKNOWN',addr_info=[dict(local='127.0.0.1')])
        self.assertTrue(worker.isolated([lo,tunnel],boot=False))
        self.assertTrue(worker.isolated([boot,tunnel],boot=True))
        self.assertFalse(worker.isolated([boot],boot=False))
        self.assertFalse(worker.isolated([dict(boot,addr_info=[dict(local='192.168.65.1')])],boot=True))
        for unexpected in (dict(tunnel,ifname='br5'),dict(tunnel,master='bridge'),
                           dict(tunnel,flags=['UP']),dict(tunnel,addr_info=[dict(local='::1')]),
                           dict(tunnel,linkinfo={'info_kind':'veth'})):
            self.assertFalse(worker.isolated([lo,unexpected],boot=False))

    def test_dashboard_first_lan_only_no_wildcard_or_plain_http(self):
        for v6 in ([],[V6]):
            args=worker.transport([ROW,OTHER],v6,'wanlab')
            hosts=[args[i+1] for i,key in enumerate(args) if key in ('-t','-u')]
            self.assertEqual([x for x in hosts if x.endswith('/15443')],['127.0.0.1/15443','192.168.65.1/15443'])
            self.assertFalse(any('0.0.0.0' in x or '/5380' in x or '/53' in x for x in hosts))
            self.assertEqual(bool(v6), any('[' in x for x in hosts))
            self.assertIn('--no-map-gw',args)
            self.assertIn('--no-dhcp',args)

    def test_isolated_firewall_allows_only_required_sources_and_public_egress(self):
        table=worker.firewall([ROW,OTHER],[V6],['192.168.65.1','fdab:12:34::1'],4).decode()
        self.assertIn('INPUT DROP',table)
        self.assertIn('OUTPUT DROP',table)
        self.assertIn('FORWARD DROP',table)
        self.assertIn(ROW['src']+' -p tcp --dport 15443',table)
        self.assertNotIn(OTHER['src']+' -p tcp --dport 15443',table)
        self.assertIn(OTHER['src']+' -p udp --dport 8053',table)
        self.assertNotIn('--dport 5380',table)
        for dest in ('192.168.65.1',*worker.NON_PUBLIC):
            self.assertLess(table.index('OUTPUT -d '+dest+' -j DROP'), table.index('OUTPUT -o uplink'))
        for line in worker.firewall([ROW],[V6],[],6).decode().splitlines():
            if 'OUTPUT -o uplink' in line:self.assertIn('-d 2000::/3',line)
            self.assertNotIn('15443',line)

    def test_guards_never_grant_access_and_preserve_unifi_policy(self):
        guards=list(watch.guards([ROW,OTHER]))
        self.assertEqual(len(guards),18)
        for table,parent,args in guards:
            self.assertEqual((table,parent,args[-1]),('filter','INPUT','DROP'))
            self.assertNotIn('ACCEPT',args)
            self.assertTrue(args[-3].startswith('uas-td-'))
        self.assertEqual(len({r[2][-3] for r in guards}),len(guards))
        with patch.object(watch,'delete') as delete:
            watch.drop_guards([ROW])
            self.assertEqual(delete.call_count,20)
            delete.assert_any_call(watch.spare(guards[0]))

    def test_listener_inventory_requires_fallback_and_rejects_wildcards(self):
        records=[f'{proto} UNCONN 0 0 {host} *:*' for proto in ('tcp','udp')
                 for host in ('192.168.65.1:53','127.0.0.1:8053','192.168.65.1:8053')]
        with patch.object(watch,'run',return_value='\n'.join(records)) as run:
            watch.native4([ROW],listening=True)
            for changed in (records[1:],records[:-1],[*records,'udp UNCONN 0 0 0.0.0.0:8053 *:*']):
                run.return_value='\n'.join(changed)
                with self.assertRaises(ValueError):watch.native4([ROW],listening=True)

    def test_exact_flow_cleanup_only_for_selected_udp_dns(self):
        with patch.object(lan.sp,'run') as command:
            command.return_value.returncode=0
            watch.retire4([ROW],8053)
            args=command.call_args.args[0]
            self.assertEqual(args[:6],['conntrack','-D','-f','ipv4','-p','udp'])
            self.assertEqual(args[args.index('--orig-src')+1],ROW['src'])
            self.assertEqual(args[args.index('--orig-port-dst')+1],'53')
            self.assertEqual(args[args.index('--reply-port-src')+1],'8053')
            self.assertNotIn('-F',args)

    def test_scoped_repair_displaces_only_native_flows_on_repaired_lan(self):
        rows=[ROW,OTHER]
        checks=[]
        def verify(batch,port,**kwargs):
            self.assertEqual(batch,rows)
            checks.append(port)
            if len(checks)==3 and 'attached' in kwargs:
                kwargs['attached'].append(OTHER)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ,{}))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            for name in ('guard4','native4','both','heartbeat','wait_for_change','write'):
                stack.enter_context(patch.object(watch,name))
            stack.enter_context(patch.object(watch,'service_id',return_value=ID))
            stack.enter_context(patch.object(watch,'active',return_value=1900))
            stack.enter_context(patch.object(watch,'snapshot',return_value=(rows,[])))
            stack.enter_context(patch.object(watch,'eligible',side_effect=[True]*4+[False]))
            stack.enter_context(patch.object(lan,'available',return_value=[]))
            stack.enter_context(patch.object(lan,'check_policy',side_effect=verify))
            retire=stack.enter_context(patch.object(watch,'retire4'))
            watch.watch_loop()
            self.assertEqual(retire.call_args_list,[call(rows,53),call([OTHER],53)])


class DNS(unittest.TestCase):
    def simulate(self,host,tcp,*,positive=False,modify=lambda b:b):
        data=io.BytesIO()
        with patch.object(socket,'socket') as create:
            sock=create.return_value.__enter__.return_value
            def reply(query):
                query=query[2:] if tcp else query
                v6=':' in host
                expected=p.CONTROL[v6] if positive else ('::' if v6 else '0.0.0.0')
                ip=socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET,expected)
                answer=modify(query[:2]+bytes.fromhex('81800001000100000000')+query[12:]
                              +b'\xc0\x0c'+query[-4:]+struct.pack('!IH',60,len(ip))+ip)
                data.write((len(answer).to_bytes(2,'big') if tcp else b'')+answer)
                data.seek(0)
            sock.sendall.side_effect=reply
            sock.recv.side_effect=lambda n:data.read(min(n,2) if tcp else n)
            p.probe(host,p.PORT,tcp,positive=positive)
            sock.connect.assert_called_once_with((host,p.PORT))

    def test_both_families_tcp_fragmentation_and_udp(self):
        for host in ('127.0.0.1','::1'):
            for tcp in (False,True):
                for positive in (False,True):
                    self.simulate(host,tcp,positive=positive)
                    def literal(b):
                        owner=b.index(b'\xc0\x0c',12)
                        return b[:owner]+b[12:owner-4]+b[owner+2:]
                    self.simulate(host,tcp,positive=positive,modify=literal)
                    for corrupt in (lambda b:b[:-1], lambda b:b[:3]+b'\x83'+b[4:],
                                    lambda b:b[:2]+b'\x83'+b[3:],
                                    lambda b:b[:12]+b'\x00'+b[13:],
                                    lambda b:bytes((b[0]^1,))+b[1:],
                                    lambda b:b[:-1]+bytes([b[-1]^1])):
                        with self.assertRaises(ValueError):
                            self.simulate(host,tcp,positive=positive,modify=corrupt)

    def test_cannot_pass_with_an_unconditional_deny_or_bypass(self):
        with patch.object(p,'probe') as probe:
            p.both('::1',8053,True)
            self.assertEqual(probe.call_args_list,[call('::1',8053,True,positive=True),call('::1',8053,True)])

    def test_instant_exit_fallback_and_old_kernel_fallback(self):
        with (patch.object(os,'pidfd_open',create=True,side_effect=[ProcessLookupError,OSError]),
              patch.object(watch.time,'sleep') as sleep, patch.object(Path,'is_dir',return_value=False)):
            watch.wait_for_change(999,15)
            watch.wait_for_change(999,15)
            sleep.assert_not_called()

    def test_revive_only_a_silent_and_still_owned_resolver(self):
        with (patch.object(watch,'run') as command,patch.object(watch,'probe') as probe,
              patch.object(watch,'eligible',return_value=True) as enabled,
              patch.object(watch,'active',return_value=1900) as active):
            for error in (None,p.Refused('policy'),[TimeoutError(),None]):
                probe.side_effect=error
                self.assertFalse(watch.revive(ID,1900,True))
            probe.side_effect=TimeoutError()
            enabled.return_value=False
            self.assertFalse(watch.revive(ID,1900,False))
            enabled.return_value=True
            active.return_value=2000
            self.assertFalse(watch.revive(ID,1900,False))
            command.assert_not_called()
            self.assertTrue(watch.revive(ID,2000,True))
            command.assert_called_once_with('systemctl','--no-block','try-restart','uas-td-'+ID+'.service')

    def test_no_restart_while_paused_and_no_owner_mismatch(self):
        with (patch.object(app,'service_id',return_value=ID),patch.object(app,'authorize'),
              patch.object(os.path,'lexists',return_value=True),patch.object(app,'launch') as launch):
            app.dispatch(['recover'])
            launch.assert_not_called()
        with patch.object(p,'run',return_value='LoadState=loaded\nDescription=Another service\n'):
            with self.assertRaises(ValueError):p.active(ID)


if __name__ == '__main__':
    unittest.main()
