"""Private Tailscale ping, with no external packets or host changes."""
import os
from pathlib import Path
import socket
import subprocess as sp
import tempfile
import unittest
from unittest.mock import Mock, patch

from gateway import ts_options as ts


class Echo(unittest.TestCase):
    def test_numeric_addresses_only(self):
        for raw in ('192.0.2.3','2001:db8::1','127.0.0.1','::1'):
            self.assertEqual(ts.echo_target(raw.encode()+b'\n'),raw)
        self.assertEqual(ts.echo_target(b'::ffff:192.0.2.3\n'),'192.0.2.3')
        for raw in (b'',b'127.0.0.1',b'::1%lo\n',b'-c 9\n',b'example.org\n',b'0.0.0.0\n',
                    b'239.0.0.1\n',b'::\n',b'ff02::1\n',b'::ffff:224.0.0.1\n',
                    b'255.255.255.255\n',b'::1\n::1\n',b'::1\0\n',b'\xff\n',b'1'*58+b'\n'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                ts.echo_target(raw)

    def test_new_invocation_never_reuses_previous_unit(self):
        with patch.dict(os.environ,INVOCATION_ID='a'*32):
            a=ts.echo_unit()
        with patch.dict(os.environ,INVOCATION_ID='b'*32):
            self.assertNotEqual(a,ts.echo_unit())
        for bad in ('', 'bad.service', '0'*33, '../anything'):
            with patch.dict(os.environ,INVOCATION_ID=bad),self.assertRaises(ValueError):
                ts.echo_unit()

    def test_native_socket_needs_no_helper(self):
        with patch.object(socket,'socket',return_value=unittest.mock.MagicMock()),patch.object(ts,'run') as run:
            ts.prepare_echo()
            run.assert_not_called()

    def test_unit_permissions_and_lifecycle(self):
        unit=Path(ts.__file__).with_name('tailscale.service').read_text()
        self.assertIn('NoNewPrivileges=yes\nCapabilityBoundingSet=\n',unit)
        self.assertNotIn('CAP_NET_RAW',unit)
        self.assertIn('ExecStartPre=-/usr/bin/python3 -IBS',unit)
        self.assertIn('ExecStopPost=-/usr/bin/python3 -IBS',unit)
        with patch.dict(os.environ,LISTEN_PID='invalid'),self.assertRaises(ValueError):
            ts.serve_echo()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with patch.object(ts,'ECHO_DIR',root),patch.object(ts,'run') as run:
                ts.stop_echo()
                run.assert_not_called()
            # A ping invocation can never fall through to a manager action.
            link=root/'ping'
            link.symlink_to(Path(ts.__file__).with_name('manage').resolve())
            for args in (['remove'],['-c','2','-W','3','127.0.0.1'],
                         ['-c','1','-W','3','invalid;echo foo'],['-c','1','-W','3','::1','extra']):
                self.assertEqual(sp.run(['bash',str(link),*args],timeout=3).returncode,2)

    def test_relay_reports_only_real_success_and_limits_rate(self):
        for code in (0,1,2,-9):
            clients=[Mock() for _ in range(10)]
            listener=Mock()
            listener.accept.side_effect=[(v,None) for v in clients]
            for client in clients:
                client.recv.side_effect=[b'127.0.',b'0.1\n']
            def select(*args):
                if listener.accept.call_count<len(clients):return ([listener],[],[])
                tick.return_value+=6
                return ([],[],[])
            with patch.object(ts.time,'monotonic',return_value=1.0) as tick,patch.object(ts.sp,'Popen') as launch:
                launch.side_effect=lambda *a,**kw:Mock(pid=-1,returncode=code,poll=Mock(return_value=code))
                ts.echo_loop(listener,select)
                self.assertEqual(launch.call_count,8)
                self.assertEqual(launch.call_args.args[0],['/usr/bin/ping','-n','-c','1','-W','3','-w','3','127.0.0.1'])
                for i,client in enumerate(clients):
                    client.close.assert_called_once()
                    if code==0 and i<8:client.sendall.assert_called_once_with(b'1')
                    else:client.sendall.assert_not_called()

    def test_child_completion_wakes_relay_without_fixed_delay(self):
        client,listener=Mock(),Mock()
        listener.accept.return_value=(client,None)
        client.recv.return_value=b'::1\n'
        child=Mock(pid=1234,returncode=0)
        child.poll.side_effect=[None,0]
        def select(readers,w,x,delay):
            if not listener.accept.called:return [listener],[],[]
            if len(readers)==2:
                self.assertEqual(readers[1],54)
                self.assertGreater(delay,3)
                return [54],[],[]
            tick.return_value+=6
            return [],[],[]
        with patch.object(ts.time,'monotonic',return_value=1.0) as tick,patch.object(ts.sp,'Popen',return_value=child), \
                patch.object(os,'pidfd_open',create=True,return_value=54),patch.object(os,'close') as close:
            ts.echo_loop(listener,select)
            close.assert_called_once_with(54)
            client.sendall.assert_called_once_with(b'1')

    def test_stalled_hosts_are_bounded_and_do_not_report_success(self):
        clients=[Mock() for _ in range(6)]
        for client in clients:client.recv.return_value=b'::1\n'
        listener=Mock()
        listener.accept.side_effect=[(v,None) for v in clients]
        def select(*args):
            if listener.accept.call_count<len(clients):return ([listener],[],[])
            tick.return_value+=6
            return ([],[],[])
        with patch.object(ts.time,'monotonic',return_value=1.0) as tick,patch.object(ts.sp,'Popen') as launch:
            children=[Mock(pid=-1,returncode=-9,poll=Mock(return_value=None)) for _ in range(4)]
            launch.side_effect=children
            ts.echo_loop(listener,select)
            self.assertEqual(launch.call_count,4)
            for child in children:
                child.kill.assert_called_once()
                child.wait.assert_called_once()
            for client in clients:
                client.sendall.assert_not_called()
                client.close.assert_called_once()
