"""Read-only app screens can overlap a scheduled recovery check."""
from contextlib import redirect_stdout
import fcntl
import io
import json
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

import ucg
import wizard as w

BUSY = b'ERROR: Another operation is in progress\n'


class BusyViews(unittest.TestCase):
    def setUp(self):
        manager = (ucg.ROOT/'gateway/manage').read_text()
        self.lock = manager[manager.index('lock() {'):manager.index('owned() {')]
        self.incomplete = manager[manager.index('dns_incomplete() {'):manager.index('dns_recover_change() {')]
        self.assertIn('lock "$1"\n        startup_check local stopliga', manager)
        self.assertIn('lock "$1"\n        startup_check local movistar', manager)
        self.assertIn('ipv6-info|ipv6-apply) lock "$1";', manager)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'test.lock'
        self.data = self.path.parent/'data'
        self.data.mkdir()
        self.lock = self.lock.replace('/run/ucg-fiber.lock', '"$test_lock"')

    def command(self, operation, mock=''):
        code = ('set -eu\ntest_lock=$1\nD=$2\nshift 2\ndie() { exit 1; }\n'
                + mock + self.incomplete + self.lock + 'lock "$@"\n')
        return ['bash', '-c', code, 'test', self.path, self.data, operation]

    def test_wait_only_for_status(self):
        for operation in ('stopliga-info','stopliga-status','movistar-info','ipv6-info','ipv6-apply','stopliga-sync',
                          'stopliga-edit','stopliga-clear','stopliga-options','movistar-edit',
                          'movistar-clear','movistar-check','technitium-info','zerotier-info','beta-run','update','rollback',''):
            with self.subTest(operation=operation):
                args = self.command(operation,'flock() { echo "$*"; }\n')
                actual = sp.run(args, text=True, capture_output=True, check=True, timeout=3)
                self.assertEqual(actual.stderr, '')
                can_wait = operation in ('stopliga-info','stopliga-status','movistar-info','ipv6-info','technitium-info','zerotier-info')
                self.assertEqual(actual.stdout.strip(), '-w 8 9' if can_wait else '-n 9')

    def test_interrupted_dns_change_requires_repair_even_with_a_free_lock(self):
        for name in ('ipv6-pending','dns-previous','dns-accepted'):
            for symlink in (False, True):
                with self.subTest(name=name, symlink=symlink):
                    marker = self.data/name
                    if symlink:marker.symlink_to('missing')
                    else:marker.touch()
                    try:
                        for operation in ('ipv6-info','ipv6-apply','repair'):
                            args = self.command(operation,'flock() { return 0; }\n')
                            result = sp.run(args, capture_output=True, timeout=3)
                            self.assertEqual(result.stderr, b'')
                            self.assertEqual(result.returncode, 0 if operation=='repair' else 1)
                    finally:
                        marker.unlink()

    @unittest.skipUnless(shutil.which('flock'), 'Real advisory lock requires flock')
    def test_reader_waits_then_continues_and_writer_fails_without_queuing(self):
        for reader,writer in (('stopliga-info','stopliga-edit'), ('ipv6-info','ipv6-apply')):
            with self.subTest(reader=reader),self.path.open('w') as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                self.assertEqual(sp.run(self.command(writer), timeout=2).returncode, 1)
                with sp.Popen(self.command(reader)) as child:
                    try:
                        with self.assertRaises(sp.TimeoutExpired):
                            child.wait(timeout=.2)
                    finally:
                        fcntl.flock(f, fcntl.LOCK_UN)
                    self.assertEqual(child.wait(timeout=2), 0)

    def test_failed_queries_do_not_close_menu_leak_output_or_request_a_new_key(self):
        for action in ('stopliga-info','movistar-info'):
            for error in (BUSY, b'private response', None):
                stop = action.startswith('stopliga')
                failure = sp.CalledProcessError(1, [], stderr=error) if error else sp.TimeoutExpired([], 30)
                outcome = (dict(return_value=sp.CompletedProcess([],1,b'',error)) if error and stop
                           else dict(side_effect=failure))
                with self.subTest(action=action, error=error), redirect_stdout(io.StringIO()) as out, \
                        patch.object(w,'maintenance_choice',return_value=('View',action,'')), \
                        patch.object(w.sp, 'run' if stop else 'check_output', **outcome) as cmd, \
                        patch.object(w,'stopliga_key') as key:
                    self.assertIsNone(w.maintenance([],None,None,''))
                    cmd.assert_called_once()
                    key.assert_not_called()
                    view = out.getvalue()
                    self.assertNotIn('private response', view)
                    self.assertNotIn('the key', view)
                    self.assertIn('busy' if error==BUSY else 'Could not read' if error else 'too long', view)

    def test_busy_sync_is_never_replayed(self):
        with redirect_stdout(io.StringIO()) as out, patch.object(w,'actions',return_value=True), \
                patch.object(w,'maintenance_choice',return_value=('Sync','stopliga-sync','')), \
                patch.object(w.sp,'run',return_value=sp.CompletedProcess([],1,b'',BUSY)) as cmd:
            w.maintenance([],None,None,'')
            cmd.assert_called_once()
            self.assertIn('busy',out.getvalue())

    def test_incomplete_app_reports_return_without_confirming_or_printing_private_data(self):
        private='PRIVATE_TEST_VALUE'
        extra={
            'stopliga-clear':dict(settings={'clients':[private]},revision='a'*64,route=None),
            'netbird-role':dict(state='ready',server='https://example.org/?key='+private,
                                routing=False,status='Connected',revision='a'*32),
            'movistar-clear':dict(settings=None,mode='active',revision=private),
            'ts-info':dict(hostname=private),
        }
        for action,data in extra.items():
            for body in (b'',b'null',b'{}',b'{',json.dumps(data).encode()):
                with self.subTest(action=action,body=body),redirect_stdout(io.StringIO()) as out, \
                        patch.object(w,'maintenance_choice',return_value=('View',action,'')), \
                        patch.object(sp,'run',return_value=sp.CompletedProcess([],0,body,b'')) as cmd, \
                        patch.object(w,'actions') as confirm,patch.object(w,'stopliga_key') as key:
                    w.maintenance([],lambda op:ucg.execute([],op),None,'')
                    self.assertIn('Could not read',out.getvalue())
                    self.assertNotIn(private,out.getvalue())
                    cmd.assert_called_once()
                    confirm.assert_not_called()
                    key.assert_not_called()

    def test_disconnected_or_interrupted_app_read_is_not_replayed(self):
        for action in ('stopliga-info','netbird-info','movistar-info','ts-info'):
            for interrupted in (True,False):
                def read(cmd,**kwargs):
                    if interrupted:raise KeyboardInterrupt
                    result=sp.CompletedProcess(cmd,255,b'',b'private response')
                    if kwargs.get('check'):result.check_returncode()
                    return result
                with self.subTest(action=action,interrupted=interrupted),redirect_stdout(io.StringIO()) as out, \
                        patch.object(w,'maintenance_choice',return_value=('View',action,'')), \
                        patch.object(sp,'run',side_effect=read) as cmd:
                    ssh=['ssh','gateway']
                    with self.assertRaises(KeyboardInterrupt if interrupted else sp.CalledProcessError) as err:
                        w.maintenance(ssh,lambda op:ucg.execute(ssh,op),None,'')
                    if not interrupted:self.assertEqual(err.exception.returncode,255)
                    self.assertNotIn('private response',out.getvalue())
                    cmd.assert_called_once()

    def test_app_prefix_alone_does_not_make_an_error_safe_to_display(self):
        for app in ('NetBird','StopLiga'):
            failure=sp.CompletedProcess([],1,b'',(app+' · private response').encode())
            with self.subTest(app=app),redirect_stdout(io.StringIO()) as out, \
                    patch.object(w,'maintenance_choice',return_value=('View',app.lower()+'-info','')), \
                    patch.object(sp,'run',return_value=failure) as cmd:
                w.maintenance([],None,None,'')
                self.assertNotIn('private response',out.getvalue())
                cmd.assert_called_once()
