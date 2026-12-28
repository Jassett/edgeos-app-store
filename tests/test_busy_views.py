"""Read-only app screens can overlap a scheduled recovery check."""
from contextlib import redirect_stdout
import fcntl
import io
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
        self.assertIn('lock "$1"\n        startup_check local stopliga', manager)
        self.assertIn('lock "$1"\n        startup_check local movistar', manager)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'test.lock'
        self.lock = self.lock.replace('/run/ucg-fiber.lock', '"$test_lock"')

    def command(self, operation, mock=''):
        code = ('set -eu\ntest_lock=$1\nshift\ndie() { exit 1; }\n'
                + mock + self.lock + 'lock "$@"\n')
        return ['bash', '-c', code, 'test', self.path, operation]

    def test_wait_only_for_status_and_beta_preference(self):
        for operation in ('stopliga-info','stopliga-status','movistar-info','stopliga-sync',
                          'stopliga-edit','stopliga-clear','stopliga-options','movistar-edit',
                          'movistar-clear','movistar-check','beta-on','beta-off','beta-run','update','rollback',''):
            with self.subTest(operation=operation):
                args = self.command(operation,'flock() { echo "$*"; }\n')
                actual = sp.check_output(args, text=True, timeout=3).strip()
                can_wait = operation in ('stopliga-info','stopliga-status','movistar-info','beta-on','beta-off')
                self.assertEqual(actual, '-w 8 9' if can_wait else '-n 9')

    @unittest.skipUnless(shutil.which('flock'), 'Real advisory lock requires flock')
    def test_reader_waits_then_continues_and_writer_fails_without_queuing(self):
        with self.path.open('w') as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertEqual(sp.run(self.command('stopliga-edit'), timeout=2).returncode, 1)
            with sp.Popen(self.command('stopliga-info')) as child:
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
