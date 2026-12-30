"""Optional terminal sessions must never change the normal setup path."""
from contextlib import ExitStack, nullcontext, redirect_stdout
import hashlib
from io import StringIO
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch, Mock

import router
import selector
import ucg
import wizard


class TerminalMenu(unittest.TestCase):
    def test_explicit_alias_only_in_installed_menu(self):
        facts = ucg.Facts('arm64', {}, set(), True)
        for offline, saved, active in ((True, False, True), (False, False, True),
                                       (True, True, True), (True, False, False)):
            for alias in ('DOOM', ' iddqd ', '/doom', 'doomx', 'DooM'):
                play = Mock()
                facts.saved_only = saved
                terminal = (router.TERMINAL_KEYS, play) if active else None
                with self.subTest(alias=alias, offline=offline, saved=saved, active=active), \
                        patch.object(selector, 'keyboard', return_value=nullcontext(None)), \
                        patch('builtins.input', side_effect=[alias, 'q']), \
                        redirect_stdout(StringIO()) as output:
                    self.assertEqual(wizard.maintenance_choice(facts, offline, False, terminal=terminal)[1], 'exit')
                    exact = alias.strip().lower() in ('doom', 'iddqd')
                    self.assertEqual(play.call_count, int(offline and not saved and active and exact))
                    for key in router.TERMINAL_KEYS:
                        # A search is echoed back exactly as typed.
                        visible = output.getvalue().lower()
                        if alias.startswith('/'):
                            self.assertIn('apps  /  doom', visible)
                            visible = visible.replace('apps  /  doom', '')
                        self.assertNotIn(key, visible)

    def test_version_and_shell_pins(self):
        engine = ucg.ROOT/'extras'/'terminal-arm64'
        self.assertTrue(router.terminal_verified(engine, router.TERMINAL_ENGINE))
        shell = (ucg.ROOT/'gateway'/'open').read_text()
        self.assertIn(router.TERMINAL_ENGINE+'  engine', shell)
        self.assertIn(router.TERMINAL_DATA+'  phase1.wad', shell)
        self.assertIn(f'rc == {router.TERMINAL_READY} ', shell)
        for limit in ('DynamicUser=yes', 'PrivateNetwork=yes', 'CPUQuota=35%', 'MemoryMax=64M',
                      'NoNewPrivileges=yes', 'RuntimeMaxSec=900', 'RestrictAddressFamilies=AF_UNIX'):
            self.assertIn(limit, shell)
        self.assertNotIn('terminal-arm64', list(ucg.menu_files()))

    def test_memory_threshold(self):
        for kib, ok in ((393215, False), (393216, True), (600000, True)):
            with patch.object(Path, 'read_text', return_value=f'MemAvailable: {kib} kB\n'):
                self.assertEqual(router.terminal_ready(), ok)


class TerminalSession(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.folder = self.base/'terminal'
        stack.enter_context(patch.object(router,'D',self.base))
        stack.enter_context(redirect_stdout(StringIO()))
        stack.enter_context(patch.object(router.os,'geteuid',return_value=0))
        stack.enter_context(patch.object(router.os,'uname',return_value=Mock(machine='aarch64')))
        self.tty = stack.enter_context(patch.object(router.sys.stdin, 'isatty', return_value=True))
        stack.enter_context(patch.object(router.sys.stdout, 'isatty', return_value=True))
        stack.enter_context(patch.object(shutil,'which',return_value='/usr/bin/systemd-run'))
        self.space = stack.enter_context(patch.object(shutil,'disk_usage',return_value=Mock(free=200<<20)))
        self.mem = stack.enter_context(patch.object(router,'terminal_ready',return_value=True))
        self.buttons = stack.enter_context(patch.object(wizard,'actions',return_value=True))
        self.fetch = stack.enter_context(patch.object(router,'terminal_fetch',side_effect=OSError()))
        self.engine = ucg.ROOT/'extras'/'terminal-arm64'
        self.data = b'sample'
        stack.enter_context(patch.object(router, 'TERMINAL_DATA', hashlib.sha256(self.data).hexdigest()))

    def cached(self):
        self.folder.mkdir()
        shutil.copyfile(self.engine, self.folder/'engine')
        (self.folder/'engine').chmod(0o755)
        (self.folder/'phase1.wad').write_bytes(self.data)

    def test_cancel_is_offline_and_default_for_download(self):
        self.buttons.return_value = False
        router.terminal_session()
        self.buttons.assert_called_once_with('Download and play', safe_default=True)
        self.fetch.assert_not_called()
        self.assertFalse(self.folder.exists())

    def test_non_interactive_and_low_resources(self):
        self.tty.return_value = False
        router.terminal_session()
        self.tty.return_value = True
        self.mem.return_value = False
        router.terminal_session()
        self.mem.return_value = True
        self.space.return_value.free = (160<<20)-1
        router.terminal_session()
        self.fetch.assert_not_called()
        self.assertFalse(self.folder.exists())
        self.assertEqual([x.args[0] for x in self.buttons.call_args_list], ['Back']*3)

    def test_missing_data_does_not_replace_cache_on_error(self):
        self.cached()
        (self.folder/'phase1.wad').write_bytes(b'damaged')
        router.terminal_session()
        self.fetch.assert_called_once()
        self.assertTrue(self.fetch.call_args.args[0].endswith('0.13.0.zip'))
        self.assertEqual({p.name for p in self.folder.iterdir()}, {'engine','phase1.wad'})
        self.buttons.assert_called_with('Back', None)

    def test_cached_launch_is_offline_and_rechecks_memory(self):
        self.cached()
        with self.assertRaises(SystemExit) as exc:
            router.terminal_session()
        self.assertEqual(exc.exception.code, router.TERMINAL_READY)
        self.buttons.assert_called_with('Play',safe_default=False)
        self.mem.side_effect = [True, False]
        router.terminal_session()
        self.buttons.assert_called_with('Back', None)
        self.fetch.assert_not_called()

    def test_linked_folder_rejected(self):
        (self.base/'foreign').mkdir()
        self.folder.symlink_to(self.base/'foreign')
        router.terminal_session()
        self.fetch.assert_not_called()
        self.buttons.assert_called_once_with('Back', None)

    def test_mismatched_download_never_activated(self):
        with patch.object(router.sp, 'run', side_effect=lambda args,**kw: Path(args[-2]).write_bytes(b'wrong')):
            with self.assertRaises(ValueError):
                self.real_fetch('https://example.test/asset', self.base/'wrong', 10, router.TERMINAL_ENGINE)
        self.assertFalse(self.folder.exists())

    real_fetch = staticmethod(router.terminal_fetch)

    def test_changed_binary_does_not_launch(self):
        self.cached()
        (self.folder/'engine').write_bytes(b'wrong')
        router.terminal_session()
        self.fetch.assert_called_once()
        self.assertTrue(self.fetch.call_args.args[0].endswith('/v'+ucg.VERSION+'/extras/terminal-arm64'))
        self.buttons.assert_called_with('Back', None)
