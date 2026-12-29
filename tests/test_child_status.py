"""Debug consoles can start Python with SIGCHLD ignored. Never change the test runner's signals."""
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=r"""
import contextlib, io, signal, subprocess, sys
sys.path.insert(0,sys.argv[1])
name,mode=sys.argv[2:4]
chld=signal.SIGCHLD
handler={'ignored':signal.SIG_IGN,'normal':signal.SIG_DFL,'custom':lambda *args:None}[mode]
signal.signal(chld,handler)
from gateway import lan
entry=lan if name=='updates' else __import__(name)
assert signal.getsignal(chld)==handler, 'Imports changed signal handling'
with contextlib.redirect_stdout(io.StringIO()):
    try:
        if name=='updates':
            import runpy
            from unittest.mock import patch
            sys.argv=[name, 'status']
            with patch('pathlib.Path.is_file', return_value=False):
                runpy.run_module('gateway.updates',run_name='__main__')
        else:
            sys.argv=[name,'--help']
            entry.main()
    except SystemExit as exc:
        assert exc.code==0
assert signal.getsignal(chld)==(signal.SIG_DFL if mode=='ignored' else handler)
assert subprocess.run(['/bin/sh','-c','exit 7'],timeout=3).returncode==7
rule=('nat','PREROUTING',['-j','ACCEPT'])
for status in (0,1,2):
    def ipt(table,*args,absent=False):
        return lan.command('/bin/sh','-c','exit '+str(status),absent=absent)
    lan.ipt=ipt
    try:lan.reserve(rule,{})
    except ValueError as exc:
        assert status==0 and 'direct rule already exists' in str(exc)
    except RuntimeError as exc:
        assert status==2 and '(2)' in str(exc)
    else:assert status==1
"""


@unittest.skipUnless(hasattr(signal,'SIGCHLD'),'Requires POSIX signals')
class ChildStatus(unittest.TestCase):
    def check_cli(self,name,mode):
        result=sp.run([sys.executable,'-IBS','-c',SCRIPT,str(ROOT),name,mode],
                      text=True,capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)

    def test_inherited_ignore_cannot_turn_child_errors_into_success(self):
        for name in ('router','wizard','ucg','updates'):
            with self.subTest(entry=name):
                self.check_cli(name,'ignored')

    def test_existing_handlers_are_preserved(self):
        for mode in ('normal','custom'):
            for name in ('router','wizard','ucg','updates'):
                with self.subTest(entry=name,mode=mode):
                    self.check_cli(name,mode)

    @unittest.skipUnless(sys.platform == 'linux', 'Bash gateway entry point')
    def test_direct_manager_restores_status_and_preserves_arguments(self):
        # Exercise the actual shell preamble in a private script. Stop before
        # reading router state or invoking any system management commands.
        prologue=(ROOT/'gateway/manage').read_text().split('\nD=/data/ucg-fiber\n',1)
        self.assertEqual(len(prologue),2)
        with tempfile.TemporaryDirectory() as folder:
            entry=Path(folder)/'manage'
            entry.write_text(prologue[0]+"""
exec python3 -IBS -c 'import subprocess,sys; print(subprocess.run(["/bin/false"]).returncode, sys.argv[1:])' "$@"
""")
            entry.chmod(0o700)
            launcher='import sys,os,signal; signal.signal(signal.SIGCHLD,signal.SIG_IGN); os.execv(sys.argv[1],sys.argv[1:])'
            out=sp.check_output([sys.executable,'-IBS','-c',launcher,str(entry),'check','a b','--opt'],text=True,timeout=10)
            self.assertEqual(out.strip(),"1 ['check', 'a b', '--opt']")
