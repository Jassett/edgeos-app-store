"""The package should only include explicitly listed files, even when local data exists."""
from pathlib import Path
import posixpath
import re
import subprocess as sp
import sys
import zipfile
import tempfile
import unittest
from unittest.mock import patch

from tools import build_package as pack


class Archive(unittest.TestCase):
    def test_packed_guides_have_no_dangling_local_links(self):
        _,files=pack.collect(pack.ROOT)
        for required in ('docs/README.md','docs/installation.md','docs/maintenance.md','docs/recovery.md'):
            self.assertIn(required,files)
        for path,body in files.items():
            if not path.endswith('.md'):continue
            for url in re.findall(r'\]\(([^ )]+)\)',body.decode('utf-8')):
                local=url.partition('#')[0]
                if not local or ':' in local:continue
                target=posixpath.normpath(posixpath.join(posixpath.dirname(path),local))
                self.assertIn(target,files.keys(),path+' links to unpackaged '+target)

    def test_inventory(self):
        name,files=pack.collect(pack.ROOT)
        self.assertRegex(name,r'^UniFi-App-Store-\d+\.\d+\.\d+$')
        self.assertFalse(any(f.startswith(('.cache/','data/','dist/','.git/')) for f in files))
        self.assertIn('SHA256SUMS',files)
        self.assertNotIn('SHA256SUMS',files['SHA256SUMS'].decode())
        self.assertEqual(len(files['SHA256SUMS'].splitlines()),len(files)-1)
        for key,body in files.items():
            if key!='SHA256SUMS':
                self.assertIn((pack.digest(body)+'  '+key+'\n').encode(),files['SHA256SUMS'])

    def test_version_drift(self):
        _,files=pack.collect(pack.ROOT)
        for file in ('ucg.py','install.sh','command.py','README.md','DISTRIBUTION.md'):
            with self.subTest(file=file),self.assertRaises(ValueError):
                pack.version(dict(files,**{file:b'other'}))

    def test_symlinks_and_local_files(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d).resolve()
            (base/'private').write_bytes(b'local')
            (base/'README.md').symlink_to('private')
            for name in ('private','README.md','../escape'):
                with self.assertRaises(ValueError):
                    pack.read_source(base,name)

    def test_executable_digest(self):
        reader=pack.read_source
        def damaged(root,name):
            return b'changed' if name=='helper/ucg-arm' else reader(root,name)
        with patch.object(pack,'read_source',side_effect=damaged),self.assertRaisesRegex(ValueError,'Unknown helper checksum'):
            pack.collect(pack.ROOT)

    def test_duplicate_release_keeps_original(self):
        with tempfile.TemporaryDirectory() as d,patch('builtins.print'):
            base=Path(d).resolve()
            out=base/'dist'
            out.mkdir()
            src=base/'sample'
            src.write_bytes(b'first')
            pack.save([src],out)
            src.unlink()
            src.write_bytes(b'first')
            pack.save([src],out)
            src.write_bytes(b'second')
            with self.assertRaises(ValueError):
                pack.save([src],out)
            self.assertEqual((out/'sample').read_bytes(),b'first')


class PublicInstaller(unittest.TestCase):
    """Run the pinned launcher in a scratch directory with no network or gateway."""
    def launch(self,*responses,args=(),bad_zip=False,interrupt=False):
        source=(pack.ROOT/'install.sh').read_text()
        version=re.search(r'^version=([0-9.]+)$',source,re.M)[1]
        name='UniFi-App-Store-'+version
        self.tag='https://github.com/Jassett/edgeos-app-store/releases/tag/v'+version
        self.zip_url=self.tag.replace('/tag/','/download/')+'/'+name+'.zip'
        self.pin_url=self.zip_url+'.sha256'
        with tempfile.TemporaryDirectory() as tmp:
            lab=Path(tmp).resolve()
            bundle=lab/(name+'.zip')
            with zipfile.ZipFile(bundle,'w') as archive:
                archive.writestr(name+'/install-gateway.sh','echo "opened $*" > "$LAB/opened"\n')
            if bad_zip:bundle.write_bytes(b'not a zip')
            (lab/(name+'.zip.sha256')).write_text(pack.digest(bundle.read_bytes())+'  '+bundle.name+'\n')
            (lab/'steps').write_text('\n'.join(responses)+'\n')
            # Start after the administrator and terminal checks. Keep the
            # actual cleanup traps, checksum verification and ZIP extraction.
            script=source[:source.index('[[ $EUID')]+r'''
python3(){ "$PY" "$@"; }
if [[ $OSTYPE == darwin* ]]; then sha256sum(){ shasum -a 256 "$@"; }; fi
sleep(){
    echo "$1" >>"$LAB/sleeps"
    if [[ $INTERRUPT == yes ]]; then kill -INT "$$"; fi
}
curl(){
    local url file reply
    [[ $1 == -q && $* == *"--proto =https --proto-redir =https"* ]] || return 90
    [[ $* == *"--max-filesize 33554432"* && $* == *"-w %{http_code}"* ]] || return 90
    while (( $# )); do
        case "$1" in https://*) url=$1 ;; -o) file=$2; shift ;; esac
        shift
    done
    echo "$url" >>"$LAB/urls"
    reply=$(sed -n "$(( $(wc -l < "$LAB/urls") ))p" "$LAB/steps")
    case "$reply" in
        200) cp "$LAB/${url##*/}" "$file" || return 23; echo 200 ;;
        corrupt) echo invalid >"$file"; echo 200 ;;
        offline) echo 000; return 6 ;;
        interrupted) echo partial >"$file"; echo 200; return 18 ;;
        *) echo "$reply"; return 22 ;;
    esac
}
'''+source[source.index('tmp=$(mktemp'):].replace('/data','"$LAB"').replace('</dev/tty','</dev/null')
            command=['bash','-c',script,'installer',*args]
            if interrupt:
                # A background test runner may inherit SIG_IGN. Model the
                # foreground terminal before Bash installs its own INT trap.
                reset=('import os,signal,sys; signal.signal(signal.SIGINT,signal.SIG_DFL); '
                       'os.execvp(sys.argv[1],sys.argv[1:])')
                command=[sys.executable,'-IBS','-c',reset,*command]
            result=sp.run(command,cwd=lab,text=True,capture_output=True,
                          env=dict(LAB=str(lab),PY=sys.executable,INTERRUPT='yes' if interrupt else 'no'),timeout=8)
            self.urls=(lab/'urls').read_text().splitlines()
            self.waits=(lab/'sleeps').read_text().splitlines() if (lab/'sleeps').exists() else []
            self.assertFalse(list(lab.glob('.unifi-app-install.*')))
            if result.returncode==0:
                self.assertEqual((lab/'opened').read_text().strip(),' '.join(('opened',*args)))
            else:self.assertFalse((lab/'opened').exists())
            return result

    def test_pinned_launcher_preserves_catalog_arguments_and_retries_only_the_missing_file(self):
        for args in ((),('--add','netbird'),('--new','tailscale')):
            self.assertEqual(self.launch('200','200',args=args).returncode,0)
            self.assertEqual(self.urls,[self.pin_url,self.zip_url])
            self.assertEqual(self.waits,[])
        for first in (True,False):
            responses=('404','200','200') if first else ('200','404','200')
            self.assertEqual(self.launch(*responses).returncode,0)
            self.assertEqual(self.urls,[self.pin_url,self.pin_url if first else self.zip_url,self.zip_url])
            self.assertEqual(self.waits,['10'])

    def test_persistent_404_has_one_shared_retry_and_an_exact_release_link(self):
        for replies in (('404','404'),('200','404','404'),('404','200','404')):
            result=self.launch(*replies)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('404',result.stderr)
            self.assertIn(self.tag,result.stderr)
            self.assertEqual(self.waits,['10'])
            self.assertEqual(len(self.urls),len(replies))
            self.assertLessEqual(set(self.urls),{self.pin_url,self.zip_url})

    def test_transfer_and_verification_errors_are_not_a_pending_release(self):
        for replies,invalid,message in (
                (('503',),False,'temporarily'),(('200','429'),False,'temporarily'),
                (('403',),False,'HTTP 403'),(('offline',),False,'connect'),
                (('200','interrupted'),False,'interrupted'),
                (('corrupt',),False,'checksum'),(('200','corrupt'),False,'verification'),
                (('200','200'),True,'unpack')):
            with self.subTest(replies=replies,invalid=invalid):
                result=self.launch(*replies,bad_zip=invalid)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(message,result.stderr)
                self.assertNotIn('404',result.stderr)
                self.assertEqual(self.waits,[])
                self.assertEqual(len(self.urls),len(replies))

    def test_interrupt_during_release_wait_cleans_up_without_retrying(self):
        for replies in (('404',),('200','404')):
            result=self.launch(*replies,interrupt=True)
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(self.waits,['10'])
            self.assertEqual(len(self.urls),len(replies))
