"""Install a private .NET runtime, an isolated DNS server and a separate LAN supervisor."""
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import time

import lan
import supervisor
from policy import (FAILURES, PANEL, PORT, ROOT, STORE, VERSION, Refused, active, both,
                    digest, enabled, encode, free_dns, gateway, receipt, require,
                    run, selected, service_id, trusted, unit, write)

DOWNLOADS = {
    'dns': ('https://download.technitium.com/dns/archive/15.6.2/DnsServerPortable.tar.gz',
            '51f2d4ebaf156a85035e820afde5e1d428f1920a37d7f0c65203fb1766917e08', 10),
    'asp': ('https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/10.0.16/aspnetcore-runtime-10.0.16-linux-arm64.tar.gz',
            'b858b1e2d93e998f25f8e768a46a1ee45b984f5ccd7f95ec101f49daa193d89c', 56),
    'pasta': ('https://deb.debian.org/debian/pool/main/p/passt/passt_0.0~git20250503.587980c-2+deb13u1_arm64.deb',
              '0135054dc9ce4509553f25d6dfb8121679b5476a825be5bad0f296bfc092ce87', 4),
}
PASTA = '5837a842019f1d81bca9404d2652a03778b198b15653d067221d343368d1e2ae'
COMMON = ['UMask=0077','NoNewPrivileges=yes','ProtectSystem=strict','ProtectHome=yes',
          'PrivateTmp=yes','ProtectKernelModules=yes','ProtectControlGroups=yes',
          'LockPersonality=yes','RestrictSUIDSGID=yes','TasksMax=120','LimitCORE=0',
          'CPUQuota=100%','CPUQuotaPeriodSec=10ms','KillMode=control-group','TimeoutStopSec=30s',
          'RuntimeDirectoryMode=0700','MemorySwapMax=0']


def download(folder, name):
    url, pin, size = DOWNLOADS[name]
    path = folder / 'download'
    require(not os.path.lexists(path), 'Unexpected download path.')
    run('curl','-q','--proto','=https','--proto-redir','=https','--noproxy','*','-fsSL',
        '--max-filesize',str(size << 20),'--connect-timeout','10','--max-time','120',
        '--retry','1','-o',path,url,timeout=255)
    require(trusted(path) and 0 < path.stat().st_size <= size << 20 and digest(path) == pin,
            'Vendor checksum mismatch. The current DNS selection was not changed.')
    if name == 'pasta':
        with sp.Popen(['dpkg-deb','--fsys-tarfile',path],stdout=sp.PIPE,stderr=sp.DEVNULL) as proc:
            with tarfile.open(fileobj=proc.stdout, mode='r|') as archive:
                for entry in archive:
                    if entry.name == './usr/bin/passt':
                        require(entry.isfile() and 0 < entry.size <= 4 << 20, 'Unexpected transport binary.')
                        with archive.extractfile(entry) as src, (folder / name).open('xb') as dst:
                            shutil.copyfileobj(src,dst)
            proc.stdout.close()
            require(proc.wait(timeout=12) == 0 and digest(folder / name) == PASTA,
                    'Transport checksum mismatch.')
        (folder / name).chmod(0o755)
    else:
        extract(path,folder / name)
    path.unlink()


def extract(archive, folder):
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)
    size = 0
    with tarfile.open(archive,mode='r|gz') as stream:
        for index, info in enumerate(stream):
            part = Path(info.name)
            size += info.size
            require(index < 1024 and 0 <= info.size <= size <= 160 << 20
                    and not part.is_absolute() and '..' not in part.parts
                    and (info.isfile() or info.isdir()), 'Unexpected file in a vendor package.')
            target = folder / part
            target.parent.mkdir(parents=True,exist_ok=True)
            for parent in part.parents:
                (folder / parent).chmod(0o755)
            if info.isdir():
                target.mkdir(exist_ok=True)
                target.chmod(0o755)
            else:
                with stream.extractfile(info) as src, target.open('xb') as dst:
                    shutil.copyfileobj(src,dst,262144)
                target.chmod(0o755 if info.name.removeprefix('./') == 'dotnet' else 0o644)


def manifest(folder):
    files = {}
    require(trusted(folder,True,True), 'Invalid application directory.')
    for path in folder.rglob('*'):
        isdir = path.is_dir()
        require(trusted(path,isdir,True), 'Unexpected permissions in the beta.')
        if not isdir:
            files[path.relative_to(folder).as_posix()] = digest(path)
    require({'asp/dotnet','dns/DnsServerApp.dll','pasta'} <= files.keys(), 'Incomplete application files.')
    return encode(files)


def system_capacity():
    """Limit the budget to the physical host and the enclosing system slice."""
    mem = {k:int(v)//1024 for k,v,*_ in (line.split() for line in lan.MEMINFO.read_text().splitlines())
           if k in ('MemTotal:', 'MemAvailable:')}
    total, spare = mem['MemTotal:'], mem['MemAvailable:']
    require(total > 0 and 0 <= spare <= total, 'Invalid RAM readings.')
    parent = (lan.SLICE/'memory.max').read_text().strip()
    if parent != 'max':
        limit, used = int(parent), int((lan.SLICE/'memory.current').read_text())
        require(limit > 0 and used >= 0, 'Invalid system slice readings.')
        total = min(total, limit//lan.MIB)
        spare = min(spare, max(0, limit-used)//lan.MIB)
    return total, spare


def capacity(*, retry=False):
    """Allow transient installation pressure to pass. Never spend the UniFi reserve."""
    attempts = 11 if retry else 1
    for attempt in range(attempts):
        total, spare = system_capacity()
        reserve = max(240, total//10) + 64
        cap = min(total//5, spare-reserve, 384)//16*16
        if cap >= 192:
            return cap
        if total//5 < 192 or spare < reserve+128 or attempt+1 == attempts:
            break
        time.sleep(2)
    require(total//5 >= 192, 'Technitium needs at least 960 MiB of total RAM.')
    raise Refused(f'Need {reserve+192} MiB available to keep the UniFi reserve. '
                  f'Only {spare} MiB available. Try again when the gateway is less busy.')


def authorize():
    require(os.geteuid() == 0 and enabled() and not os.path.lexists(STORE / 'pending'),
            'Enable beta releases on an active store first.')
    require(platform.machine() in ('aarch64','arm64') and re.sub('[^A-Z0-9]', '',
            run('ubnt-device-info','model').upper()).removeprefix('UNIFI') in
            ('UCGFIBER','CLOUDGATEWAYFIBER'), 'This beta requires a UCG Fiber.')


def plan(networks):
    require(free_dns(), 'AdGuard owns port 53. Leave it active or remove its DNS rules first.')
    require(1 <= len(networks) <= 16, 'Choose one to sixteen LANs.')
    live = lan.available()
    rows = []
    for value in networks:
        devices = [d for d, addr in live if value == addr]
        require(len(devices) == 1, 'The selected LAN changed.')
        dev, = devices
        rows.append(dict(dev=dev,addr=value,src=str(lan.ip.IPv4Interface(value).network),zone=lan.zone(dev)))
    selected(rows,[])
    report = lan.ipv6_inventory(rows,[],PORT,reselect=True)
    records = [dict(dev=r['dev'],address=r['address']) for r in report['networks'] if r['reason']=='ready']
    selected(rows,records)
    return rows,records


def restored_ipv6(rows, saved, current=()):
    if not saved:
        return []
    # Prefix delegation can lag behind boot. Only reattach a previously
    # authorized address, never silently enroll a replacement subnet.
    verified = lan.ipv6_inventory(rows,list(current),PORT,reselect=True)
    ready = {(r['dev'],r['address']) for r in verified['networks'] if r['reason']=='ready'}
    return [r for r in saved if (r['dev'],r['address']) in ready]


def preflight(rows, v6, *, fresh=False, retry=False):
    authorize()
    require(free_dns(), 'Another DNS provider has the LAN redirects.')
    required = ('curl','openssl','dpkg-deb','ip','ss','conntrack','iptables-legacy-restore',
                'systemd-run','setpriv','unshare')
    require(all(shutil.which(x) for x in required) and Path('/dev/net/tun').is_char_device()
            and (not v6 or shutil.which('ip6tables-legacy-restore')),
            'Missing user namespace, TAP or firewall tools.')
    require(tuple(map(int, os.confstr('CS_GNU_LIBC_VERSION').split()[-1].split('.')[:2])) >= (2,38)
            and '(legacy)' in run('iptables','--version'), 'Check the system libraries and firewall backend.')
    require(shutil.disk_usage(STORE).free >= (384 if fresh else 96) << 20,
            'Insufficient space on the application volume.')
    busy = {r[4].rsplit(':',1)[-1] for l in run('ss','-H','-lntu').splitlines() if len(r:=l.split())>=5}
    require(not {str(PORT),str(PANEL)} & busy,'Another application uses a Technitium port.')
    supervisor.native4(rows)
    supervisor.retire4(rows,PORT,check=True)
    lan.check_policy(rows,PORT)
    if fresh:
        require(restored_ipv6(rows,v6) == v6, 'An IPv6 network changed. Check its address and native DNS.')
    cap = capacity(retry=fresh or retry)
    authorize()
    require(free_dns(), 'DNS ownership changed.')
    if fresh:
        # Check the actual unprivileged user namespace before downloading binaries.
        run('systemd-run','--quiet','--collect','--wait','--pipe','--uid=nobody','--gid=nogroup',
            *properties(['MemoryMax=32M','CapabilityBoundingSet=','RuntimeMaxSec=8s']),
            '/usr/bin/unshare','--map-root-user','--net','/bin/true')
    return cap


def properties(values):
    return [word for value in [*COMMON,*values] for word in ('-p',value)]


def engine(folder, instance, cap, *, initial=False):
    name = unit(instance)
    base = '/run/' + name
    owner = pwd.getpwnam('nobody')
    require(owner.pw_uid == owner.pw_gid == 65534 and
            stat.S_ISDIR((folder/'state').lstat().st_mode) and
            (folder/'state').lstat().st_uid == owner.pw_uid and
            (folder/'state').lstat().st_mode & 0o077 == 0, 'Check the private state directory.')
    selected_file = 'networks.json' if initial else 'bound.json'
    options = [
        'RuntimeDirectory='+name, 'WorkingDirectory='+base, 'MemoryMax='+str(cap)+'M',
        'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET',
        f'BindReadOnlyPaths={folder}/bin:{base}/bin',f'BindPaths={folder}/state:{base}/state',
        f'BindReadOnlyPaths={folder}/adapter.zip:{base}/adapter.zip',
        f'LoadCredential=networks.json:{folder}/{selected_file}',
        'InaccessiblePaths=-/run/ucg-fiber -/run/ucgf-stopliga -/var/lib/netbird -/etc/netbird',
    ]
    args = ['systemd-run','--quiet','--collect','--service-type=exec','--uid=nobody','--gid=nogroup',
            '--unit='+name,'--description=UniFi App Store Technitium beta '+name]
    cmd = ['/usr/bin/python3','-ISB',base+'/adapter.zip']
    if initial:
        options += ['PrivateNetwork=yes','PrivateDevices=yes','RuntimeMaxSec=55',
                    'AmbientCapabilities=CAP_NET_BIND_SERVICE','CapabilityBoundingSet=CAP_NET_BIND_SERVICE']
        data = run(*args,'--pipe','--wait',*properties(options),*cmd,'bootstrap',timeout=75)
        require(len(data) <= 256, 'Unexpected setup response.')
        secret = json.loads(data)
        require(set(secret) == {'password','fingerprint'} and re.fullmatch(r'[\w-]{28}',secret['password'],re.ASCII)
                and re.fullmatch('[a-f0-9]{64}',secret['fingerprint']), 'Could not verify the new credentials.')
        return secret
    options += ['CapabilityBoundingSet=','DevicePolicy=closed','DeviceAllow=/dev/net/tun rw',
                'Restart=on-failure','RestartSec=8s','StartLimitIntervalSec=180s','StartLimitBurst=3',
                'OOMPolicy=kill','StandardOutput=null']
    run(*args,*properties(options),'/usr/bin/unshare','--map-root-user',*cmd,'worker')


def safety(instance, *, create=False):
    # Outside both the package tree and the unit's own RuntimeDirectory.
    # The watcher sees this root-owned copy read-only. Systemd may revoke
    # LoadCredential files before ExecStopPost on a killed process.
    folder = Path('/run') / ('uas-td-safety-'+instance)
    if create:
        folder.mkdir(mode=0o700)
    elif not os.path.lexists(folder):
        return
    require(trusted(folder,True), 'Check the protected recovery directory.')
    for name in ('adapter.zip','bound.json'):
        path = folder / name
        if create:
            write(path, (ROOT/name).read_bytes())
        elif os.path.lexists(path):
            require(trusted(path), 'Unexpected file in the protected recovery directory.')
            path.unlink()
    if create:
        require(digest(folder/'adapter.zip') == digest(ROOT/'recovery.zip'),
                'Could not verify the protected recovery archive.')
        return str(folder/'adapter.zip')
    folder.rmdir()


def stop(instance):
    if (trusted(ROOT/'stopped') and not active(instance,True) and not active(instance)):
        return
    for watcher in (True,False):
        if active(instance,watcher):
            run('systemctl','stop',unit(instance,watcher)+'.service',timeout=45)
        require(not active(instance,watcher), 'The Technitium service could not be stopped.')
    supervisor.detach(stopped=True)
    safety(instance)
    write(ROOT/'stopped', b'1')


def pause(instance):
    # Mark suspension before stopping. A crash or reboot must never undo a pause.
    write(ROOT/'suspended',secrets.token_hex(8).encode())
    stop(instance)


def check_panel(fingerprint):
    # Match the exact self-signed certificate issued during isolated setup.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(('127.0.0.1',PANEL),timeout=2) as raw:
        with ctx.wrap_socket(raw,server_hostname='localhost') as sock:
            import hashlib
            require(hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()==fingerprint,
                    'The HTTPS certificate changed.')
            sock.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
            require(sock.recv(128).startswith(b'HTTP/1.1 200 '), 'The dashboard is not ready.')


def launch(instance, *, fresh=False):
    rows, saved = receipt()
    v6 = restored_ipv6(rows,saved)
    require(not fresh or saved == v6, 'IPv6 changed during setup. Recheck the LANs.')
    cap = preflight(rows,v6,retry=fresh)
    require(trusted(ROOT/'manifest') and (ROOT/'manifest').stat().st_size < 128*1024 and
            manifest(ROOT/'bin') == (ROOT/'manifest').read_bytes(), 'Application files changed.')
    require(trusted(ROOT/'recovery.zip') and digest(ROOT/'recovery.zip') == digest(ROOT/'adapter.zip')
            and trusted(ROOT/'certificate'), 'Check the recovery archive or certificate.')
    write(ROOT/'bound.json',encode(dict(rows=rows,v6=v6)))
    try:
        (ROOT/'stopped').unlink(missing_ok=True)
        supervisor.guard4(rows)
        if v6:
            lan.ipv6_start(v6,PORT)
        engine(ROOT,instance,cap)
        until = time.monotonic()+35
        while True:
            try:
                for host in (('127.0.0.1','::1') if v6 else ('127.0.0.1',)):
                    for tcp in (False,True):
                        both(host,PORT,tcp)
                check_panel((ROOT/'certificate').read_text())
                break
            except FAILURES:
                if time.monotonic()>until or not active(instance):
                    raise Refused('DNS or the dashboard did not pass startup checks. UniFi keeps port 53.')
                time.sleep(.5)
        authorize()
        require(free_dns(), 'DNS ownership changed.')
        write(ROOT/'revision',secrets.token_hex(8).encode())
        (ROOT/'suspended').unlink(missing_ok=True)
        name = unit(instance,True)
        archive = safety(instance,create=True)
        options = ['RuntimeDirectory='+name,'MemoryMax=52M','Restart=on-failure','RestartSec=4s',
                   'WatchdogSec=42s','WatchdogSignal=SIGKILL','NotifyAccess=main',
                   'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW','PrivateDevices=yes',
                   'ExecStopPost=/usr/bin/python3 -ISB '+archive+' detach']
        run('systemd-run','--quiet','--collect','--service-type=exec','--unit='+name,
            '--description=UniFi App Store Technitium beta '+name,*properties(options),
            '/usr/bin/python3','-ISB',archive,'watch')
        for _ in range(50):
            state = supervisor.status(instance)
            if state == ('filtering','filtering' if v6 else 'off'):
                return
            time.sleep(.25)
        raise Refused('Could not verify DNS redirection. Check the native resolver and firewall.')
    except BaseException:
        pause(instance)
        raise


def install(networks):
    authorize()
    require(not os.path.lexists(ROOT), 'Technitium is already installed.')
    rows, v6 = plan(networks)
    cap = preflight(rows,v6,fresh=True)
    instance = secrets.token_hex(8)
    with tempfile.TemporaryDirectory(prefix='.td-install.',dir=STORE) as temp:
        folder = Path(temp)
        tools = folder/'bin'
        tools.mkdir()
        tools.chmod(0o755)
        for name in DOWNLOADS:
            download(tools,name)
        write(folder/'manifest',manifest(tools))
        for name in ('adapter.zip','recovery.zip'):
            shutil.copyfile(sys.argv[0],folder/name)
            (folder/name).chmod(0o644 if name=='adapter.zip' else 0o600)
        write(folder/'instance',instance.encode())
        write(folder/'stopped',b'1')
        write(folder/'networks.json',encode(dict(rows=rows,v6=v6)))
        write(folder/'suspended',secrets.token_hex(8).encode())
        (folder/'state').mkdir(mode=0o700)
        os.chown(folder/'state',65534,65534)
        secret = engine(folder,instance,cap,initial=True)
        write(folder/'certificate',secret['fingerprint'].encode())
        authorize()
        require(not os.path.lexists(ROOT) and free_dns(), 'The current DNS selection changed.')
        folder.rename(ROOT)
    try:
        launch(instance,fresh=True)
        return dict(report(instance),password=secret['password'])
    except BaseException:
        pause(instance)
        shutil.rmtree(ROOT)
        raise


def revision():
    marker = ROOT/('suspended' if os.path.lexists(ROOT/'suspended') else 'revision')
    require(trusted(marker) and marker.stat().st_size==16 and re.fullmatch('[a-f0-9]{16}',marker.read_text()),
            'Check the saved beta state.')
    return marker.read_text()


def memory_usage(instance):
    # Read the kernel's accounting only when the user requests app details.
    group = lan.SLICE / (unit(instance)+'.service')
    try:
        cap = int((group/'memory.max').read_text())
        used = int((group/'memory.current').read_text())
    except (OSError,ValueError):
        return None
    if not (0 < cap <= 384 << 20 and 0 <= used <= 4096 << 20):
        return None
    return dict(limit=cap//lan.MIB, used=(used+lan.MIB-1)//lan.MIB)


def report(instance):
    rows, v6 = receipt()
    dns4, dns6 = supervisor.status(instance)
    if v6 and dns6 != 'unknown':
        _, bound = receipt(bound=True)
        if bound != v6:
            dns6 = 'partial' if bound and dns6 == 'filtering' else 'fallback'
    require(trusted(ROOT/'certificate') and (ROOT/'certificate').stat().st_size==64,
            'Check the protected certificate fingerprint.')
    state = ('paused' if trusted(ROOT/'suspended') and trusted(ROOT/'stopped') else
             'degraded' if os.path.lexists(ROOT/'suspended') else
             'offline' if not (active(instance) and active(instance,True)) else
             'filtering' if dns4 == 'filtering' and (not v6 or dns6 == 'filtering') else 'degraded')
    return dict(installed=True,version=VERSION,revision=revision(),state=state,
                networks=[r['addr'] for r in rows],ipv6=[r['address'] for r in v6],
                ipv4State=dns4,ipv6State=dns6,certificate=(ROOT/'certificate').read_text(),
                memory=memory_usage(instance) if state in ('filtering','degraded') else None)


def dispatch(args):
    if args[0]=='install':
        return install(args[1:])
    instance = service_id()
    if args == ['suspend']:
        pause(instance)
        return
    if args == ['discard',instance]:
        pause(instance)
        shutil.rmtree(ROOT)
        return dict(installed=False)
    authorize()
    if args == ['info']:
        return report(instance)
    if args == ['recover']:
        if not os.path.lexists(ROOT/'suspended'):
            if not free_dns():
                pause(instance)
            else:
                rows, saved = receipt()
                _, bound = receipt(bound=True)
                restart = not active(instance) or not active(instance,True)
                if not restart and len(bound)<len(saved):
                    found = restored_ipv6(rows,saved,bound)
                    restart = len(found)>len(bound) and all(r in found for r in bound)
                if restart:
                    stop(instance)
                    launch(instance)
        return
    require(len(args)==2 and args[0] in ('pause','resume','remove') and args[1]==revision(),
            'Settings changed. Reopen Technitium.')
    if args[0]=='resume':
        require(free_dns(), 'AdGuard has the DNS redirects. Remove its DNS rules first.')
        stop(instance)
        launch(instance)
    else:
        pause(instance)
        if args[0]=='remove':
            shutil.rmtree(ROOT)
            return dict(installed=False)
    return report(instance)


def main(args):
    result = dispatch(args)
    if result is not None:
        print(json.dumps(result))
