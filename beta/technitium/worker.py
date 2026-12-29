"""Unprivileged work only. Neither Kestrel nor the DNS server runs on the host network."""
import ctypes
import hashlib
import http.client
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess as sp
import time
import urllib.parse

from policy import ALLOW, BLOCK, CONTROL, TRANSIT, PANEL, PORT, require, run, selected, gateway

NON_PUBLIC = ('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
              '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','198.18.0.0/15',
              '198.51.100.0/24','203.0.113.0/24','224.0.0.0/3')
LIST = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'


def read_networks():
    data = json.loads((Path(os.environ['CREDENTIALS_DIRECTORY']) / 'networks.json').read_bytes())
    selected(data['rows'], data['v6'])
    return data['rows'], data['v6']


def paths():
    base = Path.cwd()
    return (base / 'bin/asp/dotnet', base / 'bin/dns/DnsServerApp.dll',
            '--portable-app', '--stop-if-bind-fails', base / 'state/config')


def environment():
    config = Path.cwd() / 'state'
    return dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME=str(config),
                DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_EnableDiagnostics='0',
                DOTNET_gcServer='0', DOTNET_PROCESSOR_COUNT='2',
                DNS_SERVER_DOMAIN='ns.home.arpa', DNS_SERVER_LOG_FOLDER_PATH=str(config / 'logs'),
                DNS_SERVER_WEB_SERVICE_LOCAL_ADDRESSES='127.0.0.1')


def api(method, token=None, **options):
    conn = http.client.HTTPConnection('127.0.0.1',5380,timeout=4)
    headers = {'Content-Type':'application/x-www-form-urlencoded'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    try:
        conn.request('POST','/api/'+method,body=urllib.parse.urlencode(options),headers=headers)
        res = conn.getresponse()
        require(res.status == 200,'The private setup API is unavailable.')
        data = json.loads(res.read(262144))
        require(data.get('status') == 'ok', 'Technitium refused the setup step ' + method + '.')
        return data.get('response',data)
    finally:
        conn.close()


def certificate(address):
    folder = Path.cwd() / 'state/config'
    folder.mkdir(exist_ok=True)
    key, cert = Path('/tmp/key.pem'), Path('/tmp/cert.pem')
    run('openssl','req','-new','-newkey','rsa:2048','-x509','-days','365','-nodes',
        '-subj','/CN=Technitium DNS','-addext','subjectAltName=IP:'+address,
        '-keyout',key,'-out',cert)
    run('openssl','pkcs12','-export','-in',cert,'-inkey',key,'-out',folder/'dashboard.pfx',
        '-passout','pass:')
    key.unlink()
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()


def isolated(links, *, boot):
    """Only systemd loopback and dormant UniFi tunnel placeholders are expected."""
    defaults = {'ip_vti0':'vti','ip6_vti0':'vti6','ip6tnl0':'ip6tnl'}
    seen = set()
    for row in links:
        name = row.get('ifname')
        flags = row.get('flags',[])
        if name in seen or 'master' in row:
            return False
        seen.add(name)
        if name == 'lo':
            if row.get('ifindex') != 1 or 'LOOPBACK' not in flags:
                return False
            if boot:
                if 'UP' not in flags or any(r.get('local') not in ('127.0.0.1','::1')
                                             for r in row.get('addr_info',[])):
                    return False
                continue
        elif name not in defaults or row.get('linkinfo',{}).get('info_kind') != defaults[name]:
            return False
        if row.get('operstate') != 'DOWN' or row.get('addr_info') != [] or {'UP','LOWER_UP'} & set(flags):
            return False
    return 'lo' in seen


def initialize():
    """The vendor's first boot uses port 53. It must see only a private loopback."""
    require(os.geteuid() != 0 and isolated(json.loads(run('ip','-j','-d','addr','show')), boot=True)
            and not run('ip','route','show','table','all','default')
            and not run('ip','-6','route','show','table','all','default'),
            'Private first boot is unavailable.')
    rows, v6 = read_networks()
    fingerprint = certificate(gateway(rows[0]))
    password = secrets.token_urlsafe(21)
    password_file = Path('/tmp/setup-password')
    password_file.write_text(password)
    env = environment()
    env['DNS_SERVER_ADMIN_PASSWORD_FILE'] = str(password_file)
    proc = sp.Popen(paths(), env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    try:
        for _ in range(160):
            require(proc.poll() is None, 'The private DNS setup service stopped.')
            try:
                api('status')
                break
            except (OSError,http.client.HTTPException):
                time.sleep(.15)
        else:
            raise TimeoutError
        token = api('user/login',user='admin',**{'pass':password})['token']
        password_file.unlink()
        require(api('settings/get',token)['version'] == '15.6.2', 'Unexpected Technitium version.')
        api('zones/create',token,zone=ALLOW,type='Primary')
        for qtype,value in zip(('A','AAAA'),CONTROL):
            api('zones/records/add',token,domain=ALLOW,zone=ALLOW,type=qtype,ipAddress=value)
        api('blocked/add',token,domain=BLOCK)
        # The namespace firewall is the first ACL. Retain the same limit inside
        # Technitium as well. Never enable public recursion or a DHCP service.
        allowed = [r['src'] for r in rows] + [str(ip.IPv6Interface(r['address']).network) for r in v6]
        allowed += list(TRANSIT) + ['127.0.0.1','::1']
        endpoints = f'0.0.0.0:{PORT}' + (f',[::]:{PORT}' if v6 else '')
        api('settings/set',token,dnsServerLocalEndPoints=endpoints,
            recursion='UseSpecifiedNetworkACL',recursionNetworkACL=','.join(allowed),
            enableBlocking='true',blockingType='AnyAddress',loggingType='None',logQueries='false',
            enableInMemoryStats='true',maxLogFileDays='3',maxStatFileDays='3',
            webServiceTlsCertificatePath=str(Path.cwd() / 'state/config/dashboard.pfx'),
            webServiceEnableTls='true',webServiceTlsPort=PANEL,webServiceLocalAddresses='0.0.0.0',
            webServiceHttpToTlsRedirect='false',blockListUrls=LIST,blockListUpdateIntervalHours=24)
        # Kestrel applies HTTPS after returning success. A fixed delay races its restart.
        from manager import check_panel
        until = time.monotonic() + 14
        while True:
            try:
                check_panel(fingerprint)
                settings = api('settings/get',token)
                break
            except (OSError,http.client.HTTPException):
                require(proc.poll() is None and time.monotonic() < until,
                        'Technitium did not finish starting HTTPS.')
                time.sleep(.2)
        require(settings['enableBlocking'] and settings['blockingType'] == 'AnyAddress'
                and settings['recursion'] == 'UseSpecifiedNetworkACL'
                and settings['webServiceEnableTls'] and settings['webServiceTlsPort'] == PANEL
                and set(settings['dnsServerLocalEndPoints']) == set(endpoints.split(',')),
                'Technitium did not keep its private listeners.')
        api('user/logout',token)
    finally:
        password_file.unlink(missing_ok=True)
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=12)
    print(json.dumps({'password':password,'fingerprint':fingerprint}))


def firewall(rows, v6, local, family):
    """Apply *only* inside the worker's empty, private network namespace."""
    rules = ['*filter',':INPUT DROP [0:0]',':FORWARD DROP [0:0]',':OUTPUT DROP [0:0]',
             '-A INPUT -i lo -j ACCEPT','-A OUTPUT -o lo -j ACCEPT',
             '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
             '-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT']
    if family == 6:
        allowed = [ip.IPv6Interface(r['address']).network for r in v6]
        for direction in ('INPUT','OUTPUT'):
            for code in (135,136):
                rules.append(f'-A {direction} -p ipv6-icmp --icmpv6-type {code} -j ACCEPT')
    else:
        allowed = [r['src'] for r in rows]
        for src in (rows[0]['src'],TRANSIT[0]):
            rules.append(f'-A INPUT -i uplink -s {src} -p tcp --dport {PANEL} -j ACCEPT')
    for src in [*allowed, TRANSIT[family == 6]]:
        for proto in ('tcp','udp'):
            rules.append(f'-A INPUT -i uplink -s {src} -p {proto} --dport {PORT} -j ACCEPT')
    # No new connections to the gateway, LAN, metadata, or private control APIs.
    for address in local:
        parsed = ip.ip_address(address)
        if parsed.version == family:
            rules.append(f'-A OUTPUT -d {parsed} -j DROP')
    if family == 4:
        for address in NON_PUBLIC:
            rules.append(f'-A OUTPUT -d {address} -j DROP')
    for proto, ports in (('tcp',(53,443,853)),('udp',(53,))):
        for port in ports:
            dst = '-d 2000::/3 ' if family == 6 else ''
            rules.append(f'-A OUTPUT -o uplink {dst}-p {proto} --dport {port} -j ACCEPT')
    return '\n'.join([*rules,'COMMIT','']).encode()


def transport(rows, v6, dev):
    args = [str(Path.cwd()/'bin/pasta'),'--runas','0:0','-f','-q','-i',dev,'-I','uplink',
            '-a',TRANSIT[0],'-n','30','-g','192.0.2.1','--no-map-gw','--no-dhcp','--no-dhcpv6',
            '-D','none','-S','none','-T','none','-U','none','--config-net','-m','1500']
    hosts = ['127.0.0.1',*map(gateway,rows)]
    if v6:
        args += ['-a',TRANSIT[1],'-g','fe80::1']
        hosts += ['[::1]',*(f"[{ip.IPv6Interface(r['address']).ip}]" for r in v6)]
    else:
        args += ['-4','--no-ndp']
    for host in hosts:
        args += ['-t',f'{host}/{PORT}','-u',f'{host}/{PORT}']
    for host in ('127.0.0.1',gateway(rows[0])):
        args += ['-t',f'{host}/{PANEL}']
    return args


def start():
    rows, v6 = read_networks()
    # UID zero here maps to an unprivileged user on the gateway.
    mapping = Path('/proc/self/uid_map').read_text().split()
    require(len(mapping) == 3 and mapping[0] == '0' and int(mapping[1]) > 0 and mapping[2] == '1'
            and os.geteuid() == 0,'Private user namespace required.')
    path = Path.cwd() / 'state/config'
    for name in ('dns.config','auth.config','dashboard.pfx'):
        file = path / name
        require(file.is_file() and not file.is_symlink() and file.stat().st_size,
                'Restore the Technitium configuration before starting.')
    route, = json.loads(run('ip','-j','-4','route','get','1.1.1.1'))
    dev = route['dev']
    require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}',dev)
            and not dev.startswith(('lo','zt','tailscale','tun','wg','wt','br'))
            and dev not in {r['dev'] for r in rows}, 'Check the outbound interface.')
    args = transport(rows,v6,dev)
    local = [r['local'] for link in json.loads(run('ip','-j','addr','show'))
             for r in link['addr_info'] if r['family'] in ('inet','inet6')]
    # Establish the network boundary before opening any sockets. The helper
    # sees host routes, but cannot administer them. The .NET process inherits
    # no host sockets, gateway capabilities, or systemd credentials.
    parent = os.getpid()
    read, write = os.pipe()
    pid = os.fork()
    if not pid:
        try:
            os.close(write)
            if os.read(read, 1) != b'1' or os.getppid() != parent:
                os._exit(1)
            os.closerange(3, max(map(int, os.listdir('/proc/self/fd'))) + 1)
            os.execv(args[0],[*args,'--netns',f'/proc/{parent}/ns/net','--no-netns-quit'])
        finally:
            os._exit(1)
    os.close(read)
    try:
        ns = os.stat('/proc/self/ns/net').st_ino
        require(ctypes.CDLL(None).unshare(0x40000000) == 0
                and os.stat('/proc/self/ns/net').st_ino != ns
                and not run('ip','route','show','table','all')
                and not run('ip','-6','route','show','table','all')
                and isolated(json.loads(run('ip','-j','-d','addr','show')),boot=False),
                'Private network required.')
        os.environ['XTABLES_LOCKFILE'] = str(Path.cwd()/'xtables.lock')
        for family, name in ((4,'iptables'),(6,'ip6tables')):
            if family == 6 and not v6:
                continue
            run(name+'-legacy-restore','-w','3',data=firewall(rows,v6,local,family))
        os.write(write,b'1')
    finally:
        os.close(write)
    for _ in range(60):
        require(not os.waitpid(pid, os.WNOHANG)[0], 'The private DNS transport stopped.')
        current = [r['local'] for link in json.loads(run('ip','-j','addr','show'))
                   if link['ifname']=='uplink' for r in link['addr_info']
                   if not r.get('tentative') and not r.get('dadfailed')]
        if TRANSIT[0] in current and (not v6 or TRANSIT[1] in current):
            break
        time.sleep(.1)
    else:
        raise TimeoutError
    os.execvpe('setpriv',['setpriv','--bounding-set=-all','--inh-caps=-all','--no-new-privs',
                          *paths()],environment())
