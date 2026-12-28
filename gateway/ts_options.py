#!/usr/bin/env python3
"""Node settings. Never transmit the full preferences over SSH."""
from __future__ import annotations
import ipaddress as ip
import json
from pathlib import Path
import re
import shlex
import subprocess as sp
import sys
import time

C = Path('/data/ucg-fiber/current')
SOCK = '/run/ucg-fiber/ts.sock'
PROTECTED = ('--accept-routes=false', '--netfilter-mode=off', '--ssh=false')
PRIVATE = tuple(map(ip.ip_network, ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
DEFAULTS = {'0.0.0.0/0','::/0'}
HOST = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
OFFICIAL = 'https://controlplane.tailscale.com'
SWITCH = Path('/data/ucg-fiber/ts/pending-profile')
PROFILE_ID = r'[a-f0-9]{4,16}'

def require(yes, reason):
    if not yes: raise ValueError(reason)

def control_server(value):
    """Only an HTTPS origin. Never echo a pasted token or an invalid URL."""
    error='Use an HTTPS server address with an optional port, without credentials or a path.'
    require(isinstance(value,str) and len(value)<=275 and value.isascii(),error)
    m=re.fullmatch(r'https://(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::([1-9][0-9]{0,4}))?/?',value)
    require(m and int(m[2] or 443)<=65535,error)
    host=m[1].lower()
    if host.startswith('[') or re.fullmatch(r'[0-9.]+',host):
        try:address=ip.ip_address(host.strip('[]'))
        except ValueError:raise ValueError(error) from None
        require((address.version==6)==host.startswith('[') and not address.is_unspecified
                and not address.is_multicast and not address.is_link_local
                and not getattr(address,'ipv4_mapped',None),error)
        host=f'[{address}]' if address.version==6 else str(address)
    else:
        require(len(host)<=253 and all(re.fullmatch(HOST,part) for part in host.split('.')),error)
    origin='https://'+host+(':'+m[2] if m[2] and m[2]!='443' else '')
    if origin=='https://login.tailscale.com':return OFFICIAL
    require(origin==OFFICIAL or not (host=='tailscale.com' or host.endswith('.tailscale.com')),
            'Choose Tailscale for the official service.')
    return origin

def headscale_key(data):
    # Headscale's current one-time keys and legacy hex keys. No file paths,
    # Tailscale OAuth secrets, API keys or extra lines.
    require(isinstance(data,bytes) and re.fullmatch(rb'(?:hskey-auth-[a-zA-Z0-9_-]{20,240}|[a-f0-9]{48})',data),
            'Enter a Headscale pre-authentication key.')
    return data

def run(*args, timeout=12):
    result=sp.run(args, text=True, capture_output=True, timeout=timeout)
    require(result.returncode == 0, 'Could not complete the operation. Check Tailscale status on the gateway.')
    return result.stdout

def ts(*args, **kwargs):
    return run(str(C/'tailscale'), '--socket='+SOCK, *args, **kwargs)

def checked_networks(routes):
    require(len(routes)<=16,'Up to 16 networks are supported.')
    nets=[]
    for raw in routes:
        n=ip.IPv4Network(raw, strict=True)
        require(n.prefixlen>=16 and any(n.subnet_of(p) for p in PRIVATE),'Only private IPv4 LANs with a prefix of /16 or longer.')
        require(not any(n.overlaps(old) for old in nets),'Duplicate or overlapping networks.')
        nets.append(n)
    return nets

def connected(nets):
    if not nets: return
    records=run(str(C/'manage'),'lan-records').splitlines()
    inventory=[(dev,ip.IPv4Interface(addr).network)
               for dev,addr in (v.split() for v in records if v.strip())]
    rules=[shlex.split(line) for line in run('iptables','-w','3','-S','UBIOS_INPUT_USER_HOOK').splitlines()]
    for n in nets:
        interfaces=[d for d,network in inventory if n.subnet_of(network)]
        require(len(interfaces)==1 and sum(1 for dev,a in inventory if dev==interfaces[0])==1,
                f'Network {n} does not match exactly one LAN on this gateway.')
        matches=[]
        for r in rules:
            if r[:4]!=['-A','UBIOS_INPUT_USER_HOOK','-i',interfaces[0]]:continue
            if r[4:7]==['-m','comment','--comment']:r=r[:4]+r[8:]
            if len(r)==6 and r[-2]=='-j':matches.append(r[-1])
        require(len(matches)==1 and re.fullmatch(r'UBIOS_(?:LAN|GUEST|CUSTOM[0-9]+)_LOCAL_USER',matches[0]),
                f'Cannot verify the local zone for {n}.')

def public(state,prefs):
    require(isinstance(prefs,dict),'Incomplete Tailscale preferences.')
    require(state in ('Running','NeedsLogin','NeedsMachineAuth','Starting','Stopped','NoState'),
            'Unknown Tailscale state.')
    name=prefs.get('Hostname','')
    require(isinstance(name,str) and (not name or re.fullmatch(HOST,name)), 'Unrecognized node name.')
    for key in ('ShieldsUp','RunSSH','RouteAll'):
        require(type(prefs.get(key)) is bool,'Incomplete Tailscale preferences.')
    raw=prefs.get('AdvertiseRoutes')
    if raw is None:raw=[]
    require(isinstance(raw,list) and all(isinstance(s,str) for s in raw),'Unrecognized route format.')
    unique=set(raw)
    require(len(unique)==len(raw),'Duplicate advertised routes.')
    exit_routes=unique&DEFAULTS
    require(not exit_routes or exit_routes==DEFAULTS,'Incomplete exit node advertisement.')
    routes=checked_networks([s for s in raw if s not in DEFAULTS])
    connector=prefs.get('AppConnector',{})
    protected=(not prefs['RouteAll'] and not prefs['RunSSH'] and
               type(prefs.get('NetfilterMode')) is int and prefs['NetfilterMode']==0 and
               not prefs.get('ExitNodeID') and not prefs.get('ExitNodeIP') and
               not prefs.get('AdvertiseConnector') and isinstance(connector,dict) and
               connector.get('Advertise',False) is False)
    out=dict(state=state, hostname=name, incoming=not prefs['ShieldsUp'],
                subnets=[str(n) for n in routes], exit_node=bool(exit_routes), protected=protected)
    if 'ControlURL' in prefs:
        raw=prefs['ControlURL']
        out['control_url']=control_server(OFFICIAL if raw=='' else raw)
    return out

def local_status():
    # Only BackendState and Self are consumed. Older clients may lack the flag.
    try:
        raw=ts('status','--json','--peers=false')
    except ValueError:
        raw=ts('status','--json')
    status=json.loads(raw)
    require(isinstance(status,dict) and (status.get('Self') is None or isinstance(status['Self'],dict)),
            'Incomplete Tailscale status.')
    return status


def info():
    status=local_status()
    return public(status.get('BackendState'),json.loads(ts('debug','prefs')))

def primary_routes(node):
    routes=node.get('PrimaryRoutes')
    if routes is None:return []
    require(isinstance(routes,list) and all(isinstance(s,str) for s in routes),'Unknown primary route format.')
    return routes

def check():
    status=local_status()
    cur=public(status.get('BackendState'),json.loads(ts('debug','prefs')))
    node=status.get('Self') or {}
    primary=primary_routes(node)
    return dict(settings=cur,online=node.get('Online') is True,
                primary=[route for route in cur['subnets'] if route in primary],
                exit_ready=node.get('ExitNodeOption') is True)


def report():
    """Separate what we advertise from the access seen by this node. Avoid peer data."""
    status=local_status()
    prefs=json.loads(ts('debug','prefs'))
    cur=public(status.get('BackendState'),prefs)
    print(json.dumps(cur))
    if cur['state']!='Running':return
    node=status.get('Self') or {}
    if node.get('Online') is not True:
        print('Tailscale service connection unconfirmed.')
    if cur['subnets']:
        primary=primary_routes(node)
        for route in cur['subnets']:
            role='primary' if route in primary else 'primary status unconfirmed · check approval or standby status'
            print('Advertised subnet ·',route,'·',role)
    if cur['exit_node']:
        ok=node.get('ExitNodeOption') is True
        print('Exit node advertised ·', 'approved' if ok else 'approval pending or unconfirmed in the admin console')
        try:
            if not run('ip','-6','route','show','default').strip():
                print('No default IPv6 route in the main table. Test IPv6 exit traffic separately.')
        except (OSError,ValueError,sp.SubprocessError):
            print('IPv6 exit traffic unverified.')
    if node.get('KeyExpiry'):
        print('The node key expires. Check it on your control server.')
    if (prefs.get('AutoUpdate') or {}).get('Apply') is True:
        print('Another Tailscale updater is active. Check the node preferences.')
    if not cur['protected']:print('Check externally managed settings before making changes.')

def args_for(name, nets, exit_node, incoming):
    require(not name or re.fullmatch(HOST,name),'Invalid node name.')
    require(incoming or not (nets or exit_node),'Sharing subnets or an exit node requires incoming connections.')
    return [*PROTECTED, '--shields-up='+str(not incoming).lower(),
            '--advertise-routes='+','.join(map(str,nets)),
            '--advertise-exit-node='+str(exit_node).lower()]+(['--hostname='+name] if name else [])

def matches(actual,expected):
    """Subnet order is not a preference. Preserve multiplicity and every other field."""
    return all((actual.get(k)==v if k!='subnets' else sorted(actual[k])==sorted(v))
               for k,v in expected.items())

def wait(expected):
    for _ in range(12):
        actual=info()
        if matches(actual,expected):
            return actual
        time.sleep(1)
    raise ValueError('The node did not confirm the changes. Check its status before continuing.')

def check_tls(server):
    """Check reachability and trust before touching a working profile."""
    import http.client
    import ssl
    client=http.client.HTTPSConnection(server[8:],timeout=8,context=ssl.create_default_context())
    try:
        client.connect()
    except (OSError,http.client.HTTPException):
        raise ValueError('Cannot reach a trusted HTTPS server. Check its address and certificate.') from None
    finally:
        client.close()

def selected_profile():
    rows=json.loads(ts('switch','--list','--json'))
    require(isinstance(rows,list) and all(isinstance(row,dict) for row in rows),
            'Cannot read the active Tailscale profile.')
    ids=[row.get('id') for row in rows if row.get('selected') is True]
    require(len(ids)==1 and isinstance(ids[0],str) and re.fullmatch(PROFILE_ID,ids[0]),
            'Cannot identify the active Tailscale profile. No changes made.')
    return ids[0]

def sign_in_link(line,server):
    # Never relay arbitrary CLI output, terminal escapes or cross-origin links.
    address=line.strip(b' \t\r\n')
    if not address.startswith(b'https://'):return
    parts=re.fullmatch(rb'(https://[a-zA-Z0-9.:\[\]-]{1,267})/[A-Za-z0-9/_~.%-]{1,2048}',address)
    require(parts and control_server(parts[1].decode('ascii'))==server,
            'The sign-in link has an unexpected address. Check the control server.')
    return address.decode('ascii')

def sign_in(name,server,key,monitor=False):
    import os
    import select
    # login creates a separate native profile. Never use logout or reauthenticate
    # the current profile in place. In particular, never carry its routes across.
    timeout=45 if key else 900
    cmd=[str(C/'tailscale'),'--socket='+SOCK,'login','--login-server='+server,
         *args_for(name,[],False,False),'--timeout='+str(timeout)+'s']
    if key:cmd.append('--auth-key=file:/proc/self/fd/0')
    error=('Headscale did not accept the sign-in. Check the server and use a fresh key.'
           if key else 'Sign-in did not finish. Check the control server and device approval.')
    with sp.Popen(cmd,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.STDOUT,start_new_session=True) as proc:
        try:
            if key:proc.stdin.write(key)
            proc.stdin.close()
            deadline=time.monotonic()+timeout+10
            readers=[proc.stdout,sys.stdin] if monitor else [proc.stdout]
            pending=b''
            while True:
                delay=deadline-time.monotonic()
                ready=select.select(readers,[],[],max(delay,0))[0]
                if sys.stdin in ready:raise KeyboardInterrupt
                require(ready and delay>0,error)
                chunk=os.read(proc.stdout.fileno(),4096)
                if not chunk:break
                *lines,pending=(pending+chunk).split(b'\n')
                require(len(pending)<=4096,error)
                for line in lines:
                    link=sign_in_link(line,server)
                    if link:
                        require(not key,error)
                        print(link,flush=True)
            require(proc.wait(timeout=5)==0,error)
        finally:
            if proc.poll() is None:proc.kill()

def begin_switch(profile):
    """Keep only the previous native profile ID across an interrupted switch."""
    import os
    import tempfile
    with tempfile.NamedTemporaryFile(dir=SWITCH.parent) as marker:
        marker.write(profile.encode('ascii'))
        marker.flush()
        os.fsync(marker.fileno())
        os.link(marker.name,SWITCH)

def restore_profile(profile,previous=None):
    require(re.fullmatch(PROFILE_ID,profile),'Invalid recovery profile.')
    ts('switch',profile,timeout=30)
    if previous is not None:wait(previous)
    require(selected_profile()==profile,'Profile could not be verified.')
    SWITCH.unlink(missing_ok=True)

def recover_profile():
    require(not SWITCH.is_symlink() and SWITCH.is_file() and SWITCH.stat().st_size<=16,
            'Check the Tailscale recovery marker.')
    restore_profile(SWITCH.read_text(encoding='ascii'))

def enroll(name,server,method,previous,monitor=False):
    """Run under the manager lock. The key travels only through anonymous pipes."""
    import signal
    server=control_server(server)
    require(re.fullmatch(HOST,name) and (method=='link' or (method=='key' and server!=OFFICIAL)),
            'Invalid Tailscale sign-in options.')
    key=None
    if method=='key':
        data=sys.stdin.buffer.readline(256) if monitor else sys.stdin.buffer.read(256)
        key=headscale_key(data.removesuffix(b'\n') if monitor else data)
    require(not SWITCH.exists() and not SWITCH.is_symlink(),
            'A previous switch was interrupted. Restart the Tailscale service to recover.')
    before=info()
    require(before['protected'],'Check external Tailscale settings before signing in.')
    profile=None
    if previous=='new':
        require(before['state']=='NeedsLogin','Node already linked or not ready. Check status.')
    else:
        require(before['state']=='Running' and control_server(previous)==before.get('control_url')
                and before['control_url']!=server,'Control server changed or unavailable. Check status first.')
        profile=selected_profile()
    check_tls(server)
    def cancel(*_):
        raise KeyboardInterrupt
    if profile:
        try:begin_switch(profile)
        except OSError:raise ValueError('Could not save the recovery profile. No changes made.') from None
    handlers={sig:signal.signal(sig,cancel) for sig in (signal.SIGHUP,signal.SIGTERM)}
    try:
        sign_in(name,server,key,monitor)
        ts('set','--auto-update=false')
        wait(dict(state='Running',hostname=name,protected=True,incoming=False,
                  exit_node=False,subnets=[],control_url=server))
        if profile:SWITCH.unlink()
    except (KeyboardInterrupt,ValueError,OSError,sp.SubprocessError) as exc:
        message=(str(exc) if isinstance(exc,ValueError) and not isinstance(exc,json.JSONDecodeError)
                 else 'Sign-in interrupted.')
        try:
            if profile:
                restore_profile(profile,before)
            else:
                ts('down')
        except (ValueError,OSError,sp.SubprocessError):
            raise ValueError('Could not confirm recovery. Check Tailscale from the local network.') from None
        raise ValueError(message+(' Previous profile restored.' if profile else ' No networks shared.')) from None
    finally:
        for sig,handler in handlers.items():signal.signal(sig,handler)
    print('Control server verified. Sharing is off.')

def change(action,*args):
    if action=='ts-enroll':
        require(len(args)==4 or (len(args)==5 and args[4]=='session'),'Missing Tailscale sign-in options.')
        return enroll(*args[:4],monitor=len(args)==5)
    if action=='ts-check':
        print(json.dumps(check()))
        return
    old=info()
    if action=='ts-info':
        print(json.dumps(old))
        return
    if action=='ts-pause':
        require(old['state']=='Running','The node is offline.')
        ts('down')
        wait({'state':'Stopped'})
        print('Tailscale paused. Your account is still linked.')
        return
    require(old['protected'],'Check external Tailscale settings before changing this node.')
    if action=='ts-resume':
        require(old['state']=='Stopped','The node is not paused.')
        nets=checked_networks(old['subnets'])
        connected(nets)
        try:
            # A bare up resumes the saved node without resetting user preferences.
            ts('up', timeout=40)
            # 'up' resets AutoUpdate.Apply to the account default on some clients.
            ts('set','--auto-update=false')
            wait(dict(old,state='Running'))
        except (ValueError,OSError,sp.SubprocessError) as err:
            try:
                ts('down')
                wait({'state':'Stopped'})
            except (ValueError,OSError,sp.SubprocessError):
                raise ValueError('Resume incomplete. Check the node and its advertised routes.') from err
            raise ValueError('Cannot verify the connection. The node remains paused.') from err
        print('Node connected with its previous preferences.')
        return
    require(action in ('routes','ts-options') and old['state']=='Running','Link or resume the node first.')
    if action=='routes':
        require(len(args)==2,'Requested routes are missing.')
        routes,exit_flag=args
        inbound_flag=str(bool(routes) or exit_flag=='true').lower()
        name=old['hostname']
    else:
        require(len(args) in (4,5),'Missing node settings.')
        if len(args)==5:
            require(control_server(args[4])==old.get('control_url'),'Control server changed. Check the node before sharing.')
        routes,exit_flag,inbound_flag,name=args[:4]
        name=name or old['hostname']
    require(exit_flag in ('true','false') and inbound_flag in ('true','false'),'Invalid Tailscale option.')
    nets=checked_networks(routes.split(',') if routes else [])
    connected(nets)
    exit_node=exit_flag=='true'
    incoming=inbound_flag=='true'
    wanted=dict(old,hostname=name,subnets=list(map(str,nets)),exit_node=exit_node,incoming=incoming)
    options=args_for(name,nets,exit_node,incoming)
    if not matches(old,wanted):
        sent=False
        try:
            ts('set',*options)
            sent=True
            wait(wanted)
        except (ValueError,OSError,sp.SubprocessError) as err:
            # A failed command can still have reached the daemon. If it did
            # nothing, avoid another write or pausing a healthy node.
            if not sent:
                try:
                    unchanged=matches(info(),old)
                except (ValueError,OSError,sp.SubprocessError):
                    unchanged=False
                if unchanged:
                    raise ValueError('Tailscale did not apply the change. Previous settings verified.') from err
            try:
                prev=checked_networks(old['subnets'])
                connected(prev)
                revert=args_for(old['hostname'],prev,old['exit_node'],old['incoming'])
                if not old['hostname']:revert.append('--hostname=')
                ts('set',*revert)
                wait(old)
            except (ValueError,OSError,sp.SubprocessError):
                try:
                    ts('down')
                    wait({'state':'Stopped'})
                except (ValueError,OSError,sp.SubprocessError):
                    raise ValueError('Rollback and pause unconfirmed. Check the node manually.') from err
                raise ValueError('Rollback unconfirmed. Tailscale has been paused as a precaution.') from err
            raise ValueError('Changes unconfirmed. Previous settings restored.') from err
    print('Tailscale settings verified.')

# Linux userspace routing invokes "ping -c 1 -W 3 <IP>". Some gateways
# disallow unprivileged ping sockets. Keep the node's empty capability set.
ECHO_DIR=Path('/run/ucg-fiber')
ECHO_UNIT='ucgf-ts-echo'

def echo_unit():
    import os
    invocation=os.getenv('INVOCATION_ID','')
    require(re.fullmatch('[a-f0-9]{32}',invocation),'Missing service invocation.')
    return ECHO_UNIT+'-'+invocation

def stop_echo():
    if (ECHO_DIR/'echo.sock').is_socket():
        run('/usr/bin/systemctl','stop',echo_unit()+'.socket',timeout=5)

def prepare_echo():
    import os
    import socket
    import stat
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_ICMP):
            return
    except PermissionError:
        pass
    for executable in ('/usr/bin/ping','/usr/bin/socat'):
        meta=os.stat(executable)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022
                and os.access(executable,os.X_OK),'Check system ping tools.')
    meta=ECHO_DIR.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o077,
            'Unexpected Tailscale runtime directory.')
    folder=ECHO_DIR/'echo-bin'
    folder.mkdir(mode=0o700)
    # RuntimeDirectory may be on a noexec mount. Only link to verified code.
    name=echo_unit()
    props=['BindsTo='+name+'.socket','NoNewPrivileges=yes',
           'CapabilityBoundingSet=CAP_NET_RAW','RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
           'ProtectSystem=strict','ProtectHome=yes','PrivateDevices=yes','PrivateTmp=yes',
           'ProtectKernelTunables=yes','ProtectControlGroups=yes','RestrictNamespaces=yes',
           'MemoryMax=32M','TasksMax=5','UMask=0077','TimeoutStopSec=1s','KillMode=control-group']
    sock=['ListenStream='+str(ECHO_DIR/'echo.sock'),'SocketMode=0600','Backlog=4',
          'RemoveOnStop=yes']
    run('/usr/bin/systemd-run','--quiet','--collect','--unit='+name,
        *('--socket-property='+v for v in sock),*('--property='+v for v in props),
        '/usr/bin/python3','-IBS',str(C/'ts_options.py'),'serve-echo',timeout=5)
    (folder/'ping').symlink_to(C/'manage')

def echo_target(data):
    require(1<=len(data)<=40 and data.endswith(b'\n') and b'%' not in data,'Invalid echo target.')
    addr=ip.ip_address(data[:-1].decode('ascii'))
    if getattr(addr,'ipv4_mapped',None):addr=addr.ipv4_mapped
    require(not (addr.is_multicast or addr.is_unspecified or str(addr)=='255.255.255.255'),
            'Unicast required.')
    return str(addr)

def serve_echo():
    """Accept only local, single-address probes. Reply only after a real echo."""
    import os
    import select
    import socket
    require(os.getenv('LISTEN_PID')==str(os.getpid()) and os.getenv('LISTEN_FDS')=='1',
            'Missing local socket.')
    with socket.socket(fileno=3) as listener:
        require(listener.getsockname()==str(ECHO_DIR/'echo.sock'),'Unexpected socket.')
        echo_loop(listener,select.select)

def echo_loop(listener,select):
    import collections
    import os
    jobs={}
    recent=collections.deque(maxlen=8)
    idle=time.monotonic()+5
    while True:
        now=time.monotonic()
        for proc,(client,deadline,fd) in list(jobs.items()):
            if proc.poll() is None:
                if now<deadline:continue
                proc.kill()
                proc.wait()
            if fd is not None:os.close(fd)
            if proc.returncode==0:
                try:client.sendall(b'1')
                except OSError:pass
            client.close()
            del jobs[proc]
        if not jobs and now>=idle:return
        # Wake as soon as a child exits. Older kernels use a bounded poll.
        readers=[listener]
        wait=max(0,idle-now) if not jobs else 3.5
        for _,deadline,fd in jobs.values():
            if fd is None:wait=min(wait,0.02)
            else:readers.append(fd)
            wait=min(wait,max(0,deadline-now))
        if listener not in select(readers,[],[],wait)[0]:continue
        client,_=listener.accept()
        try:
            now=time.monotonic()
            if len(jobs)>=4 or (len(recent)==8 and now-recent[0]<1):
                client.close()
                continue
            data=b''
            while not data.endswith(b'\n') and len(data)<=40:
                remaining=now+0.2-time.monotonic()
                if remaining<=0:break
                client.settimeout(remaining)
                block=client.recv(41-len(data))
                if not block:break
                data+=block
            target=echo_target(data)
            proc=sp.Popen(['/usr/bin/ping','-n','-c','1','-W','3','-w','3',target],
                          stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            try:fd=os.pidfd_open(proc.pid)
            except (OSError,AttributeError):fd=None
            jobs[proc]=(client,now+3.5,fd)
            recent.append(now)
            idle=now+5
        except (ValueError,OSError):
            client.close()


if __name__=='__main__':
    try:
        if sys.argv[1:]==['prepare-echo']:
            try:prepare_echo()
            except (OSError,ValueError,sp.SubprocessError):
                print('Tailscale · Local echo helper unavailable. Using system ping.')
        elif sys.argv[1:]==['stop-echo']:stop_echo()
        elif sys.argv[1:]==['serve-echo']:serve_echo()
        elif sys.argv[1:]==['validate']:
            current=info()
            require(current['protected'],'Check node protections')
            connected(checked_networks(current['subnets']))
            print('Tailscale · '+current['state'])
        elif sys.argv[1:]==['report']:report()
        elif sys.argv[1:]==['recover-profile']:recover_profile()
        else:change(*sys.argv[1:])
    except (ValueError,OSError,sp.SubprocessError,KeyError,TypeError,AttributeError) as exc:
        sys.exit('Tailscale · '+(str(exc) if isinstance(exc,ValueError) and not isinstance(exc,json.JSONDecodeError)
                                 else 'Could not verify the configuration.'))

