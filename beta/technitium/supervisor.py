"""Verify the resolver before attaching either address family to UniFi DNS."""
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import time

import lan
from policy import (FAILURES, PANEL, PORT, ROOT, active, both, enabled, encode, free_dns,
                    gateway, probe, receipt, require, run, selection, service_id, unit, write)


def guards(rows):
    """Match incoming DNS only after DNAT. Never grant dashboard access through a UniFi deny."""
    for i, row in enumerate(rows):
        for proto, port in [('tcp', PORT), ('udp', PORT)] + ([] if i else [('tcp', PANEL)]):
            base = ('-d',gateway(row)+'/32','-p',proto,'--dport',str(port))
            checks = [('!','-i',row['dev']),('!','-s',row['src'])]
            if port == PORT:
                checks += [('-m','conntrack','!','--ctstate','DNAT'),
                           ('-m','conntrack','!','--ctorigdstport','53')]
            for clause in checks:
                tag = 'uas-td-' + hashlib.sha256(' '.join(base+clause).encode()).hexdigest()[:16]
                yield ('filter','INPUT',list(base+clause+('-m','comment','--comment',tag,'-j','DROP')))


def spare(rule):
    table, chain, opts = rule
    return table, chain, [*opts[:-3],opts[-3]+'-hold',*opts[-2:]]


def delete(rule):
    table, chain, opts = rule
    for _ in range(4):
        if not lan.exact(rule):
            return
        lan.ipt(table,'-D',chain,*opts)
    require(not lan.exact(rule), 'Check duplicate private port rules.')


def drop_guards(rows):
    for rule in guards(rows):
        delete(rule)
        delete(spare(rule))


def guard4(rows, previous=None):
    raw = lan.ipt('filter','-S','INPUT')
    key = hashlib.sha256(raw.encode()).digest()
    now = time.monotonic()
    if previous and key == previous[0] and 0 <= now-previous[1] < lan.FULL_CHECK_SECONDS:
        return previous
    rules = list(guards(rows))
    want = {r[2][-3] for r in rules}
    seen = set()
    for line in raw.splitlines():
        if line.startswith('-A INPUT '):
            tag = lan.ipv6_label(lan.tokens(line))
            if tag not in want:
                break
            require(tag not in seen, 'Duplicate listener guard.')
            seen.add(tag)
    for rule in rules:
        _, chain, opts = rule
        if opts[-3] in seen:
            require(lan.exact(rule), 'Listener guard changed.')
            if opts[-3]+'-hold' in raw:
                delete(spare(rule))
            continue
        moved = lan.exact(rule)
        if moved:
            # Keep one exact guard active while returning a displaced rule to the top.
            if not lan.exact(spare(rule)):
                lan.ipt('filter','-I',chain,*spare(rule)[2])
            lan.ipt('filter','-D',chain,*opts)
        lan.ipt('filter','-I',chain,*opts)
        require(lan.exact(rule), 'Could not protect the private listener.')
        if moved or opts[-3]+'-hold' in raw:
            delete(spare(rule))
    if len(seen) != len(rules):
        return None
    return key, now


def retire4(rows, old_port, *, check=False):
    """New queries can reuse the same UDP source port after a failure or recovery."""
    for row in rows:
        gw = gateway(row)
        args = ['conntrack','-L' if check else '-D','-f','ipv4','-p','udp',
                '--orig-src',row['src'],'--orig-dst',gw,'--orig-port-dst','53',
                '--reply-src',gw,'--reply-port-src',str(old_port)]
        result = sp.run(args,env=dict(os.environ,LC_ALL='C'),stdout=sp.DEVNULL,
                        stderr=sp.PIPE,text=True,timeout=4)
        if not check and result.returncode == 1 and ' 0 flow entries have been deleted.' in result.stderr:
            continue
        require(result.returncode == 0, 'Could not check the selected DNS flows.')


def detach4(rows):
    try:
        lan.clean(rows,PORT)
    finally:
        retire4(rows,PORT)


def snapshot():
    # The private directory under /run survives unit restarts and ExecStopPost.
    # An interrupted upgrade cannot replace it by rewriting the installed copy.
    return selection(Path(sys.argv[0]).with_name('bound.json'))


def detach(*, stopped=False):
    rows, v6 = receipt(bound=True) if stopped else snapshot()
    try:
        detach4(rows)
    finally:
        if v6:
            lan.ipv6_cleanup(v6, PORT, guards=stopped)
    if stopped:
        drop_guards(rows)


def native4(rows, *, listening=False):
    endpoints = {(a[0],a[4]) for line in run('ss','-H','-4','-lntu').splitlines()
                 if len(a:=line.split()) >= 5}
    if listening:
        actual = {(proto,addr) for proto,addr in endpoints if addr.endswith(':'+str(PORT))}
        wanted = {(proto,host+':'+str(PORT)) for proto in lan.PROTOS
                  for host in ['127.0.0.1',*map(gateway,rows)]}
        require(actual == wanted, 'Unexpected private IPv4 listener.')
    for row in rows:
        allowed = [host+suffix+':53' for host in (gateway(row),'0.0.0.0','*')
                   for suffix in ('','%'+row['dev'])]
        for proto in lan.PROTOS:
            require(any((proto, item) in endpoints for item in allowed),
                    'Native IPv4 DNS must remain available on every selected LAN.')


def status_file(instance):
    return Path('/run') / unit(instance,True) / 'health.json'


def status(instance):
    try:
        path = status_file(instance)
        data = json.loads(path.read_bytes())
        if (0 <= time.monotonic() - data['time'] <= 40 and
                data['ipv4'] in ('filtering','fallback') and
                data['ipv6'] in ('filtering','fallback','partial','off')):
            return data['ipv4'], data['ipv6']
    except FAILURES:
        pass
    return 'unknown','unknown'


def eligible():
    return enabled() and not os.path.lexists(ROOT / 'suspended') and free_dns()


def wait_for_change(pid, seconds):
    """Use a kernel exit notification even if the vendor is restarted in seconds."""
    if not pid:
        time.sleep(seconds)
        return
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    except (AttributeError, OSError):
        # Older kernels have neither pidfds nor python bindings for them.
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and Path('/proc',str(pid)).is_dir():
            time.sleep(min(1, max(0,deadline-time.monotonic())))
        return
    try:
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        poller.poll(int(seconds*1000))
    finally:
        os.close(fd)


def heartbeat(path):
    # The DNS check itself can hang. Only report *completed* passes.
    if path:
        if path.startswith('@'):
            path = '\0' + path[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1)
            sock.sendto(b'WATCHDOG=1', path)


def silent(v6):
    # A missing host transport or an unresponsive daemon merits a restart.
    # An intentional policy change or a negative DNS answer does not.
    for host in (('127.0.0.1','::1') if v6 else ('127.0.0.1',)):
        try:
            probe(host,PORT,False,positive=True)
        except OSError:
            continue
        except FAILURES:
            return False
        return False
    return True


def revive(instance, pid, v6):
    # Re-check identity and the pause marker immediately before asking the
    # service manager. A stopped service must never be brought back by this.
    if not silent(v6) or not eligible() or active(instance,pid=True)!=pid:
        return False
    run('systemctl','--no-block','try-restart',unit(instance)+'.service')
    print('Technitium DNS · restarting unresponsive resolver. UniFi DNS stays active.',flush=True)
    return True


def watch():
    """Use Technitium checks in the adapter's own private copy of the LAN policy."""
    # The supervisor runs as a standalone zipapp. The installed AdGuard
    # watcher and the store never import this module or need a restart.
    original = lan.probe
    try:
        lan.probe = both
        watch_loop()
    finally:
        lan.probe = original


def watch_loop():
    """systemd also runs detach after a kill, an exception or an interrupted start."""
    notify = os.environ.pop('NOTIFY_SOCKET', None)
    instance = service_id()
    rows, v6 = snapshot()
    state4 = state6 = cache = last = None
    up4 = up6 = False
    failures = 0
    unresponsive = retry_after = 0
    previous_pid = None
    while eligible():
        cache = guard4(rows,cache)
        pid = active(instance,pid=True)
        available = bool(pid)
        live = None
        try:
            require(available,'Resolver stopped.')
            native4(rows,listening=True)
            for tcp in (False,True):
                both('127.0.0.1', PORT, tcp)
            live = lan.available()
            state4 = lan.check_policy(rows,PORT,apply=True,previous=state4,live=live)
            if not up4:
                retire4(rows,53)
            up4 = True
        except FAILURES:
            state4 = None
            up4 = False
            detach4(rows)
        ipv6 = 'off'
        if v6:
            try:
                require(available,'Resolver stopped.')
                state6 = lan.ipv6_check(rows,v6,PORT,apply=True,previous=state6,live=live,
                                        cold=not up6)
                up6, ipv6 = True, 'filtering'
            except lan.IPv6Partial:
                state6, up6, ipv6 = None, False, 'partial'
            except FAILURES:
                state6, up6, ipv6 = None, False, 'fallback'
                lan.ipv6_cleanup(v6,PORT)
        current = ('filtering' if up4 else 'fallback',ipv6)
        write(status_file(instance),encode(dict(time=time.monotonic(),ipv4=current[0],ipv6=ipv6)))
        if current != last:
            print('Technitium DNS · IPv4',current[0],'· IPv6',ipv6,flush=True)
            last = current
        heartbeat(notify)
        failures = 0 if up4 and (not v6 or up6) else failures + 1
        offline = not up4 and ipv6 in ('off','fallback') and pid
        unresponsive = (unresponsive + 1 if pid==previous_pid else 1) if offline else 0
        previous_pid = pid
        if unresponsive >= 3 and time.monotonic() >= retry_after:
            if revive(instance,pid,v6):
                retry_after = time.monotonic() + 300
            unresponsive = 0
        wait_for_change(pid, 3 if 0 < failures <= 4 else 15)
