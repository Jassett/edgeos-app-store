"""Check the short-lived DNS supervisor handoff without invoking systemd."""
from pathlib import Path
import subprocess as sp
import tempfile
import unittest

import ucg


class SupervisorHandoffTests(unittest.TestCase):
    def exercise(self, script):
        functions = (ucg.GATEWAY / 'manage').read_text().split(
            '\ncase "${1:-}" in\n    trial|exercise|', 1)[0]
        setup = r"""
D=$1 C=$1/current UNITS=$1
mkdir "$D/rel.old" "$D/rel.new" "$D/pending"
ln -s rel.new "$C"
touch "$C/AdGuardHome" "$C/dns.service" "$D/$LAN" "$D/lan.json"
ln "$C/AdGuardHome" "$D/rel.old/AdGuardHome"
echo 'rel.old rel.new @none' > "$D/pending/restarts"
echo before > "$D/rel.old/lan.py"
echo after > "$C/lan.py"
oldid=1234567890abcdef1234567890abcdef
active=yes
supervisor=yes
permit=yes
unit_id=$oldid
systemctl(){
    case $1 in
        show) echo "$unit_id" ;;
        is-active)
            case $3 in
                "$AG") [[ $active == yes ]] ;;
                "$LAN") [[ $supervisor == yes ]] ;;
                "ucgf-dns-refresh-$oldid.service") [[ $permit == yes ]] ;;
                *) return 3 ;;
            esac ;;
        restart) echo fallback ;;
        *) exit 98 ;;
    esac
}
multi_dns(){ [[ ${reject:-} != "$1" ]]; }
systemd-run(){
    [[ " $* " == *" --unit=ucgf-dns-refresh-$oldid "* ]] || exit 99
    [[ ${runner:-yes} == yes ]] || return 1
    echo handed-off
}
run(){ refresh_dns_watcher @none rel.old update; }
"""
        with tempfile.TemporaryDirectory() as d:
            result = sp.run(['bash','-s','--',d],input=functions+setup+script,
                            text=True,capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
        return result.stdout.splitlines()

    def test_only_successful_outgoing_invocation_may_keep_rules(self):
        self.exercise(r"""
SERVICE_RESULT=success INVOCATION_ID=$oldid
dns_handoff_active
for SERVICE_RESULT in exit-code signal timeout oom-kill ''; do
    if dns_handoff_active; then exit 71; fi
done
SERVICE_RESULT=success
for INVOCATION_ID in '' invalid 'abc*' 2234567890abcdef1234567890abcdef; do
    if dns_handoff_active; then exit 72; fi
done
INVOCATION_ID=$oldid
if active=no dns_handoff_active; then exit 73; fi
if permit=no dns_handoff_active; then exit 74; fi
rm "$D/pending/restarts"
if dns_handoff_active; then exit 75; fi
""")

    def test_revalidate_both_families_and_use_cold_restart_on_uncertainty(self):
        result = self.exercise(r"""
run
touch "$D/lan6.json"
run
reject=ipv6-verify run
reject=verify run
runner=no run
active=no run
supervisor=no run
unit_id=bad run
unit_id=00000000000000000000000000000000 run
refresh_dns_watcher @none rel.old
refresh_dns_watcher stopliga rel.old update
echo changed > "$D/$LAN"
run
: > "$D/$LAN"
echo 'rel.wrong rel.new @none' > "$D/pending/restarts"
run
echo 'rel.old rel.new @none' > "$D/pending/restarts"
rm "$C/AdGuardHome"
ln -s "$D/rel.old/AdGuardHome" "$C/AdGuardHome"
run
rm "$C/AdGuardHome"
touch "$C/AdGuardHome"
run
""")
        self.assertEqual([x for x in result if x in ('handed-off','fallback')],
                         ['handed-off']*2+['fallback']*13)

    def test_failed_or_skipped_start_explicitly_clears_the_redirects(self):
        result = self.exercise(r"""
systemd-run(){
    local cmd=${!#}
    cmd=${cmd//\/data\/ucg-fiber\/current\/manage clear/echo cleared}
    [[ $cmd == *'echo cleared'* ]] || exit 80
    bash -c 'systemctl(){ [[ $1 != "$0" ]]; }; '"$cmd" "$failed"
}
failed=none run
failed=restart run
failed=is-active run
""")
        self.assertEqual([x for x in result if x in ('fallback','cleared')],
                         ['cleared','fallback']*2)

    def test_scoped_refresh_needs_exact_plan_and_unchanged_resolver(self):
        events=self.exercise(r"""
for APPS in tailscale stopliga stopliga+tailscale; do
    echo "rel.old rel.new $APPS" > "$D/pending/restarts"
    refresh_dns_watcher "$APPS" rel.old update
done
APPS=tailscale
refresh_dns_watcher "$APPS" rel.old update
refresh_dns_watcher stopliga+tailscale rel.old update
echo "rel.old rel.new $APPS" > "$D/pending/restarts"
refresh_dns_watcher "$APPS" rel.old rollback
refresh_dns_watcher "$APPS" rel.old
reject=verify refresh_dns_watcher "$APPS" rel.old update
touch "$D/lan6.json"
reject=ipv6-verify refresh_dns_watcher "$APPS" rel.old update
echo 'rel.bad rel.new tailscale' > "$D/pending/restarts"
refresh_dns_watcher tailscale rel.old update
for APPS in adguard adguard+tailscale both @all; do
    echo "rel.old rel.new $APPS" > "$D/pending/restarts"
    refresh_dns_watcher "$APPS" rel.old update
done
""")
        self.assertEqual([x for x in events if x in ('fallback','handed-off')],
                         ['handed-off']*3+['fallback']*7)

    def test_interrupted_switch_can_return_a_live_supervisor_to_a_verified_release(self):
        events=self.exercise(r"""
echo rel.old > "$D/pending/previous"
echo 'dns_handoff_active() {' > "$D/rel.old/manage"
touch "$D/rel.old/dns.service"
ln -sfn rel.old "$C"
APPS=both
restore(){ refresh_dns_watcher "$scope" rel.new recovery; }
for scope in @none tailscale; do
    echo "rel.old rel.new $scope" > "$D/pending/restarts"
    restore
done
# The same evidence must not authorize a forward or manual switch.
refresh_dns_watcher tailscale rel.new update
refresh_dns_watcher tailscale rel.new rollback
touch "$D/lan6.json"
reject=ipv6-verify restore
reject=verify restore
active=no restore
unit_id=bad restore
echo 'rel.new rel.old tailscale' > "$D/pending/restarts"
restore
echo 'rel.old rel.new tailscale' > "$D/pending/restarts"
echo rel.other > "$D/pending/previous"
restore
echo rel.old > "$D/pending/previous"
mv "$D/pending/previous" "$D/real"
ln -s "$D/real" "$D/pending/previous"
restore
rm "$D/pending/previous"
mv "$D/real" "$D/pending/previous"
touch "$D/pending/vendor"
restore
rm "$D/pending/vendor"
echo older > "$D/rel.new/dns.service"
restore
: > "$D/rel.new/dns.service"
echo 'old release without handoff' > "$C/manage"
restore
""")
        self.assertEqual([x for x in events if x in ('fallback','handed-off')],
                         ['handed-off']*2+['fallback']*12)

    def test_interrupted_switch_never_transfers_to_an_unrelated_selection(self):
        events=self.exercise(r"""
echo rel.old > "$D/pending/previous"
echo 'dns_handoff_active() {' > "$D/rel.old/manage"
touch "$D/rel.old/dns.service"
ln -sfn rel.old "$C"
APPS=adguard+stopliga
for scope in tailscale stopliga @bogus; do
    echo "rel.old rel.new $scope" > "$D/pending/restarts"
    refresh_dns_watcher "$scope" rel.new recovery
done
[[ $APPS == adguard+stopliga ]]
""")
        self.assertEqual([x for x in events if x in ('fallback','handed-off')],
                         ['fallback','handed-off','fallback'])
