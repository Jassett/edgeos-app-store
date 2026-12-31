#!/bin/sh
# AdGuard Home y Tailscale para EdgeOS (ER4: mips64, ER-X-SFP: mipsle).
# Uso: sudo sh er-apps.sh
set -eu

AGH_VER=v1.0.3
TS_VER=1.106.6
BASE=/config/er-apps
BOOT=/config/scripts/post-config.d/er-apps
DNS_PORT=5300
WEB_PORT=3000

die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "ejecuta con sudo"

case "$(dpkg --print-architecture)/$(uname -m)" in
    mipsel/*)    AGH_ARCH=mipsle_softfloat; TS_ARCH=mipsle ;;
    mips/mips64) AGH_ARCH=mips64_softfloat; TS_ARCH=mips ;;   # tailscale mips64 falla al crear el TUN en big-endian
    *) die "arquitectura no soportada" ;;
esac

LAN_IF=eth1
[ -f $BASE/conf ] && . $BASE/conf
lan_ip() { ip -4 -o addr show "$LAN_IF" | awk '{sub("/.*","",$4); print $4; exit}'; }

prepare() {
    free=$(df -Pm /config | awk 'NR==2{print $4}')
    [ "$free" -ge 150 ] || die "faltan 150 MB libres en /config (hay $free)"
    if [ ! -f $BASE/conf ]; then
        printf 'Interfaz LAN [%s]: ' "$LAN_IF"; read -r ans
        LAN_IF=${ans:-$LAN_IF}
    fi
    [ -n "$(lan_ip)" ] || die "$LAN_IF no tiene IPv4"
    mkdir -p $BASE/bin $BASE/tmp $BASE/adguard $BASE/tailscale /config/scripts/post-config.d
    echo "LAN_IF=$LAN_IF" > $BASE/conf
    [ "$(readlink -f "$0")" = $BASE/er-apps.sh ] || install -m 755 "$0" $BASE/er-apps.sh
    printf '#!/bin/sh\nexec sh %s/er-apps.sh boot\n' $BASE > $BOOT
    chmod 755 $BOOT
}

# fetch URL destino sha256
fetch() {
    curl -fL --proto '=https' --proto-redir '=https' -o "$2" "$1"
    echo "$3  $2" | sha256sum -c - >/dev/null || die "checksum incorrecto: $1"
}

# Crea las unidades systemd de lo que este instalado (se pierden al actualizar firmware).
units() {
    if [ -x $BASE/bin/AdGuardHome ]; then
        cat > /etc/systemd/system/er-adguard.service <<EOF
[Unit]
Description=AdGuard Home
After=network.target
[Service]
ExecStart=/bin/sh $BASE/er-apps.sh run-adguard
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
        # Vigilante: redirige DNS solo mientras AdGuard responde
        cat > /etc/systemd/system/er-dns.service <<EOF
[Service]
Type=oneshot
ExecStart=/bin/sh $BASE/er-apps.sh check
EOF
        cat > /etc/systemd/system/er-dns.timer <<EOF
[Timer]
OnActiveSec=10
OnUnitActiveSec=10
AccuracySec=1
[Install]
WantedBy=timers.target
EOF
    fi
    if [ -x $BASE/bin/tailscaled ]; then
        cat > /etc/systemd/system/er-tailscale.service <<EOF
[Unit]
Description=Tailscale
After=network.target
[Service]
ExecStart=$BASE/bin/tailscaled --state=$BASE/tailscale/tailscaled.state --statedir=$BASE/tailscale --socket=/run/tailscale/tailscaled.sock
RuntimeDirectory=tailscale
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
    fi
    systemctl daemon-reload
}

# redirect A|D : anade o quita la redireccion 53 -> AdGuard en la LAN
redirect() {
    ip=$(lan_ip)
    for p in udp tcp; do
        r="PREROUTING -i $LAN_IF -d $ip -p $p --dport 53 -j REDIRECT --to-ports $DNS_PORT"
        if [ "$1" = A ]; then
            iptables -t nat -C $r 2>/dev/null || iptables -t nat -A $r
        else
            while iptables -t nat -D $r 2>/dev/null; do :; done
        fi
    done
}

redirected() { iptables -t nat -C PREROUTING -i "$LAN_IF" -d "$(lan_ip)" -p udp --dport 53 -j REDIRECT --to-ports $DNS_PORT 2>/dev/null; }

# resolves PUERTO : hay respuesta real en ese puerto de la IP LAN
resolves() {
    for n in cloudflare.com google.com; do
        # consulta A con perl: el "host" de EdgeOS no permite elegir puerto
        perl -MIO::Socket::INET -MIO::Select -e '
            my ($ip, $port, $name) = @ARGV;
            my $s = IO::Socket::INET->new(PeerAddr => $ip, PeerPort => $port, Proto => "udp") or exit 1;
            my $id = $$ & 0xffff;
            $s->send(pack("n6", $id, 0x100, 1, 0, 0, 0) . join("", map { pack("C/a*", $_) } split /\./, $name) . "\0" . pack("n2", 1, 1));
            IO::Select->new($s)->can_read(2) or exit 1;
            defined $s->recv(my $r, 512) or exit 1;
            my ($rid, $flags, $q, $answers) = unpack("n4", $r);
            exit(defined $answers && $rid == $id && !($flags & 15) && $answers ? 0 : 1);
        ' "$(lan_ip)" "$1" $n 2>/dev/null && return 0
    done
    return 1
}

adguard_up() { systemctl -q is-active er-adguard && resolves $DNS_PORT; }

# Si AdGuard no resuelve, el DNS vuelve al router. Tras 6 fallos (~1 min)
# con internet funcionando, reinicia AdGuard por si esta colgado.
check() {
    fails=/run/er-dns.fails
    if [ ! -f $BASE/dns-on ]; then
        redirect D; rm -f $fails
    elif adguard_up; then
        redirected || logger -t er-apps "DNS: filtrando con AdGuard"
        redirect A; rm -f $fails
    else
        if redirected; then logger -t er-apps "DNS: AdGuard no responde, se usa el DNS del router"; fi
        redirect D
        n=$(($(cat $fails 2>/dev/null || echo 0) + 1))
        if [ $n -ge 6 ] && resolves 53; then
            logger -t er-apps "DNS: reiniciando AdGuard"
            systemctl try-restart er-adguard
            n=0
        fi
        echo $n > $fails
    fi
}

run_adguard() {
    set -- --no-check-update -c $BASE/adguard/AdGuardHome.yaml -w $BASE/adguard
    # antes del asistente, panel solo en la LAN; despues manda lo que elegiste
    [ -f $BASE/adguard/AdGuardHome.yaml ] || set -- --web-addr "$(lan_ip):$WEB_PORT" "$@"
    exec $BASE/bin/AdGuardHome "$@"
}

ok() { if "$@" >/dev/null 2>&1; then echo OK; else echo FALLA; fi; }

diagnose() {
    status
    echo
    if [ -x $BASE/bin/AdGuardHome ]; then
        echo "AdGuard resuelve (puerto $DNS_PORT): $(ok resolves $DNS_PORT)"
        echo "DNS del router resuelve (53): $(ok resolves 53)"
        echo "Clientes redirigidos a AdGuard: $(if redirected; then echo si; else echo no; fi)"
    fi
    if [ -x $BASE/bin/tailscale ]; then
        echo "Tailscale: $($BASE/bin/tailscale status 2>&1 | head -1)"
    fi
    echo "Libre en /config: $(df -Pm /config | awk 'NR==2{print $4}') MB"
    echo "Memoria disponible: $(free -m | awk '/^Mem:/{print $7}') MB"
    echo
    echo "Ultimos cambios de DNS:"
    grep -h 'er-apps' /var/log/messages 2>/dev/null | tail -5 || true
}

install_adguard() {
    prepare
    f=AdGuardHome_linux_$AGH_ARCH.tar.gz
    url=https://github.com/AdguardTeam/AdGuardHome/releases/download/$AGH_VER
    sum=$(curl -fsSL "$url/checksums.txt" | awk -v f="./$f" '$2==f{print $1}')
    [ -n "$sum" ] || die "no hay checksum para $f"
    fetch "$url/$f" $BASE/tmp/$f "$sum"
    tar -xzf $BASE/tmp/$f -C $BASE/tmp
    $BASE/tmp/AdGuardHome/AdGuardHome --version || die "el binario no arranca en este equipo"
    systemctl stop er-adguard 2>/dev/null || true
    install -m 755 $BASE/tmp/AdGuardHome/AdGuardHome $BASE/bin/AdGuardHome
    rm -rf $BASE/tmp/*
    units
    systemctl enable er-adguard er-dns.timer
    systemctl restart er-adguard er-dns.timer
    echo
    echo "Abre http://$(lan_ip):$WEB_PORT y crea tu usuario."
    echo "En el asistente pon el puerto DNS $DNS_PORT (no 53)."
    echo "Despues vuelve aqui y activa el filtrado DNS (opcion 3)."
}

install_tailscale() {
    prepare
    f=tailscale_${TS_VER}_$TS_ARCH.tgz
    url=https://pkgs.tailscale.com/stable/$f
    sum=$(curl -fsSL "$url.sha256")
    fetch "$url" $BASE/tmp/$f "$sum"
    tar -xzf $BASE/tmp/$f -C $BASE/tmp
    d=$BASE/tmp/tailscale_${TS_VER}_$TS_ARCH
    $d/tailscale version || die "el binario no arranca en este equipo"
    systemctl stop er-tailscale 2>/dev/null || true
    install -m 755 $d/tailscale $d/tailscaled $BASE/bin/
    rm -rf $BASE/tmp/*
    units
    systemctl enable er-tailscale
    systemctl restart er-tailscale
    net=$(ip -4 route show dev "$LAN_IF" proto kernel | awk '{print $1; exit}')
    echo
    echo "Para conectar (abre el enlace que muestre):"
    echo "  sudo $BASE/bin/tailscale up --accept-dns=false --advertise-routes=$net"
}

dns_on() {
    adguard_up || die "AdGuard no resuelve en el puerto $DNS_PORT; termina el asistente"
    touch $BASE/dns-on
    redirect A
    echo "Filtrado activo. Si AdGuard se cae, el DNS vuelve al router en ~15 s."
}

dns_off() { rm -f $BASE/dns-on; redirect D; echo "Filtrado desactivado."; }

remove_adguard() {
    dns_off
    systemctl disable --now er-dns.timer er-adguard 2>/dev/null || true
    rm -f /etc/systemd/system/er-adguard.service /etc/systemd/system/er-dns.service /etc/systemd/system/er-dns.timer $BASE/bin/AdGuardHome
    systemctl daemon-reload
    echo "Quitado. La configuracion queda en $BASE/adguard"
}

remove_tailscale() {
    systemctl disable --now er-tailscale 2>/dev/null || true
    [ -x $BASE/bin/tailscaled ] && $BASE/bin/tailscaled --cleanup 2>/dev/null || true
    rm -f /etc/systemd/system/er-tailscale.service $BASE/bin/tailscale $BASE/bin/tailscaled
    systemctl daemon-reload
    echo "Quitado. La identidad queda en $BASE/tailscale"
}

boot() {
    units
    if [ -x $BASE/bin/AdGuardHome ]; then
        systemctl enable er-adguard er-dns.timer
        systemctl start --no-block er-adguard er-dns.timer
    fi
    if [ -x $BASE/bin/tailscaled ]; then
        systemctl enable er-tailscale
        systemctl start --no-block er-tailscale
    fi
}

status() {
    for s in er-adguard er-tailscale er-dns.timer; do
        echo "$s: $(systemctl is-active $s || true)"
    done
    [ -f $BASE/dns-on ] && echo "filtrado DNS: activado" || echo "filtrado DNS: desactivado"
}

menu() {
    cat <<EOF

  1) Instalar/actualizar AdGuard Home
  2) Instalar/actualizar Tailscale
  3) Activar filtrado DNS
  4) Desactivar filtrado DNS
  5) Quitar AdGuard Home
  6) Quitar Tailscale
  7) Diagnostico
  0) Salir
EOF
    printf 'Opcion: '; read -r o
    case "$o" in
        1) install_adguard ;;
        2) install_tailscale ;;
        3) dns_on ;;
        4) dns_off ;;
        5) remove_adguard ;;
        6) remove_tailscale ;;
        7) diagnose ;;
        *) exit 0 ;;
    esac
}

case "${1:-menu}" in
    menu) menu ;;
    boot) boot ;;
    check) check ;;
    install-adguard) install_adguard ;;
    install-tailscale) install_tailscale ;;
    dns-on) dns_on ;;
    dns-off) dns_off ;;
    status) status ;;
    diagnose) diagnose ;;
    run-adguard) run_adguard ;;
    *) die "opcion desconocida: $1" ;;
esac
