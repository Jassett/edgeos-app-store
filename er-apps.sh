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
ExecStart=$BASE/bin/AdGuardHome --no-check-update --web-addr $(lan_ip):$WEB_PORT -c $BASE/adguard/AdGuardHome.yaml -w $BASE/adguard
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
OnActiveSec=30
OnUnitActiveSec=30
AccuracySec=5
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

adguard_up() { systemctl -q is-active er-adguard && ss -lnu | grep -q ":$DNS_PORT "; }

check() {
    if [ -f $BASE/dns-on ] && adguard_up; then redirect A; else redirect D; fi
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
    adguard_up || die "AdGuard no escucha en el puerto $DNS_PORT; termina el asistente"
    touch $BASE/dns-on
    redirect A
    echo "Filtrado activo. Si AdGuard se cae, el DNS vuelve al router en ~30 s."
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
  7) Estado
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
        7) status ;;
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
    *) die "opcion desconocida: $1" ;;
esac
