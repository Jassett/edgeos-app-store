#!/bin/sh
# AdGuard Home y Tailscale para EdgeOS (ER4: mips64, ER-X-SFP: mipsle).
# Uso: sudo sh er-apps.sh
set -eu

VERSION=6   # subir en cada cambio publicado: las actualizaciones comparan esto
UPDATE_URL=https://raw.githubusercontent.com/Jassett/edgeos-app-store/edgerouter/er-apps.sh
OLD=/config/tailscale   # instalacion manual anterior
OLD_BOOT=/config/scripts/post-config.d/tailscale.sh
AGH_VER=v1.0.3
TS_VER=1.106.6
BASE=/config/er-apps
BOOT=/config/scripts/post-config.d/er-apps
DNS_PORT=5300
WEB_PORT=3000

die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "ejecuta con sudo"

case "$(dpkg --print-architecture)/$(uname -m)" in
    mipsel/*)    AGH_ARCH=mipsle_softfloat; TS_ARCH=mipsle; NEED=70; TMP=/tmp/er-apps ;;
    mips/mips64) AGH_ARCH=mips64_softfloat; TS_ARCH=mips; NEED=150; TMP=/config/er-apps/tmp ;; # tailscale mips64 falla al crear el TUN en big-endian
    *) die "arquitectura no soportada" ;;
esac

LAN_IF=eth1
[ -f $BASE/conf ] && . $BASE/conf
if_ip() { ip -4 -o addr show "$1" 2>/dev/null | awk '{sub("/.*","",$4); print $4; exit}'; }
lan_ip() { if_ip "$LAN_IF"; }
dns_ifs() { cat $BASE/dns-ifs 2>/dev/null || echo "$LAN_IF"; }
legacy() { [ -x $OLD/tailscaled ]; }
# redes conectadas como red:interfaz, sin la WAN
lan_nets() {
    wan=$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
    ip -4 route show proto kernel scope link | awk -v w="$wan" '!/linkdown/ && $3!=w && $3!="tailscale0" && $3!="lo" {print $1 ":" $3}'
}

# La LAN no siempre es eth1: propone una interfaz con IPv4 y repite si no vale
choose_lan() {
    wan=$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
    ifs=$(ip -4 -o addr show | awk -v w="$wan" '$2!=w && $2!="lo" && $2!="tailscale0" {print $2}')
    def=
    for i in eth1 switch0 br0 $ifs; do
        if [ "$i" != "$wan" ] && [ -n "$(if_ip $i)" ]; then def=$i; break; fi
    done
    echo "Interfaces con IPv4:"
    ip -4 -o addr show | awk -v w="$wan" '$2!="lo" && $2!="tailscale0" {print "  " $2 "  " $4 ($2==w ? "  (WAN)" : "")}'
    while :; do
        printf 'Interfaz LAN [%s]: ' "$def"; read -r ans || die "no se eligio interfaz LAN"
        LAN_IF=${ans:-$def}
        if [ -n "$LAN_IF" ] && [ -n "$(lan_ip)" ]; then return 0; fi
        echo "'$LAN_IF' no tiene IPv4; elige una de la lista."
    done
}

prepare() {
    free=$(df -Pm /config | awk 'NR==2{print $4}')
    [ "$free" -ge $NEED ] || die "faltan $NEED MB libres en /config (hay $free)"
    [ -f $BASE/conf ] && [ -n "$(lan_ip)" ] || choose_lan
    [ -f $BASE/conf ] || { mkdir -p $BASE; touch $BASE/auto-update; }
    mkdir -p $BASE/bin $TMP $BASE/adguard $BASE/tailscale /config/scripts/post-config.d
    echo "LAN_IF=$LAN_IF" > $BASE/conf
    [ "$(readlink -f "$0")" = $BASE/er-apps.sh ] || install -m 755 "$0" $BASE/er-apps.sh
    printf '#!/bin/sh\nexec sh %s/er-apps.sh boot\n' $BASE > $BOOT
    chmod 755 $BOOT
    ln -sf $BASE/er-apps.sh /usr/bin/er-apps
    update_units
}

update_units() {
    if [ -f $BASE/auto-update ]; then
        cat > /etc/systemd/system/er-update.service <<EOF
[Service]
Type=oneshot
ExecStart=/bin/sh $BASE/er-apps.sh update
EOF
        cat > /etc/systemd/system/er-update.timer <<EOF
[Timer]
OnCalendar=daily
RandomizedDelaySec=3h
Persistent=true
[Install]
WantedBy=timers.target
EOF
        systemctl daemon-reload
        systemctl enable er-update.timer >/dev/null 2>&1
        systemctl start --no-block er-update.timer
    else
        systemctl disable --now er-update.timer >/dev/null 2>&1 || true
    fi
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
        legacy || ln -sf $BASE/bin/tailscale /usr/bin/tailscale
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

# Las reglas viven en una cadena propia (ER_DNS). dns-on guarda la MAC del
# equipo de prueba, o nada para toda la red.
redirect() {
    if [ "$1" = D ]; then iptables -t nat -F ER_DNS 2>/dev/null || true; return 0; fi
    src=$(cat $BASE/dns-on 2>/dev/null || true)
    iptables -t nat -N ER_DNS 2>/dev/null || true
    iptables -t nat -C PREROUTING -j ER_DNS 2>/dev/null || iptables -t nat -A PREROUTING -j ER_DNS
    for i in $(dns_ifs); do
        ip=$(if_ip "$i"); [ -n "$ip" ] || continue
        for p in udp tcp; do
            set -- ER_DNS -i "$i" ${src:+-m mac --mac-source "$src"} -d "$ip" -p $p --dport 53 -j REDIRECT --to-ports $DNS_PORT
            iptables -t nat -C "$@" 2>/dev/null || iptables -t nat -A "$@"
        done
    done
}

redirected() { iptables -t nat -S ER_DNS 2>/dev/null | grep -q REDIRECT; }

# resolves PUERTO [IP] : hay respuesta real en ese puerto (por defecto, IP LAN)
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
        ' "${2:-$(lan_ip)}" "$1" $n 2>/dev/null && return 0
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
        echo "Tailscale:"; check_tailscale
    fi
    net_test
    echo "Libre en /config: $(df -Pm /config | awk 'NR==2{print $4}') MB"
    echo "Memoria disponible: $(free -m | awk '/^Mem:/{print $7}') MB"
    echo
    echo "Ultimos cambios de DNS:"
    grep -h 'er-apps' /var/log/messages 2>/dev/null | tail -5 || true
}

install_adguard() {
    [ "$TS_ARCH" != mipsle ] || die "AdGuard no es compatible con este equipo"
    prepare
    f=AdGuardHome_linux_$AGH_ARCH.tar.gz
    url=https://github.com/AdguardTeam/AdGuardHome/releases/download/$AGH_VER
    sum=$(curl -fsSL "$url/checksums.txt" | awk -v f="./$f" '$2==f{print $1}')
    [ -n "$sum" ] || die "no hay checksum para $f"
    fetch "$url/$f" $TMP/$f "$sum"
    tar -xzf $TMP/$f -C $TMP
    $TMP/AdGuardHome/AdGuardHome --version || die "el binario no arranca en este equipo"
    systemctl stop er-adguard 2>/dev/null || true
    install -m 755 $TMP/AdGuardHome/AdGuardHome $BASE/bin/AdGuardHome
    rm -rf $TMP/*
    units
    systemctl enable er-adguard er-dns.timer
    systemctl restart er-adguard er-dns.timer
    echo
    echo "Abre http://$(lan_ip):$WEB_PORT y crea tu usuario."
    echo "En el asistente pon el puerto DNS $DNS_PORT (no 53)."
    echo "Despues vuelve aqui y activa el filtrado DNS (AdGuard Home > Activar filtrado DNS)."
}

install_tailscale() {
    if [ -z "${NOSTART:-}" ] && legacy; then die "hay una instalacion manual en $OLD; usa Migrar en el menu"; fi
    first=; [ -x $BASE/bin/tailscaled ] || first=1
    prepare
    f=tailscale_${TS_VER}_$TS_ARCH.tgz
    url=https://pkgs.tailscale.com/stable/$f
    sum=$(curl -fsSL "$url.sha256")
    fetch "$url" $TMP/$f "$sum"
    tar -xzf $TMP/$f -C $TMP
    d=$TMP/tailscale_${TS_VER}_$TS_ARCH
    $d/tailscale version || die "el binario no arranca en este equipo"
    systemctl stop er-tailscale 2>/dev/null || true
    install -m 755 $d/tailscale $d/tailscaled $BASE/bin/
    rm -rf $TMP/*
    [ -z "${NOSTART:-}" ] || return 0
    units
    systemctl enable er-tailscale
    systemctl restart er-tailscale
    echo
    echo "Instalado."
    if [ -n "$first" ] && [ ! -f $BASE/no-accept-routes ]; then sleep 3; $BASE/bin/tailscale set --accept-routes=true || true; fi
    if [ -n "$first" ] && [ -t 0 ] && [ -z "${APPLY:-}" ]; then sleep 3; connect_tailscale; fi
}

# mac_of IP : MAC del equipo en la LAN
mac_of() {
    ping -c1 -W1 "$1" >/dev/null 2>&1 || true
    ip neigh show "$1" | awk '{for(i=1;i<NF;i++) if($i=="lladdr") print $(i+1)}'
}

dns_mode() {
    if [ ! -f $BASE/dns-on ]; then echo "desactivado"
    elif [ -s $BASE/dns-on ]; then
        mac=$(cat $BASE/dns-on)
        now=$(ip neigh show | awk -v m="$mac" 'tolower($3)==tolower(m) && $1 !~ /:/ {print $1; exit}')
        echo "solo el equipo $mac${now:+ (ahora $now)}"
    else echo "toda la red ($(echo $(dns_ifs)))"; fi
}

# dns_on [IP|MAC] : sin argumento filtra toda la red. El equipo de prueba se
# guarda por MAC para que siga valiendo si cambia de IP.
dns_on() {
    src=${1:-}
    if echo "$src" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
        ip=$src; src=$(mac_of "$ip")
        [ -n "$src" ] || die "no encuentro $ip en $LAN_IF; enciende el equipo o indica su MAC"
    fi
    if [ -n "$src" ]; then
        echo "$src" | grep -Eq '^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$' || die "IP o MAC no valida: $src"
    fi
    adguard_up || die "AdGuard no resuelve en el puerto $DNS_PORT; termina el asistente"
    redirect D
    printf %s "$src" > $BASE/dns-on
    redirect A
    echo "Filtrado activo: $(dns_mode). Si AdGuard se cae, el DNS vuelve al router en ~15 s."
}

dns_menu() {
    NOTE="Quien usa el filtrado?"
    pick 1 "#Activar filtrado DNS|" "Toda la red" "Solo un equipo (prueba)" "Elegir que redes usan AdGuard" "Volver"
    case "$CHOICE" in
        1) dns_on ;;
        2)
            mine=$(who -m | sed -n 's/.*(\([0-9.]*\)).*/\1/p')
            printf '\nIP o MAC del equipo [%s]: ' "$mine"; read -r ip
            ip=${ip:-$mine}
            [ -n "$ip" ] || die "falta la IP o MAC"
            dns_on "$ip" ;;
        3) dns_networks ;;
    esac
}

dns_networks() {
    nets=$(lan_nets); cur=" $(echo $(dns_ifs)) "; n=0; on=" "
    set --
    for item in $nets; do
        n=$((n + 1)); set -- "$@" "${item%:*}  (${item#*:})"
        case "$cur" in *" ${item#*:} "*) on="$on$n " ;; esac
    done
    checklist "Redes que usan AdGuard" "$on" "$@" || return 0
    n=0; ifs=
    for item in $nets; do
        n=$((n + 1)); if has $n; then ifs="$ifs ${item#*:}"; fi
    done
    [ -n "$ifs" ] || die "elige al menos una red (o desactiva el filtrado)"
    echo $ifs > $BASE/dns-ifs
    if [ -f $BASE/dns-on ]; then redirect D; redirect A; fi
    echo "Redes con AdGuard:$ifs. Activa el filtrado si aun no lo esta."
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

# ask "pregunta" s|n : verdadero si la respuesta es si
ask() {
    if [ "$2" = s ]; then hint=S/n; else hint=s/N; fi
    printf '%s [%s]: ' "$1" "$hint"; read -r a
    case "${a:-$2}" in s|S|si|SI|y|Y) return 0 ;; *) return 1 ;; esac
}

# prefs BINARIO : "rutas exit_node" actuales
prefs() {
    "$1" debug prefs 2>/dev/null | perl -MJSON::PP -e '
        my $p = decode_json(do { local $/; <STDIN> });
        my @r = @{ $p->{AdvertiseRoutes} || [] };
        print join(",", grep { !m{/0$} } @r), " ", ((grep { m{/0$} } @r) ? "true" : "false"), "\n";
    ' 2>/dev/null || true
}

# choose_routes RUTAS_PREVIAS EXIT EXTRA... : lista marcable de redes y opciones.
# Deja routes, exit_node y PICKED (las opciones EXTRA van despues del exit node).
choose_routes() {
    prev=",$1,"; was_exit=$2; shift 2
    nets=$(lan_nets | cut -d: -f1)
    for r in $(echo "$prev" | tr , ' '); do
        echo "$nets" | grep -qxF "$r" || nets="$nets $r"
    done
    extra=$#; n=0; on=" "
    for net in $nets; do
        n=$((n + 1)); set -- "$@" "Compartir $net"
        case "$prev" in *",$net,"*) on="$on$n " ;; esac
    done
    count=$n
    set -- "$@" "Usar como nodo de salida (exit node)"
    [ "$was_exit" != true ] || on="$on$((count + 1)) "
    n=0   # las opciones extra pasan al final, ya marcadas
    while [ $n -lt $extra ]; do
        n=$((n + 1)); mark=1
        case "$1" in Aceptar*) [ ! -f $BASE/no-accept-routes ] || mark= ;; esac
        [ -z "$mark" ] || on="$on$((count + 1 + n)) "
        set -- "$@" "$1"; shift
    done
    checklist "Tailscale: revisa antes de aplicar" "$on" "$@" || return 1
    routes=; n=0
    for net in $nets; do
        n=$((n + 1)); if has $n; then routes=${routes:+$routes,}$net; fi
    done
    exit_node=false; if has $((count + 1)); then exit_node=true; fi
    accept=false; if has $((count + 2)); then accept=true; fi
}

connect_tailscale() {
    ts=$BASE/bin/tailscale
    [ -x $ts ] || die "instala Tailscale primero"
    set -- $(prefs $ts)
    case $# in
        2) old_routes=$1; old_exit=$2 ;;
        *) old_routes=; old_exit=${1:-false} ;;
    esac
    [ -n "$old_routes" ] || old_routes=$(lan_nets | awk -F: -v i="$LAN_IF" '$2==i{print $1}')
    choose_routes "$old_routes" "$old_exit" "Aceptar redes de otros routers (accept-routes)" || return 0
    host=$(hostname | tr 'A-Z' 'a-z')
    printf 'Nombre en Tailscale [%s]: ' "$host"; read -r a
    host=${a:-$host}
    echo
    echo "Redes: ${routes:-ninguna} | exit node: $exit_node | nombre: $host"
    ask "Aplicar" s || return 0
    echo "Si aparece un enlace, abrelo e inicia sesion."
    $ts up --reset --accept-dns=false --advertise-routes="$routes" --advertise-exit-node=$exit_node --accept-routes=$accept --hostname="$host"
    remember_accept $accept
    guard_clash $accept
    echo
    echo "Conectado. En https://login.tailscale.com/admin/machines, en este equipo:"
    echo "  - Edit route settings: aprueba las redes y el exit node"
    echo "  - Disable key expiry, para que no se desconecte en unos meses"
    printf 'Pulsa Enter cuando lo hayas hecho: '; read -r a
    check_tailscale
    net_test
}

# net_test : en cada red, salida a internet (con su IP como origen) y que el
# reenvio DNS del router siga escuchando en ella
net_test() {
    wan=$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
    listen=$(cat /etc/dnsmasq.conf /etc/dnsmasq.d/*.conf 2>/dev/null | grep '^interface=' || true)
    echo "Comprobacion de redes:"
    for item in $(ip -4 -o addr show | awk -v w="$wan" '$2!=w && $2!="lo" && $2!="tailscale0" {print $2 ":" $4}'); do
        i=${item%%:*}; ip=${item#*:}; ip=${ip%/*}
        if ! ip link show "$i" | grep -q LOWER_UP; then echo "  $i ($ip): sin cable"; continue; fi
        if ping -c2 -W2 -I "$ip" google.com >/dev/null 2>&1; then net="OK"
        elif ping -c2 -W2 -I "$ip" 8.8.8.8 >/dev/null 2>&1; then net="FALLA la resolucion (hay internet)"
        else net="FALLA, sin internet"; fi
        if [ -n "$listen" ] && ! echo "$listen" | grep -qxF "interface=$i"; then
            dns="AVISO: el router no escucha DNS en $i (service dns forwarding listen-on)"
        elif resolves 53 "$ip"; then dns="OK"
        else dns="FALLA"; fi
        echo "  $i ($ip): ping google.com $net | DNS del router: $dns"
    done
}

# ---- redes de otros routers (accept-routes) ----
accepting() { $BASE/bin/tailscale debug prefs 2>/dev/null | grep -q '"RouteAll": *true'; }
remember_accept() { if [ "$1" = true ]; then rm -f $BASE/no-accept-routes; else touch $BASE/no-accept-routes; fi; }

# clashes : redes de otros routers que pisan una red local de este
clashes() {
    local_nets=$(ip -4 route show proto kernel scope link | awk '$3!="tailscale0" {print $1}')
    $BASE/bin/tailscale status --json 2>/dev/null | perl -MJSON::PP -e '
        sub net { my ($a, $l) = split m{/}, shift; (unpack("N", pack("C4", split /\./, $a)), defined $l ? $l : 32) }
        my %seen;
        for my $p (values %{ decode_json(do { local $/; <STDIN> })->{Peer} || {} }) {
            for my $r (@{ $p->{PrimaryRoutes} || [] }) {
                next if $r =~ /:/ || $r =~ m{/0$};
                for my $loc (@ARGV) {
                    my ($x, $i) = net($r); my ($y, $j) = net($loc);
                    my $m = $i < $j ? $i : $j;
                    my $mask = $m ? (0xffffffff << (32 - $m)) & 0xffffffff : 0;
                    $seen{$r} = 1 if ($x & $mask) == ($y & $mask);
                }
            }
        }
        print join(" ", sort keys %seen);
    ' $local_nets 2>/dev/null || true
}

accept_routes() { $BASE/bin/tailscale set --accept-routes=$1 && remember_accept $1; }

# tras conectar ya se conocen las redes de los demas: si pisan una local, se apaga
guard_clash() {
    [ "$1" = true ] || return 0
    sleep 3
    clash=$(clashes)
    [ -n "$clash" ] || return 0
    $BASE/bin/tailscale set --accept-routes=false || true
    echo "AVISO: otro router anuncia $clash, que ya usas aqui. No se aceptan redes."
    echo "Cambia esa subred o activalo a mano en Tailscale > Aceptar redes de otros routers."
}

ts_running() { $BASE/bin/tailscale status --json 2>/dev/null | grep -q '"BackendState": *"Running"'; }

# ---- migrar la instalacion manual (/config/tailscale) ----
migrate() {
    legacy || die "no hay instalacion manual en $OLD"
    old_routes=$(sed -n 's/.*--advertise-routes=\([0-9./,]*\).*/\1/p' $OLD_BOOT 2>/dev/null | tail -1)
    name=$($OLD/tailscale debug prefs 2>/dev/null | sed -n 's/.*"Hostname": *"\([A-Za-z0-9-]*\)".*/\1/p')
    set -- $(prefs $OLD/tailscale)
    old_exit=false
    case $# in
        2) old_routes=$1; old_exit=$2 ;;
        1) old_exit=$1 ;;
    esac
    choose_routes "$old_routes" "$old_exit" "Aceptar redes de otros routers (accept-routes)" "Borrar la instalacion anterior a los 5 minutos" || return 0
    del=0; if has $PICKED_LAST; then del=1; fi
    echo
    echo "Se anunciara: ${routes:-ninguna red} | exit node: $exit_node"
    if [ $del = 1 ]; then
        echo "Se borrara 5 min despues de conectar: $OLD, $OLD_BOOT y sus enlaces"
    fi
    echo "Si estas conectado por Tailscale, la sesion se cortara un momento; el cambio sigue solo."
    ask "Continuar" n || return 0
    prepare
    remember_accept $accept
    touch $BASE/migrating
    NOSTART=1
    install_tailscale
    printf "ROUTES='%s'\nEXIT=%s\nDEL=%s\nNAME='%s'\nACCEPT=%s\n" "$routes" $exit_node $del "$name" $accept > $BASE/migrate.conf
    : > $BASE/migrate.log
    setsid nohup sh $BASE/er-apps.sh migrate-switch >$BASE/migrate.log 2>&1 &
    job=$!   # el tail de busybox no tiene --pid
    tail -n +1 -f $BASE/migrate.log &
    follow=$!
    while kill -0 $job 2>/dev/null; do sleep 1; done
    sleep 2; kill $follow 2>/dev/null || true
}

# Corre aparte de la sesion SSH. Si no conecta, vuelve a la instalacion anterior.
migrate_switch() {
    trap '' HUP
    . $BASE/migrate.conf
    echo "Deteniendo la instalacion anterior..."
    pkill -f "$OLD/tailscaled" || true
    sleep 3
    # misma identidad: normalmente no hace falta iniciar sesion otra vez
    [ ! -f $OLD/tailscaled.state ] || cp -p $OLD/tailscaled.state $BASE/tailscale/tailscaled.state
    units
    systemctl restart er-tailscale
    sleep 5
    echo "Conectando. Si aparece un enlace, abrelo e inicia sesion (10 min)."
    if $BASE/bin/tailscale up --reset --accept-dns=false --advertise-routes="$ROUTES" --advertise-exit-node=$EXIT --accept-routes=$ACCEPT ${NAME:+--hostname=$NAME} --timeout=10m && ts_running; then
        systemctl enable er-tailscale
        [ ! -f $OLD_BOOT ] || mv $OLD_BOOT $BASE/legacy-boot.sh
        rm -f $BASE/migrating
        echo "Conectado. Anunciando: ${ROUTES:-ninguna red}"
        guard_clash $ACCEPT
        net_test
        if [ $DEL = 1 ]; then
            touch $BASE/migrate-clean
            schedule_clean
            echo "La instalacion anterior se borrara en 5 minutos."
        fi
    else
        echo "No se pudo conectar: vuelvo a la instalacion anterior."
        systemctl stop er-tailscale || true
        rm -f $BASE/migrating $BASE/bin/tailscale $BASE/bin/tailscaled /etc/systemd/system/er-tailscale.service
        systemctl daemon-reload
        [ ! -f $OLD_BOOT ] || setsid nohup sh $OLD_BOOT >/dev/null 2>&1 &
    fi
}

schedule_clean() { systemd-run --on-active=300 /bin/sh $BASE/er-apps.sh migrate-clean >/dev/null 2>&1; }

migrate_clean() {
    [ -f $BASE/migrate-clean ] || return 0
    if ! ts_running; then logger -t er-apps "Migracion: Tailscale no esta conectado, no se borra nada"; return 0; fi
    rm -rf $OLD
    rm -f $BASE/legacy-boot.sh $BASE/migrate-clean /usr/sbin/tailscaled /var/log/tailscaled.log
    ln -sf $BASE/bin/tailscale /usr/bin/tailscale
    logger -t er-apps "Migracion: instalacion anterior borrada"
}

# ---- actualizaciones ----
keep() { [ "$TS_ARCH" = mipsle ] || cp -p $BASE/bin/$1 $BASE/bin/$1.prev; }

# Reinstala lo que no coincida con las versiones de este script y comprueba.
apply() {
    APPLY=1
    if [ -x $BASE/bin/AdGuardHome ] && ! $BASE/bin/AdGuardHome --version | grep -qF "$AGH_VER"; then
        keep AdGuardHome
        install_adguard >/dev/null
    fi
    if [ -x $BASE/bin/tailscaled ] && [ "$($BASE/bin/tailscale version | head -1)" != "$TS_VER" ]; then
        keep tailscale
        keep tailscaled
        install_tailscale >/dev/null
    fi
    boot
    sleep 20
    if [ -f $BASE/adguard/AdGuardHome.yaml ]; then adguard_up || return 1; fi
    if [ -x $BASE/bin/tailscaled ]; then systemctl -q is-active er-tailscale || return 1; fi
}

update() {
    trap '' HUP
    new=$TMP/er-apps.new
    mkdir -p $TMP
    curl -fsSL --proto '=https' -o $new "$UPDATE_URL" || die "no se pudo descargar la actualizacion"
    v=$(sed -n 's/^VERSION=\([0-9]*\).*/\1/p' $new | head -1)
    if [ "${v:-0}" -le $VERSION ]; then rm -f $new; echo "Ya tienes la ultima version ($VERSION)."; return 0; fi
    sh -n $new || die "la descarga esta danada"
    rm -f $BASE/bin/*.prev
    cp $BASE/er-apps.sh $BASE/er-apps.prev.sh
    install -m 755 $new $BASE/er-apps.sh
    rm -f $new
    if sh $BASE/er-apps.sh apply; then
        logger -t er-apps "Actualizado a la version $v"; echo "Actualizado a la version $v."
    else
        logger -t er-apps "La version $v fallo, se vuelve a la $VERSION"
        restore
        die "la version $v fallo; se restauro la $VERSION"
    fi
}

restore() {
    [ -f $BASE/er-apps.prev.sh ] || die "no hay version anterior"
    install -m 755 $BASE/er-apps.prev.sh $BASE/er-apps.sh
    for b in AdGuardHome tailscale tailscaled; do
        [ ! -f $BASE/bin/$b.prev ] || mv $BASE/bin/$b.prev $BASE/bin/$b
    done
    sh $BASE/er-apps.sh boot
    for u in er-adguard er-tailscale; do systemctl try-restart $u 2>/dev/null || true; done
}

rollback() {
    restore
    rm -f $BASE/auto-update
    update_units
    echo "Version anterior restaurada. Actualizaciones automaticas desactivadas."
}

auto_toggle() {
    if [ -f $BASE/auto-update ]; then rm -f $BASE/auto-update; else touch $BASE/auto-update; fi
    update_units
}

uninstall() {
    rm -f $BASE/auto-update; update_units
    remove_adguard
    remove_tailscale
    iptables -t nat -D PREROUTING -j ER_DNS 2>/dev/null || true
    iptables -t nat -X ER_DNS 2>/dev/null || true
    rm -f $BOOT /usr/bin/er-apps /etc/systemd/system/er-update.service /etc/systemd/system/er-update.timer
    [ -e /usr/bin/tailscale ] || rm -f /usr/bin/tailscale
    systemctl daemon-reload
    echo "Desinstalado. Los datos siguen en $BASE"
}

check_tailscale() {
    $BASE/bin/tailscale status --json 2>/dev/null | perl -MJSON::PP -e '
        my $s = decode_json(do { local $/; <STDIN> })->{Self} || {};
        my @r = grep { !/^100\.|:/ || $_ eq "::/0" } @{ $s->{AllowedIPs} || [] };
        print "Estado: ", ($s->{Online} ? "conectado" : "sin conexion"), "\n";
        print "Aprobado en la consola: ", (@r ? "@r" : "ninguna ruta"), "\n";
    ' || echo "No se pudo consultar Tailscale"
}

boot() {
    ln -sf $BASE/er-apps.sh /usr/bin/er-apps
    units
    update_units
    if [ -x $BASE/bin/AdGuardHome ]; then
        systemctl enable er-adguard er-dns.timer
        systemctl start --no-block er-adguard er-dns.timer
    fi
    if [ -f $BASE/migrating ] && [ -f $OLD_BOOT ]; then
        setsid nohup sh $OLD_BOOT >/dev/null 2>&1 &   # migracion a medias: sigue la anterior
    elif [ -x $BASE/bin/tailscaled ]; then
        systemctl enable er-tailscale
        systemctl start --no-block er-tailscale
    fi
    [ ! -f $BASE/migrate-clean ] || schedule_clean
}

status() {
    for s in er-adguard er-tailscale er-dns.timer er-update.timer; do
        echo "$s: $(systemctl is-active $s || true)"
    done
    echo "filtrado DNS: $(dns_mode)"
}

# ---- menu interactivo (flechas, Enter, numeros) en sh puro ----
esc=$(printf '\033')
RS="$esc[0m"; B="$esc[1m"; BLUE="$esc[38;5;111m"; GRAY="$esc[38;5;246m"
GREEN="$esc[38;5;79m"; YELLOW="$esc[38;5;221m"; RED="$esc[38;5;210m"; SEL="$esc[48;5;24m"
LINE='-----------------------------------------------------------------'

header() {
    os=$(sed -n 's/.*\.v\([0-9]*\.[0-9]*\.[0-9]*\)\..*/\1/p' /etc/version 2>/dev/null)
    printf '%s[H%s[2J\n' "$esc" "$esc"
    printf '  %s█▀▀▀%s  %sEdgeOS App Store%s                                 %sMENU LOCAL%s\n' "$BLUE" "$RS" "$B" "$RS" "$BLUE$B" "$RS"
    printf '  %s█▀▀ %s  %sEdgeOS %s  /  %s  ·  Compatible%s\n' "$BLUE" "$RS" "$GRAY" "$os" "$TS_ARCH" "$RS"
    printf '  %s█▄▄▄%s\n' "$BLUE" "$RS"
    printf '  %s%s%s\n' "$GRAY" "$LINE" "$RS"
}

# draw SELECCION ITEM...  item: "texto|estado|color"; "#Titulo|nota" no se elige
draw() {
    cur=$1; shift
    header
    [ -z "$NOTE" ] || printf '  %s%s%s\n' "$GRAY" "$NOTE" "$RS"
    n=0
    for it in "$@"; do
        label=${it%%|*}; rest=; tag=; color=
        case "$it" in *"|"*) rest=${it#*|} ;; esac
        tag=${rest%%|*}
        case "$rest" in *"|"*) color=${rest#*|} ;; esac
        case "$label" in
            "#"*) printf '\n  %s%-40s%s%s%25s%s\n' "$BLUE$B" "${label#?}" "$RS" "$GRAY" "$tag" "$RS"; continue ;;
        esac
        n=$((n + 1))
        lc=; [ -n "$tag" ] || lc=$color   # sin estado, el color va al texto
        if [ $n = $cur ]; then
            printf '  %s%s › %2d  %s%-46s%s%12s %s\n' "$SEL" "$B" $n "$lc" "$label" "$color" "$tag" "$RS"
        else
            printf '     %s%2d%s  %s%-46s%s%12s%s\n' "$GRAY" $n "$RS" "$lc" "$label" "$color" "$tag" "$RS"
        fi
    done
    printf '\n  %s↑ ↓ Mover    Enter Elegir    q Volver/Salir%s\n' "$GRAY" "$RS"
}

readkey() {
    saved=$(stty -g)
    trap 'stty "$saved"; printf "%s[?25h" "$esc"; exit 130' INT TERM
    stty -icanon -echo min 1 time 0
    printf '%s[?25l' "$esc"   # sin cursor mientras se espera una tecla
    key=$(dd bs=8 count=1 2>/dev/null)
    printf '%s[?25h' "$esc"
    stty "$saved"
    trap - INT TERM
}

# pick INICIAL ITEM... : deja el elegido en CHOICE (0 = volver)
pick() {
    sel=$1; shift
    total=0
    for it in "$@"; do case "$it" in "#"*) ;; *) total=$((total + 1)) ;; esac; done
    while :; do
        draw $sel "$@"
        if [ ! -t 0 ]; then CHOICE=0; return 0; fi
        readkey
        case "$key" in
            "$esc[A"|"$esc"OA|k) sel=$((sel - 1)); [ $sel -ge 1 ] || sel=$total ;;
            "$esc[B"|"$esc"OB|j) sel=$((sel + 1)); [ $sel -le $total ] || sel=1 ;;
            "") CHOICE=$sel; return 0 ;;
            q|Q|"$esc") CHOICE=0; return 0 ;;
            [1-9]) if [ "$key" -le $total ]; then CHOICE=$key; return 0; fi ;;
        esac
    done
}

# checklist TITULO " 1 3 " ITEM... : casillas. Deja en PICKED las marcadas;
# devuelve falso si se cancela. has N pregunta si la N esta marcada.
has() { case "$PICKED" in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
checklist() {
    title=$1; PICKED=$2; shift 2
    [ -t 0 ] || return 1
    PICKED_LAST=$#; cur=1
    while :; do
        header
        printf '  %s%s%s\n\n' "$BLUE$B" "$title" "$RS"
        n=0
        for it in "$@"; do
            n=$((n + 1)); box="[ ]"; color=
            if has $n; then box="[x]"; color=$GREEN; fi
            if [ $n = $cur ]; then printf '  %s%s › %s %-56s%s\n' "$SEL" "$B" "$box" "$it" "$RS"
            else printf '    %s%s %s%s\n' "$color" "$box" "$it" "$RS"; fi
        done
        if [ $cur -gt $# ]; then printf '\n  %s%s › Continuar %s\n' "$SEL" "$B" "$RS"
        else printf '\n    Continuar\n'; fi
        printf '\n  %s↑ ↓ Mover   Espacio Marcar   Tab Continuar   q Cancelar%s\n' "$GRAY" "$RS"
        readkey
        case "$key" in
            "$esc[A"|"$esc"OA|k) cur=$((cur - 1)); [ $cur -ge 1 ] || cur=$(($# + 1)) ;;
            "$esc[B"|"$esc"OB|j) cur=$((cur + 1)); [ $cur -le $(($# + 1)) ] || cur=1 ;;
            "	") cur=$(($# + 1)) ;;
            q|Q|"$esc") return 1 ;;
            " "|"")
                if [ $cur -le $# ]; then
                    if has $cur; then PICKED=$(echo "$PICKED" | sed "s/ $cur / /"); else PICKED="$PICKED$cur "; fi
                elif [ -z "$key" ]; then return 0; fi ;;
        esac
    done
}

# run SUBCOMANDO : en un proceso aparte, para que un error no cierre el menu
run() {
    printf '%s[H%s[2J' "$esc" "$esc"
    sh "$0" "$1" || true
    printf '\n%sPulsa Enter para volver al menu%s ' "$GRAY" "$RS"; read -r _ || true
}

installed() { [ -x "$BASE/bin/$1" ]; }
tag_of() { if installed "$1"; then echo "Instalado|$GREEN"; else echo "Disponible|$GRAY"; fi; }

menu_adguard() {
    last=1
    while :; do
        if ! installed AdGuardHome; then
            NOTE="AdGuard Home: filtra anuncios y rastreadores por DNS"
            pick 1 "#AdGuard Home|" "Instalar" "Volver"
            [ "$CHOICE" = 1 ] || return 0
            run install-adguard; continue
        fi
        web=$(sed -n '/^http:/,/address:/s/.*address: *//p' $BASE/adguard/AdGuardHome.yaml 2>/dev/null)
        case "$web" in 0.0.0.0:*) web=$(lan_ip):${web#*:} ;; esac
        NOTE="Panel: http://${web:-$(lan_ip):$WEB_PORT}   Filtrado: $(dns_mode)"
        pick $last "#AdGuard Home|Instalado|" "Activar filtrado DNS / redes" "Desactivar filtrado DNS" "Actualizar" "Quitar AdGuard Home||$RED" "Volver"
        case "$CHOICE" in
            1) run dns-menu ;;
            2) run dns-off ;;
            3) run install-adguard ;;
            4) if confirm "Quitar AdGuard Home"; then run remove-adguard; fi ;;
            *) return 0 ;;
        esac
        last=$CHOICE
    done
}

# al entrar en Tailscale se activa accept-routes, salvo que se haya
# desactivado a mano o que otro router anuncie una red que ya se usa aqui
auto_accept() {
    note=
    installed tailscaled || return 0
    [ ! -f $BASE/no-accept-routes ] || return 0
    ! accepting || return 0
    clash=$(clashes)
    if [ -n "$clash" ]; then note="Sin aceptar redes: otro router anuncia $clash, que ya usas aqui"
    elif accept_routes true >/dev/null 2>&1; then note="Activado: aceptar redes de otros routers"; fi
}

toggle_accept() {
    note=
    if accepting; then
        accept_routes false >/dev/null 2>&1 || note="No se pudo cambiar"
        return 0
    fi
    clash=$(clashes)
    if [ -n "$clash" ]; then
        NOTE="Otro router anuncia $clash, que ya usas aqui: podrias perder el acceso"
        pick 1 "#Confirmar|" "No, volver" "Activar de todas formas||$RED"
        [ "$CHOICE" = 2 ] || return 0
    fi
    accept_routes true >/dev/null 2>&1 || note="No se pudo cambiar"
}

menu_tailscale() {
    last=1
    auto_accept
    while :; do
        if ! installed tailscaled; then
            NOTE="Tailscale: entra a tu red desde fuera"
            pick 1 "#Tailscale|" "Instalar" "Volver"
            [ "$CHOICE" = 1 ] || return 0
            run install-tailscale; continue
        fi
        NOTE=$note
        if accepting; then acc=Si; else acc=No; fi
        pick $last "#Tailscale|Instalado" "Conectar o configurar" "Aceptar redes de otros routers · $acc" "Actualizar" "Quitar Tailscale||$RED" "Volver"
        case "$CHOICE" in
            1) run connect-tailscale ;;
            2) toggle_accept ;;
            3) run install-tailscale ;;
            4) if confirm "Quitar Tailscale"; then run remove-tailscale; fi ;;
            *) return 0 ;;
        esac
        last=$CHOICE
    done
}

confirm() { NOTE="$1?"; pick 1 "#Confirmar|" "No, volver" "Si, quitar||$RED"; [ "$CHOICE" = 2 ]; }

menu_updates() {
    sel=2   # empieza en Cancelar
    while :; do
        if [ -f $BASE/auto-update ]; then state=SI; action=Desactivar; else state=NO; action=Activar; fi
        header
        printf '  %s%-40s%s%s%25s%s\n' "$BLUE$B" "Actualizaciones automaticas" "$RS" "$GRAY" "$state" "$RS"
        printf '  Revisa cada 24 horas si hay version nueva del store y de sus apps.\n\n'
        if [ $sel = 1 ]; then printf '  %s%s › %s %s     Cancelar\n' "$SEL" "$B" "$action" "$RS"
        else printf '     %s      %s%s › Cancelar %s\n' "$action" "$SEL" "$B" "$RS"; fi
        printf '  %s← → Elegir    Enter Confirmar    q Cancelar%s\n' "$GRAY" "$RS"
        [ -t 0 ] || return 0
        readkey
        case "$key" in
            "$esc[D"|"$esc"OD|h) sel=1 ;;
            "$esc[C"|"$esc"OC|l) sel=2 ;;
            q|Q|"$esc") return 0 ;;
            "") [ $sel != 1 ] || auto_toggle; return 0 ;;
        esac
    done
}

menu_maintenance() {
    while :; do
        NOTE="Version $VERSION"
        pick 1 "#Mantenimiento|" "Buscar actualizaciones ahora" "Reparar tras reinicio o firmware" "Volver a la version anterior" "Desinstalar todo||$RED" "Volver"
        case "$CHOICE" in
            1) run update; exec sh $BASE/er-apps.sh ;;
            2) run boot ;;
            3) run rollback; exec sh $BASE/er-apps.sh ;;
            4) if confirm "Desinstalar todo"; then run uninstall; exit 0; fi ;;
            *) return 0 ;;
        esac
    done
}

menu() {
    last=1
    while :; do
        if [ "$TS_ARCH" = mipsle ]; then agh="No compatible|$YELLOW"; else agh=$(tag_of AdGuardHome); fi
        if [ -f $BASE/auto-update ]; then auto=Si; else auto=No; fi
        old=; if legacy && [ ! -f $BASE/migrate-clean ]; then old=1; fi
        NOTE=
        set -- "#Apps|Instalar o gestionar" "AdGuard Home|$agh" "Tailscale|$(tag_of tailscaled)"
        [ -z "$old" ] || set -- "$@" "Migrar Tailscale manual|Detectado|$YELLOW"
        set -- "$@" "#Preferencias|" "Actualizaciones automaticas · $auto" "Estado y diagnostico" "Mantenimiento" "Salir"
        pick $last "$@"
        last=$CHOICE
        # sin la fila de migracion, las opciones se corren un puesto
        c=$CHOICE; if [ -z "$old" ] && [ "$c" -ge 3 ]; then c=$((c + 1)); fi
        case "$c" in
            1) if [ "$TS_ARCH" != mipsle ]; then menu_adguard; fi ;;
            2) menu_tailscale ;;
            3) run migrate ;;
            4) if [ -f $BASE/conf ]; then menu_updates; fi ;;
            5) run diagnose ;;
            6) menu_maintenance ;;
            *) break ;;
        esac
    done
}

# Al abrir un script recien descargado, actualiza la copia instalada.
refresh() {
    [ -f $BASE/er-apps.sh ] || return 0
    [ "$(readlink -f "$0")" != $BASE/er-apps.sh ] || return 0
    install -m 755 "$0" $BASE/er-apps.sh
    boot >/dev/null 2>&1
}

case "${1:-menu}" in
    menu) refresh; menu ;;
    boot) boot ;;
    check) check ;;
    install-adguard) install_adguard ;;
    install-tailscale) install_tailscale ;;
    connect-tailscale) connect_tailscale ;;
    dns-menu) dns_menu ;;
    dns-on) dns_on "${2:-}" ;;
    dns-off) dns_off ;;
    remove-adguard) remove_adguard ;;
    remove-tailscale) remove_tailscale ;;
    status) status ;;
    diagnose) diagnose ;;
    migrate) migrate ;;
    migrate-switch) migrate_switch ;;
    migrate-clean) migrate_clean ;;
    update) update ;;
    apply) apply ;;
    rollback) rollback ;;
    uninstall) uninstall ;;
    run-adguard) run_adguard ;;
    *) die "opcion desconocida: $1" ;;
esac
