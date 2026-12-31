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
    ln -sf $BASE/er-apps.sh /usr/bin/er-apps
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

# Las reglas viven en una cadena propia (ER_DNS). dns-on guarda la MAC del
# equipo de prueba, o nada para toda la red.
redirect() {
    if [ "$1" = D ]; then iptables -t nat -F ER_DNS 2>/dev/null || true; return 0; fi
    ip=$(lan_ip)
    src=$(cat $BASE/dns-on 2>/dev/null || true)
    iptables -t nat -N ER_DNS 2>/dev/null || true
    iptables -t nat -C PREROUTING -j ER_DNS 2>/dev/null || iptables -t nat -A PREROUTING -j ER_DNS
    for p in udp tcp; do
        set -- ER_DNS -i "$LAN_IF" ${src:+-m mac --mac-source "$src"} -d "$ip" -p $p --dport 53 -j REDIRECT --to-ports $DNS_PORT
        iptables -t nat -C "$@" 2>/dev/null || iptables -t nat -A "$@"
    done
}

redirected() { iptables -t nat -S ER_DNS 2>/dev/null | grep -q REDIRECT; }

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
        echo "Tailscale:"; check_tailscale
    fi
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
    echo "Despues vuelve aqui y activa el filtrado DNS (AdGuard Home > Activar filtrado DNS)."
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
    echo
    echo "Instalado. Ahora entra en Tailscale > Conectar."
}

# mac_of IP : MAC del equipo en la LAN
mac_of() {
    ping -c1 -W1 "$1" >/dev/null 2>&1 || true
    ip neigh show "$1" dev "$LAN_IF" | awk '{for(i=1;i<NF;i++) if($i=="lladdr") print $(i+1)}'
}

dns_mode() {
    if [ ! -f $BASE/dns-on ]; then echo "desactivado"
    elif [ -s $BASE/dns-on ]; then
        mac=$(cat $BASE/dns-on)
        now=$(ip neigh show dev "$LAN_IF" | awk -v m="$mac" 'tolower($3)==tolower(m) && $1 !~ /:/ {print $1; exit}')
        echo "solo el equipo $mac${now:+ (ahora $now)}"
    else echo "toda la red"; fi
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
    pick 1 "#Activar filtrado DNS|" "Toda la red" "Solo un equipo (prueba)" "Volver"
    case "$CHOICE" in
        1) dns_on ;;
        2)
            mine=$(who -m | sed -n 's/.*(\([0-9.]*\)).*/\1/p')
            printf '\nIP o MAC del equipo [%s]: ' "$mine"; read -r ip
            ip=${ip:-$mine}
            [ -n "$ip" ] || die "falta la IP o MAC"
            dns_on "$ip" ;;
    esac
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

connect_tailscale() {
    ts=$BASE/bin/tailscale
    [ -x $ts ] || die "instala Tailscale primero"
    wan=$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
    echo "Que redes quieres alcanzar desde fuera?"
    routes=
    list=$(ip -4 route show proto kernel scope link | awk '!/linkdown/ {print $1 ":" $3}')
    for item in $list; do
        net=${item%:*}; dev=${item#*:}
        case "$dev" in "$wan"|tailscale0|lo) continue ;; esac
        def=n; [ "$dev" = "$LAN_IF" ] && def=s
        if ask "  Compartir $net ($dev)" $def; then routes=${routes:+$routes,}$net; fi
    done
    exit_node=false
    if ask "Usar este router como nodo de salida (exit node)" n; then exit_node=true; fi
    host=$(hostname | tr 'A-Z' 'a-z')
    printf 'Nombre en Tailscale [%s]: ' "$host"; read -r a
    host=${a:-$host}
    echo
    echo "Redes: ${routes:-ninguna} | exit node: $exit_node | nombre: $host"
    ask "Aplicar" s || return 0
    echo "Si aparece un enlace, abrelo e inicia sesion."
    $ts up --reset --accept-dns=false --advertise-routes="$routes" --advertise-exit-node=$exit_node --hostname="$host"
    echo
    echo "Conectado. En https://login.tailscale.com/admin/machines, en este equipo:"
    echo "  - Edit route settings: aprueba las redes y el exit node"
    echo "  - Disable key expiry, para que no se desconecte en unos meses"
    printf 'Pulsa Enter cuando lo hayas hecho: '; read -r a
    check_tailscale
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
        NOTE="Filtrado: $(dns_mode)"
        pick $last "#AdGuard Home|Instalado|" "Activar filtrado DNS" "Desactivar filtrado DNS" "Actualizar" "Quitar AdGuard Home||$RED" "Volver"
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

menu_tailscale() {
    last=1
    while :; do
        if ! installed tailscaled; then
            NOTE="Tailscale: entra a tu red desde fuera"
            pick 1 "#Tailscale|" "Instalar" "Volver"
            [ "$CHOICE" = 1 ] || return 0
            run install-tailscale; continue
        fi
        NOTE=
        pick $last "#Tailscale|Instalado" "Conectar o configurar" "Actualizar" "Quitar Tailscale||$RED" "Volver"
        case "$CHOICE" in
            1) run connect-tailscale ;;
            2) run install-tailscale ;;
            3) if confirm "Quitar Tailscale"; then run remove-tailscale; fi ;;
            *) return 0 ;;
        esac
        last=$CHOICE
    done
}

confirm() { NOTE="$1?"; pick 1 "#Confirmar|" "No, volver" "Si, quitar||$RED"; [ "$CHOICE" = 2 ]; }

menu() {
    last=1
    while :; do
        if [ "$TS_ARCH" = mipsle ]; then agh="No compatible|$YELLOW"; else agh=$(tag_of AdGuardHome); fi
        NOTE=
        pick $last "#Apps|Instalar o gestionar" "AdGuard Home|$agh" "Tailscale|$(tag_of tailscaled)" \
            "#Preferencias|" "Estado y diagnostico" "Salir"
        last=$CHOICE
        case "$CHOICE" in
            1) if [ "$TS_ARCH" != mipsle ]; then menu_adguard; fi ;;
            2) menu_tailscale ;;
            3) run diagnose ;;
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
    run-adguard) run_adguard ;;
    *) die "opcion desconocida: $1" ;;
esac
