# EdgeOS App Store

AdGuard Home y Tailscale en EdgeRouter (EdgeOS 3.x).

> **Estado: en pruebas.** En un EdgeRouter 4 funcionan la instalación, el filtrado DNS y el respaldo al DNS del router si AdGuard se para o se cuelga. Falta probar un reinicio y el ER-X-SFP.

| Equipo | Arquitectura |
|---|---|
| EdgeRouter 4 | mips64 |
| ER-X-SFP | mipsle (memoria y flash muy justas) |

## Instalar

Entra por SSH al router y ejecuta:

```sh
curl -fsSL https://raw.githubusercontent.com/Jassett/edgeos-app-store/edgerouter/er-apps.sh -o er-apps.sh
sudo sh er-apps.sh
```

Después de la primera instalación el menú queda en `sudo sh /config/er-apps/er-apps.sh`.

1. Instala AdGuard Home, abre `http://IP-DEL-ROUTER:3000` y en el asistente usa el puerto DNS **5300**.
2. Activa el filtrado DNS (opción 3). Si AdGuard deja de resolver, el DNS vuelve al router en unos 15 s; el diagnóstico es la opción 7.
3. Instala Tailscale y ejecuta el comando `tailscale up` que muestra.

## Si te quedas sin DNS

```sh
sudo sh /config/er-apps/er-apps.sh dns-off
```

## Límites

- Solo se filtra el DNS IPv4 que va al router por la interfaz LAN elegida.
- Para sincronizar listas entre equipos, usa [adguardhome-sync](https://github.com/bakito/adguardhome-sync) en otro equipo (no publica binarios MIPS).

## Origen

Fork de [jcastro/unifi-app-store](https://github.com/jcastro/unifi-app-store), que es para gateways UniFi. El instalador para EdgeOS de esta rama se escribió aparte y no usa su código.
