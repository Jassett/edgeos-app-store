# EdgeOS App Store

AdGuard Home y Tailscale en EdgeRouter (EdgeOS 3.x).

> **Estado: en pruebas.** En un EdgeRouter 4 funcionan la instalación, el filtrado DNS (toda la red o un equipo) y el respaldo al DNS del router si AdGuard se para o se cuelga. El reinicio se probó con la versión anterior. En el ER4 también pasaron la actualización con vuelta atrás, las listas de casillas y la migración de una instalación manual simulada. Falta repetir el reinicio y probar el ER-X-SFP.

| Equipo | Arquitectura |
|---|---|
| EdgeRouter 4 | mips64 |
| ER-X-SFP | mipsle (pensado solo para Tailscale) |

## Instalar

Entra por SSH al router y ejecuta:

```sh
curl -fsSL https://raw.githubusercontent.com/Jassett/edgeos-app-store/edgerouter/er-apps.sh -o /tmp/er-apps.sh && sudo sh /tmp/er-apps.sh
```

Después de la primera instalación el menú se abre con `sudo er-apps`. Se maneja con las flechas, Enter y `q`. Repetir el comando de arriba actualiza el script.

## AdGuard Home

1. En el menú: **AdGuard Home > Instalar**. Abre `http://IP-DEL-ROUTER:3000` y en el asistente usa el puerto DNS **5300**.
2. **Activar filtrado DNS**: toda la red, o **solo un equipo** para probar sin afectar al resto (se reconoce por su MAC, aunque cambie de IP). Ese equipo debe usar el router como DNS.

Si AdGuard deja de resolver, el DNS vuelve al router en unos 15 s y el filtrado regresa solo cuando se recupera.

Para quitar el filtrado sin el menú: `sudo er-apps dns-off`

## Tailscale

**Tailscale > Instalar** y después **Conectar o configurar**: elige qué redes compartir, el nodo de salida y el nombre. Después aprueba las rutas en la consola de Tailscale.

## Actualizaciones

Con **Actualizaciones automáticas · Si**, el router revisa una vez al día la rama `edgerouter` de este repositorio y, si hay una versión más nueva, la instala **como root**. Quien pueda publicar en la rama puede ejecutar código en el router: protege la cuenta de GitHub o déjalas en `No`. Si la versión nueva falla la comprobación, vuelve a la anterior.

## Migrar una instalación manual de Tailscale

Si existe `/config/tailscale`, el menú muestra **Migrar Tailscale manual**. Conserva la identidad, deja marcadas las redes que ya anunciabas y, 5 minutos después de conectar, borra la instalación anterior. Si no logra conectar, vuelve a arrancar la anterior.

## Límites

- Solo se filtra el DNS IPv4 que va al router por las redes elegidas.
- Para sincronizar listas entre equipos, usa [adguardhome-sync](https://github.com/bakito/adguardhome-sync) en otro equipo (no publica binarios MIPS).

## Origen

Fork de [jcastro/unifi-app-store](https://github.com/jcastro/unifi-app-store), que es para gateways UniFi. El instalador para EdgeOS de esta rama se escribió aparte y no usa su código.
