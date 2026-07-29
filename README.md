# sandboxtop Ultimate

Monitor interactivo de CPU, memoria, procesos, tráfico y conexiones para
cuentas Linux restringidas, hosting compartido, CageFS y sandboxes de
DirectAdmin.

Funciona sin root, no instala servicios y utiliza únicamente la biblioteca
estándar de Python. Todas las métricas se leen de `/proc`; la herramienta no
modifica procesos, interfaces ni configuración del servidor.

## Requisitos

- Linux con `/proc` montado.
- Python 3.8 o posterior.
- Terminal compatible con curses.
- No requiere `pip`, compilador, root ni acceso a DirectAdmin.

Algunos proveedores limitan `/proc` con CageFS, `hidepid` o namespaces. En ese
caso sandboxtop muestra exclusivamente la información que el kernel expone a la
cuenta, que normalmente corresponde a sus propios procesos y conexiones.

## Instalación sin root

Suba únicamente `sandboxtop.py` a su cuenta y dé permiso de ejecución:

```console
chmod 700 sandboxtop.py
./sandboxtop.py
```

También puede ejecutarlo sin cambiar permisos:

```console
python3 sandboxtop.py
```

Instalación opcional dentro de la cuenta:

```console
mkdir -p "$HOME/bin"
cp sandboxtop.py "$HOME/bin/sandboxtop"
chmod 700 "$HOME/bin/sandboxtop"
```

Si `$HOME/bin` está en `PATH`, después puede usar:

```console
sandboxtop
```

## Interfaz

La cabecera presenta:

- Alcance detectado: sesión aislada o procesos visibles del UID.
- Uptime y carga de 1, 5 y 15 minutos.
- Uso total de CPU, iowait y steal.
- RAM y swap.
- Presión PSI de CPU, memoria e I/O.
- Uso del filesystem e inodos visibles para `$HOME`.
- Descriptores abiertos y límite de la sesión.
- Recepción y transmisión actual por interfaz.
- Paquetes, drops y errores por interfaz.
- Totales de tráfico desde el arranque.
- Segmentos, retransmisiones, resets, timeouts y listen drops TCP.
- Datagramas UDP, softnet drops y presión de la pila de red.
- Sockets visibles: usados, TCP, orphan, TIME_WAIT y UDP.
- Número y estado de conexiones visibles.
- Dirección cliente y puerto de la sesión SSH actual.

La tabla principal muestra procesos con CPU, memoria residente y cantidad de
conexiones atribuibles.

Teclas:

| Tecla | Acción |
|---|---|
| `q` | Salir |
| `espacio` | Pausar o reanudar |
| `r` | Actualizar inmediatamente |
| `p` | Ordenar por CPU, memoria, conexiones o PID |
| `c` | Alternar procesos y conexiones |
| `↑` / `↓` | Desplazarse |
| `PgUp` / `PgDn` | Desplazarse por páginas |
| `h` / `?` | Ayuda |

## Modo no interactivo

Una fotografía legible:

```console
python3 sandboxtop.py --once
```

Salida JSON para diagnóstico o automatización:

```console
python3 sandboxtop.py --once --json
```

Intervalo:

```console
python3 sandboxtop.py --interval 1
```

Si stdout no es una terminal, sandboxtop cambia automáticamente a una sola
fotografía para no producir códigos de control en logs.

## Interpretación de la red

Las tasas RX/TX provienen de `/proc/net/dev` y representan tráfico real por
interfaz dentro del namespace visible. Si DirectAdmin/CageFS asigna un namespace
de red exclusivo, corresponden al sandbox. Si la cuenta comparte el namespace
del servidor, los contadores pueden incluir tráfico de otros usuarios: sin root
no existe una forma fiable de separarlo.

CPU, RAM, swap, PSI y contadores TCP/UDP siguen la misma regla: sandboxtop los
rotula como métricas del **namespace visible**, no como consumo exclusivo de la
cuenta. El filesystem visible puede estar sujeto a una cuota menor que el
espacio físico informado; `statvfs` no garantiza que DirectAdmin exponga esa
cuota.

Linux no mantiene un contador estándar de bytes por proceso accesible sin
privilegios. sandboxtop asocia sockets con procesos mediante
`/proc/<pid>/fd`, pero muestra `CONN`, no una estimación falsa de bytes. Sockets
de otros usuarios se filtran por UID; el proveedor también puede ocultarlos
completamente.

La sesión SSH desde la que se ejecuta sandboxtop se obtiene de
`SSH_CONNECTION`, una variable proporcionada por OpenSSH, y se presenta aunque
el socket pertenezca al proceso privilegiado `sshd`. Esto identifica la sesión
actual. Otras sesiones SSH simultáneas pueden quedar ocultas por CageFS y no se
inventan ni se deducen de manera insegura.

Cuando el proceso aparece como PID 1, sandboxtop marca `SESIÓN AISLADA`. Esto es
común cuando CageFS crea un PID namespace por comando SSH: una transferencia
rsync abierta en otra sesión puede estar funcionando correctamente y aun así no
aparecer en la tabla de procesos.

## Métricas deliberadamente excluidas

Que `/proc` exponga un contador no significa que sea útil para una cuenta de
hosting. sandboxtop no presenta el detalle completo de `/proc/diskstats`,
`/proc/vmstat` ni cada uno de los cientos de campos de `TcpExt`: en hosting
compartido suelen pertenecer al host completo, son ruidosos y pueden inducir a
atribuir actividad ajena a la cuenta. En su lugar muestra PSI y señales de salud
accionables, siempre rotuladas por alcance.

Algunos sandboxes tampoco exponen los dispositivos necesarios para consultar
la cuota real del usuario. Por eso el uso de filesystem se marca como “cuota no
garantizada” y no se presenta como cuota de DirectAdmin.

Las direcciones `0.0.0.0` y `::` en estado `LISTEN` significan que un servicio
escucha en todas las interfaces visibles. La accesibilidad desde Internet sigue
dependiendo del firewall y la red del hosting.

## Códigos de salida

| Código | Significado |
|---:|---|
| `0` | Ejecución normal |
| `2` | Opciones inválidas |
| `3` | `/proc` no disponible o no es Linux compatible |
| `4` | Métricas inaccesibles o inconsistentes |
| `130` | Interrumpido con `Ctrl+C` |

## Seguridad

- No solicita ni almacena contraseñas.
- No ejecuta comandos del sistema.
- No envía telemetría ni abre conexiones.
- No intenta acceder como otro usuario.
- Los argumentos de procesos y la dirección IP de la sesión SSH pueden contener
  información sensible; no publique capturas o JSON sin revisarlos.

Los problemas de seguridad deben seguir las instrucciones de
[SECURITY.md](SECURITY.md).

## Licencia

Distribuido bajo la [licencia MIT](LICENSE).
