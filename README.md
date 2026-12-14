# Seguridad y rendimiento en Linux

Un proceso es un programa que le pide cosas al kernel: leer archivos, abrir sockets, usar CPU, reservar memoria, escribir en disco. El kernel es el árbitro y responde tres preguntas distintas:

| Pregunta | Mecanismo | Sección |
|---|---|---|
| ¿Qué **puede** hacer este proceso? | SELinux / AppArmor | 1 |
| ¿Cuánto **puede usar**? | ulimit, cgroups | 2 |
| ¿Cómo le **está yendo** al sistema? | vmstat, iostat, sar, htop, df, du | 3 y 4 |

Al final (sección 5) se provocan cuellos de botella a propósito para aprender a leer los síntomas.

---

## 1. Control de acceso: SELinux y AppArmor

### 1.1 El problema que resuelven

Los permisos clásicos (`rwx`, dueño, grupo) son **DAC**: el dueño del archivo decide. Si un proceso corre como `root` o como el usuario dueño, puede tocar todo lo que ese usuario puede tocar. Si un servicio web se compromete, el atacante hereda todos los permisos de ese servicio.

**MAC** (Mandatory Access Control) agrega una segunda capa que el dueño no puede saltear: una política del sistema dice qué puede hacer cada programa, **incluso siendo root**. Ambos se aplican: primero DAC, después MAC. Si cualquiera dice que no, se deniega.

```
Proceso -> syscall -> [permisos rwx] -> [política MAC] -> acceso
```

### 1.2 SELinux (RHEL, Fedora, Rocky, Alma)

Todo (procesos, archivos, puertos) tiene una **etiqueta**. La política es un conjunto de reglas "el tipo A puede hacer X sobre el tipo B".

Contexto: `usuario:rol:tipo:nivel`. Lo que más importa es el **tipo** (`_t`).

```bash
ls -Z /var/www/html        # unconfined_u:object_r:httpd_sys_content_t:s0
ps -eZ | grep nginx        # system_u:system_r:httpd_t:s0
id -Z                      # contexto del usuario actual
```

Regla ejemplo: `httpd_t` puede leer archivos `httpd_sys_content_t`. Si el contenido tiene otra etiqueta, se deniega aunque los permisos `rwx` estén bien.

**Modos**

| Modo | Comportamiento |
|---|---|
| Enforcing | Aplica y bloquea |
| Permissive | No bloquea, solo registra (ideal para diagnosticar) |
| Disabled | Apagado (evitar) |

```bash
getenforce                 # modo actual
sestatus                   # estado completo
sudo setenforce 0          # permissive hasta el reinicio
sudo setenforce 1          # enforcing
# Permanente: /etc/selinux/config -> SELINUX=enforcing
```

**Los tres arreglos más comunes** (en este orden de preferencia):

```bash
# 1) Etiqueta equivocada -> corregir contexto
sudo semanage fcontext -a -t httpd_sys_content_t "/web(/.*)?"
sudo restorecon -Rv /web

# 2) Funcionalidad apagada por defecto -> boolean
getsebool -a | grep httpd
sudo setsebool -P httpd_can_network_connect on     # -P = persistente

# 3) Puerto no estándar -> declararlo
sudo semanage port -a -t http_port_t -p tcp 8081
```

**Diagnóstico de denegaciones**

```bash
sudo ausearch -m avc -ts recent          # denegaciones recientes (AVC)
sudo sealert -a /var/log/audit/audit.log # explica y sugiere solución
sudo ausearch -m avc -ts recent | audit2why
```

Flujo: algo falla -> `setenforce 0` -> si funciona, es SELinux -> `ausearch` para ver qué se bloqueó -> arreglar etiqueta/boolean/puerto -> `setenforce 1`. **Nunca dejarlo apagado como solución.**

### 1.3 AppArmor (Ubuntu, Debian, SUSE)

En vez de etiquetar todo, define un **perfil por programa** basado en **rutas**. Es más simple de leer y de escribir.

```bash
sudo aa-status                 # perfiles cargados y sus modos
ls /etc/apparmor.d/            # perfiles
```

Ejemplo mínimo de perfil:

```
# /etc/apparmor.d/usr.local.bin.miapp
#include <tunables/global>

/usr/local/bin/miapp {
  #include <abstractions/base>

  /etc/miapp/** r,           # leer config
  /var/log/miapp.log w,      # escribir log
  /var/lib/miapp/** rw,      # datos
  network inet stream,       # sockets TCP
  deny /etc/shadow r,        # prohibido explícitamente
}
```

**Modos**: `enforce` (bloquea) y `complain` (solo registra).

```bash
sudo aa-complain /usr/local/bin/miapp    # aprender sin bloquear
sudo aa-enforce  /usr/local/bin/miapp    # bloquear
sudo apparmor_parser -r /etc/apparmor.d/usr.local.bin.miapp   # recargar tras editar
sudo aa-genprof /usr/local/bin/miapp     # generar perfil interactivo
sudo aa-logprof                          # ajustar perfil con lo registrado
```

Ver denegaciones:

```bash
sudo journalctl -k | grep 'apparmor="DENIED"'
sudo dmesg | grep -i apparmor
```

### 1.4 Comparación

| | SELinux | AppArmor |
|---|---|---|
| Identifica por | Etiquetas (inodo) | Rutas |
| Granularidad | Muy fina, más compleja | Más simple |
| Si movés un archivo | La etiqueta lo acompaña | La regla por ruta ya no aplica |
| Distros típicas | RHEL / Fedora / Rocky | Ubuntu / Debian / SUSE |
| Curva de aprendizaje | Alta | Media |

---
### 1.5 Labs AppAmor

### Linux Application Security Lab: AppArmor

### Objetivo

Crear una aplicación de prueba en Ubuntu Server y utilizar AppArmor para restringir sus accesos al sistema de archivos.

Vamos a demostrar cómo funciona **MAC (Mandatory Access Control)** y cómo agrega una segunda capa de seguridad a los permisos tradicionales de Linux (**DAC**).

## A. Comprobar el entorno

Verificar que AppArmor esté activo y que tengamos las herramientas necesarias.

```bash
sudo aa-status
which apparmor_parser
which aa-exec
```

- `aa-status`: muestra los perfiles cargados y sus modos.
- `apparmor_parser`: interpreta y carga perfiles.
- `aa-exec`: ejecuta programas bajo un perfil AppArmor.

## B. Crear el entorno de prueba

Crear los directorios y archivos que utilizará nuestra aplicación.

```bash
sudo mkdir -p /opt/miapp
sudo mkdir -p /etc/miapp
sudo mkdir -p /var/lib/miapp
```

Crear un archivo de configuración:

```bash
echo "APP_ENV=development" | sudo tee /etc/miapp/config.txt
```

Crear un archivo de datos:

```bash
echo "Datos de prueba" | sudo tee /var/lib/miapp/data.txt
```

Crear un archivo privado que la aplicación no debería poder leer:

```bash
echo "Informacion privada" | sudo tee /etc/miapp/secret.txt
```

## C. Crear la aplicación de prueba

Vamos a utilizar un pequeño script Python que intenta leer los tres archivos.

```bash
sudo nano /opt/miapp/app.py
```

Contenido:

```python
from pathlib import Path

files = [
    "/etc/miapp/config.txt",
    "/var/lib/miapp/data.txt",
    "/etc/miapp/secret.txt"
]

for file in files:
    try:
        content = Path(file).read_text()
        print(f"PERMITIDO: {file}")
    except PermissionError:
        print(f"DENEGADO: {file}")
```

Ejecutar:

```bash
sudo python3 /opt/miapp/app.py
```

En esta primera prueba, los tres archivos deberían poder leerse porque todavía no aplicamos el perfil de AppArmor.

## D. Crear el perfil AppArmor

Crear un perfil asociado al intérprete Python que ejecutará nuestra aplicación.

```bash
sudo nano /etc/apparmor.d/miapp
```

Contenido:

```text
#include <tunables/global>

profile miapp /usr/bin/python3 {
    #include <abstractions/base>

    /usr/bin/python3 mr,
    /usr/lib/python3*/** r,

    /etc/miapp/config.txt r,
    /var/lib/miapp/** rw,

    deny /etc/miapp/secret.txt r,
}
```

Las reglas principales:

| Regla | Significado |
|---|---|
| `r` | Permite lectura. |
| `w` | Permite escritura. |
| `rw` | Permite lectura y escritura. |
| `mr` | Permite mapear memoria y leer. |
| `deny` | Deniega explícitamente el acceso. |

El perfil permite leer la configuración y trabajar con los datos, pero prohíbe leer el archivo privado.

## E. Cargar el perfil

```bash
sudo apparmor_parser -r /etc/apparmor.d/miapp
```

Consultar los perfiles:

```bash
sudo aa-status
```

El perfil `miapp` debería aparecer cargado.

## F. Ejecutar la aplicación bajo AppArmor

```bash
sudo aa-exec -p miapp -- python3 /opt/miapp/app.py
```

Resultado esperado:

```text
PERMITIDO: /etc/miapp/config.txt
PERMITIDO: /var/lib/miapp/data.txt
DENEGADO: /etc/miapp/secret.txt
```

La aplicación puede acceder a los recursos permitidos, pero AppArmor bloquea el acceso al archivo privado.

## G. Consultar los registros

Buscar denegaciones de AppArmor:

```bash
sudo journalctl -k | grep 'apparmor="DENIED"'
```

También podemos consultar:

```bash
sudo dmesg | grep -i apparmor
```

Los registros permiten identificar qué proceso intentó acceder a un recurso y qué operación fue bloqueada.

## H. Comprobar la diferencia entre DAC y MAC

La idea es demostrar que ambos mecanismos trabajan juntos.

```text
Aplicación
    |
    v
Permisos DAC (rwx)
    |
    v
Política MAC (AppArmor)
    |
    v
Acceso permitido o denegado
```

Aunque DAC permita leer un archivo, AppArmor puede bloquear el acceso mediante su política.

## I. Resultado final

Al terminar el laboratorio habremos practicado:

- Administración de perfiles AppArmor.
- Restricciones de acceso por rutas.
- Modos de aplicación de políticas.
- Control de acceso MAC.
- Diferencias entre DAC y MAC.
- Diagnóstico de denegaciones mediante logs.

**Importante:** este laboratorio utiliza un perfil didáctico. Antes de usarlo en producción habría que completar y validar las dependencias, capacidades y permisos necesarios del proceso.



---
## 2. Límites de recursos: ulimit y cgroups

### 2.1 El problema

Sin límites, un solo proceso puede comerse toda la RAM, todos los descriptores de archivo o toda la CPU y dejar sin servicio al resto. Hay dos niveles de límites:

- **Por proceso**: `ulimit` / `limits.conf` (archivos abiertos, procesos, stack).
- **Por grupo de procesos**: **cgroups** (CPU, memoria, I/O, cantidad de procesos).

### 2.2 Archivos abiertos (`nofile`)

En Linux casi todo es un archivo: sockets, pipes, archivos reales. Cada uno consume un **file descriptor (fd)**. Un servidor con muchas conexiones agota fds y empieza a fallar con `Too many open files`.

```bash
ulimit -n                       # límite blando del shell actual
ulimit -Hn                      # límite duro (techo)
cat /proc/<PID>/limits          # límites reales de un proceso
ls /proc/<PID>/fd | wc -l       # fds que usa ahora
lsof -p <PID> | wc -l           # lo mismo, con detalle
cat /proc/sys/fs/file-nr        # sistema: abiertos  libres  máximo
```

- **Soft**: el que se aplica. **Hard**: el máximo que el proceso puede subirse a sí mismo.

Configurar:

```bash
# Sesiones de usuario: /etc/security/limits.conf (o /etc/security/limits.d/*.conf)
rodrigo  soft  nofile  4096
rodrigo  hard  nofile  65535

# Servicios systemd (limits.conf NO aplica a servicios):
# [Service]
# LimitNOFILE=65535
sudo systemctl edit miapp.service
sudo systemctl daemon-reload && sudo systemctl restart miapp
```

### 2.3 cgroups (control groups)

Un cgroup es un grupo de procesos al que el kernel le aplica límites y contabilidad. systemd ya organiza todo en cgroups: cada servicio tiene el suyo.

```bash
stat -fc %T /sys/fs/cgroup      # cgroup2fs = v2 (moderno)
systemd-cgls                    # árbol de cgroups
systemd-cgtop                   # "top" por cgroup (CPU, memoria, I/O)
```

**Controladores principales (v2)**

| Archivo | Qué hace |
|---|---|
| `memory.max` | Límite duro de RAM; si lo superan, el OOM killer actúa dentro del grupo |
| `memory.high` | Límite blando: el kernel frena y reclama memoria antes de matar |
| `memory.current` | Uso actual |
| `memory.events` | Contadores (`oom`, `oom_kill`) |
| `cpu.max` | Cuota de CPU: `50000 100000` = 50% de un core |
| `io.max` | Límite de IOPS / ancho de banda por dispositivo |
| `pids.max` | Máximo de procesos/hilos (frena fork bombs) |

**Forma recomendada: systemd**

```bash
# Ejecutar un comando con límites (efímero)
systemd-run --scope -p MemoryMax=200M -p CPUQuota=50% -p TasksMax=100 miprograma

# Cambiar límites de un servicio en vivo
sudo systemctl set-property miapp.service MemoryMax=512M CPUQuota=80%

# Permanente en el unit file
# [Service]
# MemoryMax=512M
# MemoryHigh=400M
# CPUQuota=80%
# TasksMax=200
# LimitNOFILE=65535
```

**Forma manual (para entender qué pasa por debajo)**

```bash
# Habilitar controladores para los hijos
echo "+cpu +memory +pids" | sudo tee /sys/fs/cgroup/cgroup.subtree_control

sudo mkdir /sys/fs/cgroup/demo
echo 100M | sudo tee /sys/fs/cgroup/demo/memory.max
echo "50000 100000" | sudo tee /sys/fs/cgroup/demo/cpu.max   # 50% de 1 core

# Meter el shell actual al grupo (todo lo que lance hereda los límites)
echo $$ | sudo tee /sys/fs/cgroup/demo/cgroup.procs

cat /sys/fs/cgroup/demo/memory.current
cat /sys/fs/cgroup/demo/memory.events
```

Limpieza: salir del shell y `sudo rmdir /sys/fs/cgroup/demo`.

### 2.4 El OOM killer

Cuando no hay memoria (global o dentro de un cgroup), el kernel elige un proceso y lo mata.

```bash
sudo dmesg -T | grep -i -E "out of memory|killed process"
sudo journalctl -k | grep -i oom
cat /proc/<PID>/oom_score        # qué tan "candidato" es (más alto = antes)
```

Un contenedor Docker con `--memory=256m` o un pod con `resources.limits.memory` usan exactamente este mecanismo: por eso un pod muere con `OOMKilled`.

---

## 3. Rendimiento: cómo mirar un sistema

### 3.1 Método

Un sistema tiene cuatro recursos: **CPU, memoria, disco, red**. Para cada uno hacerse tres preguntas:

1. **Utilización**: ¿cuánto se usa? (% ocupado)
2. **Saturación**: ¿hay cola esperando? (lo que realmente duele)
3. **Errores**: ¿hay fallas? (`dmesg`, logs)

Un recurso al 100% sin cola no es problema. Uno con cola, aunque esté al 70%, sí.

### 3.2 Primer vistazo

```bash
nproc                  # cantidad de cores
uptime                 # load average: 1, 5 y 15 min
free -h                # memoria y swap
```

**Load average**: promedio de procesos listos para correr **más** los que esperan I/O. Regla práctica: comparar con `nproc`. Con 4 cores, load 4 = al límite; load 12 = hay cola de 8.

### 3.3 `vmstat`: la vista general

```bash
vmstat 1 5             # una muestra por segundo, 5 veces (ignorar la primera línea)
```

```
procs -----memory---------- ---swap-- -----io---- -system-- ------cpu-----
 r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st
```

| Columna | Significado | Alarma si... |
|---|---|---|
| `r` | Procesos esperando CPU | Sostenido > nº de cores |
| `b` | Procesos bloqueados por I/O | > 0 sostenido |
| `swpd` | Swap usado | Crece |
| `si` / `so` | Páginas que entran/salen de swap | **Distintos de 0 sostenido = falta de RAM** |
| `bi` / `bo` | Bloques leídos/escritos a disco | Picos altos |
| `cs` | Cambios de contexto | Muy alto con `r` alto |
| `us` / `sy` | CPU en usuario / kernel | `us+sy` ≈ 100 |
| `id` | CPU libre | ≈ 0 |
| `wa` | CPU esperando I/O | Alto = cuello en disco |
| `st` | Robado por el hipervisor | > 0 en VM = host sobrecargado |

### 3.4 `iostat`: disco en detalle

Viene en el paquete `sysstat`.

```bash
iostat -xz 1           # -x extendido, -z oculta dispositivos inactivos
```

| Columna | Significado |
|---|---|
| `r/s`, `w/s` | Operaciones por segundo (IOPS) |
| `rkB/s`, `wkB/s` | Throughput |
| `r_await`, `w_await` | Latencia media por operación (ms) |
| `aqu-sz` | Tamaño medio de cola |
| `%util` | % de tiempo con el disco ocupado |

Lectura: en HDD, `%util` ≈ 100 y `await` alto indican saturación. En SSD/NVMe `%util` engaña (atienden en paralelo): mirar `await` y `aqu-sz`.

### 3.5 `sar`: historial

`vmstat` e `iostat` muestran el presente; `sar` también **guarda el pasado** (útil para "¿qué pasó anoche a las 3?").

```bash
sudo systemctl enable --now sysstat       # activar el recolector

sar -u 1 5                # CPU
sar -r 1 5                # memoria
sar -B 1 5                # paginación (fallos de página, swap)
sar -b 1 5                # I/O global
sar -d -p 1 5             # por disco
sar -q 1 5                # cola de ejecución y load average
sar -n DEV 1 5            # red por interfaz

sar -u -f /var/log/sysstat/sa12           # histórico del día 12 (Debian/Ubuntu)
sar -u -f /var/log/sa/sa12                # idem en RHEL
sar -u -s 03:00:00 -e 04:00:00            # rango horario
```

### 3.6 `htop`: quién es el culpable

Los comandos anteriores dicen **qué recurso** falla; `htop` dice **qué proceso**.

- Barras superiores: un core por barra (azul = bajo prioridad, verde = usuario, rojo = kernel), memoria y swap.
- `F6`: ordenar por `%CPU`, `%MEM` o `IO`. `F5`: vista de árbol. `F4`: filtrar. `F9`: matar. `F7/F8`: nice.
- Columna `S` (estado): `R` corriendo, `S` durmiendo, `D` **espera de I/O (no interrumpible)**, `Z` zombie. Muchos en `D` = problema de disco.

Complementos por proceso:

```bash
pidstat 1              # CPU por proceso
pidstat -d 1           # I/O por proceso
pidstat -r 1           # memoria por proceso
sudo iotop -o          # solo procesos que hacen I/O ahora
```

---

## 4. Diagnóstico de disco

Un disco puede fallar de tres formas distintas: **sin espacio**, **sin inodos** o **lento**.

### 4.1 Espacio: `df` y `du`

- `df` pregunta al **filesystem** cuánto hay usado/libre.
- `du` **recorre archivos** y suma lo que ocupan.

```bash
df -hT                          # espacio por filesystem, con tipo
df -i                           # INODOS (se puede llenar con millones de archivos chicos)

# Encontrar qué ocupa espacio, bajando nivel por nivel:
sudo du -xh --max-depth=1 / 2>/dev/null | sort -h | tail
sudo du -xh --max-depth=1 /var | sort -h | tail
sudo du -xh --max-depth=1 /var/log | sort -h | tail

# Archivos grandes
sudo find / -xdev -type f -size +500M -exec ls -lh {} \; 2>/dev/null
```

`-x` evita cruzar a otros filesystems (para no contar `/proc`, `/mnt`, etc.).

### 4.2 El caso clásico: `df` dice lleno, `du` no lo encuentra

Un proceso tiene abierto un archivo que fue **borrado**. El nombre desaparece pero el espacio no se libera hasta que el proceso lo cierre.

```bash
sudo lsof +L1                   # archivos abiertos con 0 links (borrados)
# Solución: reiniciar el proceso, o truncar:
: | sudo tee /proc/<PID>/fd/<N>
```

### 4.3 Disco lento

```bash
iostat -xz 1                    # ¿%util alto? ¿await alto?
vmstat 1                        # ¿wa alto? ¿b > 0?
sudo iotop -o                   # ¿quién escribe/lee?
pidstat -d 1
```

### 4.4 Árbol de decisión

```
¿Falla al escribir?
 ├─ df -h  al 100%  -> du para encontrar qué ocupa -> limpiar / lsof +L1
 ├─ df -i  al 100%  -> demasiados archivos chicos   -> borrar (sesiones, cache, mail)
 └─ ambos OK        -> ¿lento? -> iostat / iotop
```

---

## 5. Laboratorio: provocar y diagnosticar cuellos de botella

Hacerlo en una **VM de práctica**, nunca en producción. Se necesitan dos terminales: una para **provocar** y otra para **observar**.

```bash
# Debian/Ubuntu
sudo apt install -y stress-ng sysstat htop iotop fio
# RHEL/Fedora
sudo dnf install -y stress-ng sysstat htop iotop fio
```

### 5.1 Cuello de botella de CPU

**Provocar** (terminal 1):

```bash
stress-ng --cpu $(nproc) --timeout 60s
# Alternativa sin instalar nada:
for i in $(seq $(nproc)); do yes > /dev/null & done     # parar con: killall yes
```

**Diagnosticar** (terminal 2):

```bash
uptime                  # load average sube por encima de nproc
vmstat 1                # r >= nproc, us ~ 100, id ~ 0, wa ~ 0
sar -q 1                # runq-sz alto
htop                    # F6 -> %CPU: stress-ng arriba, todos los cores al 100%
pidstat 1               # confirma qué proceso consume
```

**Señales**: `r` alto + `id` ≈ 0 + `wa` ≈ 0. La CPU es el límite, no el disco.

**Mitigar**:

```bash
renice +10 -p <PID>                                # bajarle prioridad
systemd-run --scope -p CPUQuota=30% stress-ng --cpu 2 --timeout 60s   # limitarlo
kill <PID>
```

### 5.2 Cuello de botella de memoria

**Provocar** (terminal 1). Versión segura, **dentro de un cgroup** para que solo muera el proceso de prueba:

```bash
systemd-run --scope -p MemoryMax=300M -p MemorySwapMax=0 \
  stress-ng --vm 1 --vm-bytes 600M --vm-keep --timeout 30s
```

Versión que presiona todo el sistema (solo en VM descartable):

```bash
stress-ng --vm 2 --vm-bytes 90% --vm-keep --timeout 60s
```

**Diagnosticar** (terminal 2):

```bash
free -h                      # "available" cae, swap empieza a usarse
vmstat 1                     # si/so > 0 sostenido, free bajo, wa puede subir
sar -B 1                     # pgscank/s, pgsteal/s y majflt/s altos
htop                         # F6 -> %MEM / RES del culpable
sudo dmesg -T | grep -i -E "out of memory|killed process"    # el OOM killer actuó
systemd-cgtop                # uso por cgroup
```

**Señales**: `si/so` distintos de 0 de forma sostenida = el sistema **intercambia** RAM con disco y todo se vuelve lento; y al final, `Killed process ... (stress-ng)` en `dmesg`.

**Aclaración**: `free` bajo **no** es problema (Linux usa la RAM libre como caché). Mirar `available` y `si/so`.

**Mitigar**: encontrar el proceso con `ps aux --sort=-%mem | head`, ponerle `MemoryMax`, corregir la fuga o agregar RAM.

### 5.3 Cuello de botella de disco

**Provocar** (terminal 1):

```bash
# Escrituras aleatorias pequeñas (lo más duro para un disco)
fio --name=castigo --filename=/tmp/fio.test --size=2G --rw=randwrite \
    --bs=4k --iodepth=32 --numjobs=4 --direct=1 --ioengine=libaio \
    --runtime=60 --time_based --group_reporting

# Alternativas simples
stress-ng --hdd 4 --timeout 60s
dd if=/dev/zero of=/tmp/dd.test bs=1M count=4000 oflag=direct status=progress
```

**Diagnosticar** (terminal 2):

```bash
iostat -xz 1            # %util ~ 100, w_await sube, aqu-sz crece
vmstat 1                # b > 0, wa alto, bo alto, id puede ser alto (la CPU espera)
sudo iotop -o           # fio/stress-ng dominando el I/O
pidstat -d 1            # kB_wr/s por proceso
htop                    # muchos procesos en estado D
sar -d -p 1             # historial por disco
```

**Señales**: `wa` alto con CPU libre, procesos en `D`, `await` y `aqu-sz` altos. A diferencia del caso CPU, aquí `us` **no** está al 100%: el sistema espera, no trabaja.

**Mitigar**: identificar al proceso con `iotop`, limitarlo con cgroups (`IOWriteBandwidthMax=/dev/sda 10M` en systemd), cambiar el planificador, mover la carga a otro disco o usar SSD.

### 5.4 Disco lleno (bonus)

```bash
fallocate -l 5G /tmp/relleno.img         # llenar espacio rápido
df -h /tmp                               # sube Use%
sudo du -xh --max-depth=1 /tmp | sort -h # lo encuentra
rm /tmp/relleno.img
```

### 5.5 Limpieza

```bash
killall yes stress-ng fio 2>/dev/null
rm -f /tmp/fio.test /tmp/dd.test /tmp/relleno.img
```

---

## 6. Tabla de síntomas

| Síntoma | CPU | Memoria | Disco |
|---|---|---|---|
| `us+sy` | ~100 | Medio | Bajo |
| `r` (vmstat) | Alto | Normal | Normal |
| `b` (vmstat) | 0 | Puede subir | **Alto** |
| `wa` | ~0 | Puede subir | **Alto** |
| `si/so` | 0 | **> 0 sostenido** | 0 |
| `await` (iostat) | Normal | Alto si hay swap | **Alto** |
| Estado en htop | `R` | `R`/`D` | `D` |
| Evidencia en logs | - | OOM en `dmesg` | Errores I/O en `dmesg` |
| Herramienta clave | `vmstat`, `pidstat` | `vmstat si/so`, `sar -B` | `iostat -xz`, `iotop` |

## 7. Checklist de 60 segundos

Ante "el servidor va lento", en este orden:

```bash
uptime                          # 1. ¿load alto?
dmesg -T | tail                 # 2. ¿errores, OOM?
vmstat 1 5                      # 3. ¿r, b, si/so, wa?
iostat -xz 1 5                  # 4. ¿disco saturado?
free -h                         # 5. ¿memoria disponible?
df -h; df -i                    # 6. ¿espacio o inodos?
htop                            # 7. ¿qué proceso?
sudo ausearch -m avc -ts recent # 8. ¿SELinux bloqueando? (o journalctl | grep apparmor)
```

Con esto se identifica **qué recurso** está limitado y **qué proceso** lo causa. Después se decide: limitar (cgroups), corregir (config/código) o ampliar (hardware).
