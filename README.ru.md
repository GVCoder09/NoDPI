<div align="center">
  <p>
    <a href="#"><img src="./assets/ico.png" height="150px" alt="logo" /></a>
  </p>
</div>

# NoDPI
<b><i>Say NO to blocking!</b></i>

[![Visitors](https://visitor-badge.laobi.icu/badge?page_id=GVCoder09.NoDPI)]()
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL3.0-yellow.svg)](https://www.gnu.org/licenses/gpl-3.0.txt)
[![GitHub Release](https://img.shields.io/github/v/release/GVCoder09/nodpi)](https://github.com/GVCoder09/NoDPI)
[![Github All Releases](https://img.shields.io/github/downloads/GVCoder09/nodpi/total.svg)](https://github.com/remittor/zapret-openwrt/releases)
[![Github Latest Release](https://img.shields.io/github/downloads/GVCoder09/nodpi/latest/total.svg)](https://github.com/remittor/zapret-openwrt/releases)
[![GitHub Stars](https://img.shields.io/github/stars/GVCoder09/nodpi.svg?style=social)](https://github.com/GVCoder09/NoDPI)
[![GitHub Forks](https://img.shields.io/github/forks/GVCoder09/nodpi.svg?style=social)](https://github.com/GVCoder09/NoDPI)
[![GitHub Last commit](https://img.shields.io/github/last-commit/GVCoder09/nodpi.svg?style=social)](https://github.com/GVCoder09/NoDPI)

> [!IMPORTANT]
> Этот проект является ответвлением репозитория https://github.com/theo0x0/nodpi и разрабатывается независимо от него. Не путайте с https://github.com/raspabamos/nodpi !

> [!NOTE]
> Эта версия предназначена для настольных систем. **Версия для Android доступна здесь:** https://github.com/GVCoder09/NoDPI4Android

🌐 **[Веб-сайт и документация](https://gvcoder09.github.io/nodpi_site/)** - удобное руководство и обзор

**Read this in other languages / Читайте на других языках**
- [English](README.md)
- **[Русский](README.ru.md)**

## Содержание
- [NoDPI](#nodpi)
  - [Содержание](#содержание)
  - [Описание](#описание)
    - [Как это работает](#как-это-работает)
    - [Основные возможности и преимущества](#основные-возможности-и-преимущества)
    - [Сайты, которые в настоящее время не поддаются разблокировке через NoDPI](#сайты-которые-в-настоящее-время-не-поддаются-разблокировке-через-nodpi)
    - [Альтернативы](#альтернативы)
  - [Условия использования и отказ от ответственности](#условия-использования-и-отказ-от-ответственности)
  - [Быстрый старт](#быстрый-старт)
    - [Подключение по SOCKS5](#подключение-по-socks5)
    - [Дополнительные списки](#дополнительные-списки)
    - [Добавление в автозагрузку в Windows и Linux](#добавление-в-автозагрузку-в-windows-и-linux)
    - [Маленькое TCP-окно на Linux](#маленькое-tcp-окно-на-linux)
    - [Поддерживаемые аргументы командной строки](#поддерживаемые-аргументы-командной-строки)
    - [Работа на Windows 7](#работа-на-windows-7)
  - [Запуск из исходного кода](#запуск-из-исходного-кода)
  - [Сборка исполняемого файла](#сборка-исполняемого-файла)
  - [Запуск в Docker](#запуск-в-docker)
  - [FAQ](#faq)
  - [История звезд проекта](#история-звезд-проекта)

## Описание

NoDPI — это утилита, предназначенная для обхода DPI (Deep Packet Inspection). Что такое DPI? DPI — это технология анализа сетевых пакетов на основе их содержимого для регулирования и фильтрации трафика. Она часто используется интернет-провайдерами для цензуры и блокировки доступа к определённым веб-ресурсам и протоколам. Цель этой программы — «обмануть» DPI, модифицируя сетевые пакеты, хотя на самом деле этот "обман" часто является следствием нехватки вычислительных ресурсов и времени на стороне провайдера.

Эта утилита была разработана в первую очередь для российских пользователей как более простая (но менее мощная) замена аналогичным инструментам. В большинстве случаев она справляется со своей задачей; в частности, она позволяет без проблем пользоваться YouTube.

Но, к сожалению, абсолютная работоспособность этой утилиты не может гарантироваться. Некоторые сайты, например, YouTube, легко поддаются разблокировке, в то время как другие, например, Instagram.com или Facebook.com, требуют совершенно иных методов обхода блокировок, которые пока не реализованы в этой утилите из-за их низкоуровненности и сложности. Иногда работоспособность определенных сайтов может зависеть и от провайдера — того, как именно он блокирует сайт и какие технические средства применяет.

[!["Screenshot"](./assets/screenshot.png)]()

### Как это работает

NoDPI запускает на вашем компьютере прокси-сервер, через который вы перенаправляете http(s)-трафик. Программа перехватывает исходящие ClientHello соединений и фрагментирует их следующим способом:

Пакет содержит поле, в котором находится запись SNI. Сообщение ClientHello разбивается на несколько TLS-записей: часть, предшествующая SNI; часть, содержащая SNI (посимвольно); и часть, следующая за SNI. К каждой из этих частей добавляется заголовок, указывающий на тип ClientHello. Если не отключена функция обработки пакетов, приходящих не по порядку (нарушение порядка следования), то первая из этих частей отправляется со значением TTL, равным 1, из-за чего она отбрасывается ближайшим сетевым устройством. В результате система DPI (Deep Packet Inspection — глубокий анализ пакетов) не может определить домен, для которого устанавливается соединение, и пропускает его. Впоследствии операционная система повторно отправляет первую часть, уже со стандартным значением TTL.

У некоторых провайдеров такие соединения проходят лишь частично. Поэтому, если сервер не отвечает, NoDPI быстро пробует ещё раз по нескольким новым соединениям разными способами и оставляет первое сработавшее. Если за 5 секунд ничего не сработало, соединение закрывается, а не висит до таймаута браузера. Если так произошло с видеосервером Google трижды подряд, NoDPI 1 минуту сразу отказывает в соединениях к нему, чтобы плеер перешёл на другой (отключается параметром `--no-skip-dead-hosts`). Повторы можно отключить параметром `--no-retry`.

Часть видеосерверов Google фильтруется по IP: DPI смотрит на первые байты ответа сервера, поэтому скрывать SNI бесполезно. К таким серверам NoDPI на Windows и Linux начинает соединение с TCP-окном в 2 байта, из-за чего начало ответа делится между пакетами, и сразу после этого открывает окно. Такие соединения устанавливаются примерно на полсекунды дольше. Тот же способ пробуется и для других сайтов из блэклиста, которые не отвечают, а серверы, где он помог, NoDPI помнит до перезапуска. Отключается параметром `--no-small-window`. На Linux для этого нужно [правило файрвола](#маленькое-tcp-окно-на-linux).

Зарубежные хостинги (Cloudflare, Hetzner, DigitalOcean, OVH) часто ограничивают иначе: сайт начинает загружаться и зависает примерно после 16 КБ. NoDPI сначала открывает к такому серверу ложное соединение с именем разрешённого сайта, а затем с того же локального порта настоящее, и DPI его не трогает. Это работает для любых сайтов в этих сетях и для всех сайтов из блэклиста и добавляет 0,1-0,2 секунды к новому соединению. Отключается параметром `--no-decoy`.

Имена сайтов разрешаются через DNS over HTTPS (Google, затем Cloudflare, затем системный DNS), поэтому провайдер не может подменить ответы DNS. Если адрес не отвечает, NoDPI пробует адрес из системного DNS. Локальные имена всегда разрешаются системным DNS. Свой сервер можно добавить параметром `--doh-server`, отключить — параметром `--no-doh`.

Также, версия TLS заменяется на версию 1.3, которая является самой современной на данный момент (хотя это не означает, что ваши данные начинают передаваться в соответствии со спецификациями этой версии). Всё это в совокупности позволяет обойти блокировку.

> [!IMPORTANT]
> NoDPI работает только с HTTPS-трафиком. Он также может принимать HTTP-трафик, но исключительно для совместимости — HTTP-сайты практически не подлежат разблокировке, и программа просто отправляет трафик адресату.

NoDPI не собирает и не отправляет никаких данных о вас, не использует сторонние программы и библиотеки, не вмешивается в системные процессы и не требует прав администратора для работы.

Весь код NoDPI написан исключительно на Python и использует только его стандартную библиотеку.

### Основные возможности и преимущества

- Открытый исходный код
- Простота использования, запуска и настройки. Программа имеет интуитивно понятный интерфейс. Использование утилиты не требует специальных знаний; её может запустить любой пользователь без прав администратора.
- Программа работает со списком заблокированных доменов и может автоматически определять заблокированные веб-сайты.
- Кроссплатформенность обеспечивает стабильную работу на Windows/Linux/MacOS. [Также доступна версия для Android](https://github.com/gvcoder09/nodpi4android).
- Программа может быть интегрирована в корпоративную сеть и использоваться сотрудниками, а не только отдельными пользователями.
- Поддерживает журналирование ошибок и доступа. Вы можете видеть, кто и когда посещал конкретные веб-сайты.
- Имеет возможность добавлять себя в автозагрузку на Windows/Linux

### Сайты, которые в настоящее время не поддаются разблокировке через NoDPI

По состоянию на октябрь 2026 года следующие сервисы и веб-сайты нельзя разблокировать с помощью NoDPI:
- Telegram
- WhatsApp
- Голосовая и видеосвязь в Discord

Для них вы можете использовать [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) от @ValdikSS или другие инструменты. Также недоступны все сайты, заблокированные по IP.

### Альтернативы

- **[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI)** от @ValdikSS (для Windows)
- **[zapret](https://github.com/bol-van/zapret)** от @bol-van (для MacOS, Linux и Windows)
- **[Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel)** от @SadeghHayeri (для MacOS, Linux и Windows)
- **[DPI Tunnel CLI](https://github.com/nomoresat/DPITunnel-cli)** от @zhenyolka (для Linux и роутеров)
- **[DPI Tunnel для Android](https://github.com/nomoresat/DPITunnel-android)** от @zhenyolka (для Android)
- **[PowerTunnel](https://github.com/krlvm/PowerTunnel)** от @krlvm (для Windows, macOS и Linux)
- **[PowerTunnel для Android](https://github.com/krlvm/PowerTunnel-Android)** от @krlvm (для Android)
- **[SpoofDPI](https://github.com/xvzc/SpoofDPI)** от @xvzc (для macOS и Linux)
- **[SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform)** от @r3pr3ss10n (для Android, macOS, Windows)
- **[GhosTCP](https://github.com/macronut/ghostcp)** от @macronut (для Windows)
- **[ByeDPI](https://github.com/hufrea/byedpi)** для Linux/Windows + **[ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/)** для Android (без рута)
- **[youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)** от @Waujito (для роутеров OpenWRT/Entware и Linux)

## Условия использования и отказ от ответственности

> [!WARNING]
> Используя это программное обеспечение в любой форме или распространяя его, вы принимаете следующие условия использования и отказ от ответственности.

Разработчик и/или поставщик данного программного обеспечения не несет никакой ответственности за любые убытки или ущерб, включая, но не ограничиваясь, прямые, косвенные, случайные, штрафные или косвенные убытки, возникшие в результате использования или невозможности использования данного программного обеспечения, даже если разработчик или поставщик были уведомлены о возможности таких убытков.

Разработчик и/или поставщик данного программного обеспечения не несут ответственности за любые юридические последствия, возникшие в результате использования данного программного обеспечения. Это включает, но не ограничивается, нарушение законодательства, правил или нормативных актов, а также любые претензии или иски, возникшие в результате использования данного программного обеспечения. Пользователь несет полную ответственность за соблюдение всех применимых законов и нормативных актов при использовании данного программного обеспечения.

Разработчик и/или поставщик данного программного обеспечения не несут ответственности за любые убытки или ущерб, возникшие в результате неправомерного использования данного программного обеспечения. Неправомерное использование включает, но не ограничивается, использование программного обеспечения для незаконных целей, нарушение авторских прав, патентных прав, торговых марок или других прав интеллектуальной собственности, а также использование программного обеспечения в нарушение условий лицензии данного программного обеспечения.

Данное программное обеспечение не может использоваться в противоправных целях или целях, нарушающих законодательство. Любое использование программного обеспечения для незаконных действий, включая, но не ограничиваясь, мошенничество, взлом, нарушение конфиденциальности, распространение вредоносного ПО или любые другие действия, противоречащие закодательству и нормативным актам, строго запрещено. Пользователь несет полную ответственность за любые юридические последствия, возникшие в результате использования данного программного обеспечения в противоправных целях.

Использование данного программного обеспечения означает ваше согласие с условиями данного отказа от ответственности. Если вы не согласны с этими условиями, вы должны немедленно прекратить использование данного программного обеспечения.

## Быстрый старт

1) Скачайте последнюю версию для вашей ОС со [страницы релизов](https://github.com/GVCoder09/NoDPI/releases) и распакуйте её.
2) Перейдите в каталог с распакованной утилитой и запустите её командой `nodpi.exe --blacklist blacklist.txt` в Windows или `./nodpi --blacklist ./blacklist.txt` в Linux. Вы можете заменить файл `blacklist.txt` своим. **Если файл blacklist не указан, программа по умолчанию будет искать `blacklist.txt` в текущем каталоге.**
3) В настройках браузера или системы настройте прокси на 127.0.0.1:8881
4) Наслаждайтесь!

> [!IMPORTANT]
> Не забудьте отключить прокси-сервер в настройках системы или браузера после закрытия программы!

Пожалуйста, сообщайте нам о любых проблемах и неполадках на [странице Issues](https://github.com/GVCoder09/NoDPI/issues)

### Подключение по SOCKS5

HTTP и SOCKS5 работают на одном адресе и порту, NoDPI различает их сам. Логин и пароль, если они заданы, общие. Поддерживается только TCP: UDP и SOCKS4 не поддерживаются.

### Дополнительные списки

По умолчанию используется черный список, содержащий только домены YouTube. Дополнительные списки можно найти [здесь](https://github.com/GVCoder09/NoDPI/tree/main/blacklists).

Каждая строка файла — это домен, IP-адрес (`1.2.3.4`) или подсеть (`1.2.3.0/24`). Адреса сравниваются с сервером, с которого открывается сайт. Строки, начинающиеся с `#`, пропускаются.

### Добавление в автозагрузку в Windows и Linux

> [!NOTE]
> Эта опция доступна только в исполняемых версиях.

> [!IMPORTANT]
> Убедитесь, что файл `blacklist.txt` находится в одной папке с исполняемым файлом, или укажите другой путь через `--blacklist`.

1) Выполните команду `nodpi --install` вместе с нужными параметрами, например `nodpi --install --host 192.168.1.10 --port 8881`. Чтобы изменить их позже, выполните команду ещё раз. Программа будет добавлена ​​в автозагрузку через реестр Windows (`HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`) или через `systemd` в Linux.
2) Перезагрузите компьютер.
3) Наслаждайтесь!

### Маленькое TCP-окно на Linux

Linux не даёт программам использовать такое маленькое окно, поэтому нужно правило nftables. NoDPI сам определяет, есть ли оно. Если NoDPI запущен от root, он добавляет правило при запуске и убирает при выходе. Иначе добавьте его один раз, после перезагрузки оно восстановится:

```
sudo tee /etc/systemd/system/nodpi-window.service <<'EOT'
[Unit]
Description=Small TCP window for NoDPI

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=nft 'table inet nodpi { chain out { type filter hook output priority mangle; policy accept; meta priority 0:5 tcp window 1152 tcp window set 2; }; }'
ExecStop=nft 'delete table inet nodpi'

[Install]
WantedBy=multi-user.target
EOT
sudo systemctl enable --now nodpi-window
```

Правило действует только на соединения NoDPI. Чтобы убрать его, выполните `sudo systemctl disable --now nodpi-window`.

### Поддерживаемые аргументы командной строки

```
usage: nodpi [-h] [--host HOST] [--port PORT] [--out-host OUT_HOST] 
[--blacklist BLACKLIST | --no-blacklist | --autoblacklist]
               [--no-disorder] [--no-retry] [--no-small-window]
               [--no-decoy] [--no-skip-dead-hosts]
               [--no-doh] [--doh-server URL]
               [--domain-matching {loose,strict}] 
               [--auth-username AUTH_USERNAME] [--auth-password AUTH_PASSWORD] [--log-access LOG_ACCESS] [--log-error LOG_ERROR] 
               [-q] [--start-in-tray]
               [--install | --uninstall]

options:
  -h, --help            show this help message and exit
  --host HOST           Proxy host
  --port PORT           Proxy port
  --out-host OUT_HOST   Outgoing proxy host
  --blacklist BLACKLIST
                        Path to blacklist file
  --no-blacklist        Use fragmentation for all domains
  --autoblacklist       Automatic detection of blocked domains
  --no-disorder         Disable disordering
  --no-retry            Do not retry the ClientHello over new connections when
                        the server is silent
  --no-small-window     Do not use a tiny TCP window for Google video servers
  --no-decoy            Do not open decoy connections to servers whose traffic
                        DPI freezes
  --no-skip-dead-hosts  Do not refuse connections to video servers that failed
                        several times in a row
  --no-doh              Resolve names with the system DNS instead of DNS over
                        HTTPS
  --doh-server URL      Own DoH resolver tried first, must support HTTP/1.1,
                        e.g. https://94.140.14.14/dns-query (can be repeated)
  --domain-matching {loose,strict}
                        Domain matching mode (strict by default)
  --auth-username AUTH_USERNAME
                        Username for proxy authentication
  --auth-password AUTH_PASSWORD
                        Password for proxy authentication
  --log-access LOG_ACCESS
                        Path to the access control log
  --log-error LOG_ERROR
                        Path to log file for errors
  -q, --quiet           Remove UI output
  --start-in-tray       Start minimized to tray (Windows only)
  --install             Add proxy to Windows/Linux autostart (only for executable version)
  --uninstall           Remove proxy from Windows/Linux autostart (only for executable version)
```

### Работа на Windows 7

Готовой сборки для Windows 7 пока нет. Для запуска NoDPI на этой ОС вам потребуется Python 3.7-3.8. Вы также можете использовать [встраиваемый пакет Python](https://www.python.org/ftp/python/3.8.8/python-3.8.8-embed-win32.zip), не требующий инсталяции.

## Запуск из исходного кода

1) Убедитесь, что у вас установлен Python 3.8 или выше. Сторонние библиотеки не требуются.
2) Склонируйте репозиторий `git clone https://github.com/GVCoder09/NoDPI.git` или [скачайте архив](https://github.com/GVCoder09/NoDPI/archive/refs/heads/main.zip) с исходным кодом и распакуйте его.
3) Перейдите в корневой каталог и запустите код командой `python3 src/main.py`.
4) В настройках браузера или системы установите прокси-сервер на 127.0.0.1:8881.
5) Наслаждайтесь!

Вы можете включить логирование ошибок и доступа с помощью параметров `--log-error` и `--log-access`.

## Сборка исполняемого файла

1) Убедитесь, что у вас установлен Python 3.8 или выше.
2) Установите pyinstaller: `pip install pyinstaller`
3) Клонируйте репозиторий `git clone https://github.com/GVCoder09/NoDPI.git` или [скачайте архив](https://github.com/GVCoder09/NoDPI/archive/refs/heads/main.zip) с исходным кодом и распакуйте его.
4) Перейдите в корневой каталог и выполните команду `pyinstaller ./nodpi.spec`
5) Скомпилированный файл будет находиться в папке `./dist`

## Запуск в Docker

1) [Установите Docker](https://docs.docker.com/).
2) Клонируйте репозиторий: `git clone https://github.com/GVCoder09/NoDPI`
3) Перейдите в каталог проекта и соберите контейнер:
   ```bash
   cd NoDPI
   sudo docker build -t nodpi-proxy .
   ```
4) Запустите контейнер командой: 
   ```bash
   sudo docker run -d \
    --name nodpi \
    -p 8881:8881 \
    -v $(pwd)/blacklist.txt:/tmp/nodpi/blacklist.txt \
    nodpi-proxy \
    --host 127.0.0.1 \
    --port 8881 \
    --blacklist /tmp/nodpi/blacklist.txt \
    --quiet
    ```
5) Наслаждайтесь!

## FAQ

*В: Законно ли использование NoDPI в России?*

О: Да, его использование полностью законно по состоянию на октябрь 2025 года. Однако вы можете быть привлечены к административной ответственности за рекламу и распространение инструментов, предназначенных для обхода блокировок.

*В: Безопасно ли это?*

О: Да, использование этой утилиты безопасно. Весь трафик, передаваемый по HTTPS, остаётся зашифрованным, как и раньше. Более того, мы не собираем никакой информации о пользователях.

*В: Эта программа маскирует мой трафик? Провайдер не видит какие сайты я посещаю?*

О: Нет, в отличии от VPN или Tor, эта программа не скрывает трафик от провайдера. Он по прежнему может видеть IP адреса сайтов, к которым вы обращаетесь.

## История звезд проекта

[![Star History Chart](https://api.star-history.com/chart?repos=gvcoder09/nodpi&type=date&legend=bottom-right)](https://www.star-history.com/?repos=gvcoder09%2Fnodpi&type=date&legend=bottom-right)