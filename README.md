<div align="center">
  <p>
    <a href="#"><img src="./assets/ico.png" height="150px" alt="logo" /></a>
  </p>
</div>

# NoDPI
<b><i>Say NO to blocking!</b></i>

[![Visitors](https://visitor-badge.laobi.icu/badge?page_id=GVCoder09.NoDPI)](https://github.com/GVCoder09/NoDPI)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL3.0-yellow.svg)](https://www.gnu.org/licenses/gpl-3.0.txt)
[![GitHub Release](https://img.shields.io/github/v/release/GVCoder09/nodpi)](https://github.com/GVCoder09/NoDPI)
[![Github All Releases](https://img.shields.io/github/downloads/GVCoder09/nodpi/total.svg)](https://github.com/GVCoder09/NoDPI)
[![Github Latest Release](https://img.shields.io/github/downloads/GVCoder09/nodpi/latest/total.svg)](https://github.com/GVCoder09/NoDPI)
[![GitHub Stars](https://img.shields.io/github/stars/GVCoder09/nodpi.svg?style=dark)](https://github.com/GVCoder09/NoDPI)
[![GitHub Forks](https://img.shields.io/github/forks/GVCoder09/nodpi.svg?style=dark)](https://github.com/GVCoder09/NoDPI)
[![GitHub Last commit](https://img.shields.io/github/last-commit/GVCoder09/nodpi.svg?style=dark)](https://github.com/GVCoder09/NoDPI)
[![GitHub Pages](https://img.shields.io/badge/Website-Live-green?style=flat&logo=github)](https://gvcoder09.github.io/nodpi_site/)

> [!IMPORTANT]
> This project is a fork of the repository https://github.com/theo0x0/nodpi and is developed independently. Do not confuse with https://github.com/raspabamos/nodpi !

> [!NOTE]
> This version is for desktop systems. **The Android version is available here:** https://github.com/GVCoder09/NoDPI4Android

🌐 **[Website & Documentation](https://gvcoder09.github.io/nodpi_site/)** - user-friendly guide and overview

**Read this in other languages / Читайте на других языках**
- **[English](README.md)**
- [Русский](README.ru.md)

## Table of Content

- [NoDPI](#nodpi)
  - [Table of Content](#table-of-content)
  - [Description](#description)
    - [How does this work](#how-does-this-work)
    - [Key advantages and features](#key-advantages-and-features)
    - [Sites currently unavailable via NoDPI](#sites-currently-unavailable-via-nodpi)
    - [Alternatives](#alternatives)
  - [Terms of Use and Disclaimer](#terms-of-use-and-disclaimer)
  - [Quick start](#quick-start)
    - [Connecting over SOCKS5](#connecting-over-socks5)
    - [Additional Blacklists](#additional-blacklists)
    - [Add to startup in Windows and Linux](#add-to-startup-in-windows-and-linux)
    - [Small TCP window on Linux](#small-tcp-window-on-linux)
    - [Supported arguments](#supported-arguments)
    - [Running on Windows 7](#running-on-windows-7)
  - [Run from source code](#run-from-source-code)
  - [Building the executable](#building-the-executable)
  - [Run in Docker](#run-in-docker)
  - [FAQ](#faq)
  - [Star History](#star-history)

## Description

 NoDPI is a utility designed to bypass DPI (Deep Packet Inspection). What is DPI? DPI is a technology for inspecting network packets based on their content to regulate and filter traffic. It is often used by internet service providers to censor and block access to certain web resources and protocols. The goal of this program is to "trick" DPI by modifying network packets, although in reality, this trickery is often simply a consequence of a lack of computing resources and time. 
 
 This utility was developed primarily for Russian users as a simpler (but less powerful) replacement for similar tools. In most cases, it gets the job done; in particular, it allows you to use YouTube without any problems.

 But unfortunately, the absolute performance of this utility cannot be guaranteed. Some sites, such as YouTube, are good to unlock, while others, as Instagram.com or Facebook.com, require completely different methods for bypassing locks, which are not yet implemented in this utility from their low-leveling and difficulty. Sometimes, the performance of certain sites can also depend on the provider - how it blocks the site and what technical means applies.

[!["Screenshot"](./assets/screenshot.png)]()

### How does this work

NoDPI launches a proxy server on your computer through which you direct http(s) traffic. The program intercepts ClientHello of outing connections and fragments them according to the following method:

The packet contains a field that holds the SNI record. The ClientHello message is split into several TLS records: the portion preceding the SNI, the portion containing the SNI (character by character), and the portion following the SNI. A header indicating the ClientHello type is added to each of these parts. Unless out-of-order packet handling (disordering) is disabled, the first of these parts is sent with a TTL=1, causing it to be dropped by the nearest network device. As a result, the DPI (Deep Packet Inspection) system fails to identify the domain for which the connection is being established and allows the connection to proceed. The operating system subsequently retransmits the first part with a standard TTL.

Some providers let only part of such connections through. So if the server does not answer, NoDPI quickly tries again over a few new connections, using different methods, and keeps the first one that works. If nothing works within 5 seconds, the connection is closed instead of hanging until the browser times out. If a Google video server fails like this three times in a row, NoDPI refuses connections to it for 1 minute, so that the player switches to another one (disable with `--no-skip-dead-hosts`). Retries can be disabled with `--no-retry`.

Some Google video servers are filtered by IP: the DPI looks at the first bytes of the server's reply, so hiding the SNI does not help. For these servers NoDPI on Windows and Linux starts the connection with a TCP window of 2 bytes, which splits the beginning of the reply between packets, and opens the window right after that. Such connections take about half a second longer to start. The same method is tried for other sites from the blacklist that do not answer, and NoDPI remembers where it helped until restart. This can be disabled with `--no-small-window`. Linux needs [a firewall rule](#small-tcp-window-on-linux) for this.

Foreign hosting providers (Cloudflare, Hetzner, DigitalOcean, OVH) are often limited in another way: the site starts to load and freezes after about 16 KB. NoDPI first opens a decoy connection with an allowed site name to such a server, then the real one from the same local port, and the DPI leaves it alone. This works for any site on these networks and for all sites from the blacklist, and adds 0.1-0.2 seconds to a new connection. This can be disabled with `--no-decoy`.

Site names are resolved via DNS over HTTPS (Google, then Cloudflare, then the system DNS), so the provider cannot spoof DNS answers. If the address does not answer, NoDPI tries the one from the system DNS. Local names always use the system DNS. You can add your own server with `--doh-server` or disable this with `--no-doh`.

Also, the TLS version is replaced by version 1.3, which is the most modern (but this does not mean that your data begins to be transmitted according to the specifications of this version). All this together allows you to get around the lock.

> [!IMPORTANT]
> NoDPI only works with HTTPS traffic. He can also take HTTP traffic, but purely for compatibility - sites working through this outdated protocol are practically not subject to unlock and the program simply sends traffic to the addressee.

NoDPI does not collect and does not send any data about you, does not use any third -party programs and libraries, does not interfere in the system processes and does not require administrator rights to work.

The entire NoDPI code is written exclusively on the Python and uses only its standard library.

### Key advantages and features

- Open source
- Easy to use, launch, and configure. The program has an intuitive interface. Using the utility requires no special knowledge; it can be launched by any user without administrator rights.
- The program works with a list of blocked domains and can automatically detect blocked websites.
- Cross-platform support ensures stable operation on Windows/Linux/MacOS. An Android version is also [available](https://github.com/gvcoder09/nodpi4android).
- The program can be integrated into a corporate network and used by staff, rather than just an individual.
- Supports error and access logging. You can see who visited specific websites and when.
- Ability to add yourself to autostart on Windows/Linux

### Sites currently unavailable via NoDPI

As of October 2026, the following services and websites cannot be unblocked using NoDPI:
- Telegram
- WhatsApp 
- Voice and video in Discord

Please use [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) by @ValdikSS or another tools. All sites blocked by IP address are also unavailable.

### Alternatives

- **[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI)** by @ValdikSS (for Windows)
- **[zapret](https://github.com/bol-van/zapret)** by @bol-van (for MacOS, Linux and Windows)
- **[Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel)** by @SadeghHayeri (for MacOS, Linux and Windows)
- **[DPI Tunnel CLI](https://github.com/nomoresat/DPITunnel-cli)** by @zhenyolka (for Linux and routers)
- **[DPI Tunnel for Android](https://github.com/nomoresat/DPITunnel-android)** by @zhenyolka (for Android)
- **[PowerTunnel](https://github.com/krlvm/PowerTunnel)** by @krlvm (for Windows, MacOS and Linux)
- **[PowerTunnel for Android](https://github.com/krlvm/PowerTunnel-Android)** by @krlvm (for Android)
- **[SpoofDPI](https://github.com/xvzc/SpoofDPI)** by @xvzc (for macOS and Linux)
- **[SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform)** by @r3pr3ss10n (for Android, macOS, Windows)
- **[GhosTCP](https://github.com/macronut/ghostcp)** by @macronut (for Windows)
- **[ByeDPI](https://github.com/hufrea/byedpi)** for Linux/Windows + **[ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/)** for Android (no root)
- **[youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)** by @Waujito (for OpenWRT/Entware routers and Linux)

## Terms of Use and Disclaimer

> [!WARNING]
> By using this software in any form or distributing it, you accept the following terms of use and disclaimer

The developer and/or supplier of this software shall not be liable for any loss or damage, including but not limited to direct, indirect, incidental, punitive or consequential damages arising out of the use of or inability to use this software, even if the developer or supplier has been advised of the possibility of such damages.

The developer and/or supplier of this software shall not be liable for any legal consequences arising out of the use of this software. This includes, but is not limited to, violation of laws, rules or regulations, as well as any claims or suits arising out of the use of this software. The user is solely responsible for compliance with all applicable laws and regulations when using this software.

The developer and/or supplier of this software shall not be liable for any loss or damage arising out of the unauthorized use of this software. Unauthorized use includes, but is not limited to, using the software for illegal purposes, infringing copyrights, patents, trademarks or other intellectual property rights, or using the software in violation of the license terms of the software.

This software may not be used for illegal or unlawful purposes. Any use of the software for illegal activities, including but not limited to fraud, hacking, privacy violation, distribution of malware or any other actions contrary to the code and regulations is strictly prohibited. The user is fully responsible for any legal consequences arising from the use of this software for illegal purposes.

Your use of this software constitutes your agreement to the terms of this disclaimer. If you do not agree to these terms, you must stop using this software immediately.

## Quick start

1) Download the latest version for your OS from [the Releases page](https://github.com/GVCoder09/NoDPI/releases) and unzip it
2) Go to the directory with the unzipped utility and run it with the command `nodpi.exe --blacklist blacklist.txt` in Windows or `./nodpi --blacklist ./blacklist.txt` in Linux. You can replace the file `blacklist.txt` with your own file. **If the blacklist file is not specified, the program will search for the file `blacklist.txt` in the current directory by default.**
3) In the browser or system settings, set the proxy to 127.0.0.1:8881
4) Enjoy!

> [!IMPORTANT]
> Don't forget to disable the proxy in your system or browser settings after closing the program!

Please report any problems and malfunctions to us on [the Issues page](https://github.com/GVCoder09/NoDPI/issues)

### Connecting over SOCKS5

HTTP and SOCKS5 work on the same address and port, NoDPI tells them apart by itself. The username and password, if set, are the same for both. Only TCP is supported: UDP and SOCKS4 are not.

### Additional Blacklists

By default, a blacklist containing YouTube-only domains is used. Additional lists can be found [here](https://github.com/GVCoder09/NoDPI/tree/main/blacklists).

Each line of the file is a domain, an IP address (`1.2.3.4`) or a network (`1.2.3.0/24`). Addresses are compared with the server a site is opened from. Lines starting with `#` are ignored.

### Add to startup in Windows and Linux

> [!NOTE]
> This option is only available in executable versions

> [!IMPORTANT]
> Make sure the file `blacklist.txt` is located next to the executable file, or set another path with `--blacklist`.

1) Run the command `nodpi --install` together with the options you need, for example `nodpi --install --host 192.168.1.10 --port 8881`. To change them later, run the command again. The program will be added to startup via the Windows registry (`HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`) or via `systemd` in Linux
2) Restart your computer
3) Enjoy!

### Small TCP window on Linux

Linux does not let programs use such a small window, so an nftables rule is needed. NoDPI finds out by itself whether the rule is there. If NoDPI runs as root, it adds the rule at startup and removes it on exit. Otherwise add it once, it will be restored after a reboot:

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

The rule only affects connections of NoDPI. To remove it, run `sudo systemctl disable --now nodpi-window`.

### Supported arguments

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

### Running on Windows 7

There is no ready-to-use build for Windows 7 yet. To run NoDPI on this OS, you will need Python 3.7-3.8. You can also use the [Python embeddable package](https://www.python.org/ftp/python/3.8.8/python-3.8.8-embed-win32.zip), which does not require installation.

## Run from source code

1) Make sure you have Python 3.8 or higher installed. No third-party libraries are required
2) Clone the repository `git clone https://github.com/GVCoder09/NoDPI.git` or [download the archive](https://github.com/GVCoder09/NoDPI/archive/refs/heads/main.zip) with the source code and unzip it
3) Go to the main directory and run the code with the command `python3 src/main.py`
4) In the browser or system settings, set the proxy to 127.0.0.1:8881
5) Enjoy!

You can enable error or access logging using parameters `--log-error` and `--log-access`

## Building the executable

1) Make sure you have Python 3.8 or higher installed.
2) Install pyinstaller: `pip install pyinstaller`
3) Clone the repository `git clone https://github.com/GVCoder09/NoDPI.git` or [download the archive](https://github.com/GVCoder09/NoDPI/archive/refs/heads/main.zip) with the source code and unzip it
4) Go to the main directory and run the command `pyinstaller ./nodpi.spec`
5) The compiled file will be located in ist folder `./dist`

## Run in Docker

1) [Install Docker](https://docs.docker.com/).
2) Clone the repository: `git clone https://github.com/GVCoder09/NoDPI`
3) Navigate to the project directory and build the container: 
   ```bash
   cd NoDPI
   sudo docker build -t nodpi-proxy .
   ```
4) Run the container with the command: 
   ```bash
   sudo docker run -d \
    --name nodpi \
    -p 127.0.0.1:8881:8881 \
    -v $(pwd)/blacklist.txt:/tmp/nodpi/blacklist.txt \
    nodpi-proxy \
    --host 0.0.0.0 \
    --port 8881 \
    --blacklist /tmp/nodpi/blacklist.txt \
    --quiet
   ```

   The proxy is available only on this computer. To use it from other devices, replace `-p 127.0.0.1:8881:8881` with `-p 8881:8881` and set a password with `--auth-username` and `--auth-password`, otherwise anyone who can reach the port will be able to use the proxy.

5) Enjoy!

## FAQ

*Q: Is using NoDPI legal in Russia?*

A: Yes, its usage is completely legal as of October 2025. However, you can be held administratively liable for advertising and distributing tools designed to circumvent blocking.

*Q: Is it safe?*

A: Yes, using this utility is safe. All traffic sent over HTTPS remains encrypted as it was before. Furthermore, we do not collect any user information.

*Q: Does this program mask my traffic? Can my ISP not see which sites I visit?*

A: No. Unlike a VPN or Tor, this program does not hide your traffic from your Internet Service Provider (ISP). Your ISP can still see the IP addresses of the websites you connect to.

## Star History

[![Star History Chart](https://api.star-history.com/chart?repos=gvcoder09/nodpi&type=date&legend=bottom-right)](https://www.star-history.com/?repos=gvcoder09%2Fnodpi&type=date&legend=bottom-right)
