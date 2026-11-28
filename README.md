# Mail-in-a-Box (TheKingZiga Fork)

[![Unofficial Fork](https://img.shields.io/badge/status-unofficial%20fork-orange)](https://github.com/thekingziga/mailinabox)
[![Upstream Base](https://img.shields.io/badge/upstream%20base-v78-blue)](https://github.com/mail-in-a-box/mailinabox/releases/tag/v78)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-22.04%20LTS%2064--bit-E95420)](https://ubuntu.com/)
[![License: CC0-1.0](https://img.shields.io/badge/License-CC0%201.0-lightgrey.svg)](LICENSE)

> [!IMPORTANT]
> **Unofficial Community Fork — Not Affiliated with Official Mail-in-a-Box**
>
> This repository is an **independent, unofficial fork** of [Mail-in-a-Box](https://github.com/mail-in-a-box/mailinabox) originally created by [@JoshData](https://github.com/JoshData) and [contributors](https://github.com/mail-in-a-box/mailinabox/graphs/contributors).
>
> - For the **official** Mail-in-a-Box project, website, and setup guide, visit [mailinabox.email](https://mailinabox.email) and [mail-in-a-box/mailinabox](https://github.com/mail-in-a-box/mailinabox).
> - Please **do not** report fork-specific bugs or ask for help with this fork on the official Mail-in-a-Box forum — open an issue in [this repository's Issues](https://github.com/thekingziga/mailinabox/issues) instead.

---

## What's Different in This Fork

This fork tracks official Mail-in-a-Box releases (currently based on **v78** + upstream IPv6 Spamhaus fix) while modernizing the control panel, trimming heavy services, and adding practical features for homelabs, reverse proxies, and external DNS setups:

| Area | Official Mail-in-a-Box | This Fork (`thekingziga/mailinabox`) |
| --- | --- | --- |
| **Admin Control Panel** | Single-page hash routes (`#tls`), light theme only | Real URLs (`/admin/dashboard`, `/admin/tls`, `/admin/backups`, `/admin/users`, etc.), **Dark / Light mode**, Security dropdown, faster cached API endpoints |
| **Dashboard & Monitoring** | Blank landing page + Munin | Live **Dashboard** (CPU, RAM, Disk, Swap, Uptime, Mail Traffic, Queue, Backups); **Munin removed** |
| **Contacts & Calendar** | Nextcloud (heavy PHP stack) | Lightweight **[Radicale](https://radicale.org/)** CalDAV/CardDAV server with automatic `contacts` & `calendar` collection setup + built-in **`.vcf` / `.ics` importer** in `/admin/sync` (**Nextcloud removed**) |
| **TLS Certificates (ACME)** | Let's Encrypt HTTP-01 only | **Multi-provider DNS-01 & HTTP-01** right in `/admin/tls` (Cloudflare, Route53, DigitalOcean, Google Cloud, Hetzner, Porkbun, Namecheap, Linode, OVH, GoDaddy, Domenca, Neoserv, Hitrost) with configurable DNS propagation wait & credential tester |
| **External DNS & DNSSEC** | Assumes local `nsd4` on port 53 | **External DNS Mode** & **External DNSSEC Mode** toggles (suppresses false-positive `nsd4`/DNSSEC warnings when using Cloudflare/external DNS), plus **Cloudflare-ready BIND `.txt`** & raw `.zone` downloads and per-row Copy buttons |
| **Backups** | Single destination (Local, S3, B2, or rsync) | **Multi-target backups** (run multiple destinations at once), **SMB / CIFS** network share support, and **direct browser download** (low-CPU uncompressed stream) |
| **Authentication** | Password + TOTP 2FA | Password + **Passkeys (WebAuthn / FIDO2)** + TOTP 2FA |
| **Upgrades** | Manual SSH bootstrap only | **In-Admin Web Updater** on the Dashboard (**Quick Update ~2s** for UI/Python changes + **Full System Upgrade** with live logs) + upstream release watcher |

---

## In The Box

This fork turns an Ubuntu 22.04 LTS 64-bit server into a complete self-hosted mail server:

- **Mail:** SMTP ([Postfix](https://www.postfix.org/)), IMAP/POP ([Dovecot](https://www.dovecot.org/)), Webmail ([Roundcube](https://roundcube.net/)), Exchange ActiveSync ([Z-Push](https://z-push.org/)), and auto-configuration served via [Nginx](https://nginx.org/)
- **Contacts & Calendar:** Lightweight CalDAV & CardDAV via [Radicale](https://radicale.org/) (authenticated natively against Dovecot IMAP, with built-in `.vcf`/`.ics` import)
- **Spam & Abuse Protection:** [SpamAssassin](https://spamassassin.apache.org/), [Postgrey](https://postgrey.schweikert.ch/), [UFW](https://launchpad.net/ufw), and [Fail2ban](https://www.fail2ban.org/)
- **DNS & Email Authentication:** Local [NSD4](https://www.nlnetlabs.nl/projects/nsd/) (optional when External DNS Mode is enabled) with SPF, DKIM ([OpenDKIM](http://www.opendkim.org/)), DMARC, DNSSEC, DANE TLSA, MTA-STS, and SSHFP records, plus Cloudflare-compatible BIND export
- **TLS:** Automated [Let's Encrypt](https://letsencrypt.org/) via HTTP-01 or DNS-01 across 13+ DNS providers
- **Backups:** Encrypted backups via [Duplicity](https://duplicity.gitlab.io/) to Local storage, SMB/CIFS, S3-compatible object storage, Backblaze B2, or rsync (multiple targets supported)
- **Management:** Fast Flask/Gunicorn control panel with live dashboard metrics, Passkeys/2FA, REST API, and built-in web updater

For security architecture details, see [security.md](security.md).

---

## Installation & Upgrading

> [!WARNING]
> **Migrating from Official Mail-in-a-Box?**
> Take a full VM snapshot or backup first! Upgrading to this fork **removes Nextcloud and Munin** (replacing them with Radicale and built-in dashboard metrics). Export any Nextcloud contacts (`.vcf`) or calendars (`.ics`) beforehand — you can import them directly in `/admin/sync` right after upgrading.

### One-Line Install or Upgrade (Ubuntu 22.04 LTS 64-bit)

```bash
curl -s https://raw.githubusercontent.com/thekingziga/mailinabox/main/setup/bootstrap.sh | sudo bash
```

If you have existing local edits in `/root/mailinabox`, the bootstrap script automatically saves a backup patch to `/root/mailinabox-local-changes-<timestamp>.patch` (mode `600`) before switching to this fork's `main` branch.

### Manual Installation

```bash
git clone https://github.com/thekingziga/mailinabox.git
cd mailinabox
sudo setup/start.sh
```

### Future Updates from the Admin Panel

Once installed, open your Dashboard (`/admin`) and use the built-in **System Updater** panel:
- **Check for Updates** — fetches `origin/main` and shows incoming commits plus whether a Quick or Full update is needed.
- **Quick Update (~2s)** — applies UI/Python updates and restarts the control panel automatically.
- **Full System Upgrade** — runs `NONINTERACTIVE=1 setup/start.sh` in a detached systemd unit with live log streaming in the browser.

---

## Tracking Official Upstream Releases

To automatically get a GitHub Issue whenever official `mail-in-a-box/mailinabox` tags a new release, copy [tools/upstream-watch.yml](tools/upstream-watch.yml) to `.github/workflows/upstream-watch.yml` in your repository.

To merge a new upstream release manually:

```bash
git remote add upstream https://github.com/mail-in-a-box/mailinabox.git
git fetch upstream --tags
git merge vXX
git push origin main
```

---

## Contributing & License

- Contributions and bug reports for fork-specific features are welcome via [Issues](https://github.com/thekingziga/mailinabox/issues) and Pull Requests. See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Like upstream Mail-in-a-Box, this project is dedicated to the public domain under [CC0 1.0 Universal](LICENSE).

## Acknowledgements

All core mail server architecture, setup automation, and foundations come from the original **[Mail-in-a-Box](https://github.com/mail-in-a-box/mailinabox)** project by [@JoshData](https://github.com/JoshData) and its many [contributors](https://github.com/mail-in-a-box/mailinabox/graphs/contributors).
