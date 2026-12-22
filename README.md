# ClassicPanel — Zelfstandige DirectAdmin-vervanger voor AlmaLinux / Rocky Linux 9

**ClassicPanel** is een snelle, open-source en licentievrije vervanger voor DirectAdmin, gebouwd in **Go** (één compacte binary op poort `2222`), met:

- **Klassieke DirectAdmin Enhanced-interface**: direct herkenbare Admin / Reseller / User niveaus, Login As-impersonatie, gecategoriseerde linkblokken, compacte tabellen en resource-balken zonder SPA-bloat.
- **Moderne AlmaLinux / Rocky Linux 9 stack zonder CustomBuild**: snelle en veilige updates via officiële RPM-repositories (`dnf` + Remi Multi-PHP 8.1 t/m 8.5, Nginx reverse proxy + Apache `httpd` voor 100% `.htaccess`-ondersteuning, MariaDB, Postfix + Dovecot + Rspamd + Roundcube, BIND 9, Pure-FTPd, Certbot Let's Encrypt).
- **Alle Pro Pack- én CloudLinux-functies standaard en 100% licentievrij ingebouwd**:
  - **LVE Manager & Fault Tracking (`cgroups v2`)**: per account harde kernellimieten voor CPU%, RAM (`MemoryHigh`/`MemoryMax`), Processen (`TasksMax`), Entry Processes (`pm.max_children`), Disk I/O (MB/s & IOPS), plus live verbruik, 60-seconden historie en kernel-faulttellers (`CPU throttles`, `OOM kills`, `PID faults`).
  - **CageFS-stijl Isolatie & Kernel SecureLinks**: elke klant draait eigen geïsoleerde `systemd` PHP-FPM en App-units in `Slice=user-<uid>.slice` met mount-/proc-namespace isolatie (`ProtectSystem=strict`, `ProtectHome=tmpfs`, `BindPaths=/home/<user>`, `ProtectProc=invisible`, `NoNewPrivileges=yes`) + kernel `fs.protected_symlinks/hardlinks`.
  - **PHP Selector & `php.ini` Editor**: per account zelf `memory_limit`, `upload_max_filesize`, `post_max_size`, `max_execution_time`, `max_input_vars`, `date.timezone`, OPcache en custom `php.ini` instellen.
  - **MariaDB Governor**: per pakket/account limieten voor `MAX_USER_CONNECTIONS`, `MAX_QUERIES_PER_HOUR` en `MAX_STATEMENT_TIME`.
  - **Node.js & Python App Selector**: eigen Node.js en Python apps per domein binnen de cgroups-slice en Cage van de gebruiker met automatische Nginx reverse proxy (incl. WebSockets).
  - **Valkey / Redis per gebruiker** op geïsoleerde Unix-socket.
  - **Git Deployment** per domein met SSH Deploy Keys en webhooks.
  - **Multi-Server Setup** (HMAC-SHA256 beveiligde DNS-clustering).
- **Installatron-vervanger (1-Klik WordPress & WooCommerce Installer)**:
  - Automatische WordPress-installatie (NL & EN) via de webinterface incl. eigen MariaDB-database, cryptografische salts, willekeurige tabel-prefix, permalinks, `.htaccess`, optionele WooCommerce-installatie en WP-CLI beheer.
  - 1-klik **Updaten** (core/plugins/thema's + automatische dagelijkse updates), **Staging/Klonen** (`wp search-replace`), **Admin-wachtwoord resetten** en **Verwijderen (+DB)**.
- **Antivirus & Malware Scanner (ImunifyAV / ClamAV + Maldet-vervanger)**:
  - Hybride scanner: **ClamAV (`clamd@scan` + `freshclam`)** gekoppeld aan **Rspamd** voor SMTP-mailscanning + ingebouwde **Go PHP-webshell & heuristische scanner** (< 20 MB RAM).
  - Real-time upload-controle in de File Manager én via **Pure-FTPd** (`classicpanel scan-file`), veilige **Quarantaine-kluis** (herstellen, verwijderen, SHA-256 whitelist) en dagelijkse automatische Quick Scans.
- **Productie-Firewall & IPS (CSF/LFD-vervanger)**:
  - Volledig beheer van **`firewalld` / `nftables`** (poorten, permanente & tijdelijke IP/CIDR Allow- en Denylists met anti-lockout bescherming).
  - **Fail2Ban** vooraf geconfigureerd op SSH, Postfix, Dovecot, Pure-FTPd en Nginx met live jail-beheer in de UI.
  - **DDoS / SYN-flood & WordPress brute-force bescherming** via kernel `sysctl` (`tcp_syncookies`, `rp_filter`) en Nginx rate-limiting (`wp-login.php`, `xmlrpc.php`).
- **DirectAdmin Backup Importer**: importeert bestaande DirectAdmin `.tar.gz` en `.tar.zst` user-backups inclusief domeinen, bestanden, DNS-zones, mailboxen, forwarders, MariaDB-databases en cronjobs.
- **Veilige, atomaire updates met rollback**: SHA-256 + optionele Ed25519 geverifieerde binary-updates of Git source-updates met directe `.prev` rollback.

---

## Installeren op je lokale AlmaLinux / Rocky Linux 9 server

Je hebt **geen** Go of Git op je Windows-pc nodig. Kies een van de twee methodes hieronder:

### Methode A — Direct kopiëren als los pakket (zonder Git)

1. Maak op je Windows-pc de bundel aan (werkt met standaard Python):
   ```powershell
   python scripts\make-bundle.py
   ```
   Dit maakt `dist\classicpanel-bundle.tar.gz` (met gegarandeerde Linux LF-regeleindes).

2. Kopieer `dist\classicpanel-bundle.tar.gz` naar je lokale AlmaLinux / Rocky Linux 9 server (via WinSCP of `scp`):
   ```powershell
   scp dist\classicpanel-bundle.tar.gz root@<SERVER-IP>:/root/
   ```

3. Pak uit op de server en start het volledige installatiescript (de server haalt automatisch alle RPM-pakketten, Remi Multi-PHP en Go-modules online op):
   ```bash
   tar xzf /root/classicpanel-bundle.tar.gz -C /root
   sudo bash /root/classicpanel/installer/install-alma9.sh --local
   ```

### Methode B — Via een eigen Git-repository (GitHub / GitLab / Gitea) *(aanbevolen voor 1-klik updates)*

1. Upload de bestanden uit deze map naar een eigen GitHub-, GitLab- of Gitea-repository.
   - Bij GitHub bouwt de meegeleverde workflow `.github/workflows/build-release.yml` automatisch Linux `amd64` en `arm64` binaries + `SHA256SUMS` zodra je een release-tag (bijv. `v1.0.0`) aanmaakt.
2. Installeer op een schone AlmaLinux / Rocky Linux 9 server met één commando:
   - **Direct bouwen vanuit je Git-repo**:
     ```bash
     curl -fsSL https://raw.githubusercontent.com/<JOUW-ACCOUNT>/classicpanel/main/installer/install-alma9.sh | sudo bash -s -- --repo https://github.com/<JOUW-ACCOUNT>/classicpanel.git
     ```
   - **Of direct een voorgebouwde GitHub Release binary downloaden (zonder Go-compiler op de server)**:
     ```bash
     curl -fsSL https://raw.githubusercontent.com/<JOUW-ACCOUNT>/classicpanel/main/installer/install-alma9.sh | sudo bash -s -- --release-repo <JOUW-ACCOUNT>/classicpanel
     ```

Na afloop toont het script de inlog-URL (`https://<SERVER-IP>:2222`) en het gegenereerde `admin`-wachtwoord.

---

## Updaten & Rollback op de server

In **Admin Level » OS, Multi-PHP & Panel Updates**:
- **OS & PHP-veiligheidsupdates**: draait `dnf upgrade --security -y` (of volledig `dnf upgrade -y`) en installeert nieuwe Remi PHP-versies zonder broncode-compilatie.
- **ClassicPanel zelf updaten**: downloadt een nieuwe geverifieerde binary (SHA-256 + optionele Ed25519) óf doet een `git pull && go build` in `/opt/classicpanel-src`, vervangt de binary atomair en bewaart altijd een `.prev` kopie voor directe 1-klik rollback.

---

## Migreren vanaf je huidige DirectAdmin Lifetime server

Zie [docs/MIGRATION.md](docs/MIGRATION.md) voor het volledige stappenplan voor het overzetten van bestaande DirectAdmin-backups.
