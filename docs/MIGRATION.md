# Migratiehandleiding: Van DirectAdmin (Lifetime) naar ClassicPanel

Met de ingebouwde **DirectAdmin Backup Importer** zet je bestaande DirectAdmin-accounts zonder handmatig overtypen over naar een nieuwe AlmaLinux / Rocky Linux 9 server met ClassicPanel.

## Stap 1 — Backup maken op de oude DirectAdmin-server

1. Log in op je oude DirectAdmin als **Admin** » **Admin Backup/Transfer**.
2. Selecteer de gewenste gebruikers (of alle gebruikers) en kies alle onderdelen (*Domains Directory*, *Subdomain Lists*, *E-Mail Accounts*, *Forwarders*, *Database Data*, *DNS Zones*, *Cron Jobs*).
3. DirectAdmin maakt bestanden aan in `/home/admin/admin_backups/` zoals:
   - `user.admin.klant1.tar.gz` (of `.tar.zst`).

## Stap 2 — Overzetten naar je ClassicPanel-server

Kopieer de backup-archieven via `rsync` of `scp` naar de nieuwe server:

```bash
scp /home/admin/admin_backups/user.admin.*.tar.* root@<NIEUWE-SERVER-IP>:/home/admin/admin_backups/
```

## Stap 3 — Importeren in ClassicPanel

### Via de klassieke webinterface
1. Open `https://<NIEUWE-SERVER-IP>:2222` en log in als `admin`.
2. Ga naar **Admin Level » Admin Tools » DirectAdmin Backup Importer**.
3. Vul het volledige pad in (bijv. `/home/admin/admin_backups/user.admin.klant1.tar.gz`) en klik op **DirectAdmin Backup Importeren**.

### Of in bulk via de CLI op de server
```bash
for f in /home/admin/admin_backups/user.admin.*.tar.*; do
    classicpanel import-da "$f"
done
```

## Wat wordt automatisch meegenomen?
- **Linux-account & homedir-structuur** (`/home/<user>/domains/<domein>/public_html` — identiek aan DirectAdmin zodat bestaande PHP-paden en cronjobs blijven kloppen!).
- **Domeinen & websitebestanden** (incl. `.htaccess` — werkt 1-op-1 dankzij Nginx + Apache `httpd` + Remi PHP-FPM).
- **MariaDB / MySQL databases** (aangemaakt en geïmporteerd vanuit `backup/mysql/*.sql`).
- **E-mailaccounts & forwarders** (bestaande wachtwoordhashes uit `email/passwd` worden behouden via Dovecot `{CRYPT}`).
- **BIND 9 DNS-zones** (geïmporteerd vanuit `backup/<domein>/<domein>.db`).
- **Cronjobs** (geïmporteerd vanuit `backup/crontab.conf`).

## Stap 4 — Controleren & SSL activeren
1. Controleer de domeinen via **User Level » PHP Version & Custom Web Config** (kies de juiste Remi PHP-versie 8.2/8.3/8.4).
2. Zet DNS / nameservers om naar de nieuwe server en vraag onder **User Level » SSL Certificates** met 1 klik gratis Let's Encrypt certificaten aan.
3. Activeer onder **User Level » E-Mail Management » DKIM** een nieuwe 2048-bit Rspamd DKIM-sleutel.
