#!/usr/bin/env bash
# ==============================================================================
# ClassicPanel Full-Stack Installer for AlmaLinux / Rocky Linux 9 (RHEL 9/10)
# DirectAdmin-vervanger met klassieke Enhanced UI & ingebouwde Pro Pack-functies
#
# Gebruik:
#   1) Vanuit uitgepakt pakket (zonder Git):
#        sudo bash installer/install-alma9.sh --local
#   2) Direct vanuit eigen Git repository:
#        sudo bash install-alma9.sh --repo https://github.com/<user>/classicpanel.git
#   3) Direct vanuit GitHub Release binary (zonder Go op server):
#        sudo bash install-alma9.sh --release-repo <user>/classicpanel
# ==============================================================================
set -euo pipefail

GO_VERSION="1.24.2"
INSTALL_DIR="/usr/local/classicpanel"
SRC_DIR="/opt/classicpanel-src"
CONF_DIR="/etc/classicpanel"
DATA_DIR="/var/lib/classicpanel"
LOG_FILE="/var/log/classicpanel-install.log"

MODE="auto"
GIT_REPO=""
RELEASE_REPO=""
SERVER_HOSTNAME="$(hostname -f 2>/dev/null || hostname)"
SERVER_IP=""
NS1=""
NS2=""
ADMIN_PASS=""
PHP_VERSIONS="8.2 8.3 8.4"
SKIP_MAIL="0"
CLAMAV_MODE="auto"

if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    LOCAL_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
else
    SCRIPT_DIR="${PWD}"
    LOCAL_ROOT="${PWD}"
fi

log() {
    echo -e "\033[1;34m[ClassicPanel]\033[0m $*" | tee -a "${LOG_FILE}"
}
warn() {
    echo -e "\033[1;33m[WAARSCHUWING]\033[0m $*" | tee -a "${LOG_FILE}"
}
fail() {
    echo -e "\033[1;31m[FOUT]\033[0m $*" | tee -a "${LOG_FILE}" >&2
    exit 1
}
on_err() {
    local ec=$?
    echo "" >&2
    echo -e "\033[1;31m[FOUT]\033[0m Installatie gestopt op regel $1 (exit code ${ec}). Laatste 30 regels van ${LOG_FILE}:" >&2
    tail -n 30 "${LOG_FILE}" || true
    exit "${ec}"
}
trap 'on_err $LINENO' ERR

phase() {
    local cur="$1"
    local total="$2"
    local title="$3"
    local pct=$(( cur * 100 / total ))
    echo "" | tee -a "${LOG_FILE}"
    echo -e "\033[1;36m================================================================================\033[0m"
    echo -e "\033[1;34m[Stap ${cur}/${total} — ${pct}%]\033[0m \033[1m${title}\033[0m" | tee -a "${LOG_FILE}"
    echo -e "\033[1;36m================================================================================\033[0m"
}

run_step() {
    local desc="$1"
    shift
    local start_ts
    start_ts="$(date +%s)"
    echo ">>> ${desc}" >>"${LOG_FILE}"

    "$@" >>"${LOG_FILE}" 2>&1 &
    local pid=$!
    local spin='|/-\'
    local i=0
    while kill -0 "${pid}" 2>/dev/null; do
        local elapsed=$(( $(date +%s) - start_ts ))
        local raw_line
        raw_line="$(awk 'NF{line=$0} END{print line}' "${LOG_FILE}" 2>/dev/null | tr -dc '[:print:]' || true)"
        local short_line="${raw_line:0:42}"
        local short_desc="${desc:0:36}"
        printf "\r\033[1;34m  [%c]\033[0m %3ds | %-36s | %-42s" \
            "${spin:i%4:1}" "${elapsed}" "${short_desc}" "${short_line}"
        i=$((i + 1))
        sleep 0.5
    done

    local ec=0
    wait "${pid}" || ec=$?
    local total=$(( $(date +%s) - start_ts ))
    if [[ "${ec}" -eq 0 ]]; then
        printf "\r\033[1;32m  [OK ]\033[0m (%3ds) %-82s\n" "${total}" "${desc}"
    else
        printf "\r\033[1;31m  [ERR]\033[0m (%3ds) %-82s\n" "${total}" "${desc}"
        return "${ec}"
    fi
}

go_in_dir() {
    local dir="$1"
    shift
    (cd "${dir}" && go "$@")
}

usage() {
    cat <<EOF
ClassicPanel Installer voor AlmaLinux / Rocky Linux 9

Opties:
  --local                     Bouw vanuit de lokale bronmap (${LOCAL_ROOT})
  --repo <git-url>            Kloon broncode van Git en bouw op de server
  --release-repo <owner/repo> Download voorgebouwde Linux binary uit GitHub Releases
  --hostname <fqdn>           Server hostname (standaard: ${SERVER_HOSTNAME})
  --ip <ipv4>                 Primair server IPv4-adres (automatisch gedetecteerd)
  --ns1 <fqdn>                Nameserver 1 (standaard: ns1.<hostname>)
  --ns2 <fqdn>                Nameserver 2 (standaard: ns2.<hostname>)
  --admin-pass <wachtwoord>   Wachtwoord voor admin (anders willekeurig gegenereerd)
  --php-versions "8.2 8.3 8.4" Te installeren Remi PHP-versies
  --enable-clamav             Forceer activeren van clamd@scan + Rspamd Mail AV
  --skip-clamav               Installeer ClamAV niet als actieve daemon (gebruik alleen Go webshell scanner)
  --skip-mail                 Sla Postfix/Dovecot/Rspamd installatie over
  -h, --help                  Toon deze hulp
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --local) MODE="local"; shift ;;
        --repo) MODE="git"; GIT_REPO="${2:-}"; shift 2 ;;
        --release-repo) MODE="release"; RELEASE_REPO="${2:-}"; shift 2 ;;
        --hostname) SERVER_HOSTNAME="${2:-}"; shift 2 ;;
        --ip) SERVER_IP="${2:-}"; shift 2 ;;
        --ns1) NS1="${2:-}"; shift 2 ;;
        --ns2) NS2="${2:-}"; shift 2 ;;
        --admin-pass) ADMIN_PASS="${2:-}"; shift 2 ;;
        --php-versions) PHP_VERSIONS="${2:-}"; shift 2 ;;
        --enable-clamav) CLAMAV_MODE="on"; shift ;;
        --skip-clamav) CLAMAV_MODE="off"; shift ;;
        --skip-mail) SKIP_MAIL="1"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Onbekende optie: $1 (gebruik --help)" ;;
    esac
done

[[ "${EUID}" -eq 0 ]] || fail "Voer dit script uit als root (sudo bash $0 ...)."

mkdir -p "$(dirname "${LOG_FILE}")"
touch "${LOG_FILE}"

# Detect mode if auto
if [[ "${MODE}" == "auto" ]]; then
    if [[ -f "${LOCAL_ROOT}/go.mod" ]]; then
        MODE="local"
    else
        fail "Geen lokale go.mod gevonden. Gebruik --local, --repo <url> of --release-repo <owner/repo>."
    fi
fi

# Detect OS major version
EL_VER="9"
if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    log "Gedetecteerd OS: ${PRETTY_NAME:-Onbekend}"
    EL_VER="${VERSION_ID%%.*}"
    if [[ "${EL_VER}" != "9" && "${EL_VER}" != "10" ]]; then
        warn "Dit script is geoptimaliseerd voor AlmaLinux / Rocky Linux 9 (gedetecteerd: ${PRETTY_NAME:-onbekend})."
    fi
else
    warn "/etc/os-release niet gevonden."
fi

# Detect primary IPv4
if [[ -z "${SERVER_IP}" ]]; then
    SERVER_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1 || true)"
    [[ -n "${SERVER_IP}" ]] || SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1")"
fi
[[ -n "${NS1}" ]] || NS1="ns1.${SERVER_HOSTNAME}"
[[ -n "${NS2}" ]] || NS2="ns2.${SERVER_HOSTNAME}"
[[ -n "${ADMIN_PASS}" ]] || ADMIN_PASS="$(openssl rand -hex 10)"

log "Hostname: ${SERVER_HOSTNAME} | IP: ${SERVER_IP} | Modus: ${MODE}"
phase 1 9 "Repositories (CRB, EPEL, Remi, Rspamd) & basistools configureren"

run_step "Basistools installeren (git, tar, zstd, firewalld)" \
    dnf -y install --allowerasing dnf-plugins-core wget tar zstd git openssl cronie firewalld policycoreutils-python-utils
run_step "CRB repository inschakelen" dnf config-manager --set-enabled crb || true
run_step "EPEL repository installeren" dnf -y install epel-release

if ! rpm -q remi-release >/dev/null 2>&1; then
    run_step "Remi Multi-PHP repository installeren" \
        dnf -y install "https://rpms.remirepo.net/enterprise/remi-release-${EL_VER}.rpm"
fi

if [[ "${SKIP_MAIL}" != "1" && ! -f /etc/yum.repos.d/rspamd.repo ]]; then
    run_step "Rspamd repository toevoegen" \
        curl -fsSL "https://rspamd.com/rpm-stable/centos-${EL_VER}/rspamd.repo" -o /etc/yum.repos.d/rspamd.repo || \
        run_step "Rspamd centos-9 fallback repository" \
            curl -fsSL "https://rspamd.com/rpm-stable/centos-9/rspamd.repo" -o /etc/yum.repos.d/rspamd.repo
    run_step "Rspamd GPG sleutel importeren" rpm --import https://rspamd.com/rpm-stable/gpg.key || \
        rpm --import https://rspamd.com/rpm/rspamd.asc >>"${LOG_FILE}" 2>&1 || true
fi

if ! run_step "DNF pakketcache verversen" dnf -y makecache; then
    if [[ -f /etc/yum.repos.d/rspamd.repo ]]; then
        warn "Rspamd repo_gpgcheck gaf fout op AlmaLinux ${EL_VER}; schakel repo_gpgcheck uit (pakket gpgcheck blijft aan)..."
        sed -i 's/^repo_gpgcheck=1/repo_gpgcheck=0/' /etc/yum.repos.d/rspamd.repo
        run_step "DNF pakketcache verversen (retry)" dnf -y makecache
    else
        fail "DNF makecache mislukt."
    fi
fi

phase 2 9 "Webserver, MariaDB, BIND 9, Pure-FTPd, Node.js, Fail2Ban, ClamAV & Valkey"
run_step "Nginx, Apache, MariaDB, BIND, FTP, Certbot, Node.js" \
    dnf -y install --allowerasing \
    nginx httpd mod_ssl httpd-tools \
    mariadb-server mariadb \
    bind bind-utils \
    pure-ftpd \
    certbot python3-certbot-nginx \
    nodejs npm python3 python3-pip

run_step "Fail2Ban IPS installeren" dnf -y install fail2ban fail2ban-firewalld || warn "Fail2Ban niet volledig kunnen installeren."
run_step "ClamAV antivirus installeren" dnf -y install clamav clamd clamav-update || warn "ClamAV niet volledig kunnen installeren (Go webshell-scanner blijft actief)."
run_step "phpMyAdmin installeren" dnf -y install --allowerasing phpMyAdmin || warn "phpMyAdmin niet kunnen installeren (optioneel)."

# Valkey (RHEL 9.5+/EPEL) met automatische fallback naar Redis
VALKEY_BIN="/usr/bin/valkey-server"
if run_step "Valkey (Redis) installeren" dnf -y install valkey; then
    VALKEY_BIN="$(command -v valkey-server || echo /usr/bin/valkey-server)"
else
    run_step "Redis (fallback) installeren" dnf -y install redis
    VALKEY_BIN="$(command -v redis-server || echo /usr/bin/redis-server)"
fi

phase 3 9 "Remi Multi-PHP (${PHP_VERSIONS}) installeren"
for ver in ${PHP_VERSIONS}; do
    short="${ver//./}"
    run_step "PHP ${ver} (php${short}-php-fpm + extensies)" \
        dnf -y install \
        "php${short}-php-fpm" "php${short}-php-cli" "php${short}-php-common" \
        "php${short}-php-mysqlnd" "php${short}-php-mbstring" "php${short}-php-xml" \
        "php${short}-php-gd" "php${short}-php-intl" "php${short}-php-zip" \
        "php${short}-php-opcache" "php${short}-php-bcmath" "php${short}-php-soap" \
        "php${short}-php-pecl-redis6" || warn "Kon PHP ${ver} niet volledig installeren."
    systemctl enable --now "php${short}-php-fpm" >>"${LOG_FILE}" 2>&1 || true
done

# WP-CLI installeren voor de ingebouwde Installatron / 1-klik WordPress installer
if [[ ! -f /usr/local/bin/wp ]]; then
    run_step "WP-CLI installeren (voor Installatron WordPress addon)" \
        curl -fsSL https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar -o /usr/local/bin/wp || true
    chmod 755 /usr/local/bin/wp 2>/dev/null || true
fi

if [[ "${SKIP_MAIL}" != "1" ]]; then
    phase 4 9 "E-mailstack (Postfix + Dovecot + Rspamd + Roundcube)"
    run_step "Postfix, Dovecot, Rspamd & Roundcube installeren" \
        dnf -y install postfix dovecot dovecot-pigeonhole rspamd roundcubemail || \
        run_step "Postfix, Dovecot & Rspamd (zonder Roundcube)" \
            dnf -y install postfix dovecot dovecot-pigeonhole rspamd
else
    phase 4 9 "E-mailstack overgeslagen (--skip-mail)"
fi

phase 5 9 "Services, Nginx/Apache, MariaDB, BIND, Mail, cgroups v2 & Fail2Ban configureren"
mkdir -p \
    "${INSTALL_DIR}" "${CONF_DIR}/ssl/domains" "${CONF_DIR}/mail" "${CONF_DIR}/valkey" \
    "${CONF_DIR}/php-fpm" "${CONF_DIR}/apps" \
    "${DATA_DIR}" "/home/admin/admin_backups" "/run/classicpanel" \
    "/etc/httpd/conf.d/classicpanel" "/etc/nginx/conf.d/classicpanel" \
    "/var/log/classicpanel/domains" "/var/www/acme-challenge" \
    "/var/named/classicpanel" "/etc/named" "/var/lib/rspamd/dkim" \
    "/etc/systemd/system.conf.d"

# --- Native CloudLinux-vervanger: systemd cgroups v2 accounting + Kernel SecureLinks ---
cat >/etc/systemd/system.conf.d/classicpanel-lve.conf <<'EOF'
[Manager]
DefaultCPUAccounting=yes
DefaultMemoryAccounting=yes
DefaultTasksAccounting=yes
DefaultIOAccounting=yes
EOF

cat >/etc/sysctl.d/99-classicpanel-hardening.conf <<'EOF'
# ClassicPanel Native Kernel Hardening (CloudLinux SecureLinks equivalent)
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
kernel.kptr_restrict = 1
kernel.dmesg_restrict = 1
EOF

cat >/etc/sysctl.d/99-classicpanel-network.conf <<'EOF'
# ClassicPanel Production Firewall & DDoS / SYN-Flood Hardening
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 2
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
EOF
sysctl --system >>"${LOG_FILE}" 2>&1 || true

cat >/etc/tmpfiles.d/classicpanel.conf <<'EOF'
d /run/classicpanel 3775 root apache -
EOF
chown root:apache /run/classicpanel 2>/dev/null || true
chmod 3775 /run/classicpanel
chmod 755 "${CONF_DIR}" "${CONF_DIR}/php-fpm"
systemd-tmpfiles --create /etc/tmpfiles.d/classicpanel.conf >/dev/null 2>&1 || true

# --- Apache op 127.0.0.1:8080 (achter Nginx reverse proxy voor 100% .htaccess support) ---
if grep -qE '^Listen[[:space:]]+80$' /etc/httpd/conf/httpd.conf; then
    sed -i 's/^Listen[[:space:]]\+80$/Listen 127.0.0.1:8080/' /etc/httpd/conf/httpd.conf
fi
rm -f /etc/httpd/conf.d/ssl.conf /etc/httpd/conf.d/welcome.conf
if ! grep -q "classicpanel" /etc/httpd/conf/httpd.conf; then
    echo "IncludeOptional /etc/httpd/conf.d/classicpanel/*.conf" >> /etc/httpd/conf/httpd.conf
fi

cat >/etc/httpd/conf.d/00-classicpanel-default.conf <<'EOF'
ServerTokens Prod
ServerSignature Off
DirectoryIndex index.php index.html index.htm
<VirtualHost 127.0.0.1:8080>
    ServerName localhost
    DocumentRoot /var/www/html
    <Directory /var/www/html>
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>
EOF

# --- Roundcube Webmail & phpMyAdmin op Apache (127.0.0.1:8080 via Remi PHP 8.3 FPM) ---
APPS_PHP_LISTEN="$(awk -F= '/^[[:space:]]*listen[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); print $2; exit}' /etc/opt/remi/php83/php-fpm.d/www.conf 2>/dev/null || true)"
[[ -n "${APPS_PHP_LISTEN}" ]] || APPS_PHP_LISTEN="/var/opt/remi/php83/run/php-fpm/www.sock"
if [[ "${APPS_PHP_LISTEN}" == /* ]]; then
    APPS_PHP_HANDLER="proxy:unix:${APPS_PHP_LISTEN}|fcgi://localhost"
else
    APPS_PHP_HANDLER="proxy:fcgi://${APPS_PHP_LISTEN}"
fi
rm -f /etc/httpd/conf.d/phpMyAdmin.conf /etc/httpd/conf.d/roundcubemail.conf
cat >/etc/httpd/conf.d/01-classicpanel-apps.conf <<EOF
Alias /roundcube /usr/share/roundcubemail
Alias /roundcubemail /usr/share/roundcubemail
Alias /phpmyadmin /usr/share/phpMyAdmin
Alias /phpMyAdmin /usr/share/phpMyAdmin

<Directory /usr/share/roundcubemail>
    Options -Indexes +FollowSymLinks
    AllowOverride All
    DirectoryIndex index.php
    Require all granted
    <FilesMatch \.php$>
        SetHandler "${APPS_PHP_HANDLER}"
    </FilesMatch>
</Directory>

<Directory /usr/share/phpMyAdmin>
    Options -Indexes +FollowSymLinks
    AllowOverride None
    DirectoryIndex index.php
    Require all granted
    <FilesMatch \.php$>
        SetHandler "${APPS_PHP_HANDLER}"
    </FilesMatch>
</Directory>
EOF

# --- Nginx schone hoofdconfiguratie (voorkomt default_server conflict op AlmaLinux 9) ---
if [[ -f /etc/nginx/nginx.conf && ! -f /etc/nginx/nginx.conf.classicpanel.bak ]]; then
    cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.classicpanel.bak
fi
cat >/etc/nginx/nginx.conf <<'EOF'
user nginx;
worker_processes auto;
worker_rlimit_nofile 8192;
error_log /var/log/nginx/error.log notice;
pid /run/nginx.pid;
include /usr/share/nginx/modules/*.conf;

events {
    worker_connections 2048;
}

http {
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" '
                      '"$http_user_agent" "$http_x_forwarded_for"';
    access_log  /var/log/nginx/access.log  main;
    sendfile            on;
    tcp_nopush          on;
    keepalive_timeout   65;
    types_hash_max_size 4096;
    include             /etc/nginx/mime.types;
    default_type        application/octet-stream;
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/conf.d/classicpanel/*.conf;
}
EOF

# --- Fallback self-signed SSL certificaat voor Nginx :443 default_server (voorkomt ECONNREFUSED bij HTTPS-First browsers) ---
mkdir -p /etc/nginx/ssl
if [[ ! -f /etc/nginx/ssl/default.crt || ! -f /etc/nginx/ssl/default.key ]]; then
    openssl req -x509 -nodes -days 1825 -newkey rsa:2048 \
        -keyout /etc/nginx/ssl/default.key \
        -out /etc/nginx/ssl/default.crt \
        -subj "/CN=${SERVER_HOSTNAME}/O=ClassicPanel" >>"${LOG_FILE}" 2>&1 || true
    chmod 600 /etc/nginx/ssl/default.key
fi

# --- Nginx reverse proxy basisconfig + DDoS / Rate Limiting ---
cat >/etc/nginx/conf.d/00-classicpanel-base.conf <<'EOF'
client_max_body_size 128M;
server_names_hash_bucket_size 128;
limit_req_zone $binary_remote_addr zone=cp_req:10m rate=25r/s;
limit_req_zone $binary_remote_addr zone=cp_login:10m rate=2r/s;
limit_conn_zone $binary_remote_addr zone=cp_conn:10m;
limit_req_status 429;

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl http2 default_server;
    listen [::]:443 ssl http2 default_server;
    server_name _;
    ssl_certificate /etc/nginx/ssl/default.crt;
    ssl_certificate_key /etc/nginx/ssl/default.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    limit_conn cp_conn 40;

    location ^~ /.well-known/acme-challenge/ {
        root /var/www/acme-challenge;
        default_type "text/plain";
    }

    location ~* ^/(wp-login\.php|xmlrpc\.php)$ {
        limit_req zone=cp_login burst=5 nodelay;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        limit_req zone=cp_req burst=60 nodelay;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
EOF

# --- MariaDB beveiligen + panel admin credentials opslaan ---
systemctl enable --now mariadb >>"${LOG_FILE}" 2>&1
if [[ ! -f "${CONF_DIR}/mariadb.cnf" ]]; then
    DB_ROOT_PASS="$(openssl rand -hex 16)"
    mysql -u root <<SQL >>"${LOG_FILE}" 2>&1 || true
ALTER USER 'root'@'localhost' IDENTIFIED BY '${DB_ROOT_PASS}';
DELETE FROM mysql.user WHERE User='';
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';
FLUSH PRIVILEGES;
SQL
    cat >"${CONF_DIR}/mariadb.cnf" <<EOF
[client]
user=root
password=${DB_ROOT_PASS}
host=localhost
EOF
    chmod 600 "${CONF_DIR}/mariadb.cnf"
fi

# --- Roundcube database & config.inc.php automatisch initialiseren ---
if [[ -d /usr/share/roundcubemail && ! -f /etc/roundcubemail/.classicpanel_init ]]; then
    RC_DB_PASS="$(openssl rand -hex 14)"
    RC_DES_KEY="$(openssl rand -hex 12)"
    mysql --defaults-extra-file="${CONF_DIR}/mariadb.cnf" <<SQL >>"${LOG_FILE}" 2>&1 || true
CREATE DATABASE IF NOT EXISTS roundcubemail CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'roundcube'@'localhost' IDENTIFIED BY '${RC_DB_PASS}';
ALTER USER 'roundcube'@'localhost' IDENTIFIED BY '${RC_DB_PASS}';
GRANT ALL PRIVILEGES ON roundcubemail.* TO 'roundcube'@'localhost';
FLUSH PRIVILEGES;
SQL
    if [[ -f /usr/share/roundcubemail/SQL/mysql.initial.sql ]]; then
        mysql --defaults-extra-file="${CONF_DIR}/mariadb.cnf" roundcubemail < /usr/share/roundcubemail/SQL/mysql.initial.sql >>"${LOG_FILE}" 2>&1 || true
    fi
    mkdir -p /etc/roundcubemail /var/log/roundcubemail /var/lib/roundcubemail/temp
    chown -R apache:apache /var/log/roundcubemail /var/lib/roundcubemail
    cat >/etc/roundcubemail/config.inc.php <<EOF
<?php
\$config['db_dsnw'] = 'mysql://roundcube:${RC_DB_PASS}@localhost/roundcubemail';
\$config['imap_host'] = 'localhost:143';
\$config['smtp_host'] = 'localhost:25';
\$config['support_url'] = '';
\$config['product_name'] = 'ClassicPanel Webmail';
\$config['des_key'] = '${RC_DES_KEY}';
\$config['plugins'] = ['archive', 'zipdownload', 'managesieve'];
\$config['skin'] = 'elastic';
\$config['auto_create_user'] = true;
\$config['temp_dir'] = '/var/lib/roundcubemail/temp';
\$config['log_dir'] = '/var/log/roundcubemail';
EOF
    chown root:apache /etc/roundcubemail/config.inc.php
    chmod 640 /etc/roundcubemail/config.inc.php
    touch /etc/roundcubemail/.classicpanel_init
fi

# --- phpMyAdmin blowfish_secret & temp dir ---
if [[ -f /etc/phpMyAdmin/config.inc.php ]]; then
    PMA_SECRET="$(openssl rand -hex 16)"
    sed -i "s|\$cfg\['blowfish_secret'\] = '.*';|\$cfg['blowfish_secret'] = '${PMA_SECRET}';|" /etc/phpMyAdmin/config.inc.php || true
    mkdir -p /var/lib/phpMyAdmin/temp /var/opt/remi/php83/lib/php/session
    chown -R apache:apache /var/lib/phpMyAdmin /var/opt/remi/php83/lib/php/session 2>/dev/null || true
fi

# --- BIND 9 ---
touch /etc/named/classicpanel-zones.conf
chown root:named /etc/named/classicpanel-zones.conf /var/named/classicpanel
chmod 750 /var/named/classicpanel
if ! grep -q "classicpanel-zones.conf" /etc/named.conf; then
    echo 'include "/etc/named/classicpanel-zones.conf";' >> /etc/named.conf
fi
sed -i 's/listen-on port 53 { 127.0.0.1; };/listen-on port 53 { any; };/' /etc/named.conf
sed -i 's/allow-query     { localhost; };/allow-query     { any; };/' /etc/named.conf
sed -i 's/recursion yes;/recursion no;/' /etc/named.conf

# --- Pure-FTPd + real-time upload AV scan hook ---
if [[ -f /etc/pure-ftpd/pure-ftpd.conf ]]; then
    sed -i 's/^#\? *PureDB.*/PureDB \/etc\/pure-ftpd\/pureftpd.pdb/' /etc/pure-ftpd/pure-ftpd.conf
    sed -i 's/^#\? *NoAnonymous.*/NoAnonymous yes/' /etc/pure-ftpd/pure-ftpd.conf
    sed -i 's/^#\? *ChrootEveryone.*/ChrootEveryone yes/' /etc/pure-ftpd/pure-ftpd.conf
    sed -i 's/^#\? *PassivePortRange.*/PassivePortRange 35000 35999/' /etc/pure-ftpd/pure-ftpd.conf
    sed -i 's/^#\? *CallUploadScript.*/CallUploadScript yes/' /etc/pure-ftpd/pure-ftpd.conf
fi
touch /etc/pure-ftpd/pureftpd.passwd
pure-pw mkdb >/dev/null 2>&1 || true

cat >"${INSTALL_DIR}/ftp-scan-hook.sh" <<'EOF'
#!/usr/bin/env bash
exec /usr/local/bin/classicpanel --config /etc/classicpanel/config.json scan-file "$1" >/dev/null 2>&1 || true
EOF
chmod 755 "${INSTALL_DIR}/ftp-scan-hook.sh"

cat >/etc/systemd/system/classicpanel-ftp-scan.service <<EOF
[Unit]
Description=ClassicPanel Pure-FTPd Real-Time Upload Antivirus Hook
After=pure-ftpd.service

[Service]
Type=simple
ExecStart=/usr/sbin/pure-uploadscript -r ${INSTALL_DIR}/ftp-scan-hook.sh
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

# --- ClamAV & Rspamd Mail Antivirus (slimme RAM-detectie >= 3500 MB) ---
TOTAL_RAM_MB="$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 2048)"
if [[ -f /etc/clamd.d/scan.conf ]]; then
    sed -i 's/^Example/#Example/' /etc/clamd.d/scan.conf
    sed -i 's|^#\?LocalSocket .*|LocalSocket /run/clamd.scan/clamd.sock|' /etc/clamd.d/scan.conf
    sed -i 's|^#\?LocalSocketMode .*|LocalSocketMode 660|' /etc/clamd.d/scan.conf
fi
if id -u _rspamd >/dev/null 2>&1 && getent group clamscan >/dev/null 2>&1; then
    usermod -aG clamscan _rspamd >>"${LOG_FILE}" 2>&1 || true
fi
ENABLE_CLAMD="0"
if [[ "${CLAMAV_MODE}" == "on" ]]; then
    ENABLE_CLAMD="1"
elif [[ "${CLAMAV_MODE}" == "auto" && "${TOTAL_RAM_MB}" -ge 3500 ]]; then
    ENABLE_CLAMD="1"
fi

# --- Fail2Ban IPS (SSH, Postfix, Dovecot, Pure-FTPd, Nginx) ---
mkdir -p /etc/fail2ban/jail.d
cat >/etc/fail2ban/jail.d/classicpanel.local <<'EOF'
[DEFAULT]
banaction = firewallcmd-rich-rules
banaction_allports = firewallcmd-rich-rules
bantime  = 1h
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled = true

[postfix]
enabled = true

[postfix-sasl]
enabled = true

[dovecot]
enabled = true

[pure-ftpd]
enabled = true

[nginx-limit-req]
enabled = true
logpath = /var/log/nginx/error.log
EOF

# --- Per-User Valkey/Redis systemd template ---
cat >/etc/systemd/system/valkey-user@.service <<EOF
[Unit]
Description=ClassicPanel Isolated Valkey/Redis for user %i
After=network.target

[Service]
Type=simple
User=%i
Group=%i
ExecStart=${VALKEY_BIN} ${CONF_DIR}/valkey/%i.conf
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF

# --- Mail stack (Postfix + Dovecot + Rspamd) ---
if [[ "${SKIP_MAIL}" != "1" ]]; then
    if ! id -u vmail >/dev/null 2>&1; then
        groupadd -g 5000 vmail
        useradd -g vmail -u 5000 -d /var/vmail -m -s /sbin/nologin vmail
    fi
    chown -R vmail:vmail /var/vmail
    chmod 770 /var/vmail

    touch "${CONF_DIR}/mail/virtual_domains" "${CONF_DIR}/mail/virtual_mailbox_maps" \
          "${CONF_DIR}/mail/virtual_alias_maps" "${CONF_DIR}/mail/dovecot-passwd"
    chown root:dovecot "${CONF_DIR}/mail/dovecot-passwd"
    chmod 640 "${CONF_DIR}/mail/dovecot-passwd"
    postmap "${CONF_DIR}/mail/virtual_domains" "${CONF_DIR}/mail/virtual_mailbox_maps" "${CONF_DIR}/mail/virtual_alias_maps"

    postconf -e "myhostname = ${SERVER_HOSTNAME}"
    postconf -e "inet_interfaces = all"
    postconf -e "virtual_mailbox_domains = hash:${CONF_DIR}/mail/virtual_domains"
    postconf -e "virtual_mailbox_base = /var/vmail"
    postconf -e "virtual_mailbox_maps = hash:${CONF_DIR}/mail/virtual_mailbox_maps"
    postconf -e "virtual_alias_maps = hash:${CONF_DIR}/mail/virtual_alias_maps"
    postconf -e "virtual_uid_maps = static:5000"
    postconf -e "virtual_gid_maps = static:5000"
    postconf -e "smtpd_sasl_type = dovecot"
    postconf -e "smtpd_sasl_path = private/auth"
    postconf -e "smtpd_sasl_auth_enable = yes"
    postconf -e "smtpd_milters = inet:127.0.0.1:11332"
    postconf -e "non_smtpd_milters = inet:127.0.0.1:11332"
    postconf -e "milter_default_action = accept"

    cat >/etc/dovecot/conf.d/99-classicpanel.conf <<EOF
protocols = imap pop3 lmtp
mail_location = maildir:/var/vmail/%d/%n
mail_uid = 5000
mail_gid = 5000
first_valid_uid = 5000
last_valid_uid = 5000
auth_mechanisms = plain login

passdb {
  driver = passwd-file
  args = scheme=SSHA512 username_format=%u ${CONF_DIR}/mail/dovecot-passwd
}
userdb {
  driver = passwd-file
  args = username_format=%u ${CONF_DIR}/mail/dovecot-passwd
}

service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
EOF

    mkdir -p /etc/rspamd/local.d
    chown -R _rspamd:_rspamd /var/lib/rspamd/dkim 2>/dev/null || true
    cat >/etc/rspamd/local.d/dkim_signing.conf <<'EOF'
path = "/var/lib/rspamd/dkim/$domain.$selector.key";
selector = "x";
allow_username_mismatch = true;
sign_authenticated = true;
sign_local = true;
EOF

    if [[ "${ENABLE_CLAMD}" == "1" ]]; then
        cat >/etc/rspamd/local.d/antivirus.conf <<'EOF'
clamav {
  action = "reject";
  attachments_only = false;
  symbol = "CLAM_VIRUS";
  type = "clamav";
  servers = "/run/clamd.scan/clamd.sock";
  scan_mime_parts = true;
}
EOF
    fi
fi

phase 6 9 "SELinux booleans en Firewalld poorten configureren"
if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce)" != "Disabled" ]]; then
    for sb in httpd_can_network_connect httpd_enable_homedirs httpd_unified httpd_read_user_content ftpd_full_access named_write_master_zones; do
        setsebool -P "${sb}" 1 >>"${LOG_FILE}" 2>&1 || true
    done
    semanage port -a -t http_port_t -p tcp 8080 >>"${LOG_FILE}" 2>&1 || true
    # Op RHEL/AlmaLinux 9 geldt equivalency /run -> /var/run, dus registreer onder /var/run
    semanage fcontext -a -t httpd_var_run_t '/var/run/classicpanel(/.*)?' >>"${LOG_FILE}" 2>&1 || \
        semanage fcontext -m -t httpd_var_run_t '/var/run/classicpanel(/.*)?' >>"${LOG_FILE}" 2>&1 || true
    semanage fcontext -a -t httpd_sys_rw_content_t '/home/[^/]+/tmp(/.*)?' >>"${LOG_FILE}" 2>&1 || true
    semanage fcontext -a -t httpd_sys_rw_content_t '/home/[^/]+/domains/[^/]+/public_html(/.*)?' >>"${LOG_FILE}" 2>&1 || true
    restorecon -Rv /run/classicpanel >>"${LOG_FILE}" 2>&1 || true
    chcon -t httpd_var_run_t /run/classicpanel >>"${LOG_FILE}" 2>&1 || true
    log "SELinux booleans, poort 8080 en PHP-FPM socket-context geconfigureerd."
fi

run_step "Firewalld starten en poorten openzetten" systemctl enable --now firewalld
for p in 21/tcp 22/tcp 25/tcp 53/tcp 53/udp 80/tcp 110/tcp 143/tcp 443/tcp 465/tcp 587/tcp 993/tcp 995/tcp 2222/tcp 35000-35999/tcp; do
    firewall-cmd --permanent --add-port="${p}" >/dev/null 2>&1 || true
done
firewall-cmd --reload >/dev/null 2>&1 || true

phase 7 9 "ClassicPanel binary bouwen/installeren (modus: ${MODE})"
ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64) GOARCH="amd64" ;;
    aarch64|arm64) GOARCH="arm64" ;;
    *) fail "Niet-ondersteunde architectuur: ${ARCH}" ;;
esac

ensure_go() {
    export PATH="/usr/local/go/bin:${PATH}"
    if command -v go >/dev/null 2>&1; then
        local cur
        cur="$(go version | awk '{print $3}' | sed 's/go//')"
        log "Go gevonden: ${cur}"
        return 0
    fi
    run_step "Go ${GO_VERSION} (${GOARCH}) downloaden" \
        curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${GOARCH}.tar.gz" -o /tmp/go.tar.gz
    rm -rf /usr/local/go
    run_step "Go ${GO_VERSION} uitpakken in /usr/local/go" tar -C /usr/local -xzf /tmp/go.tar.gz
    rm -f /tmp/go.tar.gz
    export PATH="/usr/local/go/bin:${PATH}"
}

if [[ "${MODE}" == "release" ]]; then
    [[ -n "${RELEASE_REPO}" ]] || fail "Geef --release-repo <owner/repo> op."
    ASSET="classicpanel-linux-${GOARCH}"
    BASE_URL="https://github.com/${RELEASE_REPO}/releases/latest/download"
    run_step "Binary downloaden (${ASSET})" curl -fsSL "${BASE_URL}/${ASSET}" -o "${INSTALL_DIR}/classicpanel.new"
    run_step "SHA256SUMS downloaden" curl -fsSL "${BASE_URL}/SHA256SUMS" -o /tmp/classicpanel.SHA256SUMS
    (cd "${INSTALL_DIR}" && grep " ${ASSET}$" /tmp/classicpanel.SHA256SUMS | sed "s| ${ASSET}$| classicpanel.new|" | sha256sum -c -) || \
        fail "SHA-256 controle van gedownloade binary mislukt!"
    chmod 755 "${INSTALL_DIR}/classicpanel.new"
    mv "${INSTALL_DIR}/classicpanel.new" "${INSTALL_DIR}/classicpanel"
    rm -f /tmp/classicpanel.SHA256SUMS
else
    ensure_go
    if [[ "${MODE}" == "git" ]]; then
        [[ -n "${GIT_REPO}" ]] || fail "Geef --repo <git-url> op."
        if [[ -d "${SRC_DIR}/.git" ]]; then
            run_step "Git repository bijwerken (${SRC_DIR})" bash -c "git -C '${SRC_DIR}' fetch origin && git -C '${SRC_DIR}' reset --hard origin/\$(git -C '${SRC_DIR}' rev-parse --abbrev-ref HEAD)"
        else
            rm -rf "${SRC_DIR}"
            run_step "Git repository klonen" git clone "${GIT_REPO}" "${SRC_DIR}"
        fi
        BUILD_DIR="${SRC_DIR}"
    else
        rm -rf "${SRC_DIR}"
        mkdir -p "${SRC_DIR}"
        cp -a "${LOCAL_ROOT}/." "${SRC_DIR}/"
        BUILD_DIR="${SRC_DIR}"
    fi
    run_step "Go modules ophalen (go mod tidy)" go_in_dir "${BUILD_DIR}" mod tidy
    run_step "ClassicPanel compileren (go build)" go_in_dir "${BUILD_DIR}" build -trimpath -o "${INSTALL_DIR}/classicpanel.new" ./cmd/classicpanel
    chmod 755 "${INSTALL_DIR}/classicpanel.new"
    mv "${INSTALL_DIR}/classicpanel.new" "${INSTALL_DIR}/classicpanel"
fi

if command -v restorecon >/dev/null 2>&1; then
    semanage fcontext -a -t bin_t "${INSTALL_DIR}(/.*)?" >>"${LOG_FILE}" 2>&1 || true
    restorecon -Rv "${INSTALL_DIR}" >>"${LOG_FILE}" 2>&1 || chcon -t bin_t "${INSTALL_DIR}/classicpanel" >>"${LOG_FILE}" 2>&1 || true
fi
ln -sf "${INSTALL_DIR}/classicpanel" /usr/local/bin/classicpanel

phase 8 9 "ClassicPanel initialiseren & alle hosting-services starten"
if [[ ! -f "${CONF_DIR}/config.json" ]]; then
    CLUSTER_SECRET="$(openssl rand -hex 24)"
    UPDATE_REPO_VAL="${RELEASE_REPO}"
    if [[ -z "${UPDATE_REPO_VAL}" && "${GIT_REPO}" == *"github.com/"* ]]; then
        UPDATE_REPO_VAL="$(echo "${GIT_REPO}" | sed -E 's|.*github\.com[:/]([^/]+/[^/.]+)(\.git)?|\1|')"
    fi
    cat >"${CONF_DIR}/config.json" <<EOF
{
  "listen_addr": ":2222",
  "dev_mode": false,
  "data_dir": "${DATA_DIR}",
  "db_path": "${DATA_DIR}/classicpanel.db",
  "tls_cert_path": "${CONF_DIR}/ssl/panel.crt",
  "tls_key_path": "${CONF_DIR}/ssl/panel.key",
  "hostname": "${SERVER_HOSTNAME}",
  "server_ip": "${SERVER_IP}",
  "nameserver1": "${NS1}",
  "nameserver2": "${NS2}",
  "backup_dir": "/home/admin/admin_backups",
  "home_base_dir": "/home",
  "default_php": "8.3",
  "default_web_stack": "nginx_apache",
  "webmail_url": "/roundcube/",
  "phpmyadmin_url": "/phpmyadmin/",
  "update_repo_url": "${UPDATE_REPO_VAL}",
  "update_public_key": "",
  "cluster_secret": "${CLUSTER_SECRET}"
}
EOF
    chmod 600 "${CONF_DIR}/config.json"
fi

# Initialiseer database + admin account eenmalig synchroon (wachtwoord komt niet in systemd unit)
"${INSTALL_DIR}/classicpanel" --config "${CONF_DIR}/config.json" --init-admin-password "${ADMIN_PASS}" init >>"${LOG_FILE}" 2>&1

cat >/etc/systemd/system/classicpanel.service <<EOF
[Unit]
Description=ClassicPanel Hosting Control Panel Daemon
After=network-online.target mariadb.service nginx.service httpd.service
Wants=network-online.target

[Service]
Type=simple
Environment="PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ExecStart=${INSTALL_DIR}/classicpanel --config ${CONF_DIR}/config.json
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
mkdir -p /var/log/nginx
touch /var/log/nginx/error.log

# Start ClassicPanel direct als eerste (altijd restart zodat nieuwe binary actief wordt)
run_step "ClassicPanel daemon starten/herstarten" timeout 20 bash -c 'systemctl enable classicpanel && systemctl restart classicpanel'

for svc in php83-php-fpm httpd nginx named pure-ftpd crond; do
    run_step "Service ${svc} starten" timeout 25 bash -c "systemctl enable ${svc} && systemctl restart ${svc}" || warn "Service ${svc} kon niet gestart worden (controleer log)."
done
run_step "Service fail2ban starten" timeout 25 bash -c 'systemctl enable fail2ban && systemctl restart fail2ban' || warn "Service fail2ban kon niet gestart worden."
run_step "Service classicpanel-ftp-scan starten" timeout 15 bash -c 'systemctl enable classicpanel-ftp-scan && systemctl restart classicpanel-ftp-scan' || true

if [[ "${ENABLE_CLAMD}" == "1" ]]; then
    run_step "ClamAV virusdefinities ophalen (freshclam)" timeout 90 freshclam || true
    run_step "ClamAV daemon (clamd@scan) starten" timeout 60 systemctl enable --now clamav-freshclam clamd@scan || warn "clamd@scan kon nog niet gestart worden."
else
    log "Server heeft ${TOTAL_RAM_MB} MB RAM (of --skip-clamav) -> Go PHP/Webshell scanner actief; clamd@scan staat uit om RAM te besparen (in te schakelen in Admin UI)."
fi

if [[ "${SKIP_MAIL}" != "1" ]]; then
    for svc in postfix dovecot rspamd; do
        run_step "Mailservice ${svc} starten" timeout 25 bash -c "systemctl enable ${svc} && systemctl restart ${svc}" || warn "Mailservice ${svc} kon niet gestart worden."
    done
fi

sleep 2

phase 9 9 "Healthcheck op ClassicPanel (:2222), Web, Apps & Services"
if curl -kfsS https://127.0.0.1:2222/api/health >/dev/null 2>&1; then
    log "Healthcheck :2222 OK!"
else
    warn "Healthcheck op :2222 gaf nog geen antwoord. Bekijk: journalctl -u classicpanel -n 50"
fi
for check_svc in classicpanel nginx httpd mariadb php83-php-fpm named pure-ftpd fail2ban; do
    if systemctl is-active --quiet "${check_svc}"; then
        printf "  [OK ] Service %-18s actief\n" "${check_svc}"
    else
        printf "  [WARN] Service %-17s niet actief\n" "${check_svc}"
    fi
done

cat <<EOF

================================================================================
  ClassicPanel is succesvol geïnstalleerd op AlmaLinux / Rocky Linux ${EL_VER}!
================================================================================
  Panel URL:        https://${SERVER_IP}:2222
  Hostname URL:     https://${SERVER_HOSTNAME}:2222
  Gebruikersnaam:   admin
  Wachtwoord:       ${ADMIN_PASS}

  MariaDB root:     ${CONF_DIR}/mariadb.cnf (alleen root leesbaar)
  Configuratie:     ${CONF_DIR}/config.json
  Installatielog:   ${LOG_FILE}

  Handige commando's op de server:
    classicpanel reset-admin-password <nieuw-wachtwoord>
    classicpanel import-da /pad/naar/user.admin.klant.tar.gz
    journalctl -u classicpanel -f
================================================================================
EOF
