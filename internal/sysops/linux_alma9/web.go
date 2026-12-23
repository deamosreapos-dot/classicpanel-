package linux_alma9

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
)

func phpShort(ver string) string {
	return strings.ReplaceAll(ver, ".", "")
}

func phpSocketPath(username, phpVersion string) string {
	return filepath.Join(phpRunDir, fmt.Sprintf("php%s-%s.sock", phpShort(phpVersion), username))
}

func (d *Driver) InstalledPHPVersions() []string {
	candidates := []string{"8.1", "8.2", "8.3", "8.4", "8.5"}
	var found []string
	for _, v := range candidates {
		bin := fmt.Sprintf("/opt/remi/php%s/root/usr/bin/php", phpShort(v))
		if _, err := os.Stat(bin); err == nil {
			found = append(found, v)
		}
	}
	return found
}

func (d *Driver) InstallPHPVersion(version string) (string, error) {
	if !auth.ValidPHPVersion(version) {
		return "", fmt.Errorf("unsupported PHP version: %s", version)
	}
	s := "php" + phpShort(version)
	pkgs := []string{
		"install", "-y",
		s + "-php-fpm", s + "-php-cli", s + "-php-common", s + "-php-mysqlnd",
		s + "-php-mbstring", s + "-php-xml", s + "-php-gd", s + "-php-intl",
		s + "-php-zip", s + "-php-opcache", s + "-php-bcmath", s + "-php-soap",
		s + "-php-pecl-redis6",
	}
	out, err := runCmd("dnf", pkgs...)
	if err != nil {
		return out, fmt.Errorf("install %s failed: %v", s, err)
	}
	_, _ = runCmd("systemctl", "enable", "--now", s+"-php-fpm")
	return out, nil
}

func (d *Driver) SyncPHPPool(user *store.User, phpVersion string) error {
	if !auth.ValidUsername(user.Username) || !auth.ValidPHPVersion(phpVersion) {
		return fmt.Errorf("invalid user or PHP version")
	}
	_ = os.MkdirAll(phpRunDir, 0775)
	_, _ = runCmd("chown", "root:apache", phpRunDir)
	_ = os.Chmod(phpRunDir, os.ModeSticky|os.ModeSetgid|0775)
	_, _ = runCmd("chcon", "-t", "httpd_var_run_t", phpRunDir)
	short := phpShort(phpVersion)
	poolDir := fmt.Sprintf("/etc/opt/remi/php%s/php-fpm.d", short)
	if _, err := os.Stat(poolDir); err != nil {
		return fmt.Errorf("PHP %s is not installed (%s missing)", phpVersion, poolDir)
	}
	homeDir := d.UserHomeDir(user.Username)
	sockPath := phpSocketPath(user.Username, phpVersion)
	poolConf := fmt.Sprintf(`[%s]
user = %s
group = %s
listen = %s
listen.owner = %s
listen.group = apache
listen.mode = 0660
pm = ondemand
pm.max_children = 16
pm.process_idle_timeout = 30s
pm.max_requests = 500
php_admin_value[open_basedir] = %s:/tmp:/usr/share/pear
php_admin_value[upload_tmp_dir] = %s/tmp
php_admin_value[session.save_path] = %s/tmp
php_admin_value[memory_limit] = 256M
php_admin_value[upload_max_filesize] = 64M
php_admin_value[post_max_size] = 64M
php_admin_flag[log_errors] = on
`, user.Username, user.Username, user.Username, sockPath, user.Username, homeDir, homeDir, homeDir)

	userTmpDir := filepath.Join(homeDir, "tmp")
	_ = os.MkdirAll(userTmpDir, 0750)
	_, _ = runCmd("chown", user.Username+":"+user.Username, userTmpDir)
	_, _ = runCmd("chcon", "-R", "-t", "httpd_sys_rw_content_t", userTmpDir)

	poolFile := filepath.Join(poolDir, user.Username+".conf")
	if err := atomicWriteFile(poolFile, []byte(poolConf), 0644); err != nil {
		return err
	}
	_, _ = runCmd("systemctl", "enable", "--now", fmt.Sprintf("php%s-php-fpm", short))
	_, err := runCmd("systemctl", "reload", fmt.Sprintf("php%s-php-fpm", short))
	return err
}

func (d *Driver) SyncDomainWeb(user *store.User, domain *store.Domain, subs []store.Subdomain, pointers []store.DomainPointer, redirects []store.SiteRedirect, protDirs []store.ProtectedDir, apps []store.WebApp) error {
	if !auth.ValidDomain(domain.Name) || !auth.ValidUsername(user.Username) {
		return fmt.Errorf("invalid domain or username")
	}
	if err := os.MkdirAll(domain.DocRoot, 0755); err != nil {
		return err
	}
	// Ensure traverse permissions (0711) along /home/<user>/domains/<domain> and 0755 on public_html
	homeDir := d.UserHomeDir(user.Username)
	_ = os.Chmod(homeDir, 0711)
	_ = os.Chmod(filepath.Join(homeDir, "domains"), 0711)
	_ = os.Chmod(filepath.Dir(domain.DocRoot), 0711)
	_ = os.Chmod(domain.DocRoot, 0755)
	logDir := fmt.Sprintf("/var/log/classicpanel/domains/%s", domain.Name)
	_ = os.MkdirAll(logDir, 0755)
	_ = os.MkdirAll(acmeWebroot, 0755)

	indexFile := filepath.Join(domain.DocRoot, "index.html")
	indexPHP := filepath.Join(domain.DocRoot, "index.php")
	indexHTM := filepath.Join(domain.DocRoot, "index.htm")
	if !fileExists(indexFile) && !fileExists(indexPHP) && !fileExists(indexHTM) {
		defaultPage := fmt.Sprintf("<!DOCTYPE html><html><head><title>%s</title></head><body style='font-family:sans-serif;text-align:center;margin-top:80px'><h1>%s</h1><p>Hosted with ClassicPanel on AlmaLinux 9.</p></body></html>\n", domain.Name, domain.Name)
		_ = os.WriteFile(indexFile, []byte(defaultPage), 0644)
	}
	_, _ = runCmd("chown", "-R", user.Username+":"+user.Username, filepath.Dir(domain.DocRoot))
	_, _ = runCmd("chcon", "-R", "-t", "httpd_sys_rw_content_t", domain.DocRoot)

	// Only fall back to shared Remi pool if the per-user LVE/CageFS isolated PHP unit is not configured
	isoUnit := fmt.Sprintf("/etc/systemd/system/classicpanel-php-%s-%s.service", user.Username, phpShort(domain.PHPVersion))
	if !fileExists(isoUnit) {
		if err := d.SyncPHPPool(user, domain.PHPVersion); err != nil {
			return err
		}
	}
	sockPath := phpSocketPath(user.Username, domain.PHPVersion)

	var serverAliases []string
	serverAliases = append(serverAliases, "www."+domain.Name)
	for _, p := range pointers {
		if p.IsAlias {
			serverAliases = append(serverAliases, p.SourceDomain, "www."+p.SourceDomain)
		}
	}

	// Build Apache vhost (backend 127.0.0.1:8080 for nginx_apache, or *:80 for pure apache)
	apacheListen := "127.0.0.1:8080"
	if domain.WebStack == "apache" {
		apacheListen = "*:80"
	}

	var redirectBuf strings.Builder
	for _, r := range redirects {
		code := r.StatusCode
		if code != 301 && code != 302 {
			code = 301
		}
		redirectBuf.WriteString(fmt.Sprintf("    Redirect %d %s %s\n", code, r.LocalPath, r.TargetURL))
	}

	var apacheBuf strings.Builder
	apacheBuf.WriteString(fmt.Sprintf(`<VirtualHost %s>
    ServerName %s
    ServerAlias %s
    DocumentRoot %s
    DirectoryIndex index.php index.html index.htm
    <Directory %s>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    <FilesMatch "\.php$">
        SetHandler "proxy:unix:%s|fcgi://localhost"
    </FilesMatch>
    ErrorLog %s/error.log
    CustomLog %s/access.log combined
%s
%s
</VirtualHost>
`, apacheListen, domain.Name, strings.Join(serverAliases, " "), domain.DocRoot, domain.DocRoot, sockPath, logDir, logDir, redirectBuf.String(), domain.CustomApache))

	for _, sub := range subs {
		_ = os.MkdirAll(sub.DocRoot, 0755)
		_, _ = runCmd("chown", user.Username+":"+user.Username, sub.DocRoot)
		subPHP := sub.PHPVersion
		if subPHP == "" {
			subPHP = domain.PHPVersion
		}
		subIsoUnit := fmt.Sprintf("/etc/systemd/system/classicpanel-php-%s-%s.service", user.Username, phpShort(subPHP))
		if !fileExists(subIsoUnit) {
			_ = d.SyncPHPPool(user, subPHP)
		}
		subSock := phpSocketPath(user.Username, subPHP)
		subFQDN := sub.Name + "." + domain.Name
		apacheBuf.WriteString(fmt.Sprintf(`
<VirtualHost %s>
    ServerName %s
    DocumentRoot %s
    DirectoryIndex index.php index.html index.htm
    <Directory %s>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    <FilesMatch "\.php$">
        SetHandler "proxy:unix:%s|fcgi://localhost"
    </FilesMatch>
    ErrorLog %s/%s.error.log
    CustomLog %s/%s.access.log combined
</VirtualHost>
`, apacheListen, subFQDN, sub.DocRoot, sub.DocRoot, subSock, logDir, sub.Name, logDir, sub.Name))
	}

	apacheFile := filepath.Join(apacheConfDir, domain.Name+".conf")
	if domain.WebStack != "nginx" {
		prevApache, _ := os.ReadFile(apacheFile)
		if err := atomicWriteFile(apacheFile, []byte(apacheBuf.String()), 0644); err != nil {
			return err
		}
		if out, err := runCmd("httpd", "-t"); err != nil {
			if len(prevApache) > 0 {
				_ = atomicWriteFile(apacheFile, prevApache, 0644)
			} else {
				_ = os.Remove(apacheFile)
			}
			return fmt.Errorf("Apache config validation failed: %s", out)
		}
		_, _ = runCmd("systemctl", "reload", "httpd")
	}

	// Build Nginx reverse proxy (or pure Nginx) config
	if domain.WebStack != "apache" {
		names := append([]string{domain.Name}, serverAliases...)
		for _, sub := range subs {
			names = append(names, sub.Name+"."+domain.Name)
		}
		serverNames := strings.Join(names, " ")

		certFile := filepath.Join(sslDomainsDir, domain.Name, "fullchain.pem")
		keyFile := filepath.Join(sslDomainsDir, domain.Name, "privkey.pem")
		hasSSL := domain.SSLEnabled && fileExists(certFile) && fileExists(keyFile)

		backendBlock := `    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 180s;
    }`
		if domain.WebStack == "nginx" {
			backendBlock = fmt.Sprintf(`    root %s;
    index index.php index.html index.htm;
    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }
    location ~ \.php$ {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass unix:%s;
    }`, domain.DocRoot, sockPath)
		}

		var nginxBuf strings.Builder
		nginxBuf.WriteString(fmt.Sprintf(`server {
    listen 80;
    listen [::]:80;
    server_name %s;
    access_log %s/nginx.access.log;
    error_log %s/nginx.error.log;

    location ^~ /.well-known/acme-challenge/ {
        root %s;
        default_type "text/plain";
    }
`, serverNames, logDir, logDir, acmeWebroot))

		var appBlocks strings.Builder
		for _, app := range apps {
			if app.Port <= 0 || app.Status == "stopped" {
				continue
			}
			uri := app.BaseURI
			if uri == "" || !strings.HasPrefix(uri, "/") {
				uri = "/"
			}
			appBlocks.WriteString(fmt.Sprintf(`
    location %s {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
`, uri, app.Port))
		}

		if hasSSL && domain.ForceSSL {
			nginxBuf.WriteString("    location / {\n        return 301 https://$host$request_uri;\n    }\n}\n")
		} else {
			nginxBuf.WriteString(appBlocks.String() + backendBlock + "\n" + domain.CustomNginx + "\n}\n")
		}

		if hasSSL {
			nginxBuf.WriteString(fmt.Sprintf(`
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name %s;
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    access_log %s/nginx.ssl.access.log;
    error_log %s/nginx.error.log;

    location ^~ /.well-known/acme-challenge/ {
        root %s;
        default_type "text/plain";
    }
%s
%s
%s
}
`, serverNames, certFile, keyFile, logDir, logDir, acmeWebroot, appBlocks.String(), backendBlock, domain.CustomNginx))
		}

		nginxFile := filepath.Join(nginxConfDir, domain.Name+".conf")
		prevNginx, _ := os.ReadFile(nginxFile)
		if err := atomicWriteFile(nginxFile, []byte(nginxBuf.String()), 0644); err != nil {
			return err
		}
		if out, err := runCmd("nginx", "-t"); err != nil {
			if len(prevNginx) > 0 {
				_ = atomicWriteFile(nginxFile, prevNginx, 0644)
			} else {
				_ = os.Remove(nginxFile)
			}
			return fmt.Errorf("Nginx config validation failed: %s", out)
		}
		_, _ = runCmd("systemctl", "reload", "nginx")
	}

	_ = protDirs
	return nil
}

func (d *Driver) RemoveDomainWeb(username, domainName string) error {
	_ = os.Remove(filepath.Join(apacheConfDir, domainName+".conf"))
	_ = os.Remove(filepath.Join(nginxConfDir, domainName+".conf"))
	_, _ = runCmd("systemctl", "reload", "httpd")
	_, _ = runCmd("systemctl", "reload", "nginx")
	_ = username
	return nil
}

func (d *Driver) GetDomainLogs(domainName string, errorLog bool, lines int) (string, error) {
	if !auth.ValidDomain(domainName) {
		return "", fmt.Errorf("invalid domain")
	}
	if lines <= 0 || lines > 500 {
		lines = 100
	}
	fname := "access.log"
	if errorLog {
		fname = "error.log"
	}
	logPath := filepath.Join("/var/log/classicpanel/domains", domainName, fname)
	out, err := runCmd("tail", "-n", fmt.Sprintf("%d", lines), logPath)
	if err != nil {
		return "(Geen logregels gevonden voor " + domainName + ")", nil
	}
	return out, nil
}

// --- SSL / ACME ---

func (d *Driver) IssueLetsEncrypt(domain, email string, includeWWW, includeMail bool) (string, error) {
	if !auth.ValidDomain(domain) {
		return "", fmt.Errorf("invalid domain")
	}
	_ = os.MkdirAll(acmeWebroot, 0755)
	args := []string{
		"certonly", "--webroot", "-w", acmeWebroot,
		"--non-interactive", "--agree-tos", "--keep-until-expiring",
		"-m", email, "-d", domain,
	}
	if includeWWW {
		args = append(args, "-d", "www."+domain)
	}
	if includeMail {
		args = append(args, "-d", "mail."+domain)
	}
	if out, err := runCmd("certbot", args...); err != nil {
		return "", fmt.Errorf("Let's Encrypt failed: %s", out)
	}

	leDir := filepath.Join("/etc/letsencrypt/live", domain)
	destDir := filepath.Join(sslDomainsDir, domain)
	if err := os.MkdirAll(destDir, 0700); err != nil {
		return "", err
	}
	certBytes, err := os.ReadFile(filepath.Join(leDir, "fullchain.pem"))
	if err != nil {
		return "", err
	}
	keyBytes, err := os.ReadFile(filepath.Join(leDir, "privkey.pem"))
	if err != nil {
		return "", err
	}
	if err := atomicWriteFile(filepath.Join(destDir, "fullchain.pem"), certBytes, 0644); err != nil {
		return "", err
	}
	if err := atomicWriteFile(filepath.Join(destDir, "privkey.pem"), keyBytes, 0600); err != nil {
		return "", err
	}
	return parseCertExpiry(certBytes), nil
}

func (d *Driver) InstallCustomSSL(domain, certPEM, keyPEM, caPEM string) (string, error) {
	if !auth.ValidDomain(domain) {
		return "", fmt.Errorf("invalid domain")
	}
	fullChain := strings.TrimSpace(certPEM)
	if strings.TrimSpace(caPEM) != "" {
		fullChain = fullChain + "\n" + strings.TrimSpace(caPEM) + "\n"
	}
	if _, err := tls.X509KeyPair([]byte(fullChain), []byte(keyPEM)); err != nil {
		return "", fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	destDir := filepath.Join(sslDomainsDir, domain)
	if err := os.MkdirAll(destDir, 0700); err != nil {
		return "", err
	}
	if err := atomicWriteFile(filepath.Join(destDir, "fullchain.pem"), []byte(fullChain), 0644); err != nil {
		return "", err
	}
	if err := atomicWriteFile(filepath.Join(destDir, "privkey.pem"), []byte(keyPEM), 0600); err != nil {
		return "", err
	}
	return parseCertExpiry([]byte(fullChain)), nil
}

func (d *Driver) IssuePanelSSL(hostname, email string) error {
	if !auth.ValidDomain(hostname) {
		return fmt.Errorf("invalid hostname: %s", hostname)
	}
	if _, err := d.IssueLetsEncrypt(hostname, email, false, false); err != nil {
		return err
	}
	srcDir := filepath.Join(sslDomainsDir, hostname)
	certBytes, err := os.ReadFile(filepath.Join(srcDir, "fullchain.pem"))
	if err != nil {
		return err
	}
	keyBytes, err := os.ReadFile(filepath.Join(srcDir, "privkey.pem"))
	if err != nil {
		return err
	}
	if err := atomicWriteFile(d.cfg.TLSCertPath, certBytes, 0644); err != nil {
		return err
	}
	return atomicWriteFile(d.cfg.TLSKeyPath, keyBytes, 0600)
}

func parseCertExpiry(certPEM []byte) string {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return cert.NotAfter.Format(time.RFC3339)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
