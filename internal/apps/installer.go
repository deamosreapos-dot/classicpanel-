package apps

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/config"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
)

const (
	wpCLIBin      = "/usr/local/bin/wp"
	wpCLIDownload = "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar"
)

var reSubPath = regexp.MustCompile(`^[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$`)

type Manager struct {
	st     *store.Store
	drv    sysops.SystemDriver
	cfg    *config.Config
	client *http.Client
}

func NewManager(st *store.Store, drv sysops.SystemDriver, cfg *config.Config) *Manager {
	return &Manager{
		st:     st,
		drv:    drv,
		cfg:    cfg,
		client: &http.Client{Timeout: 120 * time.Second},
	}
}

type InstallRequest struct {
	AppType       string // "wordpress", "woocommerce"
	SubPath       string // "" for root public_html, or "blog"
	SiteTitle     string
	AdminUser     string
	AdminPass     string
	AdminEmail    string
	Locale        string // "nl_NL" or "en_US"
	AutoUpdate    bool
	HardenWP      bool
	OverwriteRoot bool
}

// InstallWordPress performs a full 1-click Installatron-style WordPress/WooCommerce installation.
func (m *Manager) InstallWordPress(u *store.User, dom *store.Domain, req InstallRequest) (*store.InstalledApp, error) {
	if req.AppType != "wordpress" && req.AppType != "woocommerce" {
		req.AppType = "wordpress"
	}
	subPath := strings.Trim(strings.TrimSpace(req.SubPath), "/")
	if subPath != "" && !reSubPath.MatchString(subPath) {
		return nil, fmt.Errorf("ongeldige submap (gebruik alleen letters, cijfers, - en _)")
	}
	if strings.TrimSpace(req.AdminUser) == "" || len(req.AdminPass) < 6 {
		return nil, fmt.Errorf("admin gebruikersnaam en wachtwoord (min. 6 tekens) zijn verplicht")
	}
	if strings.TrimSpace(req.SiteTitle) == "" {
		req.SiteTitle = dom.Name
	}
	if strings.TrimSpace(req.AdminEmail) == "" {
		req.AdminEmail = u.Email
	}
	if req.Locale != "en_US" {
		req.Locale = "nl_NL"
	}

	targetDir := dom.DocRoot
	if subPath != "" {
		var err error
		targetDir, err = auth.SafeJoin(dom.DocRoot, subPath)
		if err != nil {
			return nil, err
		}
	}
	if !req.OverwriteRoot {
		if _, err := os.Stat(filepath.Join(targetDir, "wp-config.php")); err == nil {
			return nil, fmt.Errorf("er staat al een WordPress-installatie in %s (vink 'Overschrijven' aan of kies een submap)", targetDir)
		}
	}

	// 1. Create dedicated MariaDB database + user
	suffix, _ := auth.GenerateToken(3)
	dbName := u.Username + "_wp_" + suffix
	if len(dbName) > 32 {
		dbName = dbName[:32]
	}
	dbPass, _ := auth.GenerateToken(12)
	if err := m.drv.CreateDatabase(dbName, dbName, dbPass); err != nil {
		return nil, fmt.Errorf("MariaDB database aanmaken mislukt: %w", err)
	}
	if u.PackageID > 0 {
		if pkg, perr := m.st.GetPackageByID(u.PackageID); perr == nil {
			_ = m.drv.ApplyMariaDBGovernor(dbName, pkg)
		}
	}
	_, _ = m.st.CreateDatabase(&store.Database{
		UserID: u.ID,
		Name:   dbName,
		DBUser: dbName,
	})

	scheme := "http"
	if dom.SSLEnabled {
		scheme = "https"
	}
	siteURL := fmt.Sprintf("%s://%s", scheme, dom.Name)
	if subPath != "" {
		siteURL += "/" + subPath
	}
	adminURL := siteURL + "/wp-admin/"

	prefixRand, _ := auth.GenerateToken(2)
	tablePrefix := "wp_" + prefixRand + "_"

	if m.cfg.DevMode {
		_ = os.MkdirAll(targetDir, 0755)
		_ = os.WriteFile(filepath.Join(targetDir, "wp-config.php"), []byte("<?php // Dev Mock WordPress"), 0640)
		app := &store.InstalledApp{
			UserID: u.ID, DomainID: dom.ID, DomainName: dom.Name, AppType: req.AppType,
			Version: "6.7.2", SiteTitle: req.SiteTitle, SiteURL: siteURL, AdminURL: adminURL,
			AdminUser: req.AdminUser, AdminEmail: req.AdminEmail, InstallPath: targetDir, SubPath: subPath,
			DBName: dbName, DBUser: dbName, TablePrefix: tablePrefix, Locale: req.Locale,
			AutoUpdate: req.AutoUpdate, Status: "installed", LastAction: "Geïnstalleerd (dev mock)",
		}
		app.ID, _ = m.st.CreateInstalledApp(app)
		return app, nil
	}

	// 2. Ensure target directory exists and remove default placeholder index.html
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return nil, err
	}
	_ = os.Remove(filepath.Join(targetDir, "index.html"))

	// 3. Download and extract official WordPress tarball (NL or EN)
	tarURL := "https://nl.wordpress.org/latest-nl_NL.tar.gz"
	if req.Locale == "en_US" {
		tarURL = "https://wordpress.org/latest.tar.gz"
	}
	if err := m.downloadAndExtractWordPress(tarURL, targetDir); err != nil {
		return nil, fmt.Errorf("WordPress downloaden/uitpakken mislukt: %w", err)
	}

	// 4. Write wp-config.php with strong crypto salts & optional security hardening
	if err := writeWPConfig(targetDir, dbName, dbName, dbPass, tablePrefix, req.HardenWP, req.AutoUpdate); err != nil {
		return nil, fmt.Errorf("wp-config.php schrijven mislukt: %w", err)
	}
	writeWPHtaccess(targetDir, subPath)

	// 5. Fix ownership & SELinux context so Apache + PHP-FPM + WP-CLI can access cleanly
	fixWebPermissions(u.Username, dom.DocRoot, targetDir)

	// 6. Ensure WP-CLI is installed and run `wp core install`
	phpCLI := findPHPCLI(dom.PHPVersion)
	wpVer := detectWPVersionFromFile(targetDir)
	lastNote := "Geïnstalleerd"

	if err := m.ensureWPCLI(); err == nil {
		out, cerr := runWPAsUser(u.Username, phpCLI, targetDir,
			"core", "install",
			"--url="+siteURL,
			"--title="+req.SiteTitle,
			"--admin_user="+req.AdminUser,
			"--admin_password="+req.AdminPass,
			"--admin_email="+req.AdminEmail,
			"--skip-email",
		)
		if cerr != nil {
			return nil, fmt.Errorf("wp core install mislukt: %v (%s)", cerr, out)
		}
		_, _ = runWPAsUser(u.Username, phpCLI, targetDir, "rewrite", "structure", "/%postname%/", "--hard")
		if req.Locale == "nl_NL" {
			_, _ = runWPAsUser(u.Username, phpCLI, targetDir, "site", "switch-language", "nl_NL")
		}
		if req.AppType == "woocommerce" {
			_, _ = runWPAsUser(u.Username, phpCLI, targetDir, "plugin", "install", "woocommerce", "--activate")
			lastNote = "WordPress + WooCommerce geïnstalleerd"
		}
		if vOut, verr := runWPAsUser(u.Username, phpCLI, targetDir, "core", "version"); verr == nil && strings.TrimSpace(vOut) != "" {
			wpVer = strings.TrimSpace(vOut)
		}
	} else {
		lastNote = "Bestanden & database klaar (WP-CLI kon niet worden opgehaald — rond installatie af via browser)"
	}

	fixWebPermissions(u.Username, dom.DocRoot, targetDir)

	app := &store.InstalledApp{
		UserID: u.ID, DomainID: dom.ID, DomainName: dom.Name, AppType: req.AppType,
		Version: wpVer, SiteTitle: req.SiteTitle, SiteURL: siteURL, AdminURL: adminURL,
		AdminUser: req.AdminUser, AdminEmail: req.AdminEmail, InstallPath: targetDir, SubPath: subPath,
		DBName: dbName, DBUser: dbName, TablePrefix: tablePrefix, Locale: req.Locale,
		AutoUpdate: req.AutoUpdate, Status: "installed", LastAction: lastNote + " (" + time.Now().Format("2006-01-02 15:04") + ")",
	}
	id, err := m.st.CreateInstalledApp(app)
	if err != nil {
		return nil, err
	}
	app.ID = id
	return app, nil
}

// UpdateApp runs 1-click WordPress core + plugin + theme updates via WP-CLI.
func (m *Manager) UpdateApp(u *store.User, app *store.InstalledApp, phpVer string) (string, error) {
	if m.cfg.DevMode {
		_ = m.st.UpdateInstalledAppMeta(app.ID, app.Version, "installed", "Bijgewerkt (dev mock)", app.AutoUpdate)
		return "WordPress core, plugins en thema's bijgewerkt (dev mock).", nil
	}
	if err := m.ensureWPCLI(); err != nil {
		return "", err
	}
	phpCLI := findPHPCLI(phpVer)
	var logBuf strings.Builder
	for _, args := range [][]string{
		{"core", "update"},
		{"core", "update-db"},
		{"plugin", "update", "--all"},
		{"theme", "update", "--all"},
	} {
		out, err := runWPAsUser(u.Username, phpCLI, app.InstallPath, args...)
		logBuf.WriteString(out + "\n")
		if err != nil {
			logBuf.WriteString("WARN: " + err.Error() + "\n")
		}
	}
	newVer := detectWPVersionFromFile(app.InstallPath)
	if vOut, verr := runWPAsUser(u.Username, phpCLI, app.InstallPath, "core", "version"); verr == nil && strings.TrimSpace(vOut) != "" {
		newVer = strings.TrimSpace(vOut)
	}
	_ = m.st.UpdateInstalledAppMeta(app.ID, newVer, "installed", "Bijgewerkt op "+time.Now().Format("2006-01-02 15:04"), app.AutoUpdate)
	return logBuf.String(), nil
}

// ResetAdminPassword resets the WordPress administrator password in 1 click via WP-CLI.
func (m *Manager) ResetAdminPassword(u *store.User, app *store.InstalledApp, phpVer, newPass string) error {
	if len(newPass) < 6 {
		return fmt.Errorf("wachtwoord moet minimaal 6 tekens bevatten")
	}
	if m.cfg.DevMode {
		return nil
	}
	if err := m.ensureWPCLI(); err != nil {
		return err
	}
	phpCLI := findPHPCLI(phpVer)
	out, err := runWPAsUser(u.Username, phpCLI, app.InstallPath, "user", "update", app.AdminUser, "--user_pass="+newPass)
	if err != nil {
		return fmt.Errorf("WP wachtwoord resetten mislukt: %v (%s)", err, out)
	}
	_ = m.st.UpdateInstalledAppMeta(app.ID, app.Version, "installed", "Admin wachtwoord gereset op "+time.Now().Format("2006-01-02 15:04"), app.AutoUpdate)
	return nil
}

// CloneToStaging clones a WordPress installation + its MariaDB database into a subpath (e.g. "staging")
// and rewrites all URLs cleanly via `wp search-replace`.
func (m *Manager) CloneToStaging(u *store.User, dom *store.Domain, src *store.InstalledApp, targetSubPath string) (*store.InstalledApp, error) {
	subPath := strings.Trim(strings.TrimSpace(targetSubPath), "/")
	if subPath == "" || !reSubPath.MatchString(subPath) {
		return nil, fmt.Errorf("geef een geldige staging-submap op (bijv. staging)")
	}
	destDir, err := auth.SafeJoin(dom.DocRoot, subPath)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(destDir, "wp-config.php")); err == nil {
		return nil, fmt.Errorf("doelmap %s bevat al een WordPress-installatie", destDir)
	}

	suffix, _ := auth.GenerateToken(3)
	newDB := u.Username + "_stg_" + suffix
	if len(newDB) > 32 {
		newDB = newDB[:32]
	}
	newPass, _ := auth.GenerateToken(12)
	if err := m.drv.CreateDatabase(newDB, newDB, newPass); err != nil {
		return nil, err
	}
	_, _ = m.st.CreateDatabase(&store.Database{UserID: u.ID, Name: newDB, DBUser: newDB})

	scheme := "http"
	if dom.SSLEnabled {
		scheme = "https"
	}
	newURL := fmt.Sprintf("%s://%s/%s", scheme, dom.Name, subPath)

	if !m.cfg.DevMode {
		// Copy files
		if err := copyDirRecursive(src.InstallPath, destDir); err != nil {
			return nil, fmt.Errorf("bestanden kopiëren mislukt: %w", err)
		}
		// Dump & restore DB
		tmpSQL := filepath.Join(os.TempDir(), "cp-clone-"+suffix+".sql")
		defer os.Remove(tmpSQL)
		if err := m.drv.DumpDatabase(src.DBName, tmpSQL); err != nil {
			return nil, fmt.Errorf("bron-database exporteren mislukt: %w", err)
		}
		if err := m.drv.RestoreDatabase(newDB, tmpSQL); err != nil {
			return nil, fmt.Errorf("staging-database importeren mislukt: %w", err)
		}
		// Update wp-config.php DB creds
		cfgPath := filepath.Join(destDir, "wp-config.php")
		if b, rerr := os.ReadFile(cfgPath); rerr == nil {
			txt := string(b)
			txt = replaceWPDefine(txt, "DB_NAME", newDB)
			txt = replaceWPDefine(txt, "DB_USER", newDB)
			txt = replaceWPDefine(txt, "DB_PASSWORD", newPass)
			_ = os.WriteFile(cfgPath, []byte(txt), 0640)
		}
		writeWPHtaccess(destDir, subPath)
		fixWebPermissions(u.Username, dom.DocRoot, destDir)

		if err := m.ensureWPCLI(); err == nil {
			phpCLI := findPHPCLI(dom.PHPVersion)
			_, _ = runWPAsUser(u.Username, phpCLI, destDir, "search-replace", src.SiteURL, newURL, "--skip-columns=guid")
			_, _ = runWPAsUser(u.Username, phpCLI, destDir, "option", "update", "blog_public", "0")
		}
	}

	cloned := &store.InstalledApp{
		UserID: u.ID, DomainID: dom.ID, DomainName: dom.Name, AppType: src.AppType,
		Version: src.Version, SiteTitle: src.SiteTitle + " (Staging)", SiteURL: newURL,
		AdminURL: newURL + "/wp-admin/", AdminUser: src.AdminUser, AdminEmail: src.AdminEmail,
		InstallPath: destDir, SubPath: subPath, DBName: newDB, DBUser: newDB, TablePrefix: src.TablePrefix,
		Locale: src.Locale, AutoUpdate: false, Status: "installed",
		LastAction: "Gekloond van " + src.SiteURL + " op " + time.Now().Format("2006-01-02 15:04"),
	}
	cloned.ID, err = m.st.CreateInstalledApp(cloned)
	return cloned, err
}

// UninstallApp deletes WordPress files and optionally drops its MariaDB database.
func (m *Manager) UninstallApp(u *store.User, app *store.InstalledApp, dropDB bool) error {
	if app.SubPath != "" {
		// Safe removal of subfolder
		if strings.HasPrefix(app.InstallPath, m.drv.UserHomeDir(u.Username)) {
			_ = os.RemoveAll(app.InstallPath)
		}
	} else {
		// Remove standard WordPress files inside public_html without deleting public_html itself
		wpEntries := []string{
			"wp-admin", "wp-content", "wp-includes", "wp-config.php", "wp-config-sample.php",
			"wp-activate.php", "wp-blog-header.php", "wp-comments-post.php", "wp-cron.php",
			"wp-links-opml.php", "wp-load.php", "wp-login.php", "wp-mail.php", "wp-settings.php",
			"wp-signup.php", "wp-trackback.php", "xmlrpc.php", "index.php", "license.txt", "readme.html",
		}
		for _, e := range wpEntries {
			_ = os.RemoveAll(filepath.Join(app.InstallPath, e))
		}
	}
	if dropDB && app.DBName != "" {
		_ = m.drv.DropDatabase(app.DBName, app.DBUser)
		dbs, _ := m.st.ListDatabases(u.ID)
		for _, db := range dbs {
			if db.Name == app.DBName {
				_ = m.st.DeleteDatabase(db.ID, u.ID)
			}
		}
	}
	return m.st.DeleteInstalledApp(app.ID)
}

// RunAutoUpdates updates all apps that have AutoUpdate enabled (called periodically in background).
func (m *Manager) RunAutoUpdates() {
	list, err := m.st.ListAllInstalledApps()
	if err != nil {
		return
	}
	for i := range list {
		a := &list[i]
		if !a.AutoUpdate {
			continue
		}
		u, uerr := m.st.GetUserByID(a.UserID)
		if uerr != nil {
			continue
		}
		dom, derr := m.st.GetDomainByID(a.DomainID)
		phpVer := m.cfg.DefaultPHP
		if derr == nil && dom.PHPVersion != "" {
			phpVer = dom.PHPVersion
		}
		_, _ = m.UpdateApp(u, a, phpVer)
	}
}

func (m *Manager) ensureWPCLI() error {
	if _, err := os.Stat(wpCLIBin); err == nil {
		return nil
	}
	resp, err := m.client.Get(wpCLIDownload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download WP-CLI HTTP %d", resp.StatusCode)
	}
	tmp := wpCLIBin + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(resp.Body, 32<<20)); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Close()
	if err := os.Rename(tmp, wpCLIBin); err != nil {
		return err
	}
	_ = exec.Command("restorecon", wpCLIBin).Run()
	return nil
}

func (m *Manager) downloadAndExtractWordPress(tarURL, destDir string) error {
	resp, err := m.client.Get(tarURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d bij downloaden WordPress", resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		// Strip leading "wordpress/" directory from official WordPress tarball
		rel := strings.TrimPrefix(hdr.Name, "wordpress/")
		if rel == "" || rel == hdr.Name && hdr.Name == "wordpress" {
			continue
		}
		target, err := auth.SafeJoin(destDir, rel)
		if err != nil {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = os.MkdirAll(target, 0755)
		case tar.TypeReg:
			_ = os.MkdirAll(filepath.Dir(target), 0755)
			out, cerr := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
			if cerr != nil {
				return cerr
			}
			_, cerr = io.Copy(out, io.LimitReader(tr, 64<<20))
			_ = out.Close()
			if cerr != nil {
				return cerr
			}
		}
	}
	return nil
}

func writeWPConfig(destDir, dbName, dbUser, dbPass, prefix string, harden, autoUpdate bool) error {
	salts := make([]string, 8)
	for i := range salts {
		tok, _ := auth.GenerateToken(32)
		salts[i] = tok
	}
	extra := ""
	if harden {
		extra += "define( 'DISALLOW_FILE_EDIT', true );\n"
	}
	if autoUpdate {
		extra += "define( 'WP_AUTO_UPDATE_CORE', 'minor' );\n"
	}
	cfg := fmt.Sprintf(`<?php
// Generated by ClassicPanel App Installer (Installatron Equivalent)
define( 'DB_NAME', '%s' );
define( 'DB_USER', '%s' );
define( 'DB_PASSWORD', '%s' );
define( 'DB_HOST', 'localhost' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

define( 'AUTH_KEY',         '%s' );
define( 'SECURE_AUTH_KEY',  '%s' );
define( 'LOGGED_IN_KEY',    '%s' );
define( 'NONCE_KEY',        '%s' );
define( 'AUTH_SALT',        '%s' );
define( 'SECURE_AUTH_SALT', '%s' );
define( 'LOGGED_IN_SALT',   '%s' );
define( 'NONCE_SALT',       '%s' );

$table_prefix = '%s';
define( 'WP_DEBUG', false );
%s
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
`, dbName, dbUser, dbPass,
		salts[0], salts[1], salts[2], salts[3], salts[4], salts[5], salts[6], salts[7],
		prefix, extra)

	return os.WriteFile(filepath.Join(destDir, "wp-config.php"), []byte(cfg), 0640)
}

func writeWPHtaccess(destDir, subPath string) {
	base := "/"
	if subPath != "" {
		base = "/" + strings.Trim(subPath, "/") + "/"
	}
	content := fmt.Sprintf(`# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%%{HTTP:Authorization}]
RewriteBase %s
RewriteRule ^index\.php$ - [L]
RewriteCond %%{REQUEST_FILENAME} !-f
RewriteCond %%{REQUEST_FILENAME} !-d
RewriteRule . %sindex.php [L]
</IfModule>
# END WordPress
`, base, base)
	_ = os.WriteFile(filepath.Join(destDir, ".htaccess"), []byte(content), 0644)
}

func findPHPCLI(phpVer string) string {
	short := strings.ReplaceAll(phpVer, ".", "")
	candidates := []string{
		fmt.Sprintf("/opt/remi/php%s/root/usr/bin/php", short),
		"/opt/remi/php83/root/usr/bin/php",
		"/opt/remi/php84/root/usr/bin/php",
		"/opt/remi/php82/root/usr/bin/php",
		"/usr/bin/php",
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return "php"
}

func runWPAsUser(username, phpCLI, path string, args ...string) (string, error) {
	fullArgs := []string{"-u", username, "--", phpCLI, wpCLIBin, "--path=" + path}
	fullArgs = append(fullArgs, args...)
	cmd := exec.Command("runuser", fullArgs...)
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=/home/" + username,
		"WP_CLI_CACHE_DIR=/tmp/wp-cli-" + username,
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func fixWebPermissions(username, docRoot, targetDir string) {
	_ = exec.Command("chown", "-R", username+":"+username, targetDir).Run()
	_ = exec.Command("chcon", "-R", "-t", "httpd_sys_rw_content_t", targetDir).Run()
	_ = docRoot
}

func detectWPVersionFromFile(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "wp-includes", "version.php"))
	if err != nil {
		return "latest"
	}
	m := regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`).FindSubmatch(b)
	if len(m) == 2 {
		return string(m[1])
	}
	return "latest"
}

func replaceWPDefine(content, key, newVal string) string {
	re := regexp.MustCompile(`define\(\s*'` + regexp.QuoteMeta(key) + `'\s*,\s*'[^']*'\s*\)`)
	return re.ReplaceAllString(content, fmt.Sprintf("define( '%s', '%s' )", key, newVal))
}

func copyDirRecursive(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(src, path)
		if rerr != nil {
			return rerr
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		in, oerr := os.Open(path)
		if oerr != nil {
			return oerr
		}
		defer in.Close()
		out, cerr := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm())
		if cerr != nil {
			return cerr
		}
		_, cerr = io.Copy(out, in)
		_ = out.Close()
		return cerr
	})
}
