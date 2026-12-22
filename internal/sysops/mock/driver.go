package mock

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/config"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
)

// Driver provides a safe local-dev OS simulation (works on Windows/macOS/Linux without root).
type Driver struct {
	cfg      *config.Config
	services map[string]bool
	blocked  map[string]bool
	phpVers  []string
}

func New(cfg *config.Config) *Driver {
	return &Driver{
		cfg: cfg,
		services: map[string]bool{
			"nginx":         true,
			"httpd":         true,
			"mariadb":       true,
			"postfix":       true,
			"dovecot":       true,
			"rspamd":        true,
			"named":         true,
			"pure-ftpd":     true,
			"crond":            true,
			"firewalld":        true,
			"fail2ban":         true,
			"clamd@scan":       true,
			"clamav-freshclam": true,
			"php82-php-fpm":    true,
			"php83-php-fpm": true,
			"php84-php-fpm": true,
			"classicpanel":  true,
		},
		blocked: map[string]bool{},
		phpVers: []string{"8.2", "8.3", "8.4"},
	}
}

func (d *Driver) UserHomeDir(username string) string {
	return filepath.Join(d.cfg.HomeBaseDir, username)
}

func (d *Driver) EnsureLinuxUser(username, password string, allowSSH bool) (int, error) {
	home := d.UserHomeDir(username)
	for _, sub := range []string{"domains", "backups", "imap", "tmp"} {
		if err := os.MkdirAll(filepath.Join(home, sub), 0755); err != nil {
			return 0, err
		}
	}
	uid := 1001
	for _, ch := range username {
		uid += int(ch)
	}
	return uid, nil
}

func (d *Driver) SetLinuxPassword(username, password string) error { return nil }

func (d *Driver) DeleteLinuxUser(username string, removeHome bool) error {
	if removeHome {
		return os.RemoveAll(d.UserHomeDir(username))
	}
	return nil
}

func (d *Driver) SetUserSuspended(username string, suspended bool) error { return nil }

func (d *Driver) GetUserDiskUsageMB(username string) (int64, error) {
	var total int64
	_ = filepath.Walk(d.UserHomeDir(username), func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total / (1024 * 1024), nil
}

func (d *Driver) SyncDomainWeb(user *store.User, domain *store.Domain, subs []store.Subdomain, pointers []store.DomainPointer, redirects []store.SiteRedirect, protDirs []store.ProtectedDir, apps []store.WebApp) error {
	if err := os.MkdirAll(domain.DocRoot, 0755); err != nil {
		return err
	}
	idx := filepath.Join(domain.DocRoot, "index.html")
	if _, err := os.Stat(idx); os.IsNotExist(err) {
		_ = os.WriteFile(idx, []byte("<h1>"+domain.Name+"</h1><p>ClassicPanel Dev Preview</p>"), 0644)
	}
	for _, s := range subs {
		_ = os.MkdirAll(s.DocRoot, 0755)
	}
	return nil
}

func (d *Driver) RemoveDomainWeb(username, domainName string) error { return nil }
func (d *Driver) SyncPHPPool(user *store.User, phpVersion string) error { return nil }
func (d *Driver) SyncIsolatedPHPPool(user *store.User, phpVersion string, pkg *store.Package, phpCfg *store.UserPHPSettings) error {
	return nil
}
func (d *Driver) InstalledPHPVersions() []string { return append([]string(nil), d.phpVers...) }

func (d *Driver) InstallPHPVersion(version string) (string, error) {
	for _, v := range d.phpVers {
		if v == version {
			return "PHP " + version + " already installed (dev mock)", nil
		}
	}
	d.phpVers = append(d.phpVers, version)
	sort.Strings(d.phpVers)
	return "Installed php" + strings.ReplaceAll(version, ".", "") + "-php-fpm (dev mock)", nil
}

func (d *Driver) GetDomainLogs(domainName string, errorLog bool, lines int) (string, error) {
	if errorLog {
		return fmt.Sprintf("[%s] [proxy_fcgi:notice] %s PHP-FPM healthy (dev mock)", time.Now().Format(time.RFC3339), domainName), nil
	}
	return fmt.Sprintf("127.0.0.1 - - [%s] \"GET / HTTP/2.0\" 200 1024 \"%s\"", time.Now().Format("02/Jan/2006:15:04:05 -0700"), domainName), nil
}

func (d *Driver) IssueLetsEncrypt(domain, email string, includeWWW, includeMail bool) (string, error) {
	return time.Now().AddDate(0, 3, 0).Format(time.RFC3339), nil
}

func (d *Driver) InstallCustomSSL(domain, certPEM, keyPEM, caPEM string) (string, error) {
	return time.Now().AddDate(1, 0, 0).Format(time.RFC3339), nil
}

func (d *Driver) IssuePanelSSL(hostname, email string) error { return nil }

func (d *Driver) CreateDatabase(dbName, dbUser, dbPass string) error { return nil }
func (d *Driver) DropDatabase(dbName, dbUser string) error { return nil }

func (d *Driver) DumpDatabase(dbName, outputPath string) error {
	return os.WriteFile(outputPath, []byte("-- ClassicPanel Mock SQL dump for "+dbName+"\n"), 0644)
}

func (d *Driver) RestoreDatabase(dbName, inputPath string) error { return nil }
func (d *Driver) GetDatabaseSizeMB(dbName string) float64 { return 1.25 }

func (d *Driver) SyncMailConfig(domains []store.Domain, accounts []store.EmailAccount, forwarders []store.EmailForwarder) error {
	return nil
}

func (d *Driver) EnsureDKIM(domain, selector string) (string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pubDER), nil
}

func (d *Driver) SyncAutoresponder(domain, address, subject, body string, enabled bool) error { return nil }
func (d *Driver) SyncDNSZone(domain string, records []store.DNSRecord, ns1, ns2, hostmaster string) error { return nil }
func (d *Driver) RemoveDNSZone(domain string) error { return nil }
func (d *Driver) RebuildDNSIndex(allDomains []string, slaveZones []string, masterIP string) error { return nil }
func (d *Driver) SyncFTPUser(username, password, homePath, systemUser string) error { return nil }
func (d *Driver) DeleteFTPUser(username string) error { return nil }
func (d *Driver) SyncCronJobs(username string, jobs []store.CronJob) error { return nil }
func (d *Driver) ApplyCgroupLimits(username string, uid int, pkg *store.Package) error { return nil }

func (d *Driver) GetCgroupStats(username string, uid int, pkg *store.Package) sysops.CgroupStats {
	st := sysops.CgroupStats{
		Username:     username,
		LinuxUID:     uid,
		MemoryMB:     42.5,
		PidsCurrent:  4,
		CPUThrottled: 0,
		IOReadBytes:  1024 * 1024 * 12,
		IOWriteBytes: 1024 * 1024 * 4,
	}
	if pkg != nil {
		st.MemoryMaxMB = pkg.MemoryMaxMB
		st.CPUQuotaPct = pkg.CPUQuotaPct
		st.TasksMax = pkg.TasksMax
		st.EntryProcesses = pkg.EntryProcesses
		st.IOReadMBs = pkg.IOReadMBs
		st.IOWriteMBs = pkg.IOWriteMBs
		st.IOPSRead = pkg.IOPSRead
		st.IOPSWrite = pkg.IOPSWrite
		st.CageEnabled = pkg.CageEnabled
		st.DBMaxConns = pkg.DBMaxConns
		st.DBMaxQueriesHr = pkg.DBMaxQueriesHr
		st.DBMaxStmtSec = pkg.DBMaxStmtSec
	}
	return st
}

func (d *Driver) GetIsolationStatus() sysops.IsolationStatus {
	return sysops.IsolationStatus{
		Engine:          "Native Linux Isolation (cgroups v2 + systemd CageFS + MariaDB Governor)",
		CgroupsV2:       true,
		SecureLinks:     true,
		CageUnitsActive: 2,
		NodeJSVersion:   "v20.18.0",
		PythonVersion:   "Python 3.11.9",
	}
}

func (d *Driver) EnforceKernelHardening() error { return nil }
func (d *Driver) ApplyMariaDBGovernor(dbUser string, pkg *store.Package) error { return nil }
func (d *Driver) SyncWebApp(user *store.User, app *store.WebApp, pkg *store.Package) error { return nil }
func (d *Driver) ControlWebApp(user *store.User, app *store.WebApp, action string) error { return nil }
func (d *Driver) DeleteWebAppUnit(user *store.User, appID int64) error { return nil }

func (d *Driver) ConfigureRedis(username string, enabled bool, maxMemoryMB int, password string) (string, string, error) {
	sock := filepath.Join(d.UserHomeDir(username), ".redis", "redis.sock")
	if !enabled {
		return sock, "stopped", nil
	}
	return sock, "running", nil
}

func (d *Driver) EnsureGitDeployKey(username string) (string, error) {
	return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForLocalDev classicpanel-deploy@" + username, nil
}

func (d *Driver) RunGitDeploy(username string, repo *store.GitRepo) (string, string, error) {
	return "a1b2c3d", "Mock deploy of " + repo.RepoURL + " (" + repo.Branch + ") succeeded.", nil
}

func (d *Driver) ListServices() []sysops.ServiceStatus {
	order := []struct{ u, d string }{
		{"nginx", "Nginx Reverse Proxy"},
		{"httpd", "Apache HTTP Server"},
		{"mariadb", "MariaDB Database"},
		{"postfix", "Postfix SMTP (Mail)"},
		{"dovecot", "Dovecot IMAP/POP3"},
		{"rspamd", "Rspamd Anti-Spam / DKIM"},
		{"named", "BIND 9 DNS Server"},
		{"pure-ftpd", "Pure-FTPd Server"},
		{"crond", "Cron Daemon"},
		{"firewalld", "Firewalld (nftables)"},
		{"fail2ban", "Fail2Ban IPS"},
		{"clamd@scan", "ClamAV Antivirus Daemon"},
		{"clamav-freshclam", "ClamAV Signature Updater"},
		{"php82-php-fpm", "PHP 8.2 FPM (Remi)"},
		{"php83-php-fpm", "PHP 8.3 FPM (Remi)"},
		{"php84-php-fpm", "PHP 8.4 FPM (Remi)"},
		{"classicpanel", "ClassicPanel Daemon"},
	}
	var out []sysops.ServiceStatus
	for _, s := range order {
		act := d.services[s.u]
		sub := "running"
		if !act {
			sub = "dead"
		}
		out = append(out, sysops.ServiceStatus{
			Name:        s.u,
			DisplayName: s.d,
			Active:      act,
			SubState:    sub,
			MemoryMB:    18.4,
			Installed:   true,
		})
	}
	return out
}

func (d *Driver) ControlService(name, action string) error {
	switch action {
	case "stop":
		d.services[name] = false
	case "start", "restart", "reload":
		d.services[name] = true
	}
	return nil
}

func (d *Driver) BlockIP(ip string) error { d.blocked[ip] = true; return nil }
func (d *Driver) UnblockIP(ip string) error { delete(d.blocked, ip); return nil }

func (d *Driver) GetAVStatus() sysops.AVStatus {
	return sysops.AVStatus{
		ClamdInstalled:  true,
		ClamdActive:     d.services["clamd@scan"],
		ClamdMemoryMB:   1240.0,
		FreshclamActive: d.services["clamav-freshclam"],
		RspamdMailAV:    true,
		SignatureDate:   time.Now().Format("2006-01-02 15:04"),
	}
}
func (d *Driver) RunFreshclam() (string, error) { return "ClamAV database is up-to-date (dev mock).", nil }
func (d *Driver) SetRspamdMailAV(enabled bool) error { return nil }
func (d *Driver) ClamScanPath(targetPath string) (map[string]string, error) { return map[string]string{}, nil }

func (d *Driver) GetFirewallStatus() sysops.FirewallStatus {
	return sysops.FirewallStatus{
		FirewalldActive: d.services["firewalld"],
		DefaultZone:     "public",
		OpenPorts:       []string{"21/tcp", "22/tcp", "25/tcp", "53/tcp", "53/udp", "80/tcp", "110/tcp", "143/tcp", "443/tcp", "465/tcp", "587/tcp", "993/tcp", "995/tcp", "2222/tcp", "35000-35999/tcp"},
		SynCookies:      true,
		Fail2BanActive:  d.services["fail2ban"],
		Jails: []sysops.Fail2BanJail{
			{Name: "sshd", Active: true, CurrentlyBanned: 0, TotalBanned: 3},
			{Name: "postfix-sasl", Active: true, CurrentlyBanned: 0, TotalBanned: 1},
			{Name: "dovecot", Active: true, CurrentlyBanned: 0, TotalBanned: 0},
		},
	}
}
func (d *Driver) SyncFirewallRules(rules []store.FirewallRule, adminIP string) error { return nil }
func (d *Driver) OpenFirewallPort(port, proto string) error { return nil }
func (d *Driver) CloseFirewallPort(port, proto string) error { return nil }
func (d *Driver) AllowIP(ip string) error { return nil }
func (d *Driver) DenyIP(ip string) error { d.blocked[ip] = true; return nil }
func (d *Driver) RemoveIPRule(ip, action string) error { delete(d.blocked, ip); return nil }
func (d *Driver) Fail2BanUnban(jail, ip string) error { return nil }
func (d *Driver) EnforceNetworkHardening() error { return nil }

func (d *Driver) GetSystemInfo(panelVersion string) sysops.SystemInfo {
	return sysops.SystemInfo{
		Hostname:     d.cfg.Hostname,
		OSName:       "AlmaLinux 9.5 (Dev Mock Mode)",
		Kernel:       "5.14.0-503.el9.x86_64",
		Uptime:       "up 14 days, 3 hours",
		LoadAvg:      "0.12 0.18 0.15",
		CPUCores:     runtime.NumCPU(),
		MemTotalMB:   8192,
		MemUsedMB:    1840,
		DiskTotalGB:  160.0,
		DiskUsedGB:   24.6,
		DiskPct:      15,
		PrimaryIP:    d.cfg.ServerIP,
		PHPInstalled: d.InstalledPHPVersions(),
		PanelVersion: panelVersion,
	}
}

func (d *Driver) CheckOSUpdates() ([]sysops.PackageUpdate, error) {
	return []sysops.PackageUpdate{
		{Name: "php83-php-fpm.x86_64", Version: "8.3.17-1.el9.remi", Repo: "remi-safe"},
		{Name: "nginx.x86_64", Version: "1:1.26.2-1.el9", Repo: "appstream"},
	}, nil
}

func (d *Driver) ApplyOSUpdates(securityOnly bool) (string, error) {
	return "All RPM packages upgraded cleanly (dev mock).", nil
}

func (d *Driver) ListDir(username, relPath string) ([]sysops.FileEntry, error) {
	base := d.UserHomeDir(username)
	_ = os.MkdirAll(base, 0755)
	target, err := auth.SafeJoin(base, relPath)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return nil, err
	}
	var out []sysops.FileEntry
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		childRel := strings.TrimPrefix(filepath.ToSlash(filepath.Join(relPath, e.Name())), "/")
		out = append(out, sysops.FileEntry{
			Name:    e.Name(),
			RelPath: childRel,
			IsDir:   e.IsDir(),
			Size:    info.Size(),
			Mode:    fmt.Sprintf("%04o", info.Mode().Perm()),
			ModTime: info.ModTime(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (d *Driver) ReadFile(username, relPath string) ([]byte, error) {
	target, err := auth.SafeJoin(d.UserHomeDir(username), relPath)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(target)
}

func (d *Driver) WriteFile(username, relPath string, data []byte) error {
	target, err := auth.SafeJoin(d.UserHomeDir(username), relPath)
	if err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Dir(target), 0755)
	return os.WriteFile(target, data, 0644)
}

func (d *Driver) MkDir(username, relPath string) error {
	target, err := auth.SafeJoin(d.UserHomeDir(username), relPath)
	if err != nil {
		return err
	}
	return os.MkdirAll(target, 0755)
}

func (d *Driver) DeletePath(username, relPath string) error {
	clean := strings.Trim(strings.ReplaceAll(relPath, "\\", "/"), "/")
	if clean == "" || clean == "." {
		return fmt.Errorf("cannot delete root")
	}
	target, err := auth.SafeJoin(d.UserHomeDir(username), relPath)
	if err != nil {
		return err
	}
	return os.RemoveAll(target)
}

func (d *Driver) ChmodPath(username, relPath string, mode uint32) error { return nil }
func (d *Driver) ProtectedDirHtpasswd(username, domainName, relPath, realm, authUser, authPass string) error {
	return nil
}
