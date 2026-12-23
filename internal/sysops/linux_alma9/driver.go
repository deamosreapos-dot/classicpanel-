package linux_alma9

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"classicpanel/internal/auth"
	"classicpanel/internal/config"
	"classicpanel/internal/sysops"
)

const (
	apacheConfDir   = "/etc/httpd/conf.d/classicpanel"
	nginxConfDir    = "/etc/nginx/conf.d/classicpanel"
	sslDomainsDir   = "/etc/classicpanel/ssl/domains"
	mailConfDir     = "/etc/classicpanel/mail"
	valkeyConfDir   = "/etc/classicpanel/valkey"
	bindZonesDir    = "/var/named/classicpanel"
	bindIndexFile   = "/etc/named/classicpanel-zones.conf"
	mariadbCredFile = "/etc/classicpanel/mariadb.cnf"
	acmeWebroot     = "/var/www/acme-challenge"
	phpRunDir       = "/run/classicpanel"
)

// Driver implements sysops.SystemDriver for AlmaLinux / Rocky Linux 9 (and RHEL 9/10).
type Driver struct {
	cfg *config.Config
}

func New(cfg *config.Config) *Driver {
	return &Driver{cfg: cfg}
}

func (d *Driver) UserHomeDir(username string) string {
	return filepath.Join(d.cfg.HomeBaseDir, username)
}

func runCmd(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// --- Users & Quotas ---

func (d *Driver) EnsureLinuxUser(username, password string, allowSSH bool) (int, error) {
	if !auth.ValidUsername(username) {
		return 0, fmt.Errorf("invalid username: %s", username)
	}
	shell := "/sbin/nologin"
	if allowSSH {
		shell = "/bin/bash"
	}

	if u, err := user.Lookup(username); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		_, _ = runCmd("usermod", "-s", shell, username)
		_ = os.Chmod(d.UserHomeDir(username), 0711)
		_ = os.MkdirAll(filepath.Join(d.UserHomeDir(username), "domains"), 0711)
		_ = os.Chmod(filepath.Join(d.UserHomeDir(username), "domains"), 0711)
		userTmp := filepath.Join(d.UserHomeDir(username), "tmp")
		_ = os.MkdirAll(userTmp, 0750)
		_, _ = runCmd("chown", username+":"+username, userTmp)
		_, _ = runCmd("chcon", "-R", "-t", "httpd_sys_rw_content_t", userTmp)
		if password != "" {
			_ = d.SetLinuxPassword(username, password)
		}
		return uid, nil
	}

	homeDir := d.UserHomeDir(username)
	if out, err := runCmd("useradd", "-m", "-d", homeDir, "-s", shell, username); err != nil {
		return 0, fmt.Errorf("useradd failed: %v (%s)", err, out)
	}
	// Classic DirectAdmin home layout: /home/<user>/domains, backups, imap, tmp
	_ = os.MkdirAll(filepath.Join(homeDir, "domains"), 0711)
	for _, sub := range []string{"backups", "imap", ".ssh", "tmp"} {
		_ = os.MkdirAll(filepath.Join(homeDir, sub), 0750)
	}
	// Allow webserver (nginx/apache) to traverse homeDir -> domains -> public_html without listing
	_ = os.Chmod(homeDir, 0711)
	_ = os.Chmod(filepath.Join(homeDir, "domains"), 0711)
	_, _ = runCmd("chown", "-R", username+":"+username, homeDir)
	_, _ = runCmd("chcon", "-R", "-t", "httpd_sys_rw_content_t", filepath.Join(homeDir, "tmp"))

	if password != "" {
		if err := d.SetLinuxPassword(username, password); err != nil {
			return 0, err
		}
	}

	u, err := user.Lookup(username)
	if err != nil {
		return 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	return uid, nil
}

func (d *Driver) SetLinuxPassword(username, password string) error {
	if !auth.ValidUsername(username) {
		return fmt.Errorf("invalid username: %s", username)
	}
	cmd := exec.Command("chpasswd")
	cmd.Stdin = strings.NewReader(username + ":" + password + "\n")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("chpasswd failed: %v (%s)", err, out.String())
	}
	return nil
}

func (d *Driver) DeleteLinuxUser(username string, removeHome bool) error {
	if !auth.ValidUsername(username) || username == "admin" {
		return fmt.Errorf("refusing to delete protected user: %s", username)
	}
	args := []string{}
	if removeHome {
		args = append(args, "-r")
	}
	args = append(args, username)
	if out, err := runCmd("userdel", args...); err != nil {
		return fmt.Errorf("userdel failed: %v (%s)", err, out)
	}
	return nil
}

func (d *Driver) SetUserSuspended(username string, suspended bool) error {
	if !auth.ValidUsername(username) {
		return fmt.Errorf("invalid username")
	}
	if suspended {
		_, err := runCmd("usermod", "-L", username)
		return err
	}
	_, err := runCmd("usermod", "-U", username)
	return err
}

func (d *Driver) GetUserDiskUsageMB(username string) (int64, error) {
	homeDir := d.UserHomeDir(username)
	out, err := runCmd("du", "-sm", homeDir)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(out)
	if len(fields) == 0 {
		return 0, nil
	}
	return strconv.ParseInt(fields[0], 10, 64)
}

// --- Services, Firewall (BFM), System Info & OS Updates ---

var managedServices = []struct {
	unit    string
	display string
}{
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

func (d *Driver) ListServices() []sysops.ServiceStatus {
	var list []sysops.ServiceStatus
	for _, svc := range managedServices {
		out, err := runCmd("systemctl", "show", svc.unit, "--property=LoadState,ActiveState,SubState,MemoryCurrent", "--no-pager")
		st := sysops.ServiceStatus{
			Name:        svc.unit,
			DisplayName: svc.display,
		}
		if err == nil {
			for _, line := range strings.Split(out, "\n") {
				kv := strings.SplitN(line, "=", 2)
				if len(kv) != 2 {
					continue
				}
				switch kv[0] {
				case "LoadState":
					st.Installed = kv[1] == "loaded"
				case "ActiveState":
					st.Active = kv[1] == "active"
				case "SubState":
					st.SubState = kv[1]
				case "MemoryCurrent":
					if v, perr := strconv.ParseInt(kv[1], 10, 64); perr == nil && v > 0 && v < (1<<50) {
						st.MemoryMB = float64(v) / (1024 * 1024)
					}
				}
			}
		}
		list = append(list, st)
	}
	return list
}

func (d *Driver) ControlService(name, action string) error {
	allowed := false
	for _, svc := range managedServices {
		if svc.unit == name {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("service not in allowlist: %s", name)
	}
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		return fmt.Errorf("unsupported service action: %s", action)
	}
	if out, err := runCmd("systemctl", action, name); err != nil {
		return fmt.Errorf("systemctl %s %s: %v (%s)", action, name, err, out)
	}
	return nil
}

func (d *Driver) BlockIP(ip string) error {
	if !auth.ValidIP(ip) {
		return fmt.Errorf("invalid IP address: %s", ip)
	}
	family := "ipv4"
	if strings.Contains(ip, ":") {
		family = "ipv6"
	}
	rule := fmt.Sprintf("rule family='%s' source address='%s' reject", family, ip)
	_, _ = runCmd("firewall-cmd", "--permanent", "--add-rich-rule="+rule)
	_, err := runCmd("firewall-cmd", "--reload")
	return err
}

func (d *Driver) UnblockIP(ip string) error {
	if !auth.ValidIP(ip) {
		return fmt.Errorf("invalid IP address: %s", ip)
	}
	family := "ipv4"
	if strings.Contains(ip, ":") {
		family = "ipv6"
	}
	rule := fmt.Sprintf("rule family='%s' source address='%s' reject", family, ip)
	_, _ = runCmd("firewall-cmd", "--permanent", "--remove-rich-rule="+rule)
	_, err := runCmd("firewall-cmd", "--reload")
	return err
}

func (d *Driver) GetSystemInfo(panelVersion string) sysops.SystemInfo {
	host, _ := os.Hostname()
	info := sysops.SystemInfo{
		Hostname:     host,
		OSName:       readOSPrettyName(),
		Kernel:       readCmdSingle("uname", "-r"),
		Uptime:       readCmdSingle("uptime", "-p"),
		LoadAvg:      readLoadAvg(),
		CPUCores:     runtime.NumCPU(),
		PrimaryIP:    d.cfg.ServerIP,
		PHPInstalled: d.InstalledPHPVersions(),
		PanelVersion: panelVersion,
	}
	info.MemTotalMB, info.MemUsedMB = readMemInfoMB()
	info.DiskTotalGB, info.DiskUsedGB, info.DiskPct = readRootDiskGB()
	return info
}

func (d *Driver) CheckOSUpdates() ([]sysops.PackageUpdate, error) {
	// dnf check-update exits 100 when updates are available, 0 when up-to-date.
	cmd := exec.Command("dnf", "check-update", "-q")
	outBytes, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() != 100 {
		return nil, fmt.Errorf("dnf check-update failed: %v (%s)", err, string(outBytes))
	}
	var updates []sysops.PackageUpdate
	for _, line := range strings.Split(string(outBytes), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && !strings.HasPrefix(line, "Last metadata") && !strings.HasPrefix(line, "Obsoleting") {
			updates = append(updates, sysops.PackageUpdate{
				Name:    fields[0],
				Version: fields[1],
				Repo:    fields[2],
			})
		}
	}
	return updates, nil
}

func (d *Driver) ApplyOSUpdates(securityOnly bool) (string, error) {
	args := []string{"upgrade", "-y"}
	if securityOnly {
		args = append(args, "--security")
	}
	return runCmd("dnf", args...)
}

func readOSPrettyName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "AlmaLinux / Rocky Linux 9"
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
		}
	}
	return "Enterprise Linux 9"
}

func readCmdSingle(name string, args ...string) string {
	out, err := runCmd(name, args...)
	if err != nil {
		return "unknown"
	}
	return out
}

func readLoadAvg() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "0.00 0.00 0.00"
	}
	fields := strings.Fields(string(b))
	if len(fields) >= 3 {
		return strings.Join(fields[:3], " ")
	}
	return strings.TrimSpace(string(b))
}

func readMemInfoMB() (total, used int64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	var memTotal, memAvail int64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseInt(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			memTotal = val / 1024
		case "MemAvailable:":
			memAvail = val / 1024
		}
	}
	return memTotal, memTotal - memAvail
}

func readRootDiskGB() (totalGB, usedGB float64, pct int) {
	out, err := runCmd("df", "-Pm", "/")
	if err != nil {
		return 0, 0, 0
	}
	lines := strings.Split(out, "\n")
	if len(lines) < 2 {
		return 0, 0, 0
	}
	fields := strings.Fields(lines[1])
	if len(fields) < 5 {
		return 0, 0, 0
	}
	tMB, _ := strconv.ParseFloat(fields[1], 64)
	uMB, _ := strconv.ParseFloat(fields[2], 64)
	p, _ := strconv.Atoi(strings.TrimSuffix(fields[4], "%"))
	return tMB / 1024.0, uMB / 1024.0, p
}
