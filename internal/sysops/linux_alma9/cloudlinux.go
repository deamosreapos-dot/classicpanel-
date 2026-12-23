package linux_alma9

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
)

const (
	isolatedPHPConfDir = "/etc/classicpanel/php-fpm"
	webAppsConfDir     = "/etc/classicpanel/apps"
	sysctlHardening    = "/etc/sysctl.d/99-classicpanel-hardening.conf"
)

// SyncIsolatedPHPPool creates a dedicated per-user PHP-FPM systemd service pinned inside
// Slice=user-<uid>.slice (LVE cgroups v2 enforcement) with optional systemd CageFS mount/proc isolation
// and custom PHP Selector php.ini directives.
func (d *Driver) SyncIsolatedPHPPool(user *store.User, phpVersion string, pkg *store.Package, phpCfg *store.UserPHPSettings) error {
	if !auth.ValidUsername(user.Username) || !auth.ValidPHPVersion(phpVersion) {
		return fmt.Errorf("invalid user or PHP version")
	}
	short := phpShort(phpVersion)
	fpmBin := fmt.Sprintf("/opt/remi/php%s/root/usr/sbin/php-fpm", short)
	if !fileExists(fpmBin) {
		// Fall back to shared Remi pool if isolated binary path differs
		return d.SyncPHPPool(user, phpVersion)
	}

	_ = os.MkdirAll(phpRunDir, 0775)
	_, _ = runCmd("chown", "root:apache", phpRunDir)
	_ = os.Chmod(phpRunDir, os.ModeSticky|os.ModeSetgid|0775)
	_, _ = runCmd("chcon", "-t", "httpd_var_run_t", phpRunDir)

	_ = os.MkdirAll("/etc/classicpanel", 0755)
	_ = os.Chmod("/etc/classicpanel", 0755)
	_ = os.MkdirAll(isolatedPHPConfDir, 0755)
	_ = os.Chmod(isolatedPHPConfDir, 0755)
	homeDir := d.UserHomeDir(user.Username)
	userTmpDir := filepath.Join(homeDir, "tmp")
	_ = os.MkdirAll(userTmpDir, 0750)
	_, _ = runCmd("chown", user.Username+":"+user.Username, userTmpDir)
	_, _ = runCmd("chcon", "-R", "-t", "httpd_sys_rw_content_t", userTmpDir)

	maxChildren := 20
	cageEnabled := true
	if pkg != nil {
		if pkg.EntryProcesses > 0 {
			maxChildren = pkg.EntryProcesses
		}
		cageEnabled = pkg.CageEnabled
	}
	if phpCfg == nil {
		phpCfg = &store.UserPHPSettings{
			MemoryLimit:       "256M",
			UploadMaxFilesize: "64M",
			PostMaxSize:       "64M",
			MaxExecutionTime:  120,
			MaxInputVars:      3000,
			OPcacheEnabled:    true,
			DateTimezone:      "Europe/Amsterdam",
		}
	}

	sockPath := phpSocketPath(user.Username, phpVersion)
	pidPath := filepath.Join(homeDir, "tmp", fmt.Sprintf("php%s-fpm.pid", short))
	logPath := filepath.Join(homeDir, "tmp", fmt.Sprintf("php%s-fpm.log", short))

	dispErr := "off"
	if phpCfg.DisplayErrors {
		dispErr = "on"
	}
	opcacheOn := "0"
	if phpCfg.OPcacheEnabled {
		opcacheOn = "1"
	}

	var customLines strings.Builder
	for _, rawLine := range strings.Split(phpCfg.CustomINI, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) == 2 {
			k := strings.TrimSpace(kv[0])
			v := strings.TrimSpace(kv[1])
			if k != "" && !strings.ContainsAny(k, " \t[]\r\n") && !strings.ContainsAny(v, "\r\n") {
				customLines.WriteString(fmt.Sprintf("php_value[%s] = %s\n", k, v))
			}
		}
	}

	confText := fmt.Sprintf(`[global]
pid = %s
error_log = %s
daemonize = no

[%s]
user = %s
group = %s
listen = %s
listen.owner = %s
listen.group = apache
listen.mode = 0660
pm = ondemand
pm.max_children = %d
pm.process_idle_timeout = 30s
pm.max_requests = 500
php_admin_value[open_basedir] = %s:/tmp:/usr/share/pear
php_admin_value[upload_tmp_dir] = %s/tmp
php_admin_value[session.save_path] = %s/tmp
php_admin_value[memory_limit] = %s
php_admin_value[upload_max_filesize] = %s
php_admin_value[post_max_size] = %s
php_admin_value[max_execution_time] = %d
php_admin_value[max_input_vars] = %d
php_admin_value[date.timezone] = %s
php_admin_flag[display_errors] = %s
php_admin_value[opcache.enable] = %s
php_admin_flag[log_errors] = on
%s`,
		pidPath, logPath, user.Username, user.Username, user.Username, sockPath, user.Username,
		maxChildren, homeDir, homeDir, homeDir,
		sanitizeINIVal(phpCfg.MemoryLimit, "256M"),
		sanitizeINIVal(phpCfg.UploadMaxFilesize, "64M"),
		sanitizeINIVal(phpCfg.PostMaxSize, "64M"),
		phpCfg.MaxExecutionTime, phpCfg.MaxInputVars,
		sanitizeINIVal(phpCfg.DateTimezone, "Europe/Amsterdam"),
		dispErr, opcacheOn, customLines.String(),
	)

	confFile := filepath.Join(isolatedPHPConfDir, fmt.Sprintf("%s-php%s.conf", user.Username, short))
	if err := atomicWriteFile(confFile, []byte(confText), 0640); err != nil {
		return err
	}
	_, _ = runCmd("chown", "root:"+user.Username, confFile)

	// Build hardened CageFS-style systemd unit pinned to user-<uid>.slice
	sliceLine := ""
	if user.LinuxUID > 0 {
		sliceLine = fmt.Sprintf("Slice=user-%d.slice\n", user.LinuxUID)
	}
	cageLines := ""
	if cageEnabled {
		cageLines = fmt.Sprintf(`ProtectSystem=strict
ProtectHome=tmpfs
BindPaths=%s
ReadWritePaths=%s %s
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectProc=invisible
ProcSubset=pid
NoNewPrivileges=yes
RestrictSUIDSGID=yes
`, homeDir, homeDir, phpRunDir)
	}

	unitName := fmt.Sprintf("classicpanel-php-%s-%s.service", user.Username, short)
	unitText := fmt.Sprintf(`[Unit]
Description=ClassicPanel Isolated PHP %s FPM for %s (LVE + Cage)
After=network.target

[Service]
Type=simple
%sUser=%s
Group=%s
SupplementaryGroups=apache
ExecStart=%s --nodaemonize --fpm-config %s
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure
RestartSec=2
%s
[Install]
WantedBy=multi-user.target
`, phpVersion, user.Username, sliceLine, user.Username, user.Username, fpmBin, confFile, cageLines)

	unitPath := filepath.Join("/etc/systemd/system", unitName)
	if err := atomicWriteFile(unitPath, []byte(unitText), 0644); err != nil {
		return err
	}
	// Remove any legacy shared pool file to avoid socket collision
	_ = os.Remove(fmt.Sprintf("/etc/opt/remi/php%s/php-fpm.d/%s.conf", short, user.Username))

	_, _ = runCmd("systemctl", "daemon-reload")
	if out, err := runCmd("systemctl", "enable", "--now", unitName); err != nil {
		return fmt.Errorf("start isolated PHP unit %s: %v (%s)", unitName, err, out)
	}
	_, _ = runCmd("systemctl", "restart", unitName)
	return nil
}

// ApplyMariaDBGovernor enforces CloudLinux MySQL Governor-equivalent per-user database limits natively in MariaDB.
func (d *Driver) ApplyMariaDBGovernor(dbUser string, pkg *store.Package) error {
	if !auth.ValidDBIdent(dbUser) || pkg == nil {
		return nil
	}
	maxConns := pkg.DBMaxConns
	if maxConns < 0 {
		maxConns = 0
	}
	maxQueries := pkg.DBMaxQueriesHr
	if maxQueries < 0 {
		maxQueries = 0
	}
	maxStmt := pkg.DBMaxStmtSec
	if maxStmt < 0 {
		maxStmt = 0
	}
	sql := fmt.Sprintf(
		"ALTER USER IF EXISTS '%s'@'localhost' WITH MAX_USER_CONNECTIONS %d MAX_QUERIES_PER_HOUR %d MAX_STATEMENT_TIME %d;\nFLUSH PRIVILEGES;\n",
		dbUser, maxConns, maxQueries, maxStmt,
	)
	return execMariaDB(sql)
}

// SyncWebApp creates an isolated, cgroup-sliced systemd service for a user's Node.js or Python web application.
func (d *Driver) SyncWebApp(user *store.User, app *store.WebApp, pkg *store.Package) error {
	if !auth.ValidUsername(user.Username) || app == nil || app.Port < 1024 || app.Port > 65535 {
		return fmt.Errorf("invalid web app parameters")
	}
	if strings.ContainsAny(app.EntryCmd, "\r\n") || strings.TrimSpace(app.EntryCmd) == "" {
		return fmt.Errorf("invalid entry command")
	}
	homeDir := d.UserHomeDir(user.Username)
	workDir, err := auth.SafeJoin(homeDir, app.AppRoot)
	if err != nil {
		return err
	}
	_ = os.MkdirAll(workDir, 0755)
	_ = os.MkdirAll(webAppsConfDir, 0750)

	envFile := filepath.Join(webAppsConfDir, fmt.Sprintf("%s-app-%d.env", user.Username, app.ID))
	var envBuf strings.Builder
	envBuf.WriteString(fmt.Sprintf("PORT=%d\nHOST=127.0.0.1\nNODE_ENV=production\n", app.Port))
	for _, line := range strings.Split(app.EnvVars, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") && strings.Contains(line, "=") {
			envBuf.WriteString(line + "\n")
		}
	}
	if err := atomicWriteFile(envFile, []byte(envBuf.String()), 0640); err != nil {
		return err
	}
	_, _ = runCmd("chown", "root:"+user.Username, envFile)

	sliceLine := ""
	if user.LinuxUID > 0 {
		sliceLine = fmt.Sprintf("Slice=user-%d.slice\n", user.LinuxUID)
	}
	cageLines := ""
	if pkg == nil || pkg.CageEnabled {
		cageLines = fmt.Sprintf(`ProtectSystem=strict
ProtectHome=tmpfs
BindPaths=%s
ReadWritePaths=%s
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProcSubset=pid
NoNewPrivileges=yes
RestrictSUIDSGID=yes
`, homeDir, homeDir)
	}

	unitName := fmt.Sprintf("classicpanel-app-%s-%d.service", user.Username, app.ID)
	unitText := fmt.Sprintf(`[Unit]
Description=ClassicPanel %s App %s (%s)
After=network.target

[Service]
Type=simple
%sUser=%s
Group=%s
WorkingDirectory=%s
EnvironmentFile=%s
ExecStart=/bin/bash -lc %q
Restart=on-failure
RestartSec=3
%s
[Install]
WantedBy=multi-user.target
`, app.Runtime, app.Name, user.Username, sliceLine, user.Username, user.Username, workDir, envFile, app.EntryCmd, cageLines)

	if err := atomicWriteFile(filepath.Join("/etc/systemd/system", unitName), []byte(unitText), 0644); err != nil {
		return err
	}
	_, _ = runCmd("systemctl", "daemon-reload")
	if out, err := runCmd("systemctl", "enable", "--now", unitName); err != nil {
		return fmt.Errorf("start app %s failed: %s", unitName, out)
	}
	return nil
}

func (d *Driver) ControlWebApp(user *store.User, app *store.WebApp, action string) error {
	unitName := fmt.Sprintf("classicpanel-app-%s-%d.service", user.Username, app.ID)
	switch action {
	case "start", "stop", "restart":
		_, err := runCmd("systemctl", action, unitName)
		return err
	default:
		return fmt.Errorf("unsupported app action: %s", action)
	}
}

func (d *Driver) DeleteWebAppUnit(user *store.User, appID int64) error {
	unitName := fmt.Sprintf("classicpanel-app-%s-%d.service", user.Username, appID)
	_, _ = runCmd("systemctl", "disable", "--now", unitName)
	_ = os.Remove(filepath.Join("/etc/systemd/system", unitName))
	_ = os.Remove(filepath.Join(webAppsConfDir, fmt.Sprintf("%s-app-%d.env", user.Username, appID)))
	_, _ = runCmd("systemctl", "daemon-reload")
	return nil
}

// GetIsolationStatus inspects active Linux kernel isolation capabilities (cgroups v2, SecureLinks, Cage units, optional CloudLinux).
func (d *Driver) GetIsolationStatus() sysops.IsolationStatus {
	st := sysops.IsolationStatus{
		Engine:           "Native Linux Isolation (cgroups v2 + systemd CageFS + MariaDB Governor)",
		CgroupsV2:        fileExists("/sys/fs/cgroup/cgroup.controllers"),
		CloudLinuxNative: fileExists("/usr/sbin/lvectl"),
	}
	if st.CloudLinuxNative {
		st.Engine = "CloudLinux OS gedetecteerd (lvectl) + Native cgroups v2"
	}
	sym, _ := os.ReadFile("/proc/sys/fs/protected_symlinks")
	hard, _ := os.ReadFile("/proc/sys/fs/protected_hardlinks")
	st.SecureLinks = strings.TrimSpace(string(sym)) == "1" && strings.TrimSpace(string(hard)) == "1"

	if out, err := runCmd("systemctl", "list-units", "classicpanel-php-*.service", "--state=active", "--no-legend", "--no-pager"); err == nil && out != "" {
		st.CageUnitsActive = len(strings.Split(out, "\n"))
	}
	if out, err := runCmd("node", "-v"); err == nil {
		st.NodeJSVersion = out
	} else {
		st.NodeJSVersion = "niet geïnstalleerd"
	}
	if out, err := runCmd("python3", "--version"); err == nil {
		st.PythonVersion = out
	} else {
		st.PythonVersion = "niet geïnstalleerd"
	}
	return st
}

// EnforceKernelHardening applies CloudLinux SecureLinks-equivalent kernel sysctl protections.
func (d *Driver) EnforceKernelHardening() error {
	conf := `# ClassicPanel Native Kernel Hardening (SecureLinks equivalent)
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
kernel.kptr_restrict = 1
kernel.dmesg_restrict = 1
`
	if err := atomicWriteFile(sysctlHardening, []byte(conf), 0644); err != nil {
		return err
	}
	_, err := runCmd("sysctl", "--system")
	return err
}

func sanitizeINIVal(v, fallback string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, "\r\n;") {
		return fallback
	}
	return v
}

func readKeyValInt64(path, key string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == key {
			v, _ := strconv.ParseInt(fields[1], 10, 64)
			return v
		}
	}
	return 0
}

func readCgroupIOBytes(path string) (rbytes, wbytes int64) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		for _, tok := range strings.Fields(line) {
			if strings.HasPrefix(tok, "rbytes=") {
				v, _ := strconv.ParseInt(strings.TrimPrefix(tok, "rbytes="), 10, 64)
				rbytes += v
			} else if strings.HasPrefix(tok, "wbytes=") {
				v, _ := strconv.ParseInt(strings.TrimPrefix(tok, "wbytes="), 10, 64)
				wbytes += v
			}
		}
	}
	return rbytes, wbytes
}

func detectRootBlockDevice() string {
	out, err := runCmd("findmnt", "-no", "SOURCE", "/")
	if err != nil || out == "" {
		return ""
	}
	// Resolve mapper/partition to base block device path for systemd IOReadBandwidthMax
	if realDev, err := filepath.EvalSymlinks(out); err == nil {
		return realDev
	}
	return out
}
