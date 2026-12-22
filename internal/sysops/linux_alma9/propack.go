package linux_alma9

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
)

// --- Pure-FTPd ---

func (d *Driver) SyncFTPUser(username, password, homePath, systemUser string) error {
	if !auth.ValidUsername(systemUser) {
		return fmt.Errorf("invalid system user")
	}
	_ = os.MkdirAll(homePath, 0755)
	cmd := exec.Command("pure-pw", "useradd", username, "-u", systemUser, "-g", systemUser, "-d", homePath, "-m")
	cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		// If user already exists, update password + path
		cmd2 := exec.Command("pure-pw", "passwd", username, "-m")
		cmd2.Stdin = strings.NewReader(password + "\n" + password + "\n")
		if err2 := cmd2.Run(); err2 != nil {
			return fmt.Errorf("pure-pw failed: %v (%s)", err, out.String())
		}
	}
	_, _ = runCmd("pure-pw", "mkdb")
	return nil
}

func (d *Driver) DeleteFTPUser(username string) error {
	_, err := runCmd("pure-pw", "userdel", username, "-m")
	_, _ = runCmd("pure-pw", "mkdb")
	return err
}

// --- Cronjobs ---

func (d *Driver) SyncCronJobs(username string, jobs []store.CronJob) error {
	if !auth.ValidUsername(username) {
		return fmt.Errorf("invalid username")
	}
	var buf strings.Builder
	buf.WriteString("# Managed by ClassicPanel\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n")
	for _, j := range jobs {
		if !j.Enabled {
			continue
		}
		buf.WriteString(fmt.Sprintf("%s %s %s %s %s %s\n",
			j.Minute, j.Hour, j.DayOfMonth, j.Month, j.DayOfWeek, j.Command))
	}
	cronFile := filepath.Join("/var/spool/cron", username)
	if err := atomicWriteFile(cronFile, []byte(buf.String()), 0600); err != nil {
		return err
	}
	_, _ = runCmd("chown", username+":root", cronFile)
	return nil
}

// --- Pro Pack / CloudLinux LVE Equivalent: cgroups v2 (systemd user-<uid>.slice) ---

func (d *Driver) ApplyCgroupLimits(username string, uid int, pkg *store.Package) error {
	if uid <= 0 || pkg == nil {
		return nil
	}
	sliceName := fmt.Sprintf("user-%d.slice", uid)
	dropInDir := filepath.Join("/etc/systemd/system", sliceName+".d")
	if err := os.MkdirAll(dropInDir, 0755); err != nil {
		return err
	}
	rootDev := detectRootBlockDevice()
	var buf strings.Builder
	buf.WriteString("# Managed by ClassicPanel Native LVE (cgroups v2) Resource Manager\n[Slice]\nCPUAccounting=true\nMemoryAccounting=true\nTasksAccounting=true\nIOAccounting=true\n")
	if pkg.CPUQuotaPct > 0 {
		buf.WriteString(fmt.Sprintf("CPUQuota=%d%%\n", pkg.CPUQuotaPct))
	}
	if pkg.MemoryMaxMB > 0 {
		softMB := (pkg.MemoryMaxMB * 85) / 100
		if softMB < 64 {
			softMB = pkg.MemoryMaxMB
		}
		buf.WriteString(fmt.Sprintf("MemoryHigh=%dM\nMemoryMax=%dM\nMemorySwapMax=0\n", softMB, pkg.MemoryMaxMB))
	}
	if pkg.TasksMax > 0 {
		buf.WriteString(fmt.Sprintf("TasksMax=%d\n", pkg.TasksMax))
	}
	if rootDev != "" {
		if pkg.IOReadMBs > 0 {
			buf.WriteString(fmt.Sprintf("IOReadBandwidthMax=%s %dM\n", rootDev, pkg.IOReadMBs))
		}
		if pkg.IOWriteMBs > 0 {
			buf.WriteString(fmt.Sprintf("IOWriteBandwidthMax=%s %dM\n", rootDev, pkg.IOWriteMBs))
		}
		if pkg.IOPSRead > 0 {
			buf.WriteString(fmt.Sprintf("IOReadIOPSMax=%s %d\n", rootDev, pkg.IOPSRead))
		}
		if pkg.IOPSWrite > 0 {
			buf.WriteString(fmt.Sprintf("IOWriteIOPSMax=%s %d\n", rootDev, pkg.IOPSWrite))
		}
	}
	if err := atomicWriteFile(filepath.Join(dropInDir, "50-classicpanel.conf"), []byte(buf.String()), 0644); err != nil {
		return err
	}
	_, _ = runCmd("systemctl", "daemon-reload")
	props := []string{"set-property", sliceName}
	if pkg.CPUQuotaPct > 0 {
		props = append(props, fmt.Sprintf("CPUQuota=%d%%", pkg.CPUQuotaPct))
	}
	if pkg.MemoryMaxMB > 0 {
		props = append(props, fmt.Sprintf("MemoryMax=%dM", pkg.MemoryMaxMB))
	}
	if pkg.TasksMax > 0 {
		props = append(props, fmt.Sprintf("TasksMax=%d", pkg.TasksMax))
	}
	if len(props) > 2 {
		_, _ = runCmd("systemctl", props...)
	}
	_ = username
	return nil
}

func (d *Driver) GetCgroupStats(username string, uid int, pkg *store.Package) sysops.CgroupStats {
	st := sysops.CgroupStats{
		Username: username,
		LinuxUID: uid,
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
	if uid <= 0 {
		return st
	}
	cgDir := fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice", uid)
	if b, err := os.ReadFile(filepath.Join(cgDir, "memory.current")); err == nil {
		if v, perr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); perr == nil {
			st.MemoryMB = float64(v) / (1024 * 1024)
		}
	}
	if b, err := os.ReadFile(filepath.Join(cgDir, "pids.current")); err == nil {
		if v, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil {
			st.PidsCurrent = v
		}
	}
	st.CPUThrottled = readKeyValInt64(filepath.Join(cgDir, "cpu.stat"), "nr_throttled")
	st.MemOOMKills = readKeyValInt64(filepath.Join(cgDir, "memory.events"), "oom_kill")
	st.MemMaxEvents = readKeyValInt64(filepath.Join(cgDir, "memory.events"), "max")
	st.PidsMaxEvents = readKeyValInt64(filepath.Join(cgDir, "pids.events"), "max")
	st.IOReadBytes, st.IOWriteBytes = readCgroupIOBytes(filepath.Join(cgDir, "io.stat"))
	return st
}

// --- Pro Pack: Per-User Valkey / Redis (Unix socket isolated) ---

func (d *Driver) ConfigureRedis(username string, enabled bool, maxMemoryMB int, password string) (string, string, error) {
	if !auth.ValidUsername(username) {
		return "", "stopped", fmt.Errorf("invalid username")
	}
	if maxMemoryMB <= 0 {
		maxMemoryMB = 128
	}
	redisDir := filepath.Join(d.UserHomeDir(username), ".redis")
	sockPath := filepath.Join(redisDir, "redis.sock")
	unitName := fmt.Sprintf("valkey-user@%s.service", username)

	if !enabled {
		_, _ = runCmd("systemctl", "disable", "--now", unitName)
		return sockPath, "stopped", nil
	}

	_ = os.MkdirAll(redisDir, 0750)
	_, _ = runCmd("chown", username+":"+username, redisDir)

	conf := fmt.Sprintf(`# Managed by ClassicPanel for user %s
port 0
unixsocket %s
unixsocketperm 770
daemonize no
supervised systemd
dir %s
maxmemory %dmb
maxmemory-policy allkeys-lru
save ""
appendonly no
`, username, sockPath, redisDir, maxMemoryMB)
	if password != "" {
		conf += fmt.Sprintf("requirepass %s\n", password)
	}
	confPath := filepath.Join(valkeyConfDir, username+".conf")
	if err := atomicWriteFile(confPath, []byte(conf), 0640); err != nil {
		return sockPath, "error", err
	}
	_, _ = runCmd("chown", "root:"+username, confPath)
	if out, err := runCmd("systemctl", "enable", "--now", unitName); err != nil {
		return sockPath, "error", fmt.Errorf("start %s failed: %s", unitName, out)
	}
	_, _ = runCmd("systemctl", "restart", unitName)
	return sockPath, "running", nil
}

// --- Pro Pack: Git Deployment ---

func (d *Driver) EnsureGitDeployKey(username string) (string, error) {
	if !auth.ValidUsername(username) {
		return "", fmt.Errorf("invalid username")
	}
	sshDir := filepath.Join(d.UserHomeDir(username), ".ssh")
	keyFile := filepath.Join(sshDir, "classicpanel_deploy")
	pubFile := keyFile + ".pub"
	if b, err := os.ReadFile(pubFile); err == nil {
		return strings.TrimSpace(string(b)), nil
	}
	_ = os.MkdirAll(sshDir, 0700)
	if out, err := runCmd("ssh-keygen", "-t", "ed25519", "-N", "", "-C", "classicpanel-deploy@"+username, "-f", keyFile); err != nil {
		return "", fmt.Errorf("ssh-keygen failed: %s", out)
	}
	_, _ = runCmd("chown", "-R", username+":"+username, sshDir)
	_ = os.Chmod(keyFile, 0600)
	b, err := os.ReadFile(pubFile)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (d *Driver) RunGitDeploy(username string, repo *store.GitRepo) (string, string, error) {
	if !auth.ValidUsername(username) || !auth.ValidGitURL(repo.RepoURL) || !auth.ValidGitBranch(repo.Branch) {
		return "", "", fmt.Errorf("invalid git repository parameters")
	}
	safePath, err := auth.SafeJoin(d.UserHomeDir(username), repo.DeployPath)
	if err != nil {
		return "", "", err
	}
	keyFile := filepath.Join(d.UserHomeDir(username), ".ssh", "classicpanel_deploy")
	sshEnv := fmt.Sprintf("GIT_SSH_COMMAND=ssh -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new", keyFile)

	var logBuf strings.Builder
	gitDir := filepath.Join(safePath, ".git")
	if _, statErr := os.Stat(gitDir); os.IsNotExist(statErr) {
		_ = os.MkdirAll(filepath.Dir(safePath), 0755)
		_, _ = runCmd("chown", username+":"+username, filepath.Dir(safePath))
		cmd := exec.Command("runuser", "-u", username, "--", "git", "clone", "-b", repo.Branch, "--single-branch", repo.RepoURL, safePath)
		cmd.Env = append(os.Environ(), sshEnv)
		out, cerr := cmd.CombinedOutput()
		logBuf.Write(out)
		if cerr != nil {
			return "", logBuf.String(), fmt.Errorf("git clone failed: %w", cerr)
		}
	} else {
		cmdFetch := exec.Command("runuser", "-u", username, "--", "git", "-C", safePath, "fetch", "origin", repo.Branch)
		cmdFetch.Env = append(os.Environ(), sshEnv)
		out, ferr := cmdFetch.CombinedOutput()
		logBuf.Write(out)
		if ferr != nil {
			return "", logBuf.String(), fmt.Errorf("git fetch failed: %w", ferr)
		}
		cmdReset := exec.Command("runuser", "-u", username, "--", "git", "-C", safePath, "reset", "--hard", "origin/"+repo.Branch)
		out2, rerr := cmdReset.CombinedOutput()
		logBuf.Write(out2)
		if rerr != nil {
			return "", logBuf.String(), fmt.Errorf("git reset failed: %w", rerr)
		}
	}

	commitCmd := exec.Command("runuser", "-u", username, "--", "git", "-C", safePath, "rev-parse", "--short", "HEAD")
	commitBytes, _ := commitCmd.CombinedOutput()
	commitSHA := strings.TrimSpace(string(commitBytes))

	if strings.TrimSpace(repo.PostDeployCmd) != "" {
		postCmd := exec.Command("runuser", "-u", username, "--", "/bin/bash", "-lc", repo.PostDeployCmd)
		postCmd.Dir = safePath
		outPost, perr := postCmd.CombinedOutput()
		logBuf.WriteString("\n--- Post-Deploy ---\n")
		logBuf.Write(outPost)
		if perr != nil {
			return commitSHA, logBuf.String(), fmt.Errorf("post-deploy command failed: %w", perr)
		}
	}

	return commitSHA, logBuf.String(), nil
}
