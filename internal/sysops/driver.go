package sysops

import (
	"classicpanel/internal/store"
	"time"
)

type ServiceStatus struct {
	Name        string
	DisplayName string
	Active      bool
	SubState    string
	MemoryMB    float64
	Installed   bool
}

type SystemInfo struct {
	Hostname      string
	OSName        string
	Kernel        string
	Uptime        string
	LoadAvg       string
	CPUCores      int
	MemTotalMB    int64
	MemUsedMB     int64
	DiskTotalGB   float64
	DiskUsedGB    float64
	DiskPct       int
	PrimaryIP     string
	PHPInstalled  []string
	PanelVersion  string
}

type FileEntry struct {
	Name    string
	RelPath string
	IsDir   bool
	Size    int64
	Mode    string
	ModTime time.Time
}

type CgroupStats struct {
	Username       string
	LinuxUID       int
	MemoryMB       float64
	MemoryMaxMB    int
	CPUQuotaPct    int
	CPUThrottled   int64
	PidsCurrent    int
	TasksMax       int
	EntryProcesses int
	MemOOMKills    int64
	MemMaxEvents   int64
	PidsMaxEvents  int64
	IOReadMBs      int
	IOWriteMBs     int
	IOPSRead       int
	IOPSWrite      int
	IOReadBytes    int64
	IOWriteBytes   int64
	CageEnabled    bool
	DBMaxConns     int
	DBMaxQueriesHr int
	DBMaxStmtSec   int
}

type IsolationStatus struct {
	Engine           string
	CgroupsV2        bool
	SecureLinks      bool
	CloudLinuxNative bool
	CageUnitsActive  int
	NodeJSVersion    string
	PythonVersion    string
}

type AVStatus struct {
	ClamdInstalled  bool
	ClamdActive     bool
	ClamdMemoryMB   float64
	FreshclamActive bool
	RspamdMailAV    bool
	SignatureDate   string
}

type Fail2BanJail struct {
	Name            string
	Active          bool
	CurrentlyBanned int
	TotalBanned     int
	BannedIPs       []string
}

type FirewallStatus struct {
	FirewalldActive bool
	DefaultZone     string
	OpenPorts       []string
	RichRules       []string
	SynCookies      bool
	Fail2BanActive  bool
	Jails           []Fail2BanJail
}

type PackageUpdate struct {
	Name    string
	Version string
	Repo    string
}

// SystemDriver abstracts all host OS operations (AlmaLinux/Rocky 9 production vs. local dev mock).
type SystemDriver interface {
	// Users & quotas
	EnsureLinuxUser(username, password string, allowSSH bool) (uid int, err error)
	SetLinuxPassword(username, password string) error
	DeleteLinuxUser(username string, removeHome bool) error
	SetUserSuspended(username string, suspended bool) error
	GetUserDiskUsageMB(username string) (int64, error)
	UserHomeDir(username string) string

	// Webserver & Multi-PHP
	SyncDomainWeb(user *store.User, domain *store.Domain, subs []store.Subdomain, pointers []store.DomainPointer, redirects []store.SiteRedirect, protDirs []store.ProtectedDir, apps []store.WebApp) error
	RemoveDomainWeb(username, domainName string) error
	SyncPHPPool(user *store.User, phpVersion string) error
	SyncIsolatedPHPPool(user *store.User, phpVersion string, pkg *store.Package, phpCfg *store.UserPHPSettings) error
	InstalledPHPVersions() []string
	InstallPHPVersion(version string) (string, error)
	GetDomainLogs(domainName string, errorLog bool, lines int) (string, error)

	// SSL / ACME
	IssueLetsEncrypt(domain, email string, includeWWW, includeMail bool) (expiresAt string, err error)
	InstallCustomSSL(domain, certPEM, keyPEM, caPEM string) (expiresAt string, err error)
	IssuePanelSSL(hostname, email string) error

	// Databases (MariaDB)
	CreateDatabase(dbName, dbUser, dbPass string) error
	DropDatabase(dbName, dbUser string) error
	DumpDatabase(dbName, outputPath string) error
	RestoreDatabase(dbName, inputPath string) error
	GetDatabaseSizeMB(dbName string) float64

	// Mail (Postfix + Dovecot + Rspamd) & DKIM
	SyncMailConfig(domains []store.Domain, accounts []store.EmailAccount, forwarders []store.EmailForwarder) error
	EnsureDKIM(domain, selector string) (txtValue string, err error)
	SyncAutoresponder(domain, address, subject, body string, enabled bool) error

	// DNS (BIND 9)
	SyncDNSZone(domain string, records []store.DNSRecord, ns1, ns2, hostmaster string) error
	RemoveDNSZone(domain string) error
	RebuildDNSIndex(allDomains []string, slaveZones []string, masterIP string) error

	// FTP (Pure-FTPd)
	SyncFTPUser(username, password, homePath, systemUser string) error
	DeleteFTPUser(username string) error

	// Cronjobs
	SyncCronJobs(username string, jobs []store.CronJob) error

	// Pro Pack & CloudLinux-Equivalent Isolation: LVE cgroups v2, CageFS, MariaDB Governor, Valkey/Redis, Git, Node/Python Apps
	ApplyCgroupLimits(username string, uid int, pkg *store.Package) error
	GetCgroupStats(username string, uid int, pkg *store.Package) CgroupStats
	GetIsolationStatus() IsolationStatus
	EnforceKernelHardening() error
	ApplyMariaDBGovernor(dbUser string, pkg *store.Package) error
	SyncWebApp(user *store.User, app *store.WebApp, pkg *store.Package) error
	ControlWebApp(user *store.User, app *store.WebApp, action string) error
	DeleteWebAppUnit(user *store.User, appID int64) error
	ConfigureRedis(username string, enabled bool, maxMemoryMB int, password string) (socketPath string, status string, err error)
	EnsureGitDeployKey(username string) (pubKey string, err error)
	RunGitDeploy(username string, repo *store.GitRepo) (commitSHA, output string, err error)

	// Services, Firewall (CSF/IPS), Antivirus (ClamAV/Rspamd), System Info & OS Updates
	ListServices() []ServiceStatus
	ControlService(name, action string) error
	BlockIP(ip string) error
	UnblockIP(ip string) error
	GetAVStatus() AVStatus
	RunFreshclam() (string, error)
	SetRspamdMailAV(enabled bool) error
	ClamScanPath(targetPath string) (map[string]string, error)
	GetFirewallStatus() FirewallStatus
	SyncFirewallRules(rules []store.FirewallRule, adminIP string) error
	OpenFirewallPort(port, proto string) error
	CloseFirewallPort(port, proto string) error
	AllowIP(ip string) error
	DenyIP(ip string) error
	RemoveIPRule(ip, action string) error
	Fail2BanUnban(jail, ip string) error
	EnforceNetworkHardening() error
	GetSystemInfo(panelVersion string) SystemInfo
	CheckOSUpdates() ([]PackageUpdate, error)
	ApplyOSUpdates(securityOnly bool) (string, error)

	// Safe File Manager
	ListDir(username, relPath string) ([]FileEntry, error)
	ReadFile(username, relPath string) ([]byte, error)
	WriteFile(username, relPath string, data []byte) error
	MkDir(username, relPath string) error
	DeletePath(username, relPath string) error
	ChmodPath(username, relPath string, mode uint32) error
	ProtectedDirHtpasswd(username, domainName, relPath, realm, authUser, authPass string) error
}
