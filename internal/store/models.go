package store

import "time"

const (
	RoleAdmin    = "admin"
	RoleReseller = "reseller"
	RoleUser     = "user"
)

type User struct {
	ID              int64
	Username        string
	PasswordHash    string
	Email           string
	Role            string // admin, reseller, user
	CreatorID       int64
	PackageID       int64
	PackageName     string
	Suspended       bool
	SuspendReason   string
	IPAddress       string
	TOTPSecret      string
	TOTPEnabled     bool
	DiskUsedMB      int64
	BandwidthUsedMB int64
	LinuxUID        int
	CreatedAt       time.Time
}

type Package struct {
	ID            int64
	OwnerID       int64
	Name          string
	Type          string // user, reseller
	DiskQuotaMB   int64  // 0 = unlimited
	BandwidthMB   int64  // 0 = unlimited
	MaxDomains    int    // 0 = unlimited
	MaxSubdomains int
	MaxEmails     int
	MaxDatabases  int
	MaxFTP        int
	MaxPointers   int
	AllowSSL      bool
	AllowPHP      bool
	AllowSSH      bool
	AllowDNS      bool
	AllowCron     bool
	AllowGit      bool
	AllowRedis    bool
	CPUQuotaPct    int // cgroups v2 CPUQuota (e.g. 100 = 1 core, 0 = unlimited)
	MemoryMaxMB    int // cgroups v2 MemoryMax in MB (0 = unlimited)
	TasksMax       int // cgroups v2 TasksMax / NPROC (0 = unlimited)
	EntryProcesses int // Max concurrent PHP-FPM children / HTTP entry processes (LVE EP)
	IOReadMBs      int // cgroups v2 IOReadBandwidthMax MB/s (0 = unlimited)
	IOWriteMBs     int // cgroups v2 IOWriteBandwidthMax MB/s (0 = unlimited)
	IOPSRead       int // cgroups v2 IOReadIOPSMax (0 = unlimited)
	IOPSWrite      int // cgroups v2 IOWriteIOPSMax (0 = unlimited)
	CageEnabled    bool // systemd mount/proc CageFS-style isolation
	DBMaxConns     int // MariaDB Governor MAX_USER_CONNECTIONS
	DBMaxQueriesHr int // MariaDB Governor MAX_QUERIES_PER_HOUR
	DBMaxStmtSec   int // MariaDB Governor MAX_STATEMENT_TIME seconds
	RedisMaxMB     int // max memory for per-user Valkey/Redis instance
	CreatedAt      time.Time
}

type IPAddress struct {
	ID          int64
	IP          string
	Netmask     string
	Status      string // server, shared, free, owned
	ResellerID  int64
	OwnerUserID int64
	Nameserver  string
	CreatedAt   time.Time
}

type Domain struct {
	ID           int64
	UserID       int64
	Username     string
	Name         string
	DocRoot      string
	PHPVersion   string
	WebStack     string // nginx_apache, apache, nginx
	SSLEnabled   bool
	ForceSSL     bool
	SSLProvider  string // none, letsencrypt, custom
	SSLExpiresAt string
	CustomNginx  string
	CustomApache string
	DKIMPublic   string
	DKIMSelector string
	Suspended    bool
	CreatedAt    time.Time
}

type Subdomain struct {
	ID         int64
	DomainID   int64
	Name       string
	DocRoot    string
	PHPVersion string
	CreatedAt  time.Time
}

type DomainPointer struct {
	ID           int64
	DomainID     int64
	SourceDomain string
	IsAlias      bool
	CreatedAt    time.Time
}

type SiteRedirect struct {
	ID         int64
	DomainID   int64
	LocalPath  string
	TargetURL  string
	StatusCode int
	CreatedAt  time.Time
}

type Database struct {
	ID        int64
	UserID    int64
	Name      string
	DBUser    string
	SizeMB    float64
	CreatedAt time.Time
}

type EmailAccount struct {
	ID           int64
	DomainID     int64
	UserID       int64
	LocalPart    string
	Address      string
	PasswordHash string
	QuotaMB      int64
	UsedMB       int64
	Suspended    bool
	CreatedAt    time.Time
}

type EmailForwarder struct {
	ID          int64
	DomainID    int64
	Source      string
	Destination string
	CreatedAt   time.Time
}

type EmailAutoresponder struct {
	ID        int64
	DomainID  int64
	Address   string
	Subject   string
	Body      string
	Enabled   bool
	CreatedAt time.Time
}

type DNSRecord struct {
	ID       int64
	DomainID int64
	Name     string
	Type     string // A, AAAA, CNAME, MX, TXT, NS, SRV, CAA, PTR
	Value    string
	TTL      int
	Priority int
}

type FTPAccount struct {
	ID        int64
	UserID    int64
	Username  string
	HomePath  string
	Suspended bool
	CreatedAt time.Time
}

type CronJob struct {
	ID         int64
	UserID     int64
	Minute     string
	Hour       string
	DayOfMonth string
	Month      string
	DayOfWeek  string
	Command    string
	Enabled    bool
	CreatedAt  time.Time
}

type GitRepo struct {
	ID            int64
	DomainID      int64
	UserID        int64
	Name          string
	RepoURL       string
	Branch        string
	DeployPath    string
	PostDeployCmd string
	WebhookSecret string
	DeployKeyPub  string
	LastCommit    string
	LastStatus    string
	LastDeployAt  string
	CreatedAt     time.Time
}

type RedisInstance struct {
	ID          int64
	UserID      int64
	Enabled     bool
	SocketPath  string
	MaxMemoryMB int
	Password    string
	Status      string
	UpdatedAt   time.Time
}

type ClusterNode struct {
	ID         int64
	Name       string
	Host       string
	Port       int
	APIKey     string
	SyncDNS    bool
	ReceiveDNS bool
	LastSyncAt string
	LastStatus string
	CreatedAt  time.Time
}

type BackupJob struct {
	ID          int64
	OwnerID     int64
	Scope       string // admin, reseller, user
	TargetUsers string // "all" or comma-separated usernames
	Destination string // local, sftp, s3
	DestPath    string
	Schedule    string // cron expression or "manual"
	Status      string
	LastRunAt   string
	LastFile    string
	LastLog     string
	CreatedAt   time.Time
}

type LoginKey struct {
	ID            int64
	UserID        int64
	Name          string
	KeyHash       string
	KeyPrefix     string
	AllowedScopes string // "*" or comma-separated scopes
	AllowedIPs    string // "*" or comma-separated CIDRs/IPs
	ExpiresAt     string
	UsesRemaining int // -1 = unlimited
	CreatedAt     time.Time
}

type Session struct {
	Token           string
	UserID          int64
	ImpersonatingID int64
	ActiveLevel     string // admin, reseller, user
	ActiveDomainID  int64
	CSRFToken       string
	IPAddress       string
	UserAgent       string
	ExpiresAt       time.Time
}

type BruteForceEvent struct {
	ID       int64
	IP       string
	Service  string
	Username string
	Attempts int
	Blocked  bool
	LastSeen time.Time
}

type AuditLog struct {
	ID        int64
	ActorID   int64
	ActorName string
	Action    string
	Target    string
	IP        string
	Details   string
	CreatedAt time.Time
}

type UsageSummary struct {
	DiskUsedMB      int64
	DiskQuotaMB     int64
	BandwidthUsedMB int64
	BandwidthMaxMB  int64
	Domains         int
	MaxDomains      int
	Subdomains      int
	MaxSubdomains   int
	Emails          int
	MaxEmails       int
	Databases       int
	MaxDatabases    int
	FTPAccounts     int
	MaxFTP          int
	CPUQuotaPct     int
	MemoryMaxMB     int
	TasksMax        int
}

type ProtectedDir struct {
	ID       int64
	DomainID int64
	RelPath  string
	Realm    string
	Username string
}

// UserPHPSettings holds CloudLinux PHP Selector-style per-user php.ini overrides.
type UserPHPSettings struct {
	UserID            int64
	MemoryLimit       string
	UploadMaxFilesize string
	PostMaxSize       string
	MaxExecutionTime  int
	MaxInputVars      int
	DisplayErrors     bool
	OPcacheEnabled    bool
	DateTimezone      string
	CustomINI         string
}

// WebApp represents a managed Node.js or Python application (CloudLinux App Selector equivalent).
type WebApp struct {
	ID         int64
	UserID     int64
	DomainID   int64
	Name       string
	Runtime    string // "nodejs" or "python"
	AppRoot    string // relative inside user home
	EntryCmd   string // e.g. "npm start" or "gunicorn app:app --bind 127.0.0.1:3001"
	Port       int    // local loopback port proxied by Nginx
	BaseURI    string // e.g. "/" or "/app"
	EnvVars    string // KEY=VAL lines
	Status     string // running, stopped, error
	CreatedAt  time.Time
}

// ResourceSnapshot stores periodic LVE-equivalent cgroups v2 metrics & fault counts.
type ResourceSnapshot struct {
	ID            int64
	UserID        int64
	Username      string
	MemoryMB      float64
	PidsCurrent   int
	CPUThrottled  int64
	MemOOMKills   int64
	MemMaxEvents  int64
	PidsMaxEvents int64
	IOReadBytes   int64
	IOWriteBytes  int64
	RecordedAt    time.Time
}

// AVFinding represents a detected malware/webshell/virus threat.
type AVFinding struct {
	ID             int64
	UserID         int64
	Username       string
	FilePath       string
	SHA256         string
	Engine         string // "clamav" or "heuristic"
	ThreatName     string
	Snippet        string
	Status         string // detected, quarantined, restored, deleted, whitelisted
	QuarantinePath string
	OrigMode       uint32
	FoundAt        time.Time
}

type AVWhitelist struct {
	ID          int64
	SHA256      string
	PathPattern string
	Note        string
	CreatedAt   time.Time
}

type AVScan struct {
	ID           int64
	Scope        string // server, user, file
	TargetUser   string
	ScanType     string // quick, full, upload
	FilesScanned int
	ThreatsFound int
	Status       string // running, completed, error
	Log          string
	StartedAt    time.Time
	FinishedAt   string
}

// FirewallRule stores managed CSF-equivalent firewalld/nftables rules.
type FirewallRule struct {
	ID        int64
	Direction string // in, out
	Action    string // allow, deny
	Proto     string // tcp, udp, all
	Port      string // e.g. "22", "8080", "35000-35999", "" for IP-level rule
	SourceIP  string // IPv4/IPv6/CIDR or "" for port-only rule
	Comment   string
	ExpiresAt string // RFC3339 or "" for permanent
	CreatedAt time.Time
}

// InstalledApp represents a 1-click installed web application (Installatron equivalent).
type InstalledApp struct {
	ID           int64
	UserID       int64
	DomainID     int64
	DomainName   string
	AppType      string // wordpress, woocommerce, joomla
	Version      string
	SiteTitle    string
	SiteURL      string
	AdminURL     string
	AdminUser    string
	AdminEmail   string
	InstallPath  string // absolute path e.g. /home/user/domains/site/public_html
	SubPath      string // relative URL path e.g. "" or "blog" or "staging"
	DBName       string
	DBUser       string
	TablePrefix  string
	Locale       string // nl_NL, en_US
	AutoUpdate   bool
	Status       string // installed, updating, error
	LastAction   string
	CreatedAt    time.Time
}
