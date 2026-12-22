package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// Store manages all persistent ClassicPanel state in SQLite (WAL mode).
type Store struct {
	db *sql.DB
}

// Open initializes the SQLite database and applies the schema.
func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0750); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS packages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_id INTEGER NOT NULL DEFAULT 1,
	name TEXT NOT NULL UNIQUE,
	type TEXT NOT NULL DEFAULT 'user',
	disk_quota_mb INTEGER NOT NULL DEFAULT 5120,
	bandwidth_mb INTEGER NOT NULL DEFAULT 51200,
	max_domains INTEGER NOT NULL DEFAULT 10,
	max_subdomains INTEGER NOT NULL DEFAULT 50,
	max_emails INTEGER NOT NULL DEFAULT 50,
	max_databases INTEGER NOT NULL DEFAULT 10,
	max_ftp INTEGER NOT NULL DEFAULT 10,
	max_pointers INTEGER NOT NULL DEFAULT 10,
	allow_ssl INTEGER NOT NULL DEFAULT 1,
	allow_php INTEGER NOT NULL DEFAULT 1,
	allow_ssh INTEGER NOT NULL DEFAULT 0,
	allow_dns INTEGER NOT NULL DEFAULT 1,
	allow_cron INTEGER NOT NULL DEFAULT 1,
	allow_git INTEGER NOT NULL DEFAULT 1,
	allow_redis INTEGER NOT NULL DEFAULT 1,
	cpu_quota_pct INTEGER NOT NULL DEFAULT 200,
	memory_max_mb INTEGER NOT NULL DEFAULT 2048,
	tasks_max INTEGER NOT NULL DEFAULT 128,
	entry_processes INTEGER NOT NULL DEFAULT 20,
	io_read_mbs INTEGER NOT NULL DEFAULT 0,
	io_write_mbs INTEGER NOT NULL DEFAULT 0,
	iops_read INTEGER NOT NULL DEFAULT 0,
	iops_write INTEGER NOT NULL DEFAULT 0,
	cage_enabled INTEGER NOT NULL DEFAULT 1,
	db_max_conns INTEGER NOT NULL DEFAULT 30,
	db_max_queries_hr INTEGER NOT NULL DEFAULT 0,
	db_max_stmt_sec INTEGER NOT NULL DEFAULT 60,
	redis_max_mb INTEGER NOT NULL DEFAULT 128,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	email TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT 'user',
	creator_id INTEGER NOT NULL DEFAULT 1,
	package_id INTEGER NOT NULL DEFAULT 0,
	suspended INTEGER NOT NULL DEFAULT 0,
	suspend_reason TEXT NOT NULL DEFAULT '',
	ip_address TEXT NOT NULL DEFAULT '',
	totp_secret TEXT NOT NULL DEFAULT '',
	totp_enabled INTEGER NOT NULL DEFAULT 0,
	disk_used_mb INTEGER NOT NULL DEFAULT 0,
	bandwidth_used_mb INTEGER NOT NULL DEFAULT 0,
	linux_uid INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ip_addresses (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ip TEXT NOT NULL UNIQUE,
	netmask TEXT NOT NULL DEFAULT '255.255.255.0',
	status TEXT NOT NULL DEFAULT 'server',
	reseller_id INTEGER NOT NULL DEFAULT 1,
	owner_user_id INTEGER NOT NULL DEFAULT 0,
	nameserver TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS domains (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL UNIQUE,
	doc_root TEXT NOT NULL,
	php_version TEXT NOT NULL DEFAULT '8.3',
	web_stack TEXT NOT NULL DEFAULT 'nginx_apache',
	ssl_enabled INTEGER NOT NULL DEFAULT 0,
	force_ssl INTEGER NOT NULL DEFAULT 0,
	ssl_provider TEXT NOT NULL DEFAULT 'none',
	ssl_expires_at TEXT NOT NULL DEFAULT '',
	custom_nginx TEXT NOT NULL DEFAULT '',
	custom_apache TEXT NOT NULL DEFAULT '',
	dkim_public TEXT NOT NULL DEFAULT '',
	dkim_selector TEXT NOT NULL DEFAULT 'x',
	suspended INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS subdomains (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	doc_root TEXT NOT NULL,
	php_version TEXT NOT NULL DEFAULT '8.3',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(domain_id, name)
);

CREATE TABLE IF NOT EXISTS domain_pointers (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	source_domain TEXT NOT NULL UNIQUE,
	is_alias INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS site_redirects (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	local_path TEXT NOT NULL,
	target_url TEXT NOT NULL,
	status_code INTEGER NOT NULL DEFAULT 301,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS databases (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL UNIQUE,
	db_user TEXT NOT NULL,
	size_mb REAL NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS email_accounts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	local_part TEXT NOT NULL,
	address TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	quota_mb INTEGER NOT NULL DEFAULT 512,
	used_mb INTEGER NOT NULL DEFAULT 0,
	suspended INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS email_forwarders (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	source TEXT NOT NULL,
	destination TEXT NOT NULL,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(domain_id, source)
);

CREATE TABLE IF NOT EXISTS email_autoresponders (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	address TEXT NOT NULL UNIQUE,
	subject TEXT NOT NULL,
	body TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS dns_records (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	type TEXT NOT NULL,
	value TEXT NOT NULL,
	ttl INTEGER NOT NULL DEFAULT 3600,
	priority INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ftp_accounts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	username TEXT NOT NULL UNIQUE,
	home_path TEXT NOT NULL,
	suspended INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cron_jobs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	minute TEXT NOT NULL DEFAULT '0',
	hour TEXT NOT NULL DEFAULT '*',
	day_of_month TEXT NOT NULL DEFAULT '*',
	month TEXT NOT NULL DEFAULT '*',
	day_of_week TEXT NOT NULL DEFAULT '*',
	command TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS git_repos (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	repo_url TEXT NOT NULL,
	branch TEXT NOT NULL DEFAULT 'main',
	deploy_path TEXT NOT NULL,
	post_deploy_cmd TEXT NOT NULL DEFAULT '',
	webhook_secret TEXT NOT NULL DEFAULT '',
	deploy_key_pub TEXT NOT NULL DEFAULT '',
	last_commit TEXT NOT NULL DEFAULT '',
	last_status TEXT NOT NULL DEFAULT 'idle',
	last_deploy_at TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS redis_instances (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
	enabled INTEGER NOT NULL DEFAULT 0,
	socket_path TEXT NOT NULL DEFAULT '',
	max_memory_mb INTEGER NOT NULL DEFAULT 128,
	password TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'stopped',
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cluster_nodes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	host TEXT NOT NULL UNIQUE,
	port INTEGER NOT NULL DEFAULT 2222,
	api_key TEXT NOT NULL,
	sync_dns INTEGER NOT NULL DEFAULT 1,
	receive_dns INTEGER NOT NULL DEFAULT 0,
	last_sync_at TEXT NOT NULL DEFAULT '',
	last_status TEXT NOT NULL DEFAULT 'pending',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS backup_jobs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	scope TEXT NOT NULL DEFAULT 'admin',
	target_users TEXT NOT NULL DEFAULT 'all',
	destination TEXT NOT NULL DEFAULT 'local',
	dest_path TEXT NOT NULL,
	schedule TEXT NOT NULL DEFAULT 'manual',
	status TEXT NOT NULL DEFAULT 'idle',
	last_run_at TEXT NOT NULL DEFAULT '',
	last_file TEXT NOT NULL DEFAULT '',
	last_log TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS login_keys (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	key_hash TEXT NOT NULL UNIQUE,
	key_prefix TEXT NOT NULL,
	allowed_scopes TEXT NOT NULL DEFAULT '*',
	allowed_ips TEXT NOT NULL DEFAULT '*',
	expires_at TEXT NOT NULL DEFAULT '',
	uses_remaining INTEGER NOT NULL DEFAULT -1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sessions (
	token TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	impersonating_id INTEGER NOT NULL DEFAULT 0,
	active_level TEXT NOT NULL DEFAULT 'user',
	active_domain_id INTEGER NOT NULL DEFAULT 0,
	csrf_token TEXT NOT NULL,
	ip_address TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	expires_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS brute_force_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ip TEXT NOT NULL,
	service TEXT NOT NULL,
	username TEXT NOT NULL DEFAULT '',
	attempts INTEGER NOT NULL DEFAULT 1,
	blocked INTEGER NOT NULL DEFAULT 0,
	last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(ip, service)
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor_id INTEGER NOT NULL DEFAULT 0,
	actor_name TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	ip TEXT NOT NULL DEFAULT '',
	details TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS protected_dirs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	rel_path TEXT NOT NULL,
	realm TEXT NOT NULL DEFAULT 'Protected Area',
	username TEXT NOT NULL,
	UNIQUE(domain_id, rel_path, username)
);

CREATE TABLE IF NOT EXISTS php_settings (
	user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
	memory_limit TEXT NOT NULL DEFAULT '256M',
	upload_max_filesize TEXT NOT NULL DEFAULT '64M',
	post_max_size TEXT NOT NULL DEFAULT '64M',
	max_execution_time INTEGER NOT NULL DEFAULT 120,
	max_input_vars INTEGER NOT NULL DEFAULT 3000,
	display_errors INTEGER NOT NULL DEFAULT 0,
	opcache_enabled INTEGER NOT NULL DEFAULT 1,
	date_timezone TEXT NOT NULL DEFAULT 'Europe/Amsterdam',
	custom_ini TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS web_apps (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	runtime TEXT NOT NULL DEFAULT 'nodejs',
	app_root TEXT NOT NULL,
	entry_cmd TEXT NOT NULL,
	port INTEGER NOT NULL UNIQUE,
	base_uri TEXT NOT NULL DEFAULT '/',
	env_vars TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'stopped',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS resource_snapshots (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	username TEXT NOT NULL,
	memory_mb REAL NOT NULL DEFAULT 0,
	pids_current INTEGER NOT NULL DEFAULT 0,
	cpu_throttled INTEGER NOT NULL DEFAULT 0,
	mem_oom_kills INTEGER NOT NULL DEFAULT 0,
	mem_max_events INTEGER NOT NULL DEFAULT 0,
	pids_max_events INTEGER NOT NULL DEFAULT 0,
	io_read_bytes INTEGER NOT NULL DEFAULT 0,
	io_write_bytes INTEGER NOT NULL DEFAULT 0,
	recorded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_res_snap_user_time ON resource_snapshots(user_id, recorded_at);

CREATE TABLE IF NOT EXISTS av_findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL DEFAULT 0,
	username TEXT NOT NULL DEFAULT '',
	file_path TEXT NOT NULL,
	sha256 TEXT NOT NULL DEFAULT '',
	engine TEXT NOT NULL DEFAULT 'heuristic',
	threat_name TEXT NOT NULL,
	snippet TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'detected',
	quarantine_path TEXT NOT NULL DEFAULT '',
	orig_mode INTEGER NOT NULL DEFAULT 420,
	found_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS av_whitelist (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	sha256 TEXT NOT NULL UNIQUE,
	path_pattern TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS av_scans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	scope TEXT NOT NULL DEFAULT 'server',
	target_user TEXT NOT NULL DEFAULT 'all',
	scan_type TEXT NOT NULL DEFAULT 'quick',
	files_scanned INTEGER NOT NULL DEFAULT 0,
	threats_found INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'completed',
	log TEXT NOT NULL DEFAULT '',
	started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	finished_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS firewall_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	direction TEXT NOT NULL DEFAULT 'in',
	action TEXT NOT NULL DEFAULT 'allow',
	proto TEXT NOT NULL DEFAULT 'tcp',
	port TEXT NOT NULL DEFAULT '',
	source_ip TEXT NOT NULL DEFAULT '',
	comment TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS installed_apps (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
	domain_name TEXT NOT NULL,
	app_type TEXT NOT NULL DEFAULT 'wordpress',
	version TEXT NOT NULL DEFAULT '',
	site_title TEXT NOT NULL DEFAULT '',
	site_url TEXT NOT NULL,
	admin_url TEXT NOT NULL,
	admin_user TEXT NOT NULL,
	admin_email TEXT NOT NULL DEFAULT '',
	install_path TEXT NOT NULL,
	sub_path TEXT NOT NULL DEFAULT '',
	db_name TEXT NOT NULL DEFAULT '',
	db_user TEXT NOT NULL DEFAULT '',
	table_prefix TEXT NOT NULL DEFAULT 'wp_',
	locale TEXT NOT NULL DEFAULT 'nl_NL',
	auto_update INTEGER NOT NULL DEFAULT 1,
	status TEXT NOT NULL DEFAULT 'installed',
	last_action TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Forward-compatible column upgrades for existing databases
	alters := []string{
		`ALTER TABLE packages ADD COLUMN entry_processes INTEGER NOT NULL DEFAULT 20`,
		`ALTER TABLE packages ADD COLUMN iops_read INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE packages ADD COLUMN iops_write INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE packages ADD COLUMN cage_enabled INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE packages ADD COLUMN db_max_conns INTEGER NOT NULL DEFAULT 30`,
		`ALTER TABLE packages ADD COLUMN db_max_queries_hr INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE packages ADD COLUMN db_max_stmt_sec INTEGER NOT NULL DEFAULT 60`,
	}
	for _, stmt := range alters {
		_, _ = s.db.Exec(stmt)
	}
	return nil
}

// --- Settings ---

func (s *Store) GetSetting(key, fallback string) string {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if err != nil {
		return fallback
	}
	return val
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// --- Packages ---

func (s *Store) CreatePackage(p *Package) (int64, error) {
	res, err := s.db.Exec(`
		INSERT INTO packages (
			owner_id, name, type, disk_quota_mb, bandwidth_mb,
			max_domains, max_subdomains, max_emails, max_databases, max_ftp, max_pointers,
			allow_ssl, allow_php, allow_ssh, allow_dns, allow_cron, allow_git, allow_redis,
			cpu_quota_pct, memory_max_mb, tasks_max, entry_processes,
			io_read_mbs, io_write_mbs, iops_read, iops_write,
			cage_enabled, db_max_conns, db_max_queries_hr, db_max_stmt_sec, redis_max_mb
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.OwnerID, p.Name, p.Type, p.DiskQuotaMB, p.BandwidthMB,
		p.MaxDomains, p.MaxSubdomains, p.MaxEmails, p.MaxDatabases, p.MaxFTP, p.MaxPointers,
		boolInt(p.AllowSSL), boolInt(p.AllowPHP), boolInt(p.AllowSSH), boolInt(p.AllowDNS),
		boolInt(p.AllowCron), boolInt(p.AllowGit), boolInt(p.AllowRedis),
		p.CPUQuotaPct, p.MemoryMaxMB, p.TasksMax, p.EntryProcesses,
		p.IOReadMBs, p.IOWriteMBs, p.IOPSRead, p.IOPSWrite,
		boolInt(p.CageEnabled), p.DBMaxConns, p.DBMaxQueriesHr, p.DBMaxStmtSec, p.RedisMaxMB,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdatePackage(p *Package) error {
	_, err := s.db.Exec(`
		UPDATE packages SET
			name=?, type=?, disk_quota_mb=?, bandwidth_mb=?,
			max_domains=?, max_subdomains=?, max_emails=?, max_databases=?, max_ftp=?, max_pointers=?,
			allow_ssl=?, allow_php=?, allow_ssh=?, allow_dns=?, allow_cron=?, allow_git=?, allow_redis=?,
			cpu_quota_pct=?, memory_max_mb=?, tasks_max=?, entry_processes=?,
			io_read_mbs=?, io_write_mbs=?, iops_read=?, iops_write=?,
			cage_enabled=?, db_max_conns=?, db_max_queries_hr=?, db_max_stmt_sec=?, redis_max_mb=?
		WHERE id=?`,
		p.Name, p.Type, p.DiskQuotaMB, p.BandwidthMB,
		p.MaxDomains, p.MaxSubdomains, p.MaxEmails, p.MaxDatabases, p.MaxFTP, p.MaxPointers,
		boolInt(p.AllowSSL), boolInt(p.AllowPHP), boolInt(p.AllowSSH), boolInt(p.AllowDNS),
		boolInt(p.AllowCron), boolInt(p.AllowGit), boolInt(p.AllowRedis),
		p.CPUQuotaPct, p.MemoryMaxMB, p.TasksMax, p.EntryProcesses,
		p.IOReadMBs, p.IOWriteMBs, p.IOPSRead, p.IOPSWrite,
		boolInt(p.CageEnabled), p.DBMaxConns, p.DBMaxQueriesHr, p.DBMaxStmtSec, p.RedisMaxMB,
		p.ID,
	)
	return err
}

func (s *Store) DeletePackage(id int64) error {
	_, err := s.db.Exec(`DELETE FROM packages WHERE id=?`, id)
	return err
}

const packageSelectCols = `id, owner_id, name, type, disk_quota_mb, bandwidth_mb,
	max_domains, max_subdomains, max_emails, max_databases, max_ftp, max_pointers,
	allow_ssl, allow_php, allow_ssh, allow_dns, allow_cron, allow_git, allow_redis,
	cpu_quota_pct, memory_max_mb, tasks_max, entry_processes,
	io_read_mbs, io_write_mbs, iops_read, iops_write,
	cage_enabled, db_max_conns, db_max_queries_hr, db_max_stmt_sec, redis_max_mb, created_at`

func (s *Store) GetPackageByID(id int64) (*Package, error) {
	row := s.db.QueryRow(`SELECT `+packageSelectCols+` FROM packages WHERE id=?`, id)
	return scanPackage(row)
}

func (s *Store) ListPackages(pkgType string) ([]Package, error) {
	var rows *sql.Rows
	var err error
	if pkgType == "" {
		rows, err = s.db.Query(`SELECT ` + packageSelectCols + ` FROM packages ORDER BY type, name`)
	} else {
		rows, err = s.db.Query(`SELECT `+packageSelectCols+` FROM packages WHERE type=? ORDER BY name`, pkgType)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Package
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

type scanner interface {
	Scan(dest ...any) error
}

func scanPackage(sc scanner) (*Package, error) {
	var p Package
	var ssl, php, ssh, dns, cron, git, redis, cage int
	err := sc.Scan(
		&p.ID, &p.OwnerID, &p.Name, &p.Type, &p.DiskQuotaMB, &p.BandwidthMB,
		&p.MaxDomains, &p.MaxSubdomains, &p.MaxEmails, &p.MaxDatabases, &p.MaxFTP, &p.MaxPointers,
		&ssl, &php, &ssh, &dns, &cron, &git, &redis,
		&p.CPUQuotaPct, &p.MemoryMaxMB, &p.TasksMax, &p.EntryProcesses,
		&p.IOReadMBs, &p.IOWriteMBs, &p.IOPSRead, &p.IOPSWrite,
		&cage, &p.DBMaxConns, &p.DBMaxQueriesHr, &p.DBMaxStmtSec, &p.RedisMaxMB, &p.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	p.AllowSSL = ssl != 0
	p.AllowPHP = php != 0
	p.AllowSSH = ssh != 0
	p.AllowDNS = dns != 0
	p.AllowCron = cron != 0
	p.AllowGit = git != 0
	p.AllowRedis = redis != 0
	p.CageEnabled = cage != 0
	return &p, nil
}

// --- Users ---

func (s *Store) CreateUser(u *User) (int64, error) {
	res, err := s.db.Exec(`
		INSERT INTO users (username, password_hash, email, role, creator_id, package_id, suspended, suspend_reason, ip_address, linux_uid)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		u.Username, u.PasswordHash, u.Email, u.Role, u.CreatorID, u.PackageID,
		boolInt(u.Suspended), u.SuspendReason, u.IPAddress, u.LinuxUID,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) GetUserByID(id int64) (*User, error) {
	row := s.db.QueryRow(`SELECT u.id, u.username, u.password_hash, u.email, u.role, u.creator_id,
		u.package_id, COALESCE(p.name, 'Unlimited'), u.suspended, u.suspend_reason, u.ip_address,
		u.totp_secret, u.totp_enabled, u.disk_used_mb, u.bandwidth_used_mb, u.linux_uid, u.created_at
		FROM users u LEFT JOIN packages p ON p.id = u.package_id WHERE u.id=?`, id)
	return scanUser(row)
}

func (s *Store) GetUserByUsername(username string) (*User, error) {
	row := s.db.QueryRow(`SELECT u.id, u.username, u.password_hash, u.email, u.role, u.creator_id,
		u.package_id, COALESCE(p.name, 'Unlimited'), u.suspended, u.suspend_reason, u.ip_address,
		u.totp_secret, u.totp_enabled, u.disk_used_mb, u.bandwidth_used_mb, u.linux_uid, u.created_at
		FROM users u LEFT JOIN packages p ON p.id = u.package_id WHERE u.username=?`, username)
	return scanUser(row)
}

func (s *Store) ListUsers(role string, creatorID int64) ([]User, error) {
	query := `SELECT u.id, u.username, u.password_hash, u.email, u.role, u.creator_id,
		u.package_id, COALESCE(p.name, 'Unlimited'), u.suspended, u.suspend_reason, u.ip_address,
		u.totp_secret, u.totp_enabled, u.disk_used_mb, u.bandwidth_used_mb, u.linux_uid, u.created_at
		FROM users u LEFT JOIN packages p ON p.id = u.package_id WHERE 1=1`
	var args []any
	if role != "" {
		query += ` AND u.role = ?`
		args = append(args, role)
	}
	if creatorID > 0 {
		query += ` AND u.creator_id = ?`
		args = append(args, creatorID)
	}
	query += ` ORDER BY u.role, u.username`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUserPassword(userID int64, hash string) error {
	_, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, hash, userID)
	return err
}

func (s *Store) SetUserSuspended(userID int64, suspended bool, reason string) error {
	_, err := s.db.Exec(`UPDATE users SET suspended=?, suspend_reason=? WHERE id=?`, boolInt(suspended), reason, userID)
	return err
}

func (s *Store) UpdateUserPackageAndEmail(userID int64, packageID int64, email, ip string) error {
	_, err := s.db.Exec(`UPDATE users SET package_id=?, email=?, ip_address=? WHERE id=?`, packageID, email, ip, userID)
	return err
}

func (s *Store) UpdateUserTOTP(userID int64, secret string, enabled bool) error {
	_, err := s.db.Exec(`UPDATE users SET totp_secret=?, totp_enabled=? WHERE id=?`, secret, boolInt(enabled), userID)
	return err
}

func (s *Store) UpdateUserUsage(userID int64, diskMB, bwMB int64) error {
	_, err := s.db.Exec(`UPDATE users SET disk_used_mb=?, bandwidth_used_mb=? WHERE id=?`, diskMB, bwMB, userID)
	return err
}

func (s *Store) DeleteUser(userID int64) error {
	_, err := s.db.Exec(`DELETE FROM users WHERE id=?`, userID)
	return err
}

func (s *Store) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func scanUser(sc scanner) (*User, error) {
	var u User
	var susp, totp int
	err := sc.Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.Email, &u.Role, &u.CreatorID,
		&u.PackageID, &u.PackageName, &susp, &u.SuspendReason, &u.IPAddress,
		&u.TOTPSecret, &totp, &u.DiskUsedMB, &u.BandwidthUsedMB, &u.LinuxUID, &u.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	u.Suspended = susp != 0
	u.TOTPEnabled = totp != 0
	return &u, nil
}

// --- Usage summary ---

func (s *Store) GetUsageSummary(userID int64) (*UsageSummary, error) {
	u, err := s.GetUserByID(userID)
	if err != nil {
		return nil, err
	}
	out := &UsageSummary{
		DiskUsedMB:      u.DiskUsedMB,
		BandwidthUsedMB: u.BandwidthUsedMB,
	}
	if u.PackageID > 0 {
		if pkg, err := s.GetPackageByID(u.PackageID); err == nil {
			out.DiskQuotaMB = pkg.DiskQuotaMB
			out.BandwidthMaxMB = pkg.BandwidthMB
			out.MaxDomains = pkg.MaxDomains
			out.MaxSubdomains = pkg.MaxSubdomains
			out.MaxEmails = pkg.MaxEmails
			out.MaxDatabases = pkg.MaxDatabases
			out.MaxFTP = pkg.MaxFTP
			out.CPUQuotaPct = pkg.CPUQuotaPct
			out.MemoryMaxMB = pkg.MemoryMaxMB
			out.TasksMax = pkg.TasksMax
		}
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM domains WHERE user_id=?`, userID).Scan(&out.Domains)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM subdomains s JOIN domains d ON d.id=s.domain_id WHERE d.user_id=?`, userID).Scan(&out.Subdomains)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM email_accounts WHERE user_id=?`, userID).Scan(&out.Emails)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM databases WHERE user_id=?`, userID).Scan(&out.Databases)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM ftp_accounts WHERE user_id=?`, userID).Scan(&out.FTPAccounts)
	return out, nil
}

// --- IPs ---

func (s *Store) CreateIP(ip *IPAddress) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO ip_addresses (ip, netmask, status, reseller_id, owner_user_id, nameserver) VALUES (?,?,?,?,?,?)`,
		ip.IP, ip.Netmask, ip.Status, ip.ResellerID, ip.OwnerUserID, ip.Nameserver)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListIPs() ([]IPAddress, error) {
	rows, err := s.db.Query(`SELECT id, ip, netmask, status, reseller_id, owner_user_id, nameserver, created_at FROM ip_addresses ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IPAddress
	for rows.Next() {
		var ip IPAddress
		if err := rows.Scan(&ip.ID, &ip.IP, &ip.Netmask, &ip.Status, &ip.ResellerID, &ip.OwnerUserID, &ip.Nameserver, &ip.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

func (s *Store) DeleteIP(id int64) error {
	_, err := s.db.Exec(`DELETE FROM ip_addresses WHERE id=? AND status != 'server'`, id)
	return err
}

// --- Domains ---

func (s *Store) CreateDomain(d *Domain) (int64, error) {
	res, err := s.db.Exec(`
		INSERT INTO domains (user_id, name, doc_root, php_version, web_stack, ssl_enabled, force_ssl, ssl_provider, dkim_selector)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		d.UserID, d.Name, d.DocRoot, d.PHPVersion, d.WebStack, boolInt(d.SSLEnabled), boolInt(d.ForceSSL), d.SSLProvider, d.DKIMSelector,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) GetDomainByID(id int64) (*Domain, error) {
	row := s.db.QueryRow(`SELECT d.id, d.user_id, u.username, d.name, d.doc_root, d.php_version, d.web_stack,
		d.ssl_enabled, d.force_ssl, d.ssl_provider, d.ssl_expires_at, d.custom_nginx, d.custom_apache,
		d.dkim_public, d.dkim_selector, d.suspended, d.created_at
		FROM domains d JOIN users u ON u.id = d.user_id WHERE d.id=?`, id)
	return scanDomain(row)
}

func (s *Store) GetDomainByName(name string) (*Domain, error) {
	row := s.db.QueryRow(`SELECT d.id, d.user_id, u.username, d.name, d.doc_root, d.php_version, d.web_stack,
		d.ssl_enabled, d.force_ssl, d.ssl_provider, d.ssl_expires_at, d.custom_nginx, d.custom_apache,
		d.dkim_public, d.dkim_selector, d.suspended, d.created_at
		FROM domains d JOIN users u ON u.id = d.user_id WHERE d.name=?`, name)
	return scanDomain(row)
}

func (s *Store) ListDomainsByUser(userID int64) ([]Domain, error) {
	rows, err := s.db.Query(`SELECT d.id, d.user_id, u.username, d.name, d.doc_root, d.php_version, d.web_stack,
		d.ssl_enabled, d.force_ssl, d.ssl_provider, d.ssl_expires_at, d.custom_nginx, d.custom_apache,
		d.dkim_public, d.dkim_selector, d.suspended, d.created_at
		FROM domains d JOIN users u ON u.id = d.user_id WHERE d.user_id=? ORDER BY d.name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (s *Store) ListAllDomains() ([]Domain, error) {
	rows, err := s.db.Query(`SELECT d.id, d.user_id, u.username, d.name, d.doc_root, d.php_version, d.web_stack,
		d.ssl_enabled, d.force_ssl, d.ssl_provider, d.ssl_expires_at, d.custom_nginx, d.custom_apache,
		d.dkim_public, d.dkim_selector, d.suspended, d.created_at
		FROM domains d JOIN users u ON u.id = d.user_id ORDER BY d.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (s *Store) UpdateDomainWeb(domainID int64, phpVersion, webStack string, sslEnabled, forceSSL bool, sslProvider, sslExpires string) error {
	_, err := s.db.Exec(`UPDATE domains SET php_version=?, web_stack=?, ssl_enabled=?, force_ssl=?, ssl_provider=?, ssl_expires_at=? WHERE id=?`,
		phpVersion, webStack, boolInt(sslEnabled), boolInt(forceSSL), sslProvider, sslExpires, domainID)
	return err
}

func (s *Store) UpdateDomainCustomConfig(domainID int64, customNginx, customApache string) error {
	_, err := s.db.Exec(`UPDATE domains SET custom_nginx=?, custom_apache=? WHERE id=?`, customNginx, customApache, domainID)
	return err
}

func (s *Store) UpdateDomainDKIM(domainID int64, selector, pubKey string) error {
	_, err := s.db.Exec(`UPDATE domains SET dkim_selector=?, dkim_public=? WHERE id=?`, selector, pubKey, domainID)
	return err
}

func (s *Store) DeleteDomain(id int64) error {
	_, err := s.db.Exec(`DELETE FROM domains WHERE id=?`, id)
	return err
}

func scanDomain(sc scanner) (*Domain, error) {
	var d Domain
	var ssl, force, susp int
	err := sc.Scan(
		&d.ID, &d.UserID, &d.Username, &d.Name, &d.DocRoot, &d.PHPVersion, &d.WebStack,
		&ssl, &force, &d.SSLProvider, &d.SSLExpiresAt, &d.CustomNginx, &d.CustomApache,
		&d.DKIMPublic, &d.DKIMSelector, &susp, &d.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	d.SSLEnabled = ssl != 0
	d.ForceSSL = force != 0
	d.Suspended = susp != 0
	return &d, nil
}

// --- Subdomains, Pointers, Redirects, ProtectedDirs ---

func (s *Store) CreateSubdomain(sub *Subdomain) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO subdomains (domain_id, name, doc_root, php_version) VALUES (?,?,?,?)`,
		sub.DomainID, sub.Name, sub.DocRoot, sub.PHPVersion)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListSubdomains(domainID int64) ([]Subdomain, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, name, doc_root, php_version, created_at FROM subdomains WHERE domain_id=? ORDER BY name`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subdomain
	for rows.Next() {
		var sub Subdomain
		if err := rows.Scan(&sub.ID, &sub.DomainID, &sub.Name, &sub.DocRoot, &sub.PHPVersion, &sub.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSubdomain(id, domainID int64) error {
	_, err := s.db.Exec(`DELETE FROM subdomains WHERE id=? AND domain_id=?`, id, domainID)
	return err
}

func (s *Store) CreatePointer(p *DomainPointer) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO domain_pointers (domain_id, source_domain, is_alias) VALUES (?,?,?)`,
		p.DomainID, p.SourceDomain, boolInt(p.IsAlias))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListPointers(domainID int64) ([]DomainPointer, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, source_domain, is_alias, created_at FROM domain_pointers WHERE domain_id=? ORDER BY source_domain`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DomainPointer
	for rows.Next() {
		var p DomainPointer
		var alias int
		if err := rows.Scan(&p.ID, &p.DomainID, &p.SourceDomain, &alias, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.IsAlias = alias != 0
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeletePointer(id, domainID int64) error {
	_, err := s.db.Exec(`DELETE FROM domain_pointers WHERE id=? AND domain_id=?`, id, domainID)
	return err
}

func (s *Store) CreateRedirect(r *SiteRedirect) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO site_redirects (domain_id, local_path, target_url, status_code) VALUES (?,?,?,?)`,
		r.DomainID, r.LocalPath, r.TargetURL, r.StatusCode)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListRedirects(domainID int64) ([]SiteRedirect, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, local_path, target_url, status_code, created_at FROM site_redirects WHERE domain_id=? ORDER BY local_path`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteRedirect
	for rows.Next() {
		var r SiteRedirect
		if err := rows.Scan(&r.ID, &r.DomainID, &r.LocalPath, &r.TargetURL, &r.StatusCode, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteRedirect(id, domainID int64) error {
	_, err := s.db.Exec(`DELETE FROM site_redirects WHERE id=? AND domain_id=?`, id, domainID)
	return err
}

func (s *Store) CreateProtectedDir(pd *ProtectedDir) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO protected_dirs (domain_id, rel_path, realm, username) VALUES (?,?,?,?)`,
		pd.DomainID, pd.RelPath, pd.Realm, pd.Username)
	return err
}

func (s *Store) ListProtectedDirs(domainID int64) ([]ProtectedDir, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, rel_path, realm, username FROM protected_dirs WHERE domain_id=? ORDER BY rel_path`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProtectedDir
	for rows.Next() {
		var p ProtectedDir
		if err := rows.Scan(&p.ID, &p.DomainID, &p.RelPath, &p.Realm, &p.Username); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeleteProtectedDir(id, domainID int64) error {
	_, err := s.db.Exec(`DELETE FROM protected_dirs WHERE id=? AND domain_id=?`, id, domainID)
	return err
}

// --- Databases ---

func (s *Store) CreateDatabase(d *Database) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO databases (user_id, name, db_user, size_mb) VALUES (?,?,?,?)`,
		d.UserID, d.Name, d.DBUser, d.SizeMB)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListDatabases(userID int64) ([]Database, error) {
	rows, err := s.db.Query(`SELECT id, user_id, name, db_user, size_mb, created_at FROM databases WHERE user_id=? ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Database
	for rows.Next() {
		var d Database
		if err := rows.Scan(&d.ID, &d.UserID, &d.Name, &d.DBUser, &d.SizeMB, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetDatabaseByID(id, userID int64) (*Database, error) {
	var d Database
	err := s.db.QueryRow(`SELECT id, user_id, name, db_user, size_mb, created_at FROM databases WHERE id=? AND user_id=?`, id, userID).
		Scan(&d.ID, &d.UserID, &d.Name, &d.DBUser, &d.SizeMB, &d.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *Store) DeleteDatabase(id, userID int64) error {
	_, err := s.db.Exec(`DELETE FROM databases WHERE id=? AND user_id=?`, id, userID)
	return err
}

// --- Email ---

func (s *Store) CreateEmailAccount(e *EmailAccount) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO email_accounts (domain_id, user_id, local_part, address, password_hash, quota_mb) VALUES (?,?,?,?,?,?)`,
		e.DomainID, e.UserID, e.LocalPart, e.Address, e.PasswordHash, e.QuotaMB)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListEmailAccounts(domainID int64) ([]EmailAccount, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, user_id, local_part, address, password_hash, quota_mb, used_mb, suspended, created_at
		FROM email_accounts WHERE domain_id=? ORDER BY local_part`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EmailAccount
	for rows.Next() {
		var e EmailAccount
		var susp int
		if err := rows.Scan(&e.ID, &e.DomainID, &e.UserID, &e.LocalPart, &e.Address, &e.PasswordHash, &e.QuotaMB, &e.UsedMB, &susp, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Suspended = susp != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListAllEmailAccounts() ([]EmailAccount, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, user_id, local_part, address, password_hash, quota_mb, used_mb, suspended, created_at
		FROM email_accounts ORDER BY address`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EmailAccount
	for rows.Next() {
		var e EmailAccount
		var susp int
		if err := rows.Scan(&e.ID, &e.DomainID, &e.UserID, &e.LocalPart, &e.Address, &e.PasswordHash, &e.QuotaMB, &e.UsedMB, &susp, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Suspended = susp != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) DeleteEmailAccount(id, domainID int64) error {
	_, err := s.db.Exec(`DELETE FROM email_accounts WHERE id=? AND domain_id=?`, id, domainID)
	return err
}

func (s *Store) CreateForwarder(f *EmailForwarder) (int64, error) {
	res, err := s.db.Exec(`INSERT OR REPLACE INTO email_forwarders (domain_id, source, destination) VALUES (?,?,?)`,
		f.DomainID, f.Source, f.Destination)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListForwarders(domainID int64) ([]EmailForwarder, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, source, destination, created_at FROM email_forwarders WHERE domain_id=? ORDER BY source`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EmailForwarder
	for rows.Next() {
		var f EmailForwarder
		if err := rows.Scan(&f.ID, &f.DomainID, &f.Source, &f.Destination, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) ListAllForwarders() ([]EmailForwarder, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, source, destination, created_at FROM email_forwarders ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EmailForwarder
	for rows.Next() {
		var f EmailForwarder
		if err := rows.Scan(&f.ID, &f.DomainID, &f.Source, &f.Destination, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) DeleteForwarder(id, domainID int64) error {
	_, err := s.db.Exec(`DELETE FROM email_forwarders WHERE id=? AND domain_id=?`, id, domainID)
	return err
}

func (s *Store) UpsertAutoresponder(a *EmailAutoresponder) error {
	_, err := s.db.Exec(`INSERT INTO email_autoresponders (domain_id, address, subject, body, enabled) VALUES (?,?,?,?,?)
		ON CONFLICT(address) DO UPDATE SET subject=excluded.subject, body=excluded.body, enabled=excluded.enabled`,
		a.DomainID, a.Address, a.Subject, a.Body, boolInt(a.Enabled))
	return err
}

func (s *Store) ListAutoresponders(domainID int64) ([]EmailAutoresponder, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, address, subject, body, enabled, created_at FROM email_autoresponders WHERE domain_id=? ORDER BY address`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EmailAutoresponder
	for rows.Next() {
		var a EmailAutoresponder
		var en int
		if err := rows.Scan(&a.ID, &a.DomainID, &a.Address, &a.Subject, &a.Body, &en, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.Enabled = en != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAutoresponder(id, domainID int64) error {
	_, err := s.db.Exec(`DELETE FROM email_autoresponders WHERE id=? AND domain_id=?`, id, domainID)
	return err
}

// --- DNS ---

func (s *Store) CreateDNSRecord(r *DNSRecord) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO dns_records (domain_id, name, type, value, ttl, priority) VALUES (?,?,?,?,?,?)`,
		r.DomainID, r.Name, r.Type, r.Value, r.TTL, r.Priority)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListDNSRecords(domainID int64) ([]DNSRecord, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, name, type, value, ttl, priority FROM dns_records WHERE domain_id=? ORDER BY type, name`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSRecord
	for rows.Next() {
		var r DNSRecord
		if err := rows.Scan(&r.ID, &r.DomainID, &r.Name, &r.Type, &r.Value, &r.TTL, &r.Priority); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteDNSRecord(id, domainID int64) error {
	_, err := s.db.Exec(`DELETE FROM dns_records WHERE id=? AND domain_id=?`, id, domainID)
	return err
}

func (s *Store) ReplaceDNSRecords(domainID int64, records []DNSRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM dns_records WHERE domain_id=?`, domainID); err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, r := range records {
		if _, err := tx.Exec(`INSERT INTO dns_records (domain_id, name, type, value, ttl, priority) VALUES (?,?,?,?,?,?)`,
			domainID, r.Name, r.Type, r.Value, r.TTL, r.Priority); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// --- FTP ---

func (s *Store) CreateFTPAccount(f *FTPAccount) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO ftp_accounts (user_id, username, home_path) VALUES (?,?,?)`,
		f.UserID, f.Username, f.HomePath)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListFTPAccounts(userID int64) ([]FTPAccount, error) {
	rows, err := s.db.Query(`SELECT id, user_id, username, home_path, suspended, created_at FROM ftp_accounts WHERE user_id=? ORDER BY username`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FTPAccount
	for rows.Next() {
		var f FTPAccount
		var susp int
		if err := rows.Scan(&f.ID, &f.UserID, &f.Username, &f.HomePath, &susp, &f.CreatedAt); err != nil {
			return nil, err
		}
		f.Suspended = susp != 0
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) DeleteFTPAccount(id, userID int64) error {
	_, err := s.db.Exec(`DELETE FROM ftp_accounts WHERE id=? AND user_id=?`, id, userID)
	return err
}

// --- Cron Jobs ---

func (s *Store) CreateCronJob(c *CronJob) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO cron_jobs (user_id, minute, hour, day_of_month, month, day_of_week, command, enabled) VALUES (?,?,?,?,?,?,?,?)`,
		c.UserID, c.Minute, c.Hour, c.DayOfMonth, c.Month, c.DayOfWeek, c.Command, boolInt(c.Enabled))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListCronJobs(userID int64) ([]CronJob, error) {
	rows, err := s.db.Query(`SELECT id, user_id, minute, hour, day_of_month, month, day_of_week, command, enabled, created_at FROM cron_jobs WHERE user_id=? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CronJob
	for rows.Next() {
		var c CronJob
		var en int
		if err := rows.Scan(&c.ID, &c.UserID, &c.Minute, &c.Hour, &c.DayOfMonth, &c.Month, &c.DayOfWeek, &c.Command, &en, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.Enabled = en != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) DeleteCronJob(id, userID int64) error {
	_, err := s.db.Exec(`DELETE FROM cron_jobs WHERE id=? AND user_id=?`, id, userID)
	return err
}

// --- Git Repos ---

func (s *Store) CreateGitRepo(g *GitRepo) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO git_repos (domain_id, user_id, name, repo_url, branch, deploy_path, post_deploy_cmd, webhook_secret, deploy_key_pub)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		g.DomainID, g.UserID, g.Name, g.RepoURL, g.Branch, g.DeployPath, g.PostDeployCmd, g.WebhookSecret, g.DeployKeyPub)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListGitRepos(domainID int64) ([]GitRepo, error) {
	rows, err := s.db.Query(`SELECT id, domain_id, user_id, name, repo_url, branch, deploy_path, post_deploy_cmd,
		webhook_secret, deploy_key_pub, last_commit, last_status, last_deploy_at, created_at
		FROM git_repos WHERE domain_id=? ORDER BY name`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GitRepo
	for rows.Next() {
		var g GitRepo
		if err := rows.Scan(&g.ID, &g.DomainID, &g.UserID, &g.Name, &g.RepoURL, &g.Branch, &g.DeployPath, &g.PostDeployCmd,
			&g.WebhookSecret, &g.DeployKeyPub, &g.LastCommit, &g.LastStatus, &g.LastDeployAt, &g.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) GetGitRepoByID(id int64) (*GitRepo, error) {
	var g GitRepo
	err := s.db.QueryRow(`SELECT id, domain_id, user_id, name, repo_url, branch, deploy_path, post_deploy_cmd,
		webhook_secret, deploy_key_pub, last_commit, last_status, last_deploy_at, created_at
		FROM git_repos WHERE id=?`, id).Scan(
		&g.ID, &g.DomainID, &g.UserID, &g.Name, &g.RepoURL, &g.Branch, &g.DeployPath, &g.PostDeployCmd,
		&g.WebhookSecret, &g.DeployKeyPub, &g.LastCommit, &g.LastStatus, &g.LastDeployAt, &g.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func (s *Store) UpdateGitRepoStatus(id int64, commit, status, deployAt string) error {
	_, err := s.db.Exec(`UPDATE git_repos SET last_commit=?, last_status=?, last_deploy_at=? WHERE id=?`, commit, status, deployAt, id)
	return err
}

func (s *Store) DeleteGitRepo(id, userID int64) error {
	_, err := s.db.Exec(`DELETE FROM git_repos WHERE id=? AND user_id=?`, id, userID)
	return err
}

// --- Redis / Valkey ---

func (s *Store) GetRedisInstance(userID int64) (*RedisInstance, error) {
	var r RedisInstance
	var en int
	err := s.db.QueryRow(`SELECT id, user_id, enabled, socket_path, max_memory_mb, password, status, updated_at FROM redis_instances WHERE user_id=?`, userID).
		Scan(&r.ID, &r.UserID, &en, &r.SocketPath, &r.MaxMemoryMB, &r.Password, &r.Status, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	r.Enabled = en != 0
	return &r, nil
}

func (s *Store) UpsertRedisInstance(r *RedisInstance) error {
	_, err := s.db.Exec(`INSERT INTO redis_instances (user_id, enabled, socket_path, max_memory_mb, password, status, updated_at)
		VALUES (?,?,?,?,?,?,CURRENT_TIMESTAMP)
		ON CONFLICT(user_id) DO UPDATE SET enabled=excluded.enabled, socket_path=excluded.socket_path,
		max_memory_mb=excluded.max_memory_mb, password=excluded.password, status=excluded.status, updated_at=CURRENT_TIMESTAMP`,
		r.UserID, boolInt(r.Enabled), r.SocketPath, r.MaxMemoryMB, r.Password, r.Status)
	return err
}

// --- Cluster Nodes ---

func (s *Store) CreateClusterNode(n *ClusterNode) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO cluster_nodes (name, host, port, api_key, sync_dns, receive_dns) VALUES (?,?,?,?,?,?)`,
		n.Name, n.Host, n.Port, n.APIKey, boolInt(n.SyncDNS), boolInt(n.ReceiveDNS))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListClusterNodes() ([]ClusterNode, error) {
	rows, err := s.db.Query(`SELECT id, name, host, port, api_key, sync_dns, receive_dns, last_sync_at, last_status, created_at FROM cluster_nodes ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClusterNode
	for rows.Next() {
		var n ClusterNode
		var sd, rd int
		if err := rows.Scan(&n.ID, &n.Name, &n.Host, &n.Port, &n.APIKey, &sd, &rd, &n.LastSyncAt, &n.LastStatus, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.SyncDNS = sd != 0
		n.ReceiveDNS = rd != 0
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) UpdateClusterNodeStatus(id int64, syncAt, status string) error {
	_, err := s.db.Exec(`UPDATE cluster_nodes SET last_sync_at=?, last_status=? WHERE id=?`, syncAt, status, id)
	return err
}

func (s *Store) DeleteClusterNode(id int64) error {
	_, err := s.db.Exec(`DELETE FROM cluster_nodes WHERE id=?`, id)
	return err
}

// --- Backup Jobs ---

func (s *Store) CreateBackupJob(b *BackupJob) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO backup_jobs (owner_id, scope, target_users, destination, dest_path, schedule, status, last_run_at, last_file, last_log)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		b.OwnerID, b.Scope, b.TargetUsers, b.Destination, b.DestPath, b.Schedule, b.Status, b.LastRunAt, b.LastFile, b.LastLog)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListBackupJobs(ownerID int64, scope string) ([]BackupJob, error) {
	query := `SELECT id, owner_id, scope, target_users, destination, dest_path, schedule, status, last_run_at, last_file, last_log, created_at FROM backup_jobs WHERE 1=1`
	var args []any
	if ownerID > 0 {
		query += ` AND owner_id=?`
		args = append(args, ownerID)
	}
	if scope != "" {
		query += ` AND scope=?`
		args = append(args, scope)
	}
	query += ` ORDER BY id DESC LIMIT 50`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupJob
	for rows.Next() {
		var b BackupJob
		if err := rows.Scan(&b.ID, &b.OwnerID, &b.Scope, &b.TargetUsers, &b.Destination, &b.DestPath, &b.Schedule, &b.Status, &b.LastRunAt, &b.LastFile, &b.LastLog, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) UpdateBackupJobResult(id int64, status, runAt, file, logText string) error {
	_, err := s.db.Exec(`UPDATE backup_jobs SET status=?, last_run_at=?, last_file=?, last_log=? WHERE id=?`, status, runAt, file, logText, id)
	return err
}

// --- Login Keys ---

func (s *Store) CreateLoginKey(k *LoginKey) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO login_keys (user_id, name, key_hash, key_prefix, allowed_scopes, allowed_ips, expires_at, uses_remaining)
		VALUES (?,?,?,?,?,?,?,?)`,
		k.UserID, k.Name, k.KeyHash, k.KeyPrefix, k.AllowedScopes, k.AllowedIPs, k.ExpiresAt, k.UsesRemaining)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListLoginKeys(userID int64) ([]LoginKey, error) {
	rows, err := s.db.Query(`SELECT id, user_id, name, key_hash, key_prefix, allowed_scopes, allowed_ips, expires_at, uses_remaining, created_at
		FROM login_keys WHERE user_id=? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoginKey
	for rows.Next() {
		var k LoginKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.Name, &k.KeyHash, &k.KeyPrefix, &k.AllowedScopes, &k.AllowedIPs, &k.ExpiresAt, &k.UsesRemaining, &k.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) GetLoginKeyByHash(hash string) (*LoginKey, error) {
	var k LoginKey
	err := s.db.QueryRow(`SELECT id, user_id, name, key_hash, key_prefix, allowed_scopes, allowed_ips, expires_at, uses_remaining, created_at
		FROM login_keys WHERE key_hash=?`, hash).Scan(
		&k.ID, &k.UserID, &k.Name, &k.KeyHash, &k.KeyPrefix, &k.AllowedScopes, &k.AllowedIPs, &k.ExpiresAt, &k.UsesRemaining, &k.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func (s *Store) DecrementLoginKeyUses(id int64) error {
	_, err := s.db.Exec(`UPDATE login_keys SET uses_remaining = uses_remaining - 1 WHERE id=? AND uses_remaining > 0`, id)
	return err
}

func (s *Store) DeleteLoginKey(id, userID int64) error {
	_, err := s.db.Exec(`DELETE FROM login_keys WHERE id=? AND user_id=?`, id, userID)
	return err
}

// --- Sessions ---

func (s *Store) CreateSession(sess *Session) error {
	_, err := s.db.Exec(`INSERT INTO sessions (token, user_id, impersonating_id, active_level, active_domain_id, csrf_token, ip_address, user_agent, expires_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		sess.Token, sess.UserID, sess.ImpersonatingID, sess.ActiveLevel, sess.ActiveDomainID, sess.CSRFToken, sess.IPAddress, sess.UserAgent, sess.ExpiresAt)
	return err
}

func (s *Store) GetSession(token string) (*Session, error) {
	var sess Session
	err := s.db.QueryRow(`SELECT token, user_id, impersonating_id, active_level, active_domain_id, csrf_token, ip_address, user_agent, expires_at
		FROM sessions WHERE token=?`, token).Scan(
		&sess.Token, &sess.UserID, &sess.ImpersonatingID, &sess.ActiveLevel, &sess.ActiveDomainID, &sess.CSRFToken, &sess.IPAddress, &sess.UserAgent, &sess.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s *Store) UpdateSessionState(token string, impersonatingID int64, activeLevel string, activeDomainID int64) error {
	_, err := s.db.Exec(`UPDATE sessions SET impersonating_id=?, active_level=?, active_domain_id=? WHERE token=?`,
		impersonatingID, activeLevel, activeDomainID, token)
	return err
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token=?`, token)
	return err
}

func (s *Store) PurgeExpiredSessions() error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, time.Now())
	return err
}

// --- Brute Force Monitor ---

func (s *Store) RecordBruteForce(ip, service, username string, maxAttempts int) (blockedNow bool, attempts int, err error) {
	_, err = s.db.Exec(`INSERT INTO brute_force_events (ip, service, username, attempts, blocked, last_seen)
		VALUES (?,?,?,1,0,CURRENT_TIMESTAMP)
		ON CONFLICT(ip, service) DO UPDATE SET attempts = attempts + 1, username = excluded.username, last_seen = CURRENT_TIMESTAMP`,
		ip, service, username)
	if err != nil {
		return false, 0, err
	}
	var blocked int
	err = s.db.QueryRow(`SELECT attempts, blocked FROM brute_force_events WHERE ip=? AND service=?`, ip, service).Scan(&attempts, &blocked)
	if err != nil {
		return false, 0, err
	}
	if blocked == 0 && attempts >= maxAttempts {
		_, _ = s.db.Exec(`UPDATE brute_force_events SET blocked=1 WHERE ip=? AND service=?`, ip, service)
		return true, attempts, nil
	}
	return blocked != 0, attempts, nil
}

func (s *Store) IsIPBlocked(ip string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM brute_force_events WHERE ip=? AND blocked=1`, ip).Scan(&n)
	return n > 0
}

func (s *Store) ListBruteForceEvents() ([]BruteForceEvent, error) {
	rows, err := s.db.Query(`SELECT id, ip, service, username, attempts, blocked, last_seen FROM brute_force_events ORDER BY last_seen DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BruteForceEvent
	for rows.Next() {
		var e BruteForceEvent
		var b int
		if err := rows.Scan(&e.ID, &e.IP, &e.Service, &e.Username, &e.Attempts, &b, &e.LastSeen); err != nil {
			return nil, err
		}
		e.Blocked = b != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) UnblockIP(ip string) error {
	_, err := s.db.Exec(`UPDATE brute_force_events SET blocked=0, attempts=0 WHERE ip=?`, ip)
	return err
}

func (s *Store) ClearBruteForceEvents() error {
	_, err := s.db.Exec(`DELETE FROM brute_force_events WHERE blocked=0`)
	return err
}

// --- Audit Logs ---

func (s *Store) AddAuditLog(actorID int64, actorName, action, target, ip, details string) {
	_, _ = s.db.Exec(`INSERT INTO audit_logs (actor_id, actor_name, action, target, ip, details) VALUES (?,?,?,?,?,?)`,
		actorID, actorName, action, target, ip, details)
}

func (s *Store) ListAuditLogs(limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, actor_id, actor_name, action, target, ip, details, created_at FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditLog
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.ActorID, &a.ActorName, &a.Action, &a.Target, &a.IP, &a.Details, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// --- PHP Selector (Per-User php.ini) ---

func (s *Store) GetUserPHPSettings(userID int64) *UserPHPSettings {
	cfg := &UserPHPSettings{
		UserID:            userID,
		MemoryLimit:       "256M",
		UploadMaxFilesize: "64M",
		PostMaxSize:       "64M",
		MaxExecutionTime:  120,
		MaxInputVars:      3000,
		DisplayErrors:     false,
		OPcacheEnabled:    true,
		DateTimezone:      "Europe/Amsterdam",
	}
	var disp, opc int
	err := s.db.QueryRow(`SELECT memory_limit, upload_max_filesize, post_max_size, max_execution_time,
		max_input_vars, display_errors, opcache_enabled, date_timezone, custom_ini
		FROM php_settings WHERE user_id=?`, userID).Scan(
		&cfg.MemoryLimit, &cfg.UploadMaxFilesize, &cfg.PostMaxSize, &cfg.MaxExecutionTime,
		&cfg.MaxInputVars, &disp, &opc, &cfg.DateTimezone, &cfg.CustomINI,
	)
	if err == nil {
		cfg.DisplayErrors = disp != 0
		cfg.OPcacheEnabled = opc != 0
	}
	return cfg
}

func (s *Store) SaveUserPHPSettings(cfg *UserPHPSettings) error {
	_, err := s.db.Exec(`INSERT INTO php_settings (
			user_id, memory_limit, upload_max_filesize, post_max_size,
			max_execution_time, max_input_vars, display_errors, opcache_enabled, date_timezone, custom_ini
		) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(user_id) DO UPDATE SET
			memory_limit=excluded.memory_limit, upload_max_filesize=excluded.upload_max_filesize,
			post_max_size=excluded.post_max_size, max_execution_time=excluded.max_execution_time,
			max_input_vars=excluded.max_input_vars, display_errors=excluded.display_errors,
			opcache_enabled=excluded.opcache_enabled, date_timezone=excluded.date_timezone, custom_ini=excluded.custom_ini`,
		cfg.UserID, cfg.MemoryLimit, cfg.UploadMaxFilesize, cfg.PostMaxSize,
		cfg.MaxExecutionTime, cfg.MaxInputVars, boolInt(cfg.DisplayErrors), boolInt(cfg.OPcacheEnabled),
		cfg.DateTimezone, cfg.CustomINI,
	)
	return err
}

// --- Node.js / Python Web Apps (CloudLinux App Selector Equivalent) ---

func (s *Store) NextFreeAppPort() int {
	var maxPort int
	_ = s.db.QueryRow(`SELECT COALESCE(MAX(port), 30000) FROM web_apps`).Scan(&maxPort)
	if maxPort < 30000 {
		return 30001
	}
	return maxPort + 1
}

func (s *Store) CreateWebApp(a *WebApp) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO web_apps (user_id, domain_id, name, runtime, app_root, entry_cmd, port, base_uri, env_vars, status)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		a.UserID, a.DomainID, a.Name, a.Runtime, a.AppRoot, a.EntryCmd, a.Port, a.BaseURI, a.EnvVars, a.Status)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListWebAppsByUser(userID int64) ([]WebApp, error) {
	rows, err := s.db.Query(`SELECT id, user_id, domain_id, name, runtime, app_root, entry_cmd, port, base_uri, env_vars, status, created_at
		FROM web_apps WHERE user_id=? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebApp
	for rows.Next() {
		var a WebApp
		if err := rows.Scan(&a.ID, &a.UserID, &a.DomainID, &a.Name, &a.Runtime, &a.AppRoot, &a.EntryCmd, &a.Port, &a.BaseURI, &a.EnvVars, &a.Status, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListWebAppsByDomain(domainID int64) ([]WebApp, error) {
	rows, err := s.db.Query(`SELECT id, user_id, domain_id, name, runtime, app_root, entry_cmd, port, base_uri, env_vars, status, created_at
		FROM web_apps WHERE domain_id=? ORDER BY id`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebApp
	for rows.Next() {
		var a WebApp
		if err := rows.Scan(&a.ID, &a.UserID, &a.DomainID, &a.Name, &a.Runtime, &a.AppRoot, &a.EntryCmd, &a.Port, &a.BaseURI, &a.EnvVars, &a.Status, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetWebAppByID(id, userID int64) (*WebApp, error) {
	var a WebApp
	err := s.db.QueryRow(`SELECT id, user_id, domain_id, name, runtime, app_root, entry_cmd, port, base_uri, env_vars, status, created_at
		FROM web_apps WHERE id=? AND user_id=?`, id, userID).Scan(
		&a.ID, &a.UserID, &a.DomainID, &a.Name, &a.Runtime, &a.AppRoot, &a.EntryCmd, &a.Port, &a.BaseURI, &a.EnvVars, &a.Status, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) UpdateWebAppStatus(id int64, status string) error {
	_, err := s.db.Exec(`UPDATE web_apps SET status=? WHERE id=?`, status, id)
	return err
}

func (s *Store) DeleteWebApp(id, userID int64) error {
	_, err := s.db.Exec(`DELETE FROM web_apps WHERE id=? AND user_id=?`, id, userID)
	return err
}

// --- LVE Resource Snapshots & Fault History ---

func (s *Store) AddResourceSnapshot(r *ResourceSnapshot) error {
	_, err := s.db.Exec(`INSERT INTO resource_snapshots (
		user_id, username, memory_mb, pids_current, cpu_throttled, mem_oom_kills, mem_max_events, pids_max_events, io_read_bytes, io_write_bytes
	) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		r.UserID, r.Username, r.MemoryMB, r.PidsCurrent, r.CPUThrottled, r.MemOOMKills, r.MemMaxEvents, r.PidsMaxEvents, r.IOReadBytes, r.IOWriteBytes)
	return err
}

func (s *Store) ListResourceSnapshots(userID int64, limit int) ([]ResourceSnapshot, error) {
	if limit <= 0 {
		limit = 48
	}
	rows, err := s.db.Query(`SELECT id, user_id, username, memory_mb, pids_current, cpu_throttled, mem_oom_kills, mem_max_events, pids_max_events, io_read_bytes, io_write_bytes, recorded_at
		FROM resource_snapshots WHERE user_id=? ORDER BY id DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ResourceSnapshot
	for rows.Next() {
		var r ResourceSnapshot
		if err := rows.Scan(&r.ID, &r.UserID, &r.Username, &r.MemoryMB, &r.PidsCurrent, &r.CPUThrottled, &r.MemOOMKills, &r.MemMaxEvents, &r.PidsMaxEvents, &r.IOReadBytes, &r.IOWriteBytes, &r.RecordedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) PurgeOldResourceSnapshots() error {
	_, err := s.db.Exec(`DELETE FROM resource_snapshots WHERE recorded_at < datetime('now', '-7 days')`)
	return err
}

// --- Antivirus & Malware Scanner ---

func (s *Store) CreateAVFinding(f *AVFinding) (int64, error) {
	// Avoid duplicating an already open finding on the exact same path+hash
	var existingID int64
	if err := s.db.QueryRow(`SELECT id FROM av_findings WHERE file_path=? AND sha256=? AND status IN ('detected','quarantined') LIMIT 1`, f.FilePath, f.SHA256).Scan(&existingID); err == nil && existingID > 0 {
		return existingID, nil
	}
	res, err := s.db.Exec(`INSERT INTO av_findings (user_id, username, file_path, sha256, engine, threat_name, snippet, status, quarantine_path, orig_mode)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		f.UserID, f.Username, f.FilePath, f.SHA256, f.Engine, f.ThreatName, f.Snippet, f.Status, f.QuarantinePath, f.OrigMode)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) GetAVFindingByID(id int64) (*AVFinding, error) {
	var f AVFinding
	err := s.db.QueryRow(`SELECT id, user_id, username, file_path, sha256, engine, threat_name, snippet, status, quarantine_path, orig_mode, found_at
		FROM av_findings WHERE id=?`, id).Scan(
		&f.ID, &f.UserID, &f.Username, &f.FilePath, &f.SHA256, &f.Engine, &f.ThreatName, &f.Snippet, &f.Status, &f.QuarantinePath, &f.OrigMode, &f.FoundAt)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *Store) ListAVFindings(userID int64, limit int) ([]AVFinding, error) {
	if limit <= 0 {
		limit = 200
	}
	query := `SELECT id, user_id, username, file_path, sha256, engine, threat_name, snippet, status, quarantine_path, orig_mode, found_at FROM av_findings`
	var args []any
	if userID > 0 {
		query += ` WHERE user_id=?`
		args = append(args, userID)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AVFinding
	for rows.Next() {
		var f AVFinding
		if err := rows.Scan(&f.ID, &f.UserID, &f.Username, &f.FilePath, &f.SHA256, &f.Engine, &f.ThreatName, &f.Snippet, &f.Status, &f.QuarantinePath, &f.OrigMode, &f.FoundAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAVFindingStatus(id int64, status, quarantinePath string) error {
	_, err := s.db.Exec(`UPDATE av_findings SET status=?, quarantine_path=? WHERE id=?`, status, quarantinePath, id)
	return err
}

func (s *Store) IsAVWhitelisted(sha256Hex string) bool {
	if sha256Hex == "" {
		return false
	}
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM av_whitelist WHERE sha256=?`, sha256Hex).Scan(&n)
	return n > 0
}

func (s *Store) AddAVWhitelist(sha256Hex, pathPattern, note string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO av_whitelist (sha256, path_pattern, note) VALUES (?,?,?)`, sha256Hex, pathPattern, note)
	return err
}

func (s *Store) ListAVWhitelist() ([]AVWhitelist, error) {
	rows, err := s.db.Query(`SELECT id, sha256, path_pattern, note, created_at FROM av_whitelist ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AVWhitelist
	for rows.Next() {
		var w AVWhitelist
		if err := rows.Scan(&w.ID, &w.SHA256, &w.PathPattern, &w.Note, &w.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAVWhitelist(id int64) error {
	_, err := s.db.Exec(`DELETE FROM av_whitelist WHERE id=?`, id)
	return err
}

func (s *Store) CreateAVScan(sc *AVScan) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO av_scans (scope, target_user, scan_type, files_scanned, threats_found, status, log, finished_at)
		VALUES (?,?,?,?,?,?,?,?)`,
		sc.Scope, sc.TargetUser, sc.ScanType, sc.FilesScanned, sc.ThreatsFound, sc.Status, sc.Log, sc.FinishedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListAVScans(limit int) ([]AVScan, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.db.Query(`SELECT id, scope, target_user, scan_type, files_scanned, threats_found, status, log, started_at, finished_at
		FROM av_scans ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AVScan
	for rows.Next() {
		var sc AVScan
		if err := rows.Scan(&sc.ID, &sc.Scope, &sc.TargetUser, &sc.ScanType, &sc.FilesScanned, &sc.ThreatsFound, &sc.Status, &sc.Log, &sc.StartedAt, &sc.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// --- Firewall Rules (CSF-Equivalent) ---

func (s *Store) CreateFirewallRule(r *FirewallRule) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO firewall_rules (direction, action, proto, port, source_ip, comment, expires_at)
		VALUES (?,?,?,?,?,?,?)`,
		r.Direction, r.Action, r.Proto, r.Port, r.SourceIP, r.Comment, r.ExpiresAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListFirewallRules() ([]FirewallRule, error) {
	rows, err := s.db.Query(`SELECT id, direction, action, proto, port, source_ip, comment, expires_at, created_at
		FROM firewall_rules ORDER BY action, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FirewallRule
	for rows.Next() {
		var r FirewallRule
		if err := rows.Scan(&r.ID, &r.Direction, &r.Action, &r.Proto, &r.Port, &r.SourceIP, &r.Comment, &r.ExpiresAt, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetFirewallRuleByID(id int64) (*FirewallRule, error) {
	var r FirewallRule
	err := s.db.QueryRow(`SELECT id, direction, action, proto, port, source_ip, comment, expires_at, created_at
		FROM firewall_rules WHERE id=?`, id).Scan(
		&r.ID, &r.Direction, &r.Action, &r.Proto, &r.Port, &r.SourceIP, &r.Comment, &r.ExpiresAt, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) DeleteFirewallRule(id int64) error {
	_, err := s.db.Exec(`DELETE FROM firewall_rules WHERE id=?`, id)
	return err
}

func (s *Store) IsIPWhitelisted(ip string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM firewall_rules WHERE action='allow' AND port='' AND source_ip=?`, ip).Scan(&n)
	return n > 0
}

func (s *Store) PurgeExpiredFirewallRules() ([]FirewallRule, error) {
	now := time.Now().Format(time.RFC3339)
	rows, err := s.db.Query(`SELECT id, direction, action, proto, port, source_ip, comment, expires_at, created_at
		FROM firewall_rules WHERE expires_at != '' AND expires_at < ?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var expired []FirewallRule
	for rows.Next() {
		var r FirewallRule
		if err := rows.Scan(&r.ID, &r.Direction, &r.Action, &r.Proto, &r.Port, &r.SourceIP, &r.Comment, &r.ExpiresAt, &r.CreatedAt); err == nil {
			expired = append(expired, r)
		}
	}
	for _, r := range expired {
		_, _ = s.db.Exec(`DELETE FROM firewall_rules WHERE id=?`, r.ID)
	}
	return expired, nil
}

// --- Installatron / 1-Click Installed Apps ---

func (s *Store) CreateInstalledApp(a *InstalledApp) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO installed_apps (
		user_id, domain_id, domain_name, app_type, version, site_title, site_url, admin_url,
		admin_user, admin_email, install_path, sub_path, db_name, db_user, table_prefix,
		locale, auto_update, status, last_action
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.UserID, a.DomainID, a.DomainName, a.AppType, a.Version, a.SiteTitle, a.SiteURL, a.AdminURL,
		a.AdminUser, a.AdminEmail, a.InstallPath, a.SubPath, a.DBName, a.DBUser, a.TablePrefix,
		a.Locale, boolInt(a.AutoUpdate), a.Status, a.LastAction)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

const installedAppCols = `id, user_id, domain_id, domain_name, app_type, version, site_title, site_url, admin_url,
	admin_user, admin_email, install_path, sub_path, db_name, db_user, table_prefix,
	locale, auto_update, status, last_action, created_at`

func scanInstalledApp(sc scanner) (*InstalledApp, error) {
	var a InstalledApp
	var au int
	err := sc.Scan(
		&a.ID, &a.UserID, &a.DomainID, &a.DomainName, &a.AppType, &a.Version, &a.SiteTitle, &a.SiteURL, &a.AdminURL,
		&a.AdminUser, &a.AdminEmail, &a.InstallPath, &a.SubPath, &a.DBName, &a.DBUser, &a.TablePrefix,
		&a.Locale, &au, &a.Status, &a.LastAction, &a.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	a.AutoUpdate = au != 0
	return &a, nil
}

func (s *Store) GetInstalledAppByID(id int64) (*InstalledApp, error) {
	return scanInstalledApp(s.db.QueryRow(`SELECT `+installedAppCols+` FROM installed_apps WHERE id=?`, id))
}

func (s *Store) ListInstalledAppsByUser(userID int64) ([]InstalledApp, error) {
	rows, err := s.db.Query(`SELECT `+installedAppCols+` FROM installed_apps WHERE user_id=? ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InstalledApp
	for rows.Next() {
		a, err := scanInstalledApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *Store) ListAllInstalledApps() ([]InstalledApp, error) {
	rows, err := s.db.Query(`SELECT ` + installedAppCols + ` FROM installed_apps ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InstalledApp
	for rows.Next() {
		a, err := scanInstalledApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *Store) UpdateInstalledAppMeta(id int64, version, status, lastAction string, autoUpdate bool) error {
	_, err := s.db.Exec(`UPDATE installed_apps SET version=?, status=?, last_action=?, auto_update=? WHERE id=?`,
		version, status, lastAction, boolInt(autoUpdate), id)
	return err
}

func (s *Store) DeleteInstalledApp(id int64) error {
	_, err := s.db.Exec(`DELETE FROM installed_apps WHERE id=?`, id)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
