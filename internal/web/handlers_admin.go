package web

import (
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
)

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	var creatorFilter int64
	if rc.effectiveUser.Role == store.RoleReseller {
		creatorFilter = rc.effectiveUser.ID
	}
	users, _ := s.st.ListUsers("", creatorFilter)
	s.renderPage(w, r, rc, "admin_users", "Show All Users", "Gebruikersbeheer", map[string]any{
		"Users": users,
	})
}

func (s *Server) handleAdminUserNew(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	defRole := r.URL.Query().Get("role")
	if defRole == "" || (rc.effectiveUser.Role != store.RoleAdmin && defRole != store.RoleUser) {
		defRole = store.RoleUser
	}
	pkgs, _ := s.st.ListPackages("")
	ips, _ := s.st.ListIPs()
	s.renderPage(w, r, rc, "admin_user_new", "Nieuw Account", "Account Aanmaken", map[string]any{
		"DefaultRole": defRole,
		"Packages":    pkgs,
		"IPs":         ips,
	})
}

func (s *Server) handleAdminUserCreate(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	username := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")
	role := r.FormValue("role")
	pkgID, _ := strconv.ParseInt(r.FormValue("package_id"), 10, 64)
	ip := strings.TrimSpace(r.FormValue("ip_address"))
	firstDomain := strings.ToLower(strings.TrimSpace(r.FormValue("domain")))

	if !auth.ValidUsername(username) {
		redirectMsg(w, r, "/admin/users/new", "err", "Ongeldige of gereserveerde gebruikersnaam.")
		return
	}
	if rc.effectiveUser.Role != store.RoleAdmin {
		role = store.RoleUser
	}
	if role != store.RoleAdmin && role != store.RoleReseller && role != store.RoleUser {
		role = store.RoleUser
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		redirectMsg(w, r, "/admin/users/new", "err", err.Error())
		return
	}
	var pkg *store.Package
	if pkgID > 0 {
		pkg, _ = s.st.GetPackageByID(pkgID)
	}
	allowSSH := pkg != nil && pkg.AllowSSH
	uid, err := s.drv.EnsureLinuxUser(username, password, allowSSH)
	if err != nil {
		redirectMsg(w, r, "/admin/users/new", "err", "Linux account aanmaken mislukt: "+err.Error())
		return
	}
	if ip == "" {
		ip = s.cfg.ServerIP
	}
	u := &store.User{
		Username:     username,
		PasswordHash: hash,
		Email:        email,
		Role:         role,
		CreatorID:    rc.effectiveUser.ID,
		PackageID:    pkgID,
		IPAddress:    ip,
		LinuxUID:     uid,
	}
	userID, err := s.st.CreateUser(u)
	if err != nil {
		redirectMsg(w, r, "/admin/users/new", "err", "Account opslaan mislukt: "+err.Error())
		return
	}
	u.ID = userID

	if pkg != nil {
		_ = s.drv.ApplyCgroupLimits(u.Username, u.LinuxUID, pkg)
	}
	if firstDomain != "" && auth.ValidDomain(firstDomain) {
		_ = s.provisionNewDomain(u, firstDomain, s.cfg.DefaultPHP, s.cfg.DefaultWebStack)
	}

	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "user_created", username, auth.ClientIP(r), "role="+role)
	redirectMsg(w, r, "/admin/users", "ok", "Account "+username+" succesvol aangemaakt.")
}

func (s *Server) handleAdminUserSuspend(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	uid, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	susp := r.FormValue("suspend") == "1"
	target, err := s.st.GetUserByID(uid)
	if err != nil {
		redirectMsg(w, r, "/admin/users", "err", "Gebruiker niet gevonden.")
		return
	}
	if rc.effectiveUser.Role == store.RoleReseller && target.CreatorID != rc.effectiveUser.ID {
		redirectMsg(w, r, "/admin/users", "err", "Geen rechten op dit account.")
		return
	}
	_ = s.st.SetUserSuspended(uid, susp, "Door beheerder opgeschort")
	_ = s.drv.SetUserSuspended(target.Username, susp)
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "user_suspend", target.Username, auth.ClientIP(r), fmt.Sprintf("suspended=%v", susp))
	redirectMsg(w, r, "/admin/users", "ok", "Status van "+target.Username+" bijgewerkt.")
}

func (s *Server) handleAdminUserDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	uid, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	target, err := s.st.GetUserByID(uid)
	if err != nil || target.Username == "admin" {
		redirectMsg(w, r, "/admin/users", "err", "Kan dit account niet verwijderen.")
		return
	}
	if rc.effectiveUser.Role == store.RoleReseller && target.CreatorID != rc.effectiveUser.ID {
		redirectMsg(w, r, "/admin/users", "err", "Geen rechten op dit account.")
		return
	}
	doms, _ := s.st.ListDomainsByUser(target.ID)
	for _, d := range doms {
		_ = s.drv.RemoveDomainWeb(target.Username, d.Name)
		_ = s.drv.RemoveDNSZone(d.Name)
	}
	dbs, _ := s.st.ListDatabases(target.ID)
	for _, db := range dbs {
		_ = s.drv.DropDatabase(db.Name, db.DBUser)
	}
	_ = s.drv.DeleteLinuxUser(target.Username, true)
	_ = s.st.DeleteUser(target.ID)
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "user_deleted", target.Username, auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/users", "ok", "Account "+target.Username+" verwijderd.")
}

// --- Packages ---

func (s *Server) handleAdminPackages(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	pkgs, _ := s.st.ListPackages("")
	s.renderPage(w, r, rc, "admin_packages", "Manage Packages", "Pakketten", map[string]any{
		"Packages": pkgs,
	})
}

func (s *Server) handleAdminPackageCreate(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	p := &store.Package{
		OwnerID:       rc.effectiveUser.ID,
		Name:          strings.TrimSpace(r.FormValue("name")),
		Type:          r.FormValue("type"),
		DiskQuotaMB:   parseInt64(r.FormValue("disk_quota_mb")),
		BandwidthMB:   parseInt64(r.FormValue("bandwidth_mb")),
		MaxDomains:    parseInt(r.FormValue("max_domains")),
		MaxSubdomains: 50,
		MaxEmails:     parseInt(r.FormValue("max_emails")),
		MaxDatabases:  parseInt(r.FormValue("max_databases")),
		MaxFTP:        parseInt(r.FormValue("max_ftp")),
		MaxPointers:   20,
		AllowSSL:      r.FormValue("allow_ssl") == "1",
		AllowPHP:      true,
		AllowSSH:      r.FormValue("allow_ssh") == "1",
		AllowDNS:      r.FormValue("allow_dns") == "1",
		AllowCron:     r.FormValue("allow_cron") == "1",
		AllowGit:      r.FormValue("allow_git") == "1",
		AllowRedis:    r.FormValue("allow_redis") == "1",
		CPUQuotaPct:    parseInt(r.FormValue("cpu_quota_pct")),
		MemoryMaxMB:    parseInt(r.FormValue("memory_max_mb")),
		TasksMax:       parseInt(r.FormValue("tasks_max")),
		EntryProcesses: parseInt(r.FormValue("entry_processes")),
		IOReadMBs:      parseInt(r.FormValue("io_read_mbs")),
		IOWriteMBs:     parseInt(r.FormValue("io_write_mbs")),
		IOPSRead:       parseInt(r.FormValue("iops_read")),
		IOPSWrite:      parseInt(r.FormValue("iops_write")),
		CageEnabled:    r.FormValue("cage_enabled") == "1",
		DBMaxConns:     parseInt(r.FormValue("db_max_conns")),
		DBMaxQueriesHr: parseInt(r.FormValue("db_max_queries_hr")),
		DBMaxStmtSec:   parseInt(r.FormValue("db_max_stmt_sec")),
		RedisMaxMB:     parseInt(r.FormValue("redis_max_mb")),
	}
	if p.Name == "" {
		redirectMsg(w, r, "/admin/packages", "err", "Pakketnaam is verplicht.")
		return
	}
	if _, err := s.st.CreatePackage(p); err != nil {
		redirectMsg(w, r, "/admin/packages", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/admin/packages", "ok", "Pakket "+p.Name+" opgeslagen.")
}

func (s *Server) handleAdminPackageDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeletePackage(id)
	redirectMsg(w, r, "/admin/packages", "ok", "Pakket verwijderd.")
}

// --- IPs ---

func (s *Server) handleAdminIPs(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	ips, _ := s.st.ListIPs()
	s.renderPage(w, r, rc, "admin_ips", "IP Management", "IP Management", map[string]any{"IPs": ips})
}

func (s *Server) handleAdminIPAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	ip := strings.TrimSpace(r.FormValue("ip"))
	if !auth.ValidIP(ip) {
		redirectMsg(w, r, "/admin/ips", "err", "Ongeldig IP-adres.")
		return
	}
	_, err := s.st.CreateIP(&store.IPAddress{
		IP:         ip,
		Netmask:    strings.TrimSpace(r.FormValue("netmask")),
		Status:     r.FormValue("status"),
		ResellerID: rc.effectiveUser.ID,
	})
	if err != nil {
		redirectMsg(w, r, "/admin/ips", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/admin/ips", "ok", "IP "+ip+" toegevoegd.")
}

func (s *Server) handleAdminIPDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteIP(id)
	redirectMsg(w, r, "/admin/ips", "ok", "IP verwijderd.")
}

// --- Services, SysInfo, cgroups, DNS Admin, Audit ---

func (s *Server) handleAdminServices(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	s.renderPage(w, r, rc, "admin_services", "Service Monitor", "Service Monitor", map[string]any{
		"Services": s.drv.ListServices(),
	})
}

func (s *Server) handleAdminServiceControl(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	name := r.FormValue("name")
	action := r.FormValue("action")
	if err := s.drv.ControlService(name, action); err != nil {
		redirectMsg(w, r, "/admin/services", "err", err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "service_"+action, name, auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/services", "ok", fmt.Sprintf("Service %s: %s uitgevoerd.", name, action))
}

func (s *Server) handleAdminSysInfo(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	s.renderPage(w, r, rc, "admin_sysinfo", "System Information", "System Information", nil)
}

func (s *Server) handleAdminCgroups(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	users, _ := s.st.ListUsers("", 0)
	var stats []sysops.CgroupStats
	for _, u := range users {
		var pkg *store.Package
		if u.PackageID > 0 {
			pkg, _ = s.st.GetPackageByID(u.PackageID)
		}
		stats = append(stats, s.drv.GetCgroupStats(u.Username, u.LinuxUID, pkg))
	}
	s.renderPage(w, r, rc, "admin_cgroups", "LVE Manager, CageFS & MariaDB Governor", "LVE & Isolatie", map[string]any{
		"Stats":     stats,
		"Isolation": s.drv.GetIsolationStatus(),
	})
}

func (s *Server) handleAdminDNS(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	doms, _ := s.st.ListAllDomains()
	s.renderPage(w, r, rc, "admin_dns", "DNS Administration", "DNS Administration", map[string]any{"Domains": doms})
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	logs, _ := s.st.ListAuditLogs(100)
	s.renderPage(w, r, rc, "admin_audit", "Audit Logboek", "Audit Log", map[string]any{"Logs": logs})
}

// --- Brute Force Monitor ---

func (s *Server) handleAdminBFM(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	events, _ := s.st.ListBruteForceEvents()
	s.renderPage(w, r, rc, "admin_bfm", "Brute Force Monitor", "Brute Force Monitor", map[string]any{"Events": events})
}

func (s *Server) handleAdminBFMBlock(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	ip := strings.TrimSpace(r.FormValue("ip"))
	if !auth.ValidIP(ip) {
		redirectMsg(w, r, "/admin/bfm", "err", "Ongeldig IP-adres.")
		return
	}
	_, _, _ = s.st.RecordBruteForce(ip, "manual", "admin", 1)
	if err := s.drv.BlockIP(ip); err != nil {
		redirectMsg(w, r, "/admin/bfm", "err", err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "bfm_block", ip, auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/bfm", "ok", "IP "+ip+" geblokkeerd in firewalld.")
}

func (s *Server) handleAdminBFMUnblock(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	ip := strings.TrimSpace(r.FormValue("ip"))
	_ = s.st.UnblockIP(ip)
	_ = s.drv.UnblockIP(ip)
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "bfm_unblock", ip, auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/bfm", "ok", "IP "+ip+" gedeblokkeerd.")
}

// --- OS, Multi-PHP & Panel Updates ---

func (s *Server) handleAdminUpdates(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	osUpd, _ := s.drv.CheckOSUpdates()
	s.renderPage(w, r, rc, "admin_updates", "OS, Multi-PHP & Panel Updates", "Updates", map[string]any{
		"OSUpdates":    osUpd,
		"UpdateRepo":   s.cfg.UpdateRepoURL,
		"UpdateOutput": r.URL.Query().Get("out"),
	})
}

func (s *Server) handleAdminUpdatesDNF(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	secOnly := r.FormValue("security") == "1"
	out, err := s.drv.ApplyOSUpdates(secOnly)
	if err != nil {
		redirectMsg(w, r, "/admin/updates", "err", err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "dnf_upgrade", fmt.Sprintf("security=%v", secOnly), auth.ClientIP(r), "")
	if len(out) > 600 {
		out = out[len(out)-600:]
	}
	redirectMsg(w, r, "/admin/updates?out="+url.QueryEscape(out), "ok", "DNF systeemupdates afgerond.")
}

func (s *Server) handleAdminInstallPHP(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	ver := strings.TrimSpace(r.FormValue("version"))
	if _, err := s.drv.InstallPHPVersion(ver); err != nil {
		redirectMsg(w, r, "/admin/updates", "err", err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "php_install", ver, auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/updates", "ok", "PHP "+ver+" (Remi PHP-FPM) geïnstalleerd en gestart.")
}

func (s *Server) handleAdminPanelReleaseUpdate(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	rel, hasNewer, err := s.upd.CheckRelease()
	if err != nil {
		redirectMsg(w, r, "/admin/updates", "err", err.Error())
		return
	}
	if !hasNewer {
		redirectMsg(w, r, "/admin/updates", "ok", "ClassicPanel is al op de nieuwste release ("+rel.TagName+").")
		return
	}
	msg, err := s.upd.ApplyBinaryUpdate(rel)
	if err != nil {
		redirectMsg(w, r, "/admin/updates", "err", err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "panel_update_release", rel.TagName, auth.ClientIP(r), msg)
	redirectMsg(w, r, "/admin/updates", "ok", msg)
}

func (s *Server) handleAdminPanelGitUpdate(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	msg, err := s.upd.UpdateFromGitSource("/opt/classicpanel-src")
	if err != nil {
		redirectMsg(w, r, "/admin/updates", "err", err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "panel_update_git", "git", auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/updates", "ok", msg)
}

func (s *Server) handleAdminPanelRollback(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if err := s.upd.Rollback(); err != nil {
		redirectMsg(w, r, "/admin/updates", "err", err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "panel_rollback", "prev", auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/updates", "ok", "Rollback naar vorige binary gestart. Daemon herstart...")
}

// --- Multi-Server Cluster ---

func (s *Server) handleAdminCluster(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	nodes, _ := s.st.ListClusterNodes()
	s.renderPage(w, r, rc, "admin_cluster", "Multi-Server Setup", "Multi-Server Cluster", map[string]any{
		"Nodes":       nodes,
		"LocalSecret": s.cfg.ClusterSecret,
	})
}

func (s *Server) handleAdminClusterAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	n := &store.ClusterNode{
		Name:       strings.TrimSpace(r.FormValue("name")),
		Host:       strings.TrimSpace(r.FormValue("host")),
		Port:       parseInt(r.FormValue("port")),
		APIKey:     strings.TrimSpace(r.FormValue("api_key")),
		SyncDNS:    r.FormValue("sync_dns") == "1",
		ReceiveDNS: true,
	}
	if n.Port <= 0 {
		n.Port = 2222
	}
	if n.Name == "" || n.Host == "" || n.APIKey == "" {
		redirectMsg(w, r, "/admin/cluster", "err", "Alle velden zijn verplicht.")
		return
	}
	if _, err := s.st.CreateClusterNode(n); err != nil {
		redirectMsg(w, r, "/admin/cluster", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/admin/cluster", "ok", "Cluster-server "+n.Name+" toegevoegd.")
}

func (s *Server) handleAdminClusterTest(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	nodes, _ := s.st.ListClusterNodes()
	for i := range nodes {
		if nodes[i].ID == id {
			if err := s.cls.TestNode(&nodes[i]); err != nil {
				redirectMsg(w, r, "/admin/cluster", "err", "Verbinding mislukt: "+err.Error())
				return
			}
			redirectMsg(w, r, "/admin/cluster", "ok", "Verbinding met "+nodes[i].Name+" geslaagd (HMAC-SHA256 OK).")
			return
		}
	}
	redirectMsg(w, r, "/admin/cluster", "err", "Cluster node niet gevonden.")
}

func (s *Server) handleAdminClusterDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteClusterNode(id)
	redirectMsg(w, r, "/admin/cluster", "ok", "Cluster node verwijderd.")
}

// --- Backups & DirectAdmin Backup Importer ---

func (s *Server) handleAdminBackups(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	users, _ := s.st.ListUsers("", 0)
	jobs, _ := s.st.ListBackupJobs(0, "")
	s.renderPage(w, r, rc, "admin_backups", "Admin Backup / Transfer", "Admin Backups", map[string]any{
		"Users":      users,
		"Jobs":       jobs,
		"DefaultDir": s.cfg.BackupDir,
	})
}

func (s *Server) handleAdminBackupsRun(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	target := strings.TrimSpace(r.FormValue("username"))
	dest := strings.TrimSpace(r.FormValue("dest_path"))
	if dest == "" {
		dest = s.cfg.BackupDir
	}
	var targets []string
	if target == "all" {
		users, _ := s.st.ListUsers("", 0)
		for _, u := range users {
			targets = append(targets, u.Username)
		}
	} else {
		targets = []string{target}
	}

	var files []string
	var logs []string
	for _, uname := range targets {
		f, lg, err := s.bkp.CreateUserBackup(uname, dest)
		if err != nil {
			logs = append(logs, "ERR "+uname+": "+err.Error())
		} else {
			files = append(files, filepath.Base(f))
			logs = append(logs, lg)
		}
	}
	_, _ = s.st.CreateBackupJob(&store.BackupJob{
		OwnerID:     rc.effectiveUser.ID,
		Scope:       rc.effectiveUser.Role,
		TargetUsers: target,
		Destination: "local",
		DestPath:    dest,
		Schedule:    "manual",
		Status:      "completed",
		LastRunAt:   time.Now().Format("2006-01-02 15:04:05"),
		LastFile:    strings.Join(files, ", "),
		LastLog:     strings.Join(logs, "\n"),
	})
	redirectMsg(w, r, "/admin/backups", "ok", fmt.Sprintf("Backup voltooid (%d archieven opgeslagen in %s).", len(files), dest))
}

func (s *Server) handleAdminDAImport(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	s.renderPage(w, r, rc, "admin_da_import", "DirectAdmin Backup Importer", "DirectAdmin Import", nil)
}

func (s *Server) handleAdminDAImportRun(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	archivePath := strings.TrimSpace(r.FormValue("archive_path"))
	ip := strings.TrimSpace(r.FormValue("ip_address"))
	rep, err := s.bkp.ImportDirectAdminBackup(archivePath, rc.effectiveUser.ID, ip)
	if err != nil {
		redirectMsg(w, r, "/admin/da-import", "err", "DirectAdmin import mislukt: "+err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "da_import", rep.Username, auth.ClientIP(r), fmt.Sprintf("domains=%d dbs=%d", len(rep.DomainsImported), len(rep.DatabasesImported)))
	s.renderPage(w, r, rc, "admin_da_import", "DirectAdmin Backup Importer", "DirectAdmin Import", map[string]any{
		"Report": rep,
	})
}

// --- Settings ---

func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	s.renderPage(w, r, rc, "admin_settings", "Administrator Settings", "Settings", map[string]any{
		"Cfg": s.cfg,
	})
}

func (s *Server) handleAdminSettingsSave(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if h := strings.TrimSpace(r.FormValue("hostname")); h != "" {
		s.cfg.Hostname = h
	}
	if ip := strings.TrimSpace(r.FormValue("server_ip")); auth.ValidIP(ip) {
		s.cfg.ServerIP = ip
	}
	if ns1 := strings.TrimSpace(r.FormValue("ns1")); ns1 != "" {
		s.cfg.Nameserver1 = ns1
	}
	if ns2 := strings.TrimSpace(r.FormValue("ns2")); ns2 != "" {
		s.cfg.Nameserver2 = ns2
	}
	if php := strings.TrimSpace(r.FormValue("default_php")); auth.ValidPHPVersion(php) {
		s.cfg.DefaultPHP = php
	}
	if st := strings.TrimSpace(r.FormValue("default_web_stack")); auth.ValidWebStack(st) {
		s.cfg.DefaultWebStack = st
	}
	s.cfg.UpdateRepoURL = strings.TrimSpace(r.FormValue("update_repo_url"))
	s.cfg.UpdatePublicKey = strings.TrimSpace(r.FormValue("update_public_key"))

	if s.cfgPath != "" {
		_ = s.cfg.Save(s.cfgPath)
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "settings_saved", s.cfg.Hostname, auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/settings", "ok", "Instellingen opgeslagen.")
}

func (s *Server) handleAdminPanelSSL(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	host := strings.TrimSpace(r.FormValue("hostname"))
	email := strings.TrimSpace(r.FormValue("email"))
	if err := s.drv.IssuePanelSSL(host, email); err != nil {
		redirectMsg(w, r, "/admin/settings", "err", "Panel SSL aanvragen mislukt: "+err.Error())
		return
	}
	redirectMsg(w, r, "/admin/settings", "ok", "Let's Encrypt SSL voor "+host+":2222 geïnstalleerd. Herstart classicpanel om te activeren.")
}

func parseInt(s string) int {
	v, _ := strconv.Atoi(strings.TrimSpace(s))
	return v
}

func parseInt64(s string) int64 {
	v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return v
}
