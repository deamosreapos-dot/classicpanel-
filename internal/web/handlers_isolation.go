package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
)

// --- Admin: LVE Manager / CageFS / MariaDB Governor Actions ---

func (s *Server) handleAdminIsolationReapply(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	users, _ := s.st.ListUsers("", 0)
	applied := 0
	for i := range users {
		u := &users[i]
		var pkg *store.Package
		if u.PackageID > 0 {
			pkg, _ = s.st.GetPackageByID(u.PackageID)
		}
		if pkg != nil {
			_ = s.drv.ApplyCgroupLimits(u.Username, u.LinuxUID, pkg)
			dbs, _ := s.st.ListDatabases(u.ID)
			for _, db := range dbs {
				_ = s.drv.ApplyMariaDBGovernor(db.DBUser, pkg)
			}
		}
		phpCfg := s.st.GetUserPHPSettings(u.ID)
		doms, _ := s.st.ListDomainsByUser(u.ID)
		seenPHP := map[string]bool{}
		for _, d := range doms {
			if !seenPHP[d.PHPVersion] {
				seenPHP[d.PHPVersion] = true
				_ = s.drv.SyncIsolatedPHPPool(u, d.PHPVersion, pkg, phpCfg)
			}
		}
		applied++
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "lve_reapply_all", fmt.Sprintf("%d accounts", applied), auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/cgroups", "ok", fmt.Sprintf("LVE cgroups v2, CageFS en MariaDB Governor opnieuw toegepast op %d accounts.", applied))
}

func (s *Server) handleAdminKernelHarden(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if err := s.drv.EnforceKernelHardening(); err != nil {
		redirectMsg(w, r, "/admin/cgroups", "err", "Kernel hardening mislukt: "+err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "kernel_hardening", "sysctl", auth.ClientIP(r), "SecureLinks enabled")
	redirectMsg(w, r, "/admin/cgroups", "ok", "Kernel SecureLinks & symlink/hardlink bescherming geactiveerd (sysctl).")
}

// --- User: Resource Usage & LVE Faults (CloudLinux Resource Usage equivalent) ---

func (s *Server) handleUserResources(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	var pkg *store.Package
	if rc.effectiveUser.PackageID > 0 {
		pkg, _ = s.st.GetPackageByID(rc.effectiveUser.PackageID)
	}
	live := s.drv.GetCgroupStats(rc.effectiveUser.Username, rc.effectiveUser.LinuxUID, pkg)
	history, _ := s.st.ListResourceSnapshots(rc.effectiveUser.ID, 48)
	s.renderPage(w, r, rc, "user_resources", "Resource Usage & LVE Faults", "Resource Usage", map[string]any{
		"Live":    live,
		"History": history,
	})
}

// --- User: PHP Selector & php.ini Options (CloudLinux PHP Selector equivalent) ---

func (s *Server) handleUserPHPSelector(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	phpCfg := s.st.GetUserPHPSettings(rc.effectiveUser.ID)
	s.renderPage(w, r, rc, "user_php_selector", "Select PHP Options (php.ini)", "PHP Selector", map[string]any{
		"PHP": phpCfg,
	})
}

func (s *Server) handleUserPHPSelectorSave(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	maxExec := parseInt(r.FormValue("max_execution_time"))
	if maxExec <= 0 || maxExec > 3600 {
		maxExec = 120
	}
	maxVars := parseInt(r.FormValue("max_input_vars"))
	if maxVars < 100 || maxVars > 100000 {
		maxVars = 3000
	}
	cfg := &store.UserPHPSettings{
		UserID:            rc.effectiveUser.ID,
		MemoryLimit:       strings.TrimSpace(r.FormValue("memory_limit")),
		UploadMaxFilesize: strings.TrimSpace(r.FormValue("upload_max_filesize")),
		PostMaxSize:       strings.TrimSpace(r.FormValue("post_max_size")),
		MaxExecutionTime:  maxExec,
		MaxInputVars:      maxVars,
		DisplayErrors:     r.FormValue("display_errors") == "1",
		OPcacheEnabled:    r.FormValue("opcache_enabled") == "1",
		DateTimezone:      strings.TrimSpace(r.FormValue("date_timezone")),
		CustomINI:         r.FormValue("custom_ini"),
	}
	if err := s.st.SaveUserPHPSettings(cfg); err != nil {
		redirectMsg(w, r, "/user/php-selector", "err", err.Error())
		return
	}
	var pkg *store.Package
	if rc.effectiveUser.PackageID > 0 {
		pkg, _ = s.st.GetPackageByID(rc.effectiveUser.PackageID)
	}
	doms, _ := s.st.ListDomainsByUser(rc.effectiveUser.ID)
	seen := map[string]bool{}
	for _, d := range doms {
		if !seen[d.PHPVersion] {
			seen[d.PHPVersion] = true
			if err := s.drv.SyncIsolatedPHPPool(rc.effectiveUser, d.PHPVersion, pkg, cfg); err != nil {
				redirectMsg(w, r, "/user/php-selector", "err", "PHP-FPM herladen mislukt: "+err.Error())
				return
			}
		}
	}
	redirectMsg(w, r, "/user/php-selector", "ok", "PHP-opties opgeslagen en direct toegepast op jouw geïsoleerde PHP-FPM pool.")
}

// --- User: Node.js & Python App Selector ---

func (s *Server) handleUserApps(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if _, ok := s.requireActiveDomain(w, r, rc); !ok {
		return
	}
	apps, _ := s.st.ListWebAppsByUser(rc.effectiveUser.ID)
	s.renderPage(w, r, rc, "user_apps", "Setup Node.js / Python App", "Node.js & Python Apps", map[string]any{
		"Apps":      apps,
		"Isolation": s.drv.GetIsolationStatus(),
	})
}

func (s *Server) handleUserAppAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	rt := r.FormValue("runtime")
	if rt != "nodejs" && rt != "python" {
		rt = "nodejs"
	}
	appRoot := strings.TrimSpace(r.FormValue("app_root"))
	entryCmd := strings.TrimSpace(r.FormValue("entry_cmd"))
	baseURI := strings.TrimSpace(r.FormValue("base_uri"))
	if baseURI == "" || !strings.HasPrefix(baseURI, "/") {
		baseURI = "/"
	}
	if name == "" || appRoot == "" || entryCmd == "" {
		redirectMsg(w, r, "/user/apps", "err", "Naam, app-map en startcommando zijn verplicht.")
		return
	}
	app := &store.WebApp{
		UserID:   rc.effectiveUser.ID,
		DomainID: dom.ID,
		Name:     name,
		Runtime:  rt,
		AppRoot:  appRoot,
		EntryCmd: entryCmd,
		Port:     s.st.NextFreeAppPort(),
		BaseURI:  baseURI,
		EnvVars:  r.FormValue("env_vars"),
		Status:   "running",
	}
	id, err := s.st.CreateWebApp(app)
	if err != nil {
		redirectMsg(w, r, "/user/apps", "err", err.Error())
		return
	}
	app.ID = id
	var pkg *store.Package
	if rc.effectiveUser.PackageID > 0 {
		pkg, _ = s.st.GetPackageByID(rc.effectiveUser.PackageID)
	}
	if err := s.drv.SyncWebApp(rc.effectiveUser, app, pkg); err != nil {
		_ = s.st.UpdateWebAppStatus(app.ID, "error")
		redirectMsg(w, r, "/user/apps", "err", "App service starten mislukt: "+err.Error())
		return
	}
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	redirectMsg(w, r, "/user/apps", "ok", fmt.Sprintf("%s app '%s' gestart op 127.0.0.1:%d en gekoppeld aan %s%s.", rt, name, app.Port, dom.Name, baseURI))
}

func (s *Server) handleUserAppControl(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	action := r.FormValue("action")
	app, err := s.st.GetWebAppByID(id, rc.effectiveUser.ID)
	if err != nil {
		redirectMsg(w, r, "/user/apps", "err", "App niet gevonden.")
		return
	}
	if err := s.drv.ControlWebApp(rc.effectiveUser, app, action); err != nil {
		redirectMsg(w, r, "/user/apps", "err", err.Error())
		return
	}
	st := "running"
	if action == "stop" {
		st = "stopped"
	}
	_ = s.st.UpdateWebAppStatus(app.ID, st)
	if dom, derr := s.st.GetDomainByID(app.DomainID); derr == nil {
		_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	}
	redirectMsg(w, r, "/user/apps", "ok", fmt.Sprintf("App %s: %s uitgevoerd.", app.Name, action))
}

func (s *Server) handleUserAppDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	app, err := s.st.GetWebAppByID(id, rc.effectiveUser.ID)
	if err != nil {
		redirectMsg(w, r, "/user/apps", "err", "App niet gevonden.")
		return
	}
	_ = s.drv.DeleteWebAppUnit(rc.effectiveUser, app.ID)
	_ = s.st.DeleteWebApp(app.ID, rc.effectiveUser.ID)
	if dom, derr := s.st.GetDomainByID(app.DomainID); derr == nil {
		_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	}
	redirectMsg(w, r, "/user/apps", "ok", "App "+app.Name+" verwijderd.")
}

// CollectResourceSnapshots samples kernel LVE / cgroups v2 stats for all users into SQLite.
func (s *Server) CollectResourceSnapshots() {
	users, err := s.st.ListUsers("", 0)
	if err != nil {
		return
	}
	for _, u := range users {
		var pkg *store.Package
		if u.PackageID > 0 {
			pkg, _ = s.st.GetPackageByID(u.PackageID)
		}
		st := s.drv.GetCgroupStats(u.Username, u.LinuxUID, pkg)
		_ = s.st.AddResourceSnapshot(&store.ResourceSnapshot{
			UserID:        u.ID,
			Username:      u.Username,
			MemoryMB:      st.MemoryMB,
			PidsCurrent:   st.PidsCurrent,
			CPUThrottled:  st.CPUThrottled,
			MemOOMKills:   st.MemOOMKills,
			MemMaxEvents:  st.MemMaxEvents,
			PidsMaxEvents: st.PidsMaxEvents,
			IOReadBytes:   st.IOReadBytes,
			IOWriteBytes:  st.IOWriteBytes,
		})
	}
	_ = s.st.PurgeOldResourceSnapshots()
}
