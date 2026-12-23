package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"classicpanel/internal/apps"
	"classicpanel/internal/auth"
)

func (s *Server) handleUserInstaller(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if _, ok := s.requireActiveDomain(w, r, rc); !ok {
		return
	}
	installed, _ := s.st.ListInstalledAppsByUser(rc.effectiveUser.ID)
	s.renderPage(w, r, rc, "user_installer", "Installatron — 1-Klik WordPress & App Installer", "App Installer (WordPress)", map[string]any{
		"Apps": installed,
	})
}

func (s *Server) handleUserInstallerInstall(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	req := apps.InstallRequest{
		AppType:       strings.TrimSpace(r.FormValue("app_type")),
		SubPath:       strings.TrimSpace(r.FormValue("sub_path")),
		SiteTitle:     strings.TrimSpace(r.FormValue("site_title")),
		AdminUser:     strings.TrimSpace(r.FormValue("admin_user")),
		AdminPass:     r.FormValue("admin_pass"),
		AdminEmail:    strings.TrimSpace(r.FormValue("admin_email")),
		Locale:        strings.TrimSpace(r.FormValue("locale")),
		AutoUpdate:    r.FormValue("auto_update") == "1",
		HardenWP:      r.FormValue("harden_wp") == "1",
		OverwriteRoot: r.FormValue("overwrite_root") == "1",
	}
	installed, err := s.apps.InstallWordPress(rc.effectiveUser, dom, req)
	if err != nil {
		redirectMsg(w, r, "/user/installer", "err", "Installatie mislukt: "+err.Error())
		return
	}
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "app_install", installed.AppType+"@"+installed.SiteURL, auth.ClientIP(r), "db="+installed.DBName)
	appLabel := "WordPress"
	if installed.AppType == "woocommerce" {
		appLabel = "WordPress + WooCommerce"
	}
	redirectMsg(w, r, "/user/installer", "ok",
		fmt.Sprintf("%s v%s succesvol geïnstalleerd op %s (Database: %s, Admin: %s).",
			appLabel, installed.Version, installed.SiteURL, installed.DBName, installed.AdminUser))
}

func (s *Server) handleUserInstallerUpdate(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	app, err := s.st.GetInstalledAppByID(id)
	if err != nil || app.UserID != rc.effectiveUser.ID {
		redirectMsg(w, r, "/user/installer", "err", "Applicatie niet gevonden.")
		return
	}
	phpVer := s.cfg.DefaultPHP
	if dom, derr := s.st.GetDomainByID(app.DomainID); derr == nil && dom.PHPVersion != "" {
		phpVer = dom.PHPVersion
	}
	if _, err := s.apps.UpdateApp(rc.effectiveUser, app, phpVer); err != nil {
		redirectMsg(w, r, "/user/installer", "err", "Update mislukt: "+err.Error())
		return
	}
	redirectMsg(w, r, "/user/installer", "ok", "WordPress core, plugins en thema's van "+app.SiteURL+" zijn bijgewerkt.")
}

func (s *Server) handleUserInstallerClone(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	sub := strings.TrimSpace(r.FormValue("staging_path"))
	app, err := s.st.GetInstalledAppByID(id)
	if err != nil || app.UserID != rc.effectiveUser.ID {
		redirectMsg(w, r, "/user/installer", "err", "Applicatie niet gevonden.")
		return
	}
	dom, err := s.st.GetDomainByID(app.DomainID)
	if err != nil {
		redirectMsg(w, r, "/user/installer", "err", "Domein niet gevonden.")
		return
	}
	cloned, err := s.apps.CloneToStaging(rc.effectiveUser, dom, app, sub)
	if err != nil {
		redirectMsg(w, r, "/user/installer", "err", "Staging klonen mislukt: "+err.Error())
		return
	}
	redirectMsg(w, r, "/user/installer", "ok", "Staging-kloon klaar op "+cloned.SiteURL+" (eigen DB: "+cloned.DBName+").")
}

func (s *Server) handleUserInstallerResetPass(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	newPass := r.FormValue("new_pass")
	app, err := s.st.GetInstalledAppByID(id)
	if err != nil || app.UserID != rc.effectiveUser.ID {
		redirectMsg(w, r, "/user/installer", "err", "Applicatie niet gevonden.")
		return
	}
	phpVer := s.cfg.DefaultPHP
	if dom, derr := s.st.GetDomainByID(app.DomainID); derr == nil && dom.PHPVersion != "" {
		phpVer = dom.PHPVersion
	}
	if err := s.apps.ResetAdminPassword(rc.effectiveUser, app, phpVer, newPass); err != nil {
		redirectMsg(w, r, "/user/installer", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/user/installer", "ok", "WordPress admin-wachtwoord voor "+app.AdminUser+" ("+app.SiteURL+") bijgewerkt.")
}

func (s *Server) handleUserInstallerToggleAuto(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	app, err := s.st.GetInstalledAppByID(id)
	if err != nil || app.UserID != rc.effectiveUser.ID {
		redirectMsg(w, r, "/user/installer", "err", "Applicatie niet gevonden.")
		return
	}
	_ = s.st.UpdateInstalledAppMeta(app.ID, app.Version, app.Status, app.LastAction, !app.AutoUpdate)
	redirectMsg(w, r, "/user/installer", "ok", "Auto-update instelling bijgewerkt.")
}

func (s *Server) handleUserInstallerDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	dropDB := r.FormValue("drop_db") == "1"
	app, err := s.st.GetInstalledAppByID(id)
	if err != nil || app.UserID != rc.effectiveUser.ID {
		redirectMsg(w, r, "/user/installer", "err", "Applicatie niet gevonden.")
		return
	}
	if err := s.apps.UninstallApp(rc.effectiveUser, app, dropDB); err != nil {
		redirectMsg(w, r, "/user/installer", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/user/installer", "ok", "Applicatie "+app.SiteURL+" verwijderd.")
}

func (s *Server) RunScheduledAppAutoUpdates() {
	s.apps.RunAutoUpdates()
}
