package web

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"classicpanel/internal/apps"
	"classicpanel/internal/auth"
	"classicpanel/internal/av"
	"classicpanel/internal/backup"
	"classicpanel/internal/cluster"
	"classicpanel/internal/config"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
	"classicpanel/internal/updater"
)

const sessionCookieName = "classicpanel_sid"

type Server struct {
	cfg        *config.Config
	cfgPath    string
	st         *store.Store
	drv        sysops.SystemDriver
	apps       *apps.Manager
	av         *av.Manager
	bkp        *backup.Manager
	cls        *cluster.Manager
	upd        *updater.Manager
	pages      map[string]*template.Template
	loginTmpl  *template.Template
	mux        *http.ServeMux
}

type reqContext struct {
	sess          *store.Session
	actor         *store.User
	effectiveUser *store.User
	impersonating bool
	activeDomain  *store.Domain
	userDomains   []store.Domain
}

type ViewData struct {
	Title         string
	PanelVersion  string
	WebmailURL    string
	PhpMyAdminURL string
	CSRFToken     string
	Actor         *store.User
	EffectiveUser *store.User
	Impersonating bool
	ActiveLevel   string
	LevelLabel    string
	ActiveDomain  *store.Domain
	UserDomains   []store.Domain
	Breadcrumb    string
	FlashOK       string
	FlashErr      string
	Usage         *store.UsageSummary
	SysInfo       sysops.SystemInfo
	Data          map[string]any
}

var pageNames = []string{
	"home_admin", "home_reseller", "home_user",
	"admin_users", "admin_user_new", "admin_packages", "admin_ips",
	"admin_services", "admin_sysinfo", "admin_cgroups", "admin_bfm",
	"admin_antivirus", "admin_firewall",
	"admin_updates", "admin_cluster", "admin_backups", "admin_da_import",
	"admin_dns", "admin_settings", "admin_audit",
	"user_domains", "user_subdomains", "user_pointers", "user_redirects",
	"user_php", "user_php_selector", "user_resources", "user_apps", "user_antivirus", "user_installer",
	"user_ssl", "user_files", "user_databases", "user_email",
	"user_dns", "user_ftp", "user_cron", "user_git", "user_redis",
	"user_protected", "user_logs", "user_backups", "account_security",
}

func NewServer(cfg *config.Config, cfgPath string, st *store.Store, drv sysops.SystemDriver) (*Server, error) {
	iconBytes, _ := AssetsFS.ReadFile("static/icons.svg")
	iconSpriteHTML := template.HTML(iconBytes)

	funcMap := template.FuncMap{
		"iconSprite": func() template.HTML { return iconSpriteHTML },
		"barClass": func(p int) string {
			if p >= 90 {
				return "crit"
			}
			if p >= 70 {
				return "warn"
			}
			return "ok"
		},
		"limitFmt": func(v int64) string {
			if v <= 0 {
				return "∞"
			}
			return strconv.FormatInt(v, 10)
		},
		"limitInt": func(v int) string {
			if v <= 0 {
				return "∞"
			}
			return strconv.Itoa(v)
		},
		"pct": func(used, max int64) int {
			if max <= 0 {
				return 10
			}
			p := int((used * 100) / max)
			if p > 100 {
				return 100
			}
			if p < 0 {
				return 0
			}
			return p
		},
		"pctInt": func(used, max int) int {
			if max <= 0 {
				return 10
			}
			p := (used * 100) / max
			if p > 100 {
				return 100
			}
			if p < 0 {
				return 0
			}
			return p
		},
		"join": strings.Join,
	}

	base, err := template.New("base").Funcs(funcMap).ParseFS(AssetsFS,
		"templates/layout.html",
		"templates/home.html",
		"templates/admin.html",
		"templates/user.html",
	)
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}

	loginTmpl, err := template.New("login").Funcs(funcMap).ParseFS(AssetsFS, "templates/login.html")
	if err != nil {
		return nil, fmt.Errorf("parse login template: %w", err)
	}

	pages := make(map[string]*template.Template, len(pageNames))
	for _, name := range pageNames {
		cl, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := cl.Parse(fmt.Sprintf(`{{define "content"}}{{template %q .}}{{end}}`, name)); err != nil {
			return nil, fmt.Errorf("bind template %s: %w", name, err)
		}
		pages[name] = cl
	}

	s := &Server{
		cfg:       cfg,
		cfgPath:   cfgPath,
		st:        st,
		drv:       drv,
		apps:      apps.NewManager(st, drv, cfg),
		av:        av.NewManager(st, drv, cfg),
		bkp:       backup.NewManager(st, drv, cfg),
		cls:       cluster.NewManager(st, drv, cfg),
		upd:       updater.NewManager(cfg),
		pages:     pages,
		loginTmpl: loginTmpl,
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	staticSub, _ := fs.Sub(AssetsFS, "static")
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))

	// Built-in HTTPS reverse proxy for Roundcube Webmail & phpMyAdmin (served by local Apache on 127.0.0.1:8080)
	if !s.cfg.DevMode {
		if target, err := url.Parse("http://127.0.0.1:8080"); err == nil {
			proxy := httputil.NewSingleHostReverseProxy(target)
			origDirector := proxy.Director
			proxy.Director = func(req *http.Request) {
				origHost := req.Host
				origDirector(req)
				req.Host = origHost
				req.Header.Set("X-Forwarded-Host", origHost)
				req.Header.Set("X-Forwarded-Proto", "https")
			}
			proxy.ModifyResponse = func(resp *http.Response) error {
				if loc := resp.Header.Get("Location"); strings.HasPrefix(loc, "http://") && resp.Request != nil {
					prefix := "http://" + resp.Request.Host
					if strings.HasPrefix(loc, prefix) {
						resp.Header.Set("Location", "https://"+resp.Request.Host+strings.TrimPrefix(loc, prefix))
					}
				}
				return nil
			}
			s.mux.HandleFunc("/roundcube", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/roundcube/", http.StatusMovedPermanently)
			})
			s.mux.Handle("/roundcube/", proxy)
			s.mux.HandleFunc("/phpmyadmin", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/phpmyadmin/", http.StatusMovedPermanently)
			})
			s.mux.Handle("/phpmyadmin/", proxy)
			s.mux.Handle("/phpMyAdmin/", proxy)
		}
	}

	// Auth
	s.mux.HandleFunc("GET /login", s.handleLoginGet)
	s.mux.HandleFunc("POST /login", s.handleLoginPost)
	s.mux.HandleFunc("POST /logout", s.withAuth(s.handleLogout))

	// Navigation & Impersonation
	s.mux.HandleFunc("GET /{$}", s.withAuth(s.handleHome))
	s.mux.HandleFunc("GET /switch-level", s.withAuth(s.handleSwitchLevel))
	s.mux.HandleFunc("POST /switch-domain", s.withAuth(s.handleSwitchDomain))
	s.mux.HandleFunc("POST /impersonate", s.withAuth(s.handleImpersonateStart))
	s.mux.HandleFunc("POST /impersonate/stop", s.withAuth(s.handleImpersonateStop))

	// Account Security (Password, 2FA, Login Keys)
	s.mux.HandleFunc("GET /account/security", s.withAuth(s.handleSecurityGet))
	s.mux.HandleFunc("POST /account/password", s.withAuth(s.handlePasswordPost))
	s.mux.HandleFunc("POST /account/2fa/enable", s.withAuth(s.handle2FAEnable))
	s.mux.HandleFunc("POST /account/2fa/disable", s.withAuth(s.handle2FADisable))
	s.mux.HandleFunc("POST /account/keys/create", s.withAuth(s.handleLoginKeyCreate))
	s.mux.HandleFunc("POST /account/keys/delete", s.withAuth(s.handleLoginKeyDelete))

	// Admin & Reseller routes
	s.mux.HandleFunc("GET /admin/users", s.withRole(store.RoleReseller, s.handleAdminUsers))
	s.mux.HandleFunc("GET /reseller/users", s.withRole(store.RoleReseller, s.handleAdminUsers))
	s.mux.HandleFunc("GET /admin/users/new", s.withRole(store.RoleReseller, s.handleAdminUserNew))
	s.mux.HandleFunc("GET /reseller/users/new", s.withRole(store.RoleReseller, s.handleAdminUserNew))
	s.mux.HandleFunc("POST /admin/users/create", s.withRole(store.RoleReseller, s.handleAdminUserCreate))
	s.mux.HandleFunc("POST /admin/users/suspend", s.withRole(store.RoleReseller, s.handleAdminUserSuspend))
	s.mux.HandleFunc("POST /admin/users/delete", s.withRole(store.RoleReseller, s.handleAdminUserDelete))

	s.mux.HandleFunc("GET /admin/packages", s.withRole(store.RoleReseller, s.handleAdminPackages))
	s.mux.HandleFunc("GET /reseller/packages", s.withRole(store.RoleReseller, s.handleAdminPackages))
	s.mux.HandleFunc("POST /admin/packages/create", s.withRole(store.RoleReseller, s.handleAdminPackageCreate))
	s.mux.HandleFunc("POST /admin/packages/delete", s.withRole(store.RoleReseller, s.handleAdminPackageDelete))

	s.mux.HandleFunc("GET /admin/ips", s.withRole(store.RoleReseller, s.handleAdminIPs))
	s.mux.HandleFunc("POST /admin/ips/add", s.withRole(store.RoleAdmin, s.handleAdminIPAdd))
	s.mux.HandleFunc("POST /admin/ips/delete", s.withRole(store.RoleAdmin, s.handleAdminIPDelete))

	s.mux.HandleFunc("GET /admin/services", s.withRole(store.RoleAdmin, s.handleAdminServices))
	s.mux.HandleFunc("POST /admin/services/control", s.withRole(store.RoleAdmin, s.handleAdminServiceControl))
	s.mux.HandleFunc("GET /admin/sysinfo", s.withRole(store.RoleAdmin, s.handleAdminSysInfo))
	s.mux.HandleFunc("GET /admin/cgroups", s.withRole(store.RoleReseller, s.handleAdminCgroups))
	s.mux.HandleFunc("POST /admin/cgroups/reapply", s.withRole(store.RoleAdmin, s.handleAdminIsolationReapply))
	s.mux.HandleFunc("POST /admin/cgroups/harden", s.withRole(store.RoleAdmin, s.handleAdminKernelHarden))
	s.mux.HandleFunc("GET /admin/dns", s.withRole(store.RoleAdmin, s.handleAdminDNS))
	s.mux.HandleFunc("GET /admin/audit", s.withRole(store.RoleAdmin, s.handleAdminAudit))

	s.mux.HandleFunc("GET /admin/bfm", s.withRole(store.RoleAdmin, s.handleAdminBFM))
	s.mux.HandleFunc("POST /admin/bfm/block", s.withRole(store.RoleAdmin, s.handleAdminBFMBlock))
	s.mux.HandleFunc("POST /admin/bfm/unblock", s.withRole(store.RoleAdmin, s.handleAdminBFMUnblock))

	s.mux.HandleFunc("GET /admin/antivirus", s.withRole(store.RoleAdmin, s.handleAdminAntivirus))
	s.mux.HandleFunc("POST /admin/antivirus/scan", s.withRole(store.RoleAdmin, s.handleAdminAVScan))
	s.mux.HandleFunc("POST /admin/antivirus/action", s.withRole(store.RoleAdmin, s.handleAdminAVAction))
	s.mux.HandleFunc("POST /admin/antivirus/whitelist-delete", s.withRole(store.RoleAdmin, s.handleAdminAVWhitelistDelete))
	s.mux.HandleFunc("POST /admin/antivirus/freshclam", s.withRole(store.RoleAdmin, s.handleAdminAVFreshclam))
	s.mux.HandleFunc("POST /admin/antivirus/mail-toggle", s.withRole(store.RoleAdmin, s.handleAdminAVMailToggle))

	s.mux.HandleFunc("GET /admin/firewall", s.withRole(store.RoleAdmin, s.handleAdminFirewall))
	s.mux.HandleFunc("POST /admin/firewall/rule-add", s.withRole(store.RoleAdmin, s.handleAdminFirewallRuleAdd))
	s.mux.HandleFunc("POST /admin/firewall/rule-delete", s.withRole(store.RoleAdmin, s.handleAdminFirewallRuleDelete))
	s.mux.HandleFunc("POST /admin/firewall/port", s.withRole(store.RoleAdmin, s.handleAdminFirewallPort))
	s.mux.HandleFunc("POST /admin/firewall/f2b-unban", s.withRole(store.RoleAdmin, s.handleAdminFirewallFail2BanUnban))
	s.mux.HandleFunc("POST /admin/firewall/harden", s.withRole(store.RoleAdmin, s.handleAdminFirewallHarden))
	s.mux.HandleFunc("POST /admin/firewall/sync", s.withRole(store.RoleAdmin, s.handleAdminFirewallSync))

	s.mux.HandleFunc("GET /admin/updates", s.withRole(store.RoleAdmin, s.handleAdminUpdates))
	s.mux.HandleFunc("POST /admin/updates/dnf", s.withRole(store.RoleAdmin, s.handleAdminUpdatesDNF))
	s.mux.HandleFunc("POST /admin/updates/install-php", s.withRole(store.RoleAdmin, s.handleAdminInstallPHP))
	s.mux.HandleFunc("POST /admin/updates/panel-release", s.withRole(store.RoleAdmin, s.handleAdminPanelReleaseUpdate))
	s.mux.HandleFunc("POST /admin/updates/panel-git", s.withRole(store.RoleAdmin, s.handleAdminPanelGitUpdate))
	s.mux.HandleFunc("POST /admin/updates/panel-rollback", s.withRole(store.RoleAdmin, s.handleAdminPanelRollback))

	s.mux.HandleFunc("GET /admin/cluster", s.withRole(store.RoleAdmin, s.handleAdminCluster))
	s.mux.HandleFunc("POST /admin/cluster/add", s.withRole(store.RoleAdmin, s.handleAdminClusterAdd))
	s.mux.HandleFunc("POST /admin/cluster/test", s.withRole(store.RoleAdmin, s.handleAdminClusterTest))
	s.mux.HandleFunc("POST /admin/cluster/delete", s.withRole(store.RoleAdmin, s.handleAdminClusterDelete))

	s.mux.HandleFunc("GET /admin/backups", s.withRole(store.RoleReseller, s.handleAdminBackups))
	s.mux.HandleFunc("POST /admin/backups/run", s.withRole(store.RoleReseller, s.handleAdminBackupsRun))
	s.mux.HandleFunc("GET /admin/da-import", s.withRole(store.RoleReseller, s.handleAdminDAImport))
	s.mux.HandleFunc("POST /admin/da-import/run", s.withRole(store.RoleReseller, s.handleAdminDAImportRun))

	s.mux.HandleFunc("GET /admin/settings", s.withRole(store.RoleAdmin, s.handleAdminSettings))
	s.mux.HandleFunc("POST /admin/settings/save", s.withRole(store.RoleAdmin, s.handleAdminSettingsSave))
	s.mux.HandleFunc("POST /admin/settings/panel-ssl", s.withRole(store.RoleAdmin, s.handleAdminPanelSSL))

	// User routes
	s.mux.HandleFunc("GET /user/domains", s.withAuth(s.handleUserDomains))
	s.mux.HandleFunc("POST /user/domains/add", s.withAuth(s.handleUserDomainAdd))
	s.mux.HandleFunc("POST /user/domains/delete", s.withAuth(s.handleUserDomainDelete))

	s.mux.HandleFunc("GET /user/subdomains", s.withAuth(s.handleUserSubdomains))
	s.mux.HandleFunc("POST /user/subdomains/add", s.withAuth(s.handleUserSubdomainAdd))
	s.mux.HandleFunc("POST /user/subdomains/delete", s.withAuth(s.handleUserSubdomainDelete))

	s.mux.HandleFunc("GET /user/pointers", s.withAuth(s.handleUserPointers))
	s.mux.HandleFunc("POST /user/pointers/add", s.withAuth(s.handleUserPointerAdd))
	s.mux.HandleFunc("POST /user/pointers/delete", s.withAuth(s.handleUserPointerDelete))

	s.mux.HandleFunc("GET /user/redirects", s.withAuth(s.handleUserRedirects))
	s.mux.HandleFunc("POST /user/redirects/add", s.withAuth(s.handleUserRedirectAdd))
	s.mux.HandleFunc("POST /user/redirects/delete", s.withAuth(s.handleUserRedirectDelete))

	s.mux.HandleFunc("GET /user/php", s.withAuth(s.handleUserPHP))
	s.mux.HandleFunc("POST /user/php/save", s.withAuth(s.handleUserPHPSave))
	s.mux.HandleFunc("GET /user/php-selector", s.withAuth(s.handleUserPHPSelector))
	s.mux.HandleFunc("POST /user/php-selector/save", s.withAuth(s.handleUserPHPSelectorSave))
	s.mux.HandleFunc("GET /user/resources", s.withAuth(s.handleUserResources))
	s.mux.HandleFunc("GET /user/apps", s.withAuth(s.handleUserApps))
	s.mux.HandleFunc("POST /user/apps/add", s.withAuth(s.handleUserAppAdd))
	s.mux.HandleFunc("POST /user/apps/control", s.withAuth(s.handleUserAppControl))
	s.mux.HandleFunc("POST /user/apps/delete", s.withAuth(s.handleUserAppDelete))

	s.mux.HandleFunc("GET /user/ssl", s.withAuth(s.handleUserSSL))
	s.mux.HandleFunc("POST /user/ssl/letsencrypt", s.withAuth(s.handleUserSSLLetsEncrypt))
	s.mux.HandleFunc("POST /user/ssl/custom", s.withAuth(s.handleUserSSLCustom))

	s.mux.HandleFunc("GET /user/files", s.withAuth(s.handleUserFiles))
	s.mux.HandleFunc("POST /user/files/save", s.withAuth(s.handleUserFileSave))
	s.mux.HandleFunc("POST /user/files/mkdir", s.withAuth(s.handleUserFileMkdir))
	s.mux.HandleFunc("POST /user/files/upload", s.withAuth(s.handleUserFileUpload))
	s.mux.HandleFunc("POST /user/files/delete", s.withAuth(s.handleUserFileDelete))

	s.mux.HandleFunc("GET /user/databases", s.withAuth(s.handleUserDatabases))
	s.mux.HandleFunc("POST /user/databases/add", s.withAuth(s.handleUserDatabaseAdd))
	s.mux.HandleFunc("POST /user/databases/delete", s.withAuth(s.handleUserDatabaseDelete))

	s.mux.HandleFunc("GET /user/email", s.withAuth(s.handleUserEmail))
	s.mux.HandleFunc("POST /user/email/add", s.withAuth(s.handleUserEmailAdd))
	s.mux.HandleFunc("POST /user/email/delete", s.withAuth(s.handleUserEmailDelete))
	s.mux.HandleFunc("POST /user/email/forwarder-add", s.withAuth(s.handleUserForwarderAdd))
	s.mux.HandleFunc("POST /user/email/forwarder-delete", s.withAuth(s.handleUserForwarderDelete))
	s.mux.HandleFunc("POST /user/email/autoresponder", s.withAuth(s.handleUserAutoresponderSave))
	s.mux.HandleFunc("POST /user/email/dkim", s.withAuth(s.handleUserDKIMGenerate))

	s.mux.HandleFunc("GET /user/dns", s.withAuth(s.handleUserDNS))
	s.mux.HandleFunc("POST /user/dns/add", s.withAuth(s.handleUserDNSAdd))
	s.mux.HandleFunc("POST /user/dns/delete", s.withAuth(s.handleUserDNSDelete))

	s.mux.HandleFunc("GET /user/ftp", s.withAuth(s.handleUserFTP))
	s.mux.HandleFunc("POST /user/ftp/add", s.withAuth(s.handleUserFTPAdd))
	s.mux.HandleFunc("POST /user/ftp/delete", s.withAuth(s.handleUserFTPDelete))

	s.mux.HandleFunc("GET /user/cron", s.withAuth(s.handleUserCron))
	s.mux.HandleFunc("POST /user/cron/add", s.withAuth(s.handleUserCronAdd))
	s.mux.HandleFunc("POST /user/cron/delete", s.withAuth(s.handleUserCronDelete))

	s.mux.HandleFunc("GET /user/git", s.withAuth(s.handleUserGit))
	s.mux.HandleFunc("POST /user/git/add", s.withAuth(s.handleUserGitAdd))
	s.mux.HandleFunc("POST /user/git/deploy", s.withAuth(s.handleUserGitDeploy))
	s.mux.HandleFunc("POST /user/git/delete", s.withAuth(s.handleUserGitDelete))

	s.mux.HandleFunc("GET /user/redis", s.withAuth(s.handleUserRedis))
	s.mux.HandleFunc("POST /user/redis/save", s.withAuth(s.handleUserRedisSave))

	s.mux.HandleFunc("GET /user/protected", s.withAuth(s.handleUserProtected))
	s.mux.HandleFunc("POST /user/protected/add", s.withAuth(s.handleUserProtectedAdd))
	s.mux.HandleFunc("POST /user/protected/delete", s.withAuth(s.handleUserProtectedDelete))

	s.mux.HandleFunc("GET /user/logs", s.withAuth(s.handleUserLogs))
	s.mux.HandleFunc("GET /user/antivirus", s.withAuth(s.handleUserAntivirus))
	s.mux.HandleFunc("POST /user/antivirus/scan", s.withAuth(s.handleUserAVScan))
	s.mux.HandleFunc("GET /user/installer", s.withAuth(s.handleUserInstaller))
	s.mux.HandleFunc("POST /user/installer/install", s.withAuth(s.handleUserInstallerInstall))
	s.mux.HandleFunc("POST /user/installer/update", s.withAuth(s.handleUserInstallerUpdate))
	s.mux.HandleFunc("POST /user/installer/clone", s.withAuth(s.handleUserInstallerClone))
	s.mux.HandleFunc("POST /user/installer/reset-pass", s.withAuth(s.handleUserInstallerResetPass))
	s.mux.HandleFunc("POST /user/installer/toggle-auto", s.withAuth(s.handleUserInstallerToggleAuto))
	s.mux.HandleFunc("POST /user/installer/delete", s.withAuth(s.handleUserInstallerDelete))
	s.mux.HandleFunc("GET /user/backups", s.withAuth(s.handleUserBackups))
	s.mux.HandleFunc("POST /user/backups/create", s.withAuth(s.handleUserBackupCreate))

	// API, Cluster & Webhooks
	s.mux.HandleFunc("GET /api/health", s.handleAPIHealth)
	s.mux.HandleFunc("POST /api/cluster/ping", s.handleAPIClusterPing)
	s.mux.HandleFunc("POST /api/cluster/dns-sync", s.handleAPIClusterDNSSync)
	s.mux.HandleFunc("POST /api/webhook/git/{id}", s.handleAPIGitWebhook)
	s.mux.HandleFunc("GET /api/v1/users", s.handleAPIV1Users)
	s.mux.HandleFunc("GET /api/v1/domains", s.handleAPIV1Domains)
}

type authedHandler func(w http.ResponseWriter, r *http.Request, rc *reqContext)

func (s *Server) withAuth(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rc, ok := s.loadSessionContext(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			if err := s.verifyCSRF(r, rc.sess); err != nil {
				http.Error(w, "Ongeldige CSRF-token — ververs de pagina en probeer opnieuw.", http.StatusForbidden)
				return
			}
		}
		next(w, r, rc)
	}
}

func (s *Server) withRole(minRole string, next authedHandler) http.HandlerFunc {
	return s.withAuth(func(w http.ResponseWriter, r *http.Request, rc *reqContext) {
		if !auth.CanAccessLevel(rc.effectiveUser, minRole) {
			http.Error(w, "Geen toegang voor dit accountniveau.", http.StatusForbidden)
			return
		}
		next(w, r, rc)
	})
}

func (s *Server) loadSessionContext(r *http.Request) (*reqContext, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	sess, err := s.st.GetSession(c.Value)
	if err != nil || time.Now().After(sess.ExpiresAt) {
		return nil, false
	}
	actor, err := s.st.GetUserByID(sess.UserID)
	if err != nil || actor.Suspended {
		return nil, false
	}
	eff := actor
	imp := false
	if sess.ImpersonatingID > 0 {
		if target, terr := s.st.GetUserByID(sess.ImpersonatingID); terr == nil && auth.CanImpersonate(actor, target) {
			eff = target
			imp = true
		}
	}
	if !auth.CanAccessLevel(eff, sess.ActiveLevel) {
		sess.ActiveLevel = eff.Role
	}

	domains, _ := s.st.ListDomainsByUser(eff.ID)
	var activeDom *store.Domain
	if qid, qerr := strconv.ParseInt(r.URL.Query().Get("domain_id"), 10, 64); qerr == nil && qid > 0 {
		for i := range domains {
			if domains[i].ID == qid {
				activeDom = &domains[i]
				break
			}
		}
		if activeDom == nil && eff.Role == store.RoleAdmin {
			if d, derr := s.st.GetDomainByID(qid); derr == nil {
				activeDom = d
			}
		}
	}
	if activeDom == nil && sess.ActiveDomainID > 0 {
		for i := range domains {
			if domains[i].ID == sess.ActiveDomainID {
				activeDom = &domains[i]
				break
			}
		}
	}
	if activeDom == nil && len(domains) > 0 {
		activeDom = &domains[0]
	}

	return &reqContext{
		sess:          sess,
		actor:         actor,
		effectiveUser: eff,
		impersonating: imp,
		activeDomain:  activeDom,
		userDomains:   domains,
	}, true
}

func (s *Server) verifyCSRF(r *http.Request, sess *store.Session) error {
	ct := r.Header.Get("Content-Type")
	var tok string
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			return err
		}
		tok = r.FormValue("csrf_token")
	} else {
		if err := r.ParseForm(); err != nil {
			return err
		}
		tok = r.FormValue("csrf_token")
	}
	if tok == "" || tok != sess.CSRFToken {
		return fmt.Errorf("csrf mismatch")
	}
	return nil
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, rc *reqContext, tmplName, title, breadcrumb string, data map[string]any) {
	t, ok := s.pages[tmplName]
	if !ok {
		http.Error(w, "Template niet gevonden: "+tmplName, http.StatusInternalServerError)
		return
	}
	if data == nil {
		data = map[string]any{}
	}
	levelLabel := "User Level"
	switch rc.sess.ActiveLevel {
	case store.RoleAdmin:
		levelLabel = "Admin Level"
	case store.RoleReseller:
		levelLabel = "Reseller Level"
	}
	usage, _ := s.st.GetUsageSummary(rc.effectiveUser.ID)

	vd := ViewData{
		Title:         title,
		PanelVersion:  config.PanelVersion,
		WebmailURL:    s.cfg.WebmailURL,
		PhpMyAdminURL: s.cfg.PhpMyAdminURL,
		CSRFToken:     rc.sess.CSRFToken,
		Actor:         rc.actor,
		EffectiveUser: rc.effectiveUser,
		Impersonating: rc.impersonating,
		ActiveLevel:   rc.sess.ActiveLevel,
		LevelLabel:    levelLabel,
		ActiveDomain:  rc.activeDomain,
		UserDomains:   rc.userDomains,
		Breadcrumb:    breadcrumb,
		FlashOK:       r.URL.Query().Get("ok"),
		FlashErr:      r.URL.Query().Get("err"),
		Usage:         usage,
		SysInfo:       s.drv.GetSystemInfo(config.PanelVersion),
		Data:          data,
	}

	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", vd); err != nil {
		http.Error(w, "Renderfout: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

func redirectMsg(w http.ResponseWriter, r *http.Request, target, key, msg string) {
	u, err := url.Parse(target)
	if err != nil {
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	q := u.Query()
	q.Set(key, msg)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// BootstrapDefaults ensures an initial admin, default packages, and server IP exist on first run.
func BootstrapDefaults(st *store.Store, drv sysops.SystemDriver, cfg *config.Config, initialAdminPass string) (createdAdmin bool, adminPass string, err error) {
	if cfg.ClusterSecret == "" {
		if sec := st.GetSetting("cluster_secret", ""); sec != "" {
			cfg.ClusterSecret = sec
		} else if tok, terr := auth.GenerateToken(24); terr == nil {
			cfg.ClusterSecret = tok
			_ = st.SetSetting("cluster_secret", tok)
		}
	}

	ips, _ := st.ListIPs()
	if len(ips) == 0 {
		_, _ = st.CreateIP(&store.IPAddress{
			IP:         cfg.ServerIP,
			Netmask:    "255.255.255.0",
			Status:     "server",
			ResellerID: 1,
			Nameserver: cfg.Nameserver1,
		})
	}

	pkgs, _ := st.ListPackages("")
	var defaultUserPkgID int64
	if len(pkgs) == 0 {
		defaultUserPkgID, _ = st.CreatePackage(&store.Package{
			OwnerID: 1, Name: "Standard-10GB", Type: "user",
			DiskQuotaMB: 10240, BandwidthMB: 102400, MaxDomains: 10, MaxSubdomains: 50,
			MaxEmails: 50, MaxDatabases: 10, MaxFTP: 10, MaxPointers: 10,
			AllowSSL: true, AllowPHP: true, AllowSSH: false, AllowDNS: true, AllowCron: true, AllowGit: true, AllowRedis: true,
			CPUQuotaPct: 200, MemoryMaxMB: 2048, TasksMax: 128, EntryProcesses: 20,
			IOReadMBs: 50, IOWriteMBs: 50, IOPSRead: 1024, IOPSWrite: 1024,
			CageEnabled: true, DBMaxConns: 30, DBMaxStmtSec: 60, RedisMaxMB: 128,
		})
		_, _ = st.CreatePackage(&store.Package{
			OwnerID: 1, Name: "Unlimited-Pro", Type: "user",
			DiskQuotaMB: 0, BandwidthMB: 0, MaxDomains: 0, MaxSubdomains: 0,
			MaxEmails: 0, MaxDatabases: 0, MaxFTP: 0, MaxPointers: 0,
			AllowSSL: true, AllowPHP: true, AllowSSH: true, AllowDNS: true, AllowCron: true, AllowGit: true, AllowRedis: true,
			CPUQuotaPct: 400, MemoryMaxMB: 4096, TasksMax: 256, EntryProcesses: 40,
			CageEnabled: true, DBMaxConns: 60, DBMaxStmtSec: 120, RedisMaxMB: 256,
		})
		_, _ = st.CreatePackage(&store.Package{
			OwnerID: 1, Name: "Reseller-Starter", Type: "reseller",
			DiskQuotaMB: 51200, BandwidthMB: 512000, MaxDomains: 100, MaxSubdomains: 250,
			MaxEmails: 250, MaxDatabases: 50, MaxFTP: 50, MaxPointers: 50,
			AllowSSL: true, AllowPHP: true, AllowSSH: false, AllowDNS: true, AllowCron: true, AllowGit: true, AllowRedis: true,
			CPUQuotaPct: 400, MemoryMaxMB: 4096, TasksMax: 256, EntryProcesses: 40,
			CageEnabled: true, DBMaxConns: 60, DBMaxStmtSec: 120, RedisMaxMB: 256,
		})
	} else {
		defaultUserPkgID = pkgs[0].ID
	}

	count, err := st.CountUsers()
	if err != nil {
		return false, "", err
	}
	if count == 0 {
		pass := initialAdminPass
		if pass == "" {
			if cfg.DevMode {
				pass = "admin1234"
			} else {
				pass, _ = auth.GenerateToken(10)
			}
		}
		hash, err := auth.HashPassword(pass)
		if err != nil {
			return false, "", err
		}
		uid, _ := drv.EnsureLinuxUser("admin", pass, true)
		_, err = st.CreateUser(&store.User{
			Username:     "admin",
			PasswordHash: hash,
			Email:        "admin@" + cfg.Hostname,
			Role:         store.RoleAdmin,
			CreatorID:    0,
			PackageID:    defaultUserPkgID,
			IPAddress:    cfg.ServerIP,
			LinuxUID:     uid,
		})
		if err != nil {
			return false, "", err
		}
		return true, pass, nil
	}
	return false, "", nil
}
