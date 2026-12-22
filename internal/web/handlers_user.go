package web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
)

func (s *Server) requireActiveDomain(w http.ResponseWriter, r *http.Request, rc *reqContext) (*store.Domain, bool) {
	if rc.activeDomain == nil {
		redirectMsg(w, r, "/user/domains", "err", "Voeg eerst een domein toe om deze functie te gebruiken.")
		return nil, false
	}
	return rc.activeDomain, true
}

func (s *Server) provisionNewDomain(u *store.User, domName, phpVer, webStack string) error {
	if !auth.ValidPHPVersion(phpVer) {
		phpVer = s.cfg.DefaultPHP
	}
	if !auth.ValidWebStack(webStack) {
		webStack = s.cfg.DefaultWebStack
	}
	docRoot := filepath.Join(s.drv.UserHomeDir(u.Username), "domains", domName, "public_html")
	d := &store.Domain{
		UserID:       u.ID,
		Username:     u.Username,
		Name:         domName,
		DocRoot:      docRoot,
		PHPVersion:   phpVer,
		WebStack:     webStack,
		SSLProvider:  "none",
		DKIMSelector: "x",
	}
	domID, err := s.st.CreateDomain(d)
	if err != nil {
		return err
	}
	d.ID = domID

	ip := u.IPAddress
	if ip == "" {
		ip = s.cfg.ServerIP
	}
	defaultRecs := []store.DNSRecord{
		{DomainID: domID, Name: "@", Type: "NS", Value: s.cfg.Nameserver1 + ".", TTL: 3600},
		{DomainID: domID, Name: "@", Type: "NS", Value: s.cfg.Nameserver2 + ".", TTL: 3600},
		{DomainID: domID, Name: "@", Type: "A", Value: ip, TTL: 3600},
		{DomainID: domID, Name: "www", Type: "A", Value: ip, TTL: 3600},
		{DomainID: domID, Name: "mail", Type: "A", Value: ip, TTL: 3600},
		{DomainID: domID, Name: "ftp", Type: "A", Value: ip, TTL: 3600},
		{DomainID: domID, Name: "@", Type: "MX", Value: "mail." + domName + ".", TTL: 3600, Priority: 10},
		{DomainID: domID, Name: "@", Type: "TXT", Value: "v=spf1 a mx ip4:" + ip + " ~all", TTL: 3600},
		{DomainID: domID, Name: "_dmarc", Type: "TXT", Value: "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + domName, TTL: 3600},
	}
	_ = s.st.ReplaceDNSRecords(domID, defaultRecs)
	_ = s.drv.SyncDNSZone(domName, defaultRecs, s.cfg.Nameserver1, s.cfg.Nameserver2, "hostmaster."+domName)
	s.refreshGlobalDNSAndMail()
	go s.cls.PushZoneToCluster(domName, defaultRecs, false)
	var pkg *store.Package
	if u.PackageID > 0 {
		pkg, _ = s.st.GetPackageByID(u.PackageID)
	}
	_ = s.drv.SyncIsolatedPHPPool(u, d.PHPVersion, pkg, s.st.GetUserPHPSettings(u.ID))
	return s.drv.SyncDomainWeb(u, d, nil, nil, nil, nil, nil)
}

func (s *Server) refreshDomainWeb(u *store.User, d *store.Domain) error {
	subs, _ := s.st.ListSubdomains(d.ID)
	ptrs, _ := s.st.ListPointers(d.ID)
	reds, _ := s.st.ListRedirects(d.ID)
	prots, _ := s.st.ListProtectedDirs(d.ID)
	apps, _ := s.st.ListWebAppsByDomain(d.ID)
	var pkg *store.Package
	if u.PackageID > 0 {
		pkg, _ = s.st.GetPackageByID(u.PackageID)
	}
	_ = s.drv.SyncIsolatedPHPPool(u, d.PHPVersion, pkg, s.st.GetUserPHPSettings(u.ID))
	return s.drv.SyncDomainWeb(u, d, subs, ptrs, reds, prots, apps)
}

func (s *Server) refreshGlobalDNSAndMail() {
	allDoms, _ := s.st.ListAllDomains()
	allEmails, _ := s.st.ListAllEmailAccounts()
	allFwds, _ := s.st.ListAllForwarders()
	_ = s.drv.SyncMailConfig(allDoms, allEmails, allFwds)

	var names []string
	for _, d := range allDoms {
		names = append(names, d.Name)
	}
	_ = s.drv.RebuildDNSIndex(names, nil, "")
}

// --- Domains ---

func (s *Server) handleUserDomains(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	doms, _ := s.st.ListDomainsByUser(rc.effectiveUser.ID)
	s.renderPage(w, r, rc, "user_domains", "Domain Setup", "Domain Setup", map[string]any{"Domains": doms})
}

func (s *Server) handleUserDomainAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	name := strings.ToLower(strings.TrimSpace(r.FormValue("name")))
	phpVer := r.FormValue("php_version")
	webStack := r.FormValue("web_stack")
	if !auth.ValidDomain(name) {
		redirectMsg(w, r, "/user/domains", "err", "Ongeldige domeinnaam.")
		return
	}
	if err := s.provisionNewDomain(rc.effectiveUser, name, phpVer, webStack); err != nil {
		redirectMsg(w, r, "/user/domains", "err", "Domein aanmaken mislukt: "+err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "domain_created", name, auth.ClientIP(r), "")
	redirectMsg(w, r, "/user/domains", "ok", "Domein "+name+" aangemaakt inclusief DNS-zone en vhost.")
}

func (s *Server) handleUserDomainDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	dom, err := s.st.GetDomainByID(id)
	if err != nil || (dom.UserID != rc.effectiveUser.ID && rc.effectiveUser.Role != store.RoleAdmin) {
		redirectMsg(w, r, "/user/domains", "err", "Domein niet gevonden.")
		return
	}
	_ = s.drv.RemoveDomainWeb(dom.Username, dom.Name)
	_ = s.drv.RemoveDNSZone(dom.Name)
	_ = s.st.DeleteDomain(dom.ID)
	s.refreshGlobalDNSAndMail()
	go s.cls.PushZoneToCluster(dom.Name, nil, true)
	redirectMsg(w, r, "/user/domains", "ok", "Domein "+dom.Name+" verwijderd.")
}

// --- Subdomains, Pointers, Redirects ---

func (s *Server) handleUserSubdomains(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	subs, _ := s.st.ListSubdomains(dom.ID)
	s.renderPage(w, r, rc, "user_subdomains", "Subdomain Management", "Subdomains", map[string]any{"Subdomains": subs})
}

func (s *Server) handleUserSubdomainAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	label := strings.ToLower(strings.TrimSpace(r.FormValue("name")))
	phpVer := r.FormValue("php_version")
	if !auth.ValidSubdomainLabel(label) {
		redirectMsg(w, r, "/user/subdomains", "err", "Ongeldige subdomeinnaam.")
		return
	}
	docRoot := filepath.Join(dom.DocRoot, label)
	if _, err := s.st.CreateSubdomain(&store.Subdomain{
		DomainID: dom.ID, Name: label, DocRoot: docRoot, PHPVersion: phpVer,
	}); err != nil {
		redirectMsg(w, r, "/user/subdomains", "err", err.Error())
		return
	}
	_, _ = s.st.CreateDNSRecord(&store.DNSRecord{DomainID: dom.ID, Name: label, Type: "A", Value: s.cfg.ServerIP, TTL: 3600})
	recs, _ := s.st.ListDNSRecords(dom.ID)
	_ = s.drv.SyncDNSZone(dom.Name, recs, s.cfg.Nameserver1, s.cfg.Nameserver2, "hostmaster."+dom.Name)
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	redirectMsg(w, r, "/user/subdomains", "ok", "Subdomein "+label+"."+dom.Name+" aangemaakt.")
}

func (s *Server) handleUserSubdomainDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteSubdomain(id, dom.ID)
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	redirectMsg(w, r, "/user/subdomains", "ok", "Subdomein verwijderd.")
}

func (s *Server) handleUserPointers(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	ptrs, _ := s.st.ListPointers(dom.ID)
	s.renderPage(w, r, rc, "user_pointers", "Domain Pointers", "Domain Pointers", map[string]any{"Pointers": ptrs})
}

func (s *Server) handleUserPointerAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	src := strings.ToLower(strings.TrimSpace(r.FormValue("source_domain")))
	if !auth.ValidDomain(src) {
		redirectMsg(w, r, "/user/pointers", "err", "Ongeldig brondomein.")
		return
	}
	if _, err := s.st.CreatePointer(&store.DomainPointer{
		DomainID: dom.ID, SourceDomain: src, IsAlias: r.FormValue("is_alias") == "1",
	}); err != nil {
		redirectMsg(w, r, "/user/pointers", "err", err.Error())
		return
	}
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	redirectMsg(w, r, "/user/pointers", "ok", "Pointer "+src+" toegevoegd.")
}

func (s *Server) handleUserPointerDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeletePointer(id, dom.ID)
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	redirectMsg(w, r, "/user/pointers", "ok", "Pointer verwijderd.")
}

func (s *Server) handleUserRedirects(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	reds, _ := s.st.ListRedirects(dom.ID)
	s.renderPage(w, r, rc, "user_redirects", "Site Redirection", "Site Redirection", map[string]any{"Redirects": reds})
}

func (s *Server) handleUserRedirectAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	lp := strings.TrimSpace(r.FormValue("local_path"))
	tu := strings.TrimSpace(r.FormValue("target_url"))
	code := parseInt(r.FormValue("status_code"))
	if !strings.HasPrefix(lp, "/") || (!strings.HasPrefix(tu, "http://") && !strings.HasPrefix(tu, "https://")) {
		redirectMsg(w, r, "/user/redirects", "err", "Pad moet beginnen met / en doel-URL met http(s)://")
		return
	}
	_, _ = s.st.CreateRedirect(&store.SiteRedirect{DomainID: dom.ID, LocalPath: lp, TargetURL: tu, StatusCode: code})
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	redirectMsg(w, r, "/user/redirects", "ok", "Redirect opgeslagen.")
}

func (s *Server) handleUserRedirectDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteRedirect(id, dom.ID)
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	redirectMsg(w, r, "/user/redirects", "ok", "Redirect verwijderd.")
}

// --- PHP Version & Custom Web Config ---

func (s *Server) handleUserPHP(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if _, ok := s.requireActiveDomain(w, r, rc); !ok {
		return
	}
	s.renderPage(w, r, rc, "user_php", "PHP & Web Config", "PHP & Web Config", nil)
}

func (s *Server) handleUserPHPSave(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	phpVer := r.FormValue("php_version")
	webStack := r.FormValue("web_stack")
	forceSSL := r.FormValue("force_ssl") == "1"
	customNginx := r.FormValue("custom_nginx")
	customApache := r.FormValue("custom_apache")

	if !auth.ValidPHPVersion(phpVer) || !auth.ValidWebStack(webStack) {
		redirectMsg(w, r, "/user/php", "err", "Ongeldige PHP-versie of webserver stack.")
		return
	}
	dom.PHPVersion = phpVer
	dom.WebStack = webStack
	dom.ForceSSL = forceSSL
	dom.CustomNginx = customNginx
	dom.CustomApache = customApache

	if err := s.refreshDomainWeb(rc.effectiveUser, dom); err != nil {
		redirectMsg(w, r, "/user/php", "err", "Validatie mislukt (wijziging teruggedraaid): "+err.Error())
		return
	}
	_ = s.st.UpdateDomainWeb(dom.ID, dom.PHPVersion, dom.WebStack, dom.SSLEnabled, dom.ForceSSL, dom.SSLProvider, dom.SSLExpiresAt)
	_ = s.st.UpdateDomainCustomConfig(dom.ID, customNginx, customApache)
	redirectMsg(w, r, "/user/php", "ok", "PHP "+phpVer+" en webserverconfiguratie gevalideerd en geactiveerd.")
}

// --- SSL ---

func (s *Server) handleUserSSL(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if _, ok := s.requireActiveDomain(w, r, rc); !ok {
		return
	}
	s.renderPage(w, r, rc, "user_ssl", "SSL Certificates", "SSL Certificates", nil)
}

func (s *Server) handleUserSSLLetsEncrypt(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	exp, err := s.drv.IssueLetsEncrypt(dom.Name, rc.effectiveUser.Email, r.FormValue("include_www") == "1", r.FormValue("include_mail") == "1")
	if err != nil {
		redirectMsg(w, r, "/user/ssl", "err", err.Error())
		return
	}
	dom.SSLEnabled = true
	dom.ForceSSL = r.FormValue("force_ssl") == "1"
	dom.SSLProvider = "letsencrypt"
	dom.SSLExpiresAt = exp
	_ = s.st.UpdateDomainWeb(dom.ID, dom.PHPVersion, dom.WebStack, dom.SSLEnabled, dom.ForceSSL, dom.SSLProvider, dom.SSLExpiresAt)
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	redirectMsg(w, r, "/user/ssl", "ok", "Let's Encrypt SSL certificaat uitgegeven en geactiveerd.")
}

func (s *Server) handleUserSSLCustom(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	exp, err := s.drv.InstallCustomSSL(dom.Name, r.FormValue("cert_pem"), r.FormValue("key_pem"), r.FormValue("ca_pem"))
	if err != nil {
		redirectMsg(w, r, "/user/ssl", "err", err.Error())
		return
	}
	dom.SSLEnabled = true
	dom.SSLProvider = "custom"
	dom.SSLExpiresAt = exp
	_ = s.st.UpdateDomainWeb(dom.ID, dom.PHPVersion, dom.WebStack, dom.SSLEnabled, dom.ForceSSL, dom.SSLProvider, dom.SSLExpiresAt)
	_ = s.refreshDomainWeb(rc.effectiveUser, dom)
	redirectMsg(w, r, "/user/ssl", "ok", "Custom SSL certificaat gevalideerd en geïnstalleerd.")
}

// --- Safe File Manager ---

func (s *Server) handleUserFiles(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	relPath := strings.Trim(strings.ReplaceAll(r.URL.Query().Get("path"), "\\", "/"), "/")
	entries, err := s.drv.ListDir(rc.effectiveUser.Username, relPath)
	if err != nil {
		entries = nil
	}
	parent := ""
	if relPath != "" {
		p := filepath.ToSlash(filepath.Dir(relPath))
		if p != "." && p != "/" {
			parent = p
		}
	}
	editPath := r.URL.Query().Get("edit")
	editContent := ""
	if editPath != "" {
		if b, rerr := s.drv.ReadFile(rc.effectiveUser.Username, editPath); rerr == nil {
			editContent = string(b)
		}
	}
	s.renderPage(w, r, rc, "user_files", "File Manager", "File Manager", map[string]any{
		"RelPath":     relPath,
		"ParentPath":  parent,
		"Entries":     entries,
		"EditPath":    editPath,
		"EditContent": editContent,
	})
}

func (s *Server) handleUserFileSave(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	p := r.FormValue("path")
	content := r.FormValue("content")
	if err := s.drv.WriteFile(rc.effectiveUser.Username, p, []byte(content)); err != nil {
		redirectMsg(w, r, "/user/files", "err", err.Error())
		return
	}
	dir := filepath.ToSlash(filepath.Dir(p))
	if dir == "." {
		dir = ""
	}
	redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "ok", "Bestand opgeslagen.")
}

func (s *Server) handleUserFileMkdir(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dir := r.FormValue("dir")
	name := strings.TrimSpace(r.FormValue("name"))
	rel := filepath.ToSlash(filepath.Join(dir, name))
	if err := s.drv.MkDir(rc.effectiveUser.Username, rel); err != nil {
		redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "err", err.Error())
		return
	}
	redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "ok", "Map aangemaakt.")
}

func (s *Server) handleUserFileUpload(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dir := r.FormValue("dir")
	f, hdr, err := r.FormFile("file")
	if err != nil {
		redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "err", "Upload mislukt: "+err.Error())
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 32<<20))
	if err != nil {
		redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "err", err.Error())
		return
	}
	if threat, snippet, shaHex, infected := s.av.ScanBytes(hdr.Filename, data); infected {
		_, _ = s.st.CreateAVFinding(&store.AVFinding{
			UserID:     rc.effectiveUser.ID,
			Username:   rc.effectiveUser.Username,
			FilePath:   filepath.ToSlash(filepath.Join(dir, filepath.Base(hdr.Filename))),
			SHA256:     shaHex,
			Engine:     "heuristic",
			ThreatName: threat,
			Snippet:    snippet,
			Status:     "deleted",
		})
		redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "err", "Upload geblokkeerd door Antivirus: "+threat)
		return
	}
	rel := filepath.ToSlash(filepath.Join(dir, filepath.Base(hdr.Filename)))
	if err := s.drv.WriteFile(rc.effectiveUser.Username, rel, data); err != nil {
		redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "err", err.Error())
		return
	}
	redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "ok", "Bestand "+hdr.Filename+" geüpload.")
}

func (s *Server) handleUserFileDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	p := r.FormValue("path")
	dir := r.FormValue("dir")
	if err := s.drv.DeletePath(rc.effectiveUser.Username, p); err != nil {
		redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "err", err.Error())
		return
	}
	redirectMsg(w, r, "/user/files?path="+url.QueryEscape(dir), "ok", "Verwijderd.")
}

// --- Databases ---

func (s *Server) handleUserDatabases(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dbs, _ := s.st.ListDatabases(rc.effectiveUser.ID)
	s.renderPage(w, r, rc, "user_databases", "MySQL / MariaDB Management", "Databases", map[string]any{"Databases": dbs})
}

func (s *Server) handleUserDatabaseAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	suffix := strings.ToLower(strings.TrimSpace(r.FormValue("suffix")))
	pass := r.FormValue("password")
	dbName := rc.effectiveUser.Username + "_" + suffix
	if !auth.ValidDBIdent(dbName) {
		redirectMsg(w, r, "/user/databases", "err", "Ongeldige databasenaam (alleen a-z, 0-9, _).")
		return
	}
	if err := s.drv.CreateDatabase(dbName, dbName, pass); err != nil {
		redirectMsg(w, r, "/user/databases", "err", err.Error())
		return
	}
	if rc.effectiveUser.PackageID > 0 {
		if pkg, perr := s.st.GetPackageByID(rc.effectiveUser.PackageID); perr == nil {
			_ = s.drv.ApplyMariaDBGovernor(dbName, pkg)
		}
	}
	if _, err := s.st.CreateDatabase(&store.Database{
		UserID: rc.effectiveUser.ID, Name: dbName, DBUser: dbName,
	}); err != nil {
		redirectMsg(w, r, "/user/databases", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/user/databases", "ok", "Database "+dbName+" aangemaakt.")
}

func (s *Server) handleUserDatabaseDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	db, err := s.st.GetDatabaseByID(id, rc.effectiveUser.ID)
	if err != nil {
		redirectMsg(w, r, "/user/databases", "err", "Database niet gevonden.")
		return
	}
	_ = s.drv.DropDatabase(db.Name, db.DBUser)
	_ = s.st.DeleteDatabase(id, rc.effectiveUser.ID)
	redirectMsg(w, r, "/user/databases", "ok", "Database "+db.Name+" verwijderd.")
}

// --- Email, Forwarders, Autoresponders, DKIM ---

func (s *Server) handleUserEmail(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	accs, _ := s.st.ListEmailAccounts(dom.ID)
	fwds, _ := s.st.ListForwarders(dom.ID)
	autos, _ := s.st.ListAutoresponders(dom.ID)
	s.renderPage(w, r, rc, "user_email", "E-Mail Management", "E-Mail Management", map[string]any{
		"Accounts":       accs,
		"Forwarders":     fwds,
		"Autoresponders": autos,
	})
}

func (s *Server) handleUserEmailAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	local := strings.ToLower(strings.TrimSpace(r.FormValue("local_part")))
	pass := r.FormValue("password")
	quota := parseInt64(r.FormValue("quota_mb"))
	if !auth.ValidEmailLocal(local) {
		redirectMsg(w, r, "/user/email", "err", "Ongeldig lokaal e-mailadres.")
		return
	}
	hash, err := auth.HashMailPassword(pass)
	if err != nil {
		redirectMsg(w, r, "/user/email", "err", err.Error())
		return
	}
	addr := local + "@" + dom.Name
	if _, err := s.st.CreateEmailAccount(&store.EmailAccount{
		DomainID: dom.ID, UserID: rc.effectiveUser.ID, LocalPart: local, Address: addr, PasswordHash: hash, QuotaMB: quota,
	}); err != nil {
		redirectMsg(w, r, "/user/email", "err", err.Error())
		return
	}
	s.refreshGlobalDNSAndMail()
	redirectMsg(w, r, "/user/email", "ok", "Mailbox "+addr+" aangemaakt.")
}

func (s *Server) handleUserEmailDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteEmailAccount(id, dom.ID)
	s.refreshGlobalDNSAndMail()
	redirectMsg(w, r, "/user/email", "ok", "Mailbox verwijderd.")
}

func (s *Server) handleUserForwarderAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	local := strings.ToLower(strings.TrimSpace(r.FormValue("local_part")))
	dest := strings.TrimSpace(r.FormValue("destination"))
	if !auth.ValidEmailLocal(local) || dest == "" {
		redirectMsg(w, r, "/user/email", "err", "Ongeldige forwarder.")
		return
	}
	_, _ = s.st.CreateForwarder(&store.EmailForwarder{DomainID: dom.ID, Source: local + "@" + dom.Name, Destination: dest})
	s.refreshGlobalDNSAndMail()
	redirectMsg(w, r, "/user/email", "ok", "Forwarder toegevoegd.")
}

func (s *Server) handleUserForwarderDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteForwarder(id, dom.ID)
	s.refreshGlobalDNSAndMail()
	redirectMsg(w, r, "/user/email", "ok", "Forwarder verwijderd.")
}

func (s *Server) handleUserAutoresponderSave(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	local := strings.ToLower(strings.TrimSpace(r.FormValue("local_part")))
	addr := local + "@" + dom.Name
	subj := strings.TrimSpace(r.FormValue("subject"))
	body := r.FormValue("body")
	en := r.FormValue("enabled") == "1"
	_ = s.st.UpsertAutoresponder(&store.EmailAutoresponder{DomainID: dom.ID, Address: addr, Subject: subj, Body: body, Enabled: en})
	_ = s.drv.SyncAutoresponder(dom.Name, addr, subj, body, en)
	redirectMsg(w, r, "/user/email", "ok", "Autoresponder voor "+addr+" opgeslagen.")
}

func (s *Server) handleUserDKIMGenerate(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	sel := dom.DKIMSelector
	if sel == "" {
		sel = "x"
	}
	txtVal, err := s.drv.EnsureDKIM(dom.Name, sel)
	if err != nil {
		redirectMsg(w, r, "/user/email", "err", err.Error())
		return
	}
	_ = s.st.UpdateDomainDKIM(dom.ID, sel, txtVal)
	_, _ = s.st.CreateDNSRecord(&store.DNSRecord{
		DomainID: dom.ID, Name: sel + "._domainkey", Type: "TXT", Value: txtVal, TTL: 3600,
	})
	recs, _ := s.st.ListDNSRecords(dom.ID)
	_ = s.drv.SyncDNSZone(dom.Name, recs, s.cfg.Nameserver1, s.cfg.Nameserver2, "hostmaster."+dom.Name)
	go s.cls.PushZoneToCluster(dom.Name, recs, false)
	redirectMsg(w, r, "/user/email", "ok", "DKIM-sleutel gegenereerd in Rspamd en gepubliceerd in DNS.")
}

// --- DNS ---

func (s *Server) handleUserDNS(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	recs, _ := s.st.ListDNSRecords(dom.ID)
	s.renderPage(w, r, rc, "user_dns", "DNS Management", "DNS Management", map[string]any{"Records": recs})
}

func (s *Server) handleUserDNSAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	rec := &store.DNSRecord{
		DomainID: dom.ID,
		Name:     strings.TrimSpace(r.FormValue("name")),
		Type:     strings.ToUpper(strings.TrimSpace(r.FormValue("type"))),
		Value:    strings.TrimSpace(r.FormValue("value")),
		TTL:      parseInt(r.FormValue("ttl")),
		Priority: parseInt(r.FormValue("priority")),
	}
	if rec.TTL <= 0 {
		rec.TTL = 3600
	}
	if _, err := s.st.CreateDNSRecord(rec); err != nil {
		redirectMsg(w, r, fmt.Sprintf("/user/dns?domain_id=%d", dom.ID), "err", err.Error())
		return
	}
	recs, _ := s.st.ListDNSRecords(dom.ID)
	if err := s.drv.SyncDNSZone(dom.Name, recs, s.cfg.Nameserver1, s.cfg.Nameserver2, "hostmaster."+dom.Name); err != nil {
		redirectMsg(w, r, fmt.Sprintf("/user/dns?domain_id=%d", dom.ID), "err", err.Error())
		return
	}
	go s.cls.PushZoneToCluster(dom.Name, recs, false)
	redirectMsg(w, r, fmt.Sprintf("/user/dns?domain_id=%d", dom.ID), "ok", "DNS-record toegevoegd, gecontroleerd door BIND 9 en gesynchroniseerd naar cluster.")
}

func (s *Server) handleUserDNSDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteDNSRecord(id, dom.ID)
	recs, _ := s.st.ListDNSRecords(dom.ID)
	_ = s.drv.SyncDNSZone(dom.Name, recs, s.cfg.Nameserver1, s.cfg.Nameserver2, "hostmaster."+dom.Name)
	go s.cls.PushZoneToCluster(dom.Name, recs, false)
	redirectMsg(w, r, fmt.Sprintf("/user/dns?domain_id=%d", dom.ID), "ok", "DNS-record verwijderd.")
}

// --- FTP, Cron, Git, Redis, Protected Dirs, Logs, User Backups ---

func (s *Server) handleUserFTP(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	accs, _ := s.st.ListFTPAccounts(rc.effectiveUser.ID)
	s.renderPage(w, r, rc, "user_ftp", "FTP Management", "FTP Management", map[string]any{"Accounts": accs})
}

func (s *Server) handleUserFTPAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	uname := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	pass := r.FormValue("password")
	rel := r.FormValue("rel_path")
	homePath, err := auth.SafeJoin(s.drv.UserHomeDir(rc.effectiveUser.Username), rel)
	if err != nil {
		redirectMsg(w, r, "/user/ftp", "err", err.Error())
		return
	}
	if err := s.drv.SyncFTPUser(uname, pass, homePath, rc.effectiveUser.Username); err != nil {
		redirectMsg(w, r, "/user/ftp", "err", err.Error())
		return
	}
	_, _ = s.st.CreateFTPAccount(&store.FTPAccount{UserID: rc.effectiveUser.ID, Username: uname, HomePath: homePath})
	redirectMsg(w, r, "/user/ftp", "ok", "FTP-account "+uname+" aangemaakt.")
}

func (s *Server) handleUserFTPDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	accs, _ := s.st.ListFTPAccounts(rc.effectiveUser.ID)
	for _, a := range accs {
		if a.ID == id {
			_ = s.drv.DeleteFTPUser(a.Username)
		}
	}
	_ = s.st.DeleteFTPAccount(id, rc.effectiveUser.ID)
	redirectMsg(w, r, "/user/ftp", "ok", "FTP-account verwijderd.")
}

func (s *Server) handleUserCron(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	jobs, _ := s.st.ListCronJobs(rc.effectiveUser.ID)
	s.renderPage(w, r, rc, "user_cron", "Cron Jobs", "Cron Jobs", map[string]any{"Jobs": jobs})
}

func (s *Server) handleUserCronAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	j := &store.CronJob{
		UserID:     rc.effectiveUser.ID,
		Minute:     strings.TrimSpace(r.FormValue("minute")),
		Hour:       strings.TrimSpace(r.FormValue("hour")),
		DayOfMonth: strings.TrimSpace(r.FormValue("day_of_month")),
		Month:      strings.TrimSpace(r.FormValue("month")),
		DayOfWeek:  strings.TrimSpace(r.FormValue("day_of_week")),
		Command:    strings.TrimSpace(r.FormValue("command")),
		Enabled:    true,
	}
	if !auth.ValidCronField(j.Minute) || !auth.ValidCronField(j.Hour) || !auth.ValidCronField(j.DayOfMonth) ||
		!auth.ValidCronField(j.Month) || !auth.ValidCronField(j.DayOfWeek) || j.Command == "" {
		redirectMsg(w, r, "/user/cron", "err", "Ongeldig cron-schema of leeg commando.")
		return
	}
	_, _ = s.st.CreateCronJob(j)
	jobs, _ := s.st.ListCronJobs(rc.effectiveUser.ID)
	_ = s.drv.SyncCronJobs(rc.effectiveUser.Username, jobs)
	redirectMsg(w, r, "/user/cron", "ok", "Cronjob toegevoegd.")
}

func (s *Server) handleUserCronDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteCronJob(id, rc.effectiveUser.ID)
	jobs, _ := s.st.ListCronJobs(rc.effectiveUser.ID)
	_ = s.drv.SyncCronJobs(rc.effectiveUser.Username, jobs)
	redirectMsg(w, r, "/user/cron", "ok", "Cronjob verwijderd.")
}

func (s *Server) handleUserGit(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	pubKey, _ := s.drv.EnsureGitDeployKey(rc.effectiveUser.Username)
	repos, _ := s.st.ListGitRepos(dom.ID)
	s.renderPage(w, r, rc, "user_git", "Git Deployment", "Git Repositories", map[string]any{
		"DeployKey": pubKey,
		"Repos":     repos,
	})
}

func (s *Server) handleUserGitAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	repoURL := strings.TrimSpace(r.FormValue("repo_url"))
	branch := strings.TrimSpace(r.FormValue("branch"))
	if !auth.ValidGitURL(repoURL) || !auth.ValidGitBranch(branch) {
		redirectMsg(w, r, "/user/git", "err", "Ongeldige Git URL of branch.")
		return
	}
	sec, _ := auth.GenerateToken(16)
	pub, _ := s.drv.EnsureGitDeployKey(rc.effectiveUser.Username)
	_, err := s.st.CreateGitRepo(&store.GitRepo{
		DomainID:      dom.ID,
		UserID:        rc.effectiveUser.ID,
		Name:          strings.TrimSpace(r.FormValue("name")),
		RepoURL:       repoURL,
		Branch:        branch,
		DeployPath:    strings.TrimSpace(r.FormValue("deploy_path")),
		PostDeployCmd: strings.TrimSpace(r.FormValue("post_deploy_cmd")),
		WebhookSecret: sec,
		DeployKeyPub:  pub,
	})
	if err != nil {
		redirectMsg(w, r, "/user/git", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/user/git", "ok", "Git repository gekoppeld.")
}

func (s *Server) handleUserGitDeploy(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	repo, err := s.st.GetGitRepoByID(id)
	if err != nil || repo.UserID != rc.effectiveUser.ID {
		redirectMsg(w, r, "/user/git", "err", "Repository niet gevonden.")
		return
	}
	sha, _, derr := s.drv.RunGitDeploy(rc.effectiveUser.Username, repo)
	now := time.Now().Format("2006-01-02 15:04:05")
	if derr != nil {
		_ = s.st.UpdateGitRepoStatus(repo.ID, sha, "error", now)
		redirectMsg(w, r, "/user/git", "err", "Deploy mislukt: "+derr.Error())
		return
	}
	_ = s.st.UpdateGitRepoStatus(repo.ID, sha, "ok", now)
	redirectMsg(w, r, "/user/git", "ok", "Git deploy voltooid (commit "+sha+").")
}

func (s *Server) handleUserGitDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteGitRepo(id, rc.effectiveUser.ID)
	redirectMsg(w, r, "/user/git", "ok", "Git repository ontkoppeld.")
}

func (s *Server) handleUserRedis(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	ri, err := s.st.GetRedisInstance(rc.effectiveUser.ID)
	if err != nil {
		ri = &store.RedisInstance{
			UserID:      rc.effectiveUser.ID,
			MaxMemoryMB: 128,
			SocketPath:  filepath.Join(s.drv.UserHomeDir(rc.effectiveUser.Username), ".redis", "redis.sock"),
			Status:      "stopped",
		}
	}
	s.renderPage(w, r, rc, "user_redis", "Redis / Valkey Instance", "Redis / Valkey", map[string]any{"Redis": ri})
}

func (s *Server) handleUserRedisSave(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	enabled := r.FormValue("enabled") == "1"
	maxMB := parseInt(r.FormValue("max_memory_mb"))
	pass := strings.TrimSpace(r.FormValue("password"))
	sock, status, err := s.drv.ConfigureRedis(rc.effectiveUser.Username, enabled, maxMB, pass)
	if err != nil {
		redirectMsg(w, r, "/user/redis", "err", err.Error())
		return
	}
	_ = s.st.UpsertRedisInstance(&store.RedisInstance{
		UserID: rc.effectiveUser.ID, Enabled: enabled, SocketPath: sock, MaxMemoryMB: maxMB, Password: pass, Status: status,
	})
	redirectMsg(w, r, "/user/redis", "ok", "Valkey/Redis status: "+status+" ("+sock+")")
}

func (s *Server) handleUserProtected(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	dirs, _ := s.st.ListProtectedDirs(dom.ID)
	s.renderPage(w, r, rc, "user_protected", "Password Protected Directories", "Protected Dirs", map[string]any{"Dirs": dirs})
}

func (s *Server) handleUserProtectedAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	rel := strings.TrimSpace(r.FormValue("rel_path"))
	realm := strings.TrimSpace(r.FormValue("realm"))
	u := strings.TrimSpace(r.FormValue("username"))
	p := r.FormValue("password")
	if err := s.drv.ProtectedDirHtpasswd(rc.effectiveUser.Username, dom.Name, rel, realm, u, p); err != nil {
		redirectMsg(w, r, "/user/protected", "err", err.Error())
		return
	}
	_ = s.st.CreateProtectedDir(&store.ProtectedDir{DomainID: dom.ID, RelPath: rel, Realm: realm, Username: u})
	redirectMsg(w, r, "/user/protected", "ok", "Map "+rel+" beveiligd met wachtwoord.")
}

func (s *Server) handleUserProtectedDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteProtectedDir(id, dom.ID)
	redirectMsg(w, r, "/user/protected", "ok", "Beveiligde map verwijderd uit overzicht.")
}

func (s *Server) handleUserLogs(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dom, ok := s.requireActiveDomain(w, r, rc)
	if !ok {
		return
	}
	logType := r.URL.Query().Get("type")
	isErr := logType == "error"
	content, _ := s.drv.GetDomainLogs(dom.Name, isErr, 120)
	s.renderPage(w, r, rc, "user_logs", "Site Logs", "Site Logs", map[string]any{
		"LogType":    logType,
		"LogContent": content,
	})
}

func (s *Server) handleUserBackups(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	jobs, _ := s.st.ListBackupJobs(rc.effectiveUser.ID, "user")
	s.renderPage(w, r, rc, "user_backups", "Create / Restore Backups", "Backups", map[string]any{"Jobs": jobs})
}

func (s *Server) handleUserBackupCreate(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	dest := filepath.Join(s.drv.UserHomeDir(rc.effectiveUser.Username), "backups")
	f, lg, err := s.bkp.CreateUserBackup(rc.effectiveUser.Username, dest)
	if err != nil {
		redirectMsg(w, r, "/user/backups", "err", err.Error())
		return
	}
	_, _ = s.st.CreateBackupJob(&store.BackupJob{
		OwnerID: rc.effectiveUser.ID, Scope: "user", TargetUsers: rc.effectiveUser.Username,
		Destination: "local", DestPath: dest, Schedule: "manual", Status: "completed",
		LastRunAt: time.Now().Format("2006-01-02 15:04:05"), LastFile: filepath.Base(f), LastLog: lg,
	})
	redirectMsg(w, r, "/user/backups", "ok", "Backup aangemaakt: "+filepath.Base(f))
}
