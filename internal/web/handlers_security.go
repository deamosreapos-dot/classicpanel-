package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
)

// --- Admin: Antivirus & Malware Scanner ---

func (s *Server) handleAdminAntivirus(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	findings, _ := s.st.ListAVFindings(0, 200)
	scans, _ := s.st.ListAVScans(20)
	whitelist, _ := s.st.ListAVWhitelist()
	users, _ := s.st.ListUsers("", 0)
	s.renderPage(w, r, rc, "admin_antivirus", "Antivirus & Malware Scanner", "Antivirus & Malware", map[string]any{
		"AV":        s.drv.GetAVStatus(),
		"Findings":  findings,
		"Scans":     scans,
		"Whitelist": whitelist,
		"Users":     users,
	})
}

func (s *Server) handleAdminAVScan(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	target := strings.TrimSpace(r.FormValue("target_user"))
	quick := r.FormValue("scan_type") != "full"
	autoQ := r.FormValue("auto_quarantine") == "1"

	var scanDir string
	var userID int64
	scope := "server"
	if target == "" || target == "all" {
		target = "all"
		scanDir = s.cfg.HomeBaseDir
	} else {
		u, err := s.st.GetUserByUsername(target)
		if err != nil {
			redirectMsg(w, r, "/admin/antivirus", "err", "Gebruiker niet gevonden.")
			return
		}
		scope = "user"
		userID = u.ID
		scanDir = s.drv.UserHomeDir(u.Username)
	}

	sc, err := s.av.ScanDirectory(scope, target, userID, scanDir, quick, autoQ)
	if err != nil {
		redirectMsg(w, r, "/admin/antivirus", "err", "Scan fout: "+err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "av_scan", target, auth.ClientIP(r),
		fmt.Sprintf("type=%s files=%d threats=%d", sc.ScanType, sc.FilesScanned, sc.ThreatsFound))
	redirectMsg(w, r, "/admin/antivirus", "ok",
		fmt.Sprintf("Scan voltooid (%s): %d bestanden gecontroleerd, %d bedreiging(en) gevonden.", sc.ScanType, sc.FilesScanned, sc.ThreatsFound))
}

func (s *Server) handleAdminAVAction(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	action := r.FormValue("action")
	var err error
	var msg string
	switch action {
	case "quarantine":
		err = s.av.QuarantineFinding(id)
		msg = "Bestand veilig verplaatst naar quarantaine."
	case "restore":
		err = s.av.RestoreFinding(id)
		msg = "Bestand hersteld vanuit quarantaine."
	case "delete":
		err = s.av.DeleteFinding(id)
		msg = "Bedreiging definitief verwijderd."
	case "whitelist":
		err = s.av.WhitelistFinding(id, "Door beheerder gewhitelist")
		msg = "Bestandshash (SHA-256) toegevoegd aan whitelist."
	default:
		err = fmt.Errorf("onbekende actie")
	}
	if err != nil {
		redirectMsg(w, r, "/admin/antivirus", "err", err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "av_"+action, fmt.Sprintf("#%d", id), auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/antivirus", "ok", msg)
}

func (s *Server) handleAdminAVWhitelistDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteAVWhitelist(id)
	redirectMsg(w, r, "/admin/antivirus", "ok", "Whitelist-regel verwijderd.")
}

func (s *Server) handleAdminAVFreshclam(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if _, err := s.drv.RunFreshclam(); err != nil {
		redirectMsg(w, r, "/admin/antivirus", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/admin/antivirus", "ok", "ClamAV virusdefinities bijgewerkt (freshclam).")
}

func (s *Server) handleAdminAVMailToggle(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	enable := r.FormValue("enable") == "1"
	if err := s.drv.SetRspamdMailAV(enable); err != nil {
		redirectMsg(w, r, "/admin/antivirus", "err", err.Error())
		return
	}
	state := "uitgeschakeld"
	if enable {
		state = "ingeschakeld"
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "av_mail_toggle", state, auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/antivirus", "ok", "Rspamd + ClamAV e-mailscanning is "+state+".")
}

// --- User: Malware Scanner ---

func (s *Server) handleUserAntivirus(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	findings, _ := s.st.ListAVFindings(rc.effectiveUser.ID, 100)
	s.renderPage(w, r, rc, "user_antivirus", "Malware & Virus Scanner", "Malware Scanner", map[string]any{
		"Findings": findings,
	})
}

func (s *Server) handleUserAVScan(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	quick := r.FormValue("scan_type") != "full"
	sc, err := s.av.ScanDirectory("user", rc.effectiveUser.Username, rc.effectiveUser.ID, s.drv.UserHomeDir(rc.effectiveUser.Username), quick, false)
	if err != nil {
		redirectMsg(w, r, "/user/antivirus", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/user/antivirus", "ok",
		fmt.Sprintf("Scan afgerond (%s): %d bestanden gescand, %d melding(en).", sc.ScanType, sc.FilesScanned, sc.ThreatsFound))
}

// --- Admin: Production Firewall & IPS (CSF / Fail2Ban Equivalent) ---

func (s *Server) handleAdminFirewall(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	rules, _ := s.st.ListFirewallRules()
	s.renderPage(w, r, rc, "admin_firewall", "Firewall & IPS (CSF-vervanger)", "Firewall & IPS", map[string]any{
		"FW":       s.drv.GetFirewallStatus(),
		"Rules":    rules,
		"ClientIP": auth.ClientIP(r),
	})
}

func (s *Server) handleAdminFirewallRuleAdd(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	action := r.FormValue("action")
	if action != "allow" && action != "deny" {
		redirectMsg(w, r, "/admin/firewall", "err", "Ongeldige actie.")
		return
	}
	ip := strings.TrimSpace(r.FormValue("source_ip"))
	port := strings.TrimSpace(r.FormValue("port"))
	proto := strings.TrimSpace(r.FormValue("proto"))
	if proto == "" {
		proto = "tcp"
	}
	comment := strings.TrimSpace(r.FormValue("comment"))
	ttlHours := parseInt(r.FormValue("ttl_hours"))

	if ip == "" && port == "" {
		redirectMsg(w, r, "/admin/firewall", "err", "Vul een IP/CIDR en/of poort in.")
		return
	}
	if ip != "" && !auth.ValidCIDRorIP(ip) {
		redirectMsg(w, r, "/admin/firewall", "err", "Ongeldig IP-adres of CIDR-bereik.")
		return
	}
	if port != "" && !auth.ValidPortSpec(port) {
		redirectMsg(w, r, "/admin/firewall", "err", "Ongeldige poort (gebruik bijv. 8080 of 35000-35999).")
		return
	}

	// Anti-lockout guard: never allow admin to block their own current IP or an already whitelisted IP
	adminIP := auth.ClientIP(r)
	if action == "deny" && ip != "" {
		if ip == adminIP || ip == "127.0.0.1" || ip == "::1" {
			redirectMsg(w, r, "/admin/firewall", "err", "Anti-lockout bescherming: je kunt je eigen IP ("+adminIP+") niet blokkeren.")
			return
		}
		if s.st.IsIPWhitelisted(ip) {
			redirectMsg(w, r, "/admin/firewall", "err", "Dit IP staat op de Allowlist (whitelist). Verwijder eerst de allow-regel.")
			return
		}
	}

	expiresAt := ""
	if ttlHours > 0 {
		expiresAt = time.Now().Add(time.Duration(ttlHours) * time.Hour).Format(time.RFC3339)
	}

	rule := &store.FirewallRule{
		Direction: "in",
		Action:    action,
		Proto:     proto,
		Port:      port,
		SourceIP:  ip,
		Comment:   comment,
		ExpiresAt: expiresAt,
	}
	if _, err := s.st.CreateFirewallRule(rule); err != nil {
		redirectMsg(w, r, "/admin/firewall", "err", err.Error())
		return
	}

	if ip != "" && port == "" {
		if action == "allow" {
			_ = s.drv.AllowIP(ip)
		} else {
			_ = s.drv.DenyIP(ip)
		}
	} else {
		rules, _ := s.st.ListFirewallRules()
		_ = s.drv.SyncFirewallRules(rules, adminIP)
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "fw_rule_add", action+" "+ip+" "+port, adminIP, comment)
	redirectMsg(w, r, "/admin/firewall", "ok", "Firewallregel opgeslagen en toegepast in firewalld/nftables.")
}

func (s *Server) handleAdminFirewallRuleDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	rule, err := s.st.GetFirewallRuleByID(id)
	if err == nil && rule.SourceIP != "" && rule.Port == "" {
		_ = s.drv.RemoveIPRule(rule.SourceIP, rule.Action)
	}
	_ = s.st.DeleteFirewallRule(id)
	redirectMsg(w, r, "/admin/firewall", "ok", "Firewallregel verwijderd.")
}

func (s *Server) handleAdminFirewallPort(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	port := strings.TrimSpace(r.FormValue("port"))
	proto := strings.TrimSpace(r.FormValue("proto"))
	op := r.FormValue("op")
	var err error
	if op == "close" {
		err = s.drv.CloseFirewallPort(port, proto)
	} else {
		err = s.drv.OpenFirewallPort(port, proto)
	}
	if err != nil {
		redirectMsg(w, r, "/admin/firewall", "err", err.Error())
		return
	}
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "fw_port_"+op, port+"/"+proto, auth.ClientIP(r), "")
	redirectMsg(w, r, "/admin/firewall", "ok", fmt.Sprintf("Poort %s/%s bijgewerkt.", port, proto))
}

func (s *Server) handleAdminFirewallFail2BanUnban(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	jail := strings.TrimSpace(r.FormValue("jail"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	if err := s.drv.Fail2BanUnban(jail, ip); err != nil {
		redirectMsg(w, r, "/admin/firewall", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/admin/firewall", "ok", fmt.Sprintf("IP %s gedeblokkeerd uit Fail2Ban jail %s.", ip, jail))
}

func (s *Server) handleAdminFirewallHarden(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if err := s.drv.EnforceNetworkHardening(); err != nil {
		redirectMsg(w, r, "/admin/firewall", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/admin/firewall", "ok", "Netwerk DDoS / SYN-flood & anti-spoofing hardening (sysctl) geactiveerd.")
}

func (s *Server) handleAdminFirewallSync(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	rules, _ := s.st.ListFirewallRules()
	if err := s.drv.SyncFirewallRules(rules, auth.ClientIP(r)); err != nil {
		redirectMsg(w, r, "/admin/firewall", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/admin/firewall", "ok", "Alle firewallregels opnieuw gesynchroniseerd (met anti-lockout bescherming).")
}

// RunMaintenanceSecurity cleans expired temporary firewall bans and runs scheduled daily quick AV scans.
func (s *Server) CleanupExpiredFirewallBans() {
	expired, err := s.st.PurgeExpiredFirewallRules()
	if err != nil {
		return
	}
	for _, r := range expired {
		if r.SourceIP != "" && r.Port == "" {
			_ = s.drv.RemoveIPRule(r.SourceIP, r.Action)
		}
	}
}

func (s *Server) RunScheduledQuickAVScan() {
	_, _ = s.av.ScanDirectory("server", "all", 0, s.cfg.HomeBaseDir, true, false)
}
