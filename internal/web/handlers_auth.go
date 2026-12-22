package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
)

func (s *Server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.loadSessionContext(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.renderLogin(w, "", "", false)
}

func (s *Server) renderLogin(w http.ResponseWriter, username, errMsg string, needTOTP bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.loginTmpl.ExecuteTemplate(w, "login", map[string]any{
		"Username": username,
		"Error":    errMsg,
		"NeedTOTP": needTOTP,
		"Hostname": s.cfg.Hostname,
	})
}

func (s *Server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	ip := auth.ClientIP(r)
	if s.st.IsIPBlocked(ip) {
		s.renderLogin(w, "", "Dit IP-adres is geblokkeerd door de Brute Force Monitor.", false)
		return
	}
	_ = r.ParseForm()
	username := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
	password := r.FormValue("password")
	totpCode := strings.TrimSpace(r.FormValue("totp"))

	u, err := s.st.GetUserByUsername(username)
	if err != nil || !auth.VerifyPassword(password, u.PasswordHash) {
		if !s.st.IsIPWhitelisted(ip) {
			blocked, _, _ := s.st.RecordBruteForce(ip, "classicpanel", username, 10)
			if blocked {
				_ = s.drv.BlockIP(ip)
			}
		}
		s.st.AddAuditLog(0, username, "login_failed", username, ip, "Invalid credentials")
		s.renderLogin(w, username, "Ongeldige gebruikersnaam of wachtwoord.", false)
		return
	}
	if u.Suspended {
		s.renderLogin(w, username, "Dit account is opgeschort: "+u.SuspendReason, false)
		return
	}
	if u.TOTPEnabled {
		if totpCode == "" {
			s.renderLogin(w, username, "Voer je 6-cijferige 2FA authenticator-code in.", true)
			return
		}
		if !auth.VerifyTOTP(u.TOTPSecret, totpCode) {
			s.renderLogin(w, username, "Ongeldige 2FA-code.", true)
			return
		}
	}

	tok, err := auth.GenerateToken(32)
	if err != nil {
		http.Error(w, "Session error", http.StatusInternalServerError)
		return
	}
	csrf, _ := auth.GenerateToken(24)
	sess := &store.Session{
		Token:       tok,
		UserID:      u.ID,
		ActiveLevel: u.Role,
		CSRFToken:   csrf,
		IPAddress:   ip,
		UserAgent:   r.UserAgent(),
		ExpiresAt:   time.Now().Add(12 * time.Hour),
	}
	if err := s.st.CreateSession(sess); err != nil {
		http.Error(w, "Could not create session", http.StatusInternalServerError)
		return
	}
	s.st.AddAuditLog(u.ID, u.Username, "login_success", u.Username, ip, "Panel login")

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   !s.cfg.DevMode,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   12 * 3600,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	_ = s.st.DeleteSession(rc.sess.Token)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	switch rc.sess.ActiveLevel {
	case store.RoleAdmin:
		s.renderPage(w, r, rc, "home_admin", "Admin Level", "", nil)
	case store.RoleReseller:
		s.renderPage(w, r, rc, "home_reseller", "Reseller Level", "", nil)
	default:
		s.renderPage(w, r, rc, "home_user", "User Level", "", nil)
	}
}

func (s *Server) handleSwitchLevel(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	level := r.URL.Query().Get("level")
	if !auth.CanAccessLevel(rc.effectiveUser, level) {
		redirectMsg(w, r, "/", "err", "Geen toegang tot dit niveau.")
		return
	}
	_ = s.st.UpdateSessionState(rc.sess.Token, rc.sess.ImpersonatingID, level, rc.sess.ActiveDomainID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleSwitchDomain(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	domID, _ := strconv.ParseInt(r.FormValue("domain_id"), 10, 64)
	_ = s.st.UpdateSessionState(rc.sess.Token, rc.sess.ImpersonatingID, rc.sess.ActiveLevel, domID)
	ref := r.Referer()
	if ref == "" {
		ref = "/"
	}
	http.Redirect(w, r, ref, http.StatusSeeOther)
}

func (s *Server) handleImpersonateStart(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	targetID, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	target, err := s.st.GetUserByID(targetID)
	if err != nil || !auth.CanImpersonate(rc.actor, target) {
		redirectMsg(w, r, "/admin/users", "err", "Geen rechten voor Login As op dit account.")
		return
	}
	_ = s.st.UpdateSessionState(rc.sess.Token, target.ID, target.Role, 0)
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "impersonate_start", target.Username, auth.ClientIP(r), "")
	redirectMsg(w, r, "/", "ok", "Ingelogd als "+target.Username)
}

func (s *Server) handleImpersonateStop(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	_ = s.st.UpdateSessionState(rc.sess.Token, 0, rc.actor.Role, 0)
	redirectMsg(w, r, "/", "ok", "Teruggekeerd naar "+rc.actor.Username)
}

// --- Password, TOTP 2FA & Login Keys ---

func (s *Server) handleSecurityGet(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	pendingSecret := rc.actor.TOTPSecret
	if pendingSecret == "" {
		pendingSecret, _ = auth.GenerateTOTPSecret()
	}
	keys, _ := s.st.ListLoginKeys(rc.actor.ID)
	s.renderPage(w, r, rc, "account_security", "Wachtwoord, 2FA & Login Keys", "Beveiliging", map[string]any{
		"PendingSecret": pendingSecret,
		"OTPURI":        auth.BuildOTPAuthURI("ClassicPanel", rc.actor.Username, pendingSecret),
		"Keys":          keys,
		"NewLoginKey":   r.URL.Query().Get("new_key"),
	})
}

func (s *Server) handlePasswordPost(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	cur := r.FormValue("current_password")
	nw := r.FormValue("new_password")
	if !auth.VerifyPassword(cur, rc.actor.PasswordHash) {
		redirectMsg(w, r, "/account/security", "err", "Huidig wachtwoord klopt niet.")
		return
	}
	hash, err := auth.HashPassword(nw)
	if err != nil {
		redirectMsg(w, r, "/account/security", "err", err.Error())
		return
	}
	if err := s.st.UpdateUserPassword(rc.actor.ID, hash); err != nil {
		redirectMsg(w, r, "/account/security", "err", err.Error())
		return
	}
	_ = s.drv.SetLinuxPassword(rc.actor.Username, nw)
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "password_changed", rc.actor.Username, auth.ClientIP(r), "")
	redirectMsg(w, r, "/account/security", "ok", "Wachtwoord bijgewerkt voor panel en Linux-account.")
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	secret := strings.TrimSpace(r.FormValue("secret"))
	code := strings.TrimSpace(r.FormValue("code"))
	if !auth.VerifyTOTP(secret, code) {
		redirectMsg(w, r, "/account/security", "err", "Ongeldige 2FA-verificatiecode. Controleer de tijd op je apparaat.")
		return
	}
	_ = s.st.UpdateUserTOTP(rc.actor.ID, secret, true)
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "2fa_enabled", rc.actor.Username, auth.ClientIP(r), "")
	redirectMsg(w, r, "/account/security", "ok", "Two-Factor Authentication is geactiveerd.")
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	_ = s.st.UpdateUserTOTP(rc.actor.ID, "", false)
	s.st.AddAuditLog(rc.actor.ID, rc.actor.Username, "2fa_disabled", rc.actor.Username, auth.ClientIP(r), "")
	redirectMsg(w, r, "/account/security", "ok", "Two-Factor Authentication is uitgeschakeld.")
}

func (s *Server) handleLoginKeyCreate(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	name := strings.TrimSpace(r.FormValue("name"))
	scopes := strings.TrimSpace(r.FormValue("scopes"))
	if name == "" {
		redirectMsg(w, r, "/account/security", "err", "Geef de Login Key een naam.")
		return
	}
	if scopes == "" {
		scopes = "*"
	}
	raw, prefix, hash, err := auth.GenerateLoginKey()
	if err != nil {
		redirectMsg(w, r, "/account/security", "err", err.Error())
		return
	}
	_, err = s.st.CreateLoginKey(&store.LoginKey{
		UserID:        rc.actor.ID,
		Name:          name,
		KeyHash:       hash,
		KeyPrefix:     prefix,
		AllowedScopes: scopes,
		AllowedIPs:    "*",
		UsesRemaining: -1,
	})
	if err != nil {
		redirectMsg(w, r, "/account/security", "err", err.Error())
		return
	}
	redirectMsg(w, r, "/account/security?new_key="+raw, "ok", "Login Key aangemaakt.")
}

func (s *Server) handleLoginKeyDelete(w http.ResponseWriter, r *http.Request, rc *reqContext) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteLoginKey(id, rc.actor.ID)
	redirectMsg(w, r, "/account/security", "ok", "Login Key ingetrokken.")
}
