package web

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/cluster"
	"classicpanel/internal/config"
	"classicpanel/internal/store"
)

func (s *Server) handleAPIHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": config.PanelVersion,
		"time":    time.Now().Format(time.RFC3339),
	})
}

func (s *Server) verifyClusterRequest(r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, false
	}
	ts := r.Header.Get("X-ClassicPanel-Timestamp")
	sig := r.Header.Get("X-ClassicPanel-Signature")
	if !cluster.VerifySignature(s.cfg.ClusterSecret, ts, body, sig) {
		return nil, false
	}
	return body, true
}

func (s *Server) handleAPIClusterPing(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.verifyClusterRequest(r); !ok {
		http.Error(w, "invalid cluster signature", http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pong": true, "host": s.cfg.Hostname})
}

func (s *Server) handleAPIClusterDNSSync(w http.ResponseWriter, r *http.Request) {
	body, ok := s.verifyClusterRequest(r)
	if !ok {
		http.Error(w, "invalid cluster signature", http.StatusUnauthorized)
		return
	}
	var payload cluster.DNSZonePayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if !auth.ValidDomain(payload.Domain) {
		http.Error(w, "invalid domain", http.StatusBadRequest)
		return
	}
	if err := s.cls.ApplyIncomingZone(payload); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"synced": payload.Domain})
}

func (s *Server) handleAPIGitWebhook(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	repo, err := s.st.GetGitRepoByID(id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	sec := r.URL.Query().Get("secret")
	if sec == "" {
		sec = r.Header.Get("X-Webhook-Secret")
	}
	if sec == "" || sec != repo.WebhookSecret {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	u, err := s.st.GetUserByID(repo.UserID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	sha, out, derr := s.drv.RunGitDeploy(u.Username, repo)
	now := time.Now().Format("2006-01-02 15:04:05")
	if derr != nil {
		_ = s.st.UpdateGitRepoStatus(repo.ID, sha, "error", now)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": derr.Error(), "output": out})
		return
	}
	_ = s.st.UpdateGitRepoStatus(repo.ID, sha, "ok", now)
	writeJSON(w, http.StatusOK, map[string]any{"commit": sha, "status": "ok"})
}

func (s *Server) authLoginKey(r *http.Request) (*store.User, bool) {
	hdr := r.Header.Get("Authorization")
	rawKey := strings.TrimPrefix(hdr, "Bearer ")
	if rawKey == "" || rawKey == hdr {
		_, pass, ok := r.BasicAuth()
		if ok {
			rawKey = pass
		}
	}
	if !strings.HasPrefix(rawKey, "cpk_") {
		return nil, false
	}
	lk, err := s.st.GetLoginKeyByHash(auth.HashLoginKey(rawKey))
	if err != nil || lk.UsesRemaining == 0 {
		return nil, false
	}
	u, err := s.st.GetUserByID(lk.UserID)
	if err != nil || u.Suspended {
		return nil, false
	}
	_ = s.st.DecrementLoginKeyUses(lk.ID)
	return u, true
}

func (s *Server) handleAPIV1Users(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authLoginKey(r)
	if !ok || u.Role != store.RoleAdmin {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	users, _ := s.st.ListUsers("", 0)
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleAPIV1Domains(w http.ResponseWriter, r *http.Request) {
	u, ok := s.authLoginKey(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if u.Role == store.RoleAdmin {
		doms, _ := s.st.ListAllDomains()
		writeJSON(w, http.StatusOK, map[string]any{"domains": doms})
		return
	}
	doms, _ := s.st.ListDomainsByUser(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"domains": doms})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
