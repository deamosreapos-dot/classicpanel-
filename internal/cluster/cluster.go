package cluster

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"classicpanel/internal/config"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
)

type Manager struct {
	st     *store.Store
	drv    sysops.SystemDriver
	cfg    *config.Config
	client *http.Client
}

func NewManager(st *store.Store, drv sysops.SystemDriver, cfg *config.Config) *Manager {
	return &Manager{
		st:  st,
		drv: drv,
		cfg: cfg,
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				// Peer cluster servers frequently use self-signed panel certificates on :2222;
				// requests are cryptographically authenticated via HMAC-SHA256 shared secrets.
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
	}
}

type DNSZonePayload struct {
	Domain     string            `json:"domain"`
	Records    []store.DNSRecord `json:"records"`
	NS1        string            `json:"ns1"`
	NS2        string            `json:"ns2"`
	Hostmaster string            `json:"hostmaster"`
	Delete     bool              `json:"delete"`
}

type SyncResult struct {
	NodeName string
	Host     string
	Success  bool
	Message  string
}

func SignPayload(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(ts))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifySignature(secret, ts string, body []byte, sigHex string) bool {
	if secret == "" || ts == "" || sigHex == "" {
		return false
	}
	unixTS, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	diff := time.Now().Unix() - unixTS
	if diff < -300 || diff > 300 {
		return false
	}
	expected := SignPayload(secret, ts, body)
	return hmac.Equal([]byte(expected), []byte(sigHex))
}

// PushZoneToCluster replicates a DNS zone change to all configured multi-server cluster peers.
func (m *Manager) PushZoneToCluster(domain string, records []store.DNSRecord, deleteZone bool) []SyncResult {
	nodes, err := m.st.ListClusterNodes()
	if err != nil {
		return nil
	}
	payload := DNSZonePayload{
		Domain:     domain,
		Records:    records,
		NS1:        m.cfg.Nameserver1,
		NS2:        m.cfg.Nameserver2,
		Hostmaster: "hostmaster." + domain,
		Delete:     deleteZone,
	}
	body, _ := json.Marshal(payload)

	var results []SyncResult
	for _, node := range nodes {
		if !node.SyncDNS {
			continue
		}
		res := SyncResult{NodeName: node.Name, Host: node.Host}
		if err := m.sendSigned(&node, "/api/cluster/dns-sync", body); err != nil {
			res.Success = false
			res.Message = err.Error()
			_ = m.st.UpdateClusterNodeStatus(node.ID, time.Now().Format(time.RFC3339), "error: "+err.Error())
		} else {
			res.Success = true
			res.Message = "Synced OK"
			_ = m.st.UpdateClusterNodeStatus(node.ID, time.Now().Format(time.RFC3339), "ok")
		}
		results = append(results, res)
	}
	return results
}

func (m *Manager) TestNode(node *store.ClusterNode) error {
	body := []byte(`{"ping":true}`)
	err := m.sendSigned(node, "/api/cluster/ping", body)
	now := time.Now().Format(time.RFC3339)
	if err != nil {
		_ = m.st.UpdateClusterNodeStatus(node.ID, now, "error: "+err.Error())
		return err
	}
	_ = m.st.UpdateClusterNodeStatus(node.ID, now, "ok")
	return nil
}

func (m *Manager) ApplyIncomingZone(p DNSZonePayload) error {
	if p.Delete {
		return m.drv.RemoveDNSZone(p.Domain)
	}
	if err := m.drv.SyncDNSZone(p.Domain, p.Records, p.NS1, p.NS2, p.Hostmaster); err != nil {
		return err
	}
	allDoms, _ := m.st.ListAllDomains()
	var names []string
	seen := false
	for _, d := range allDoms {
		names = append(names, d.Name)
		if d.Name == p.Domain {
			seen = true
		}
	}
	if !seen {
		names = append(names, p.Domain)
	}
	return m.drv.RebuildDNSIndex(names, nil, "")
}

func (m *Manager) sendSigned(node *store.ClusterNode, path string, body []byte) error {
	port := node.Port
	if port <= 0 {
		port = 2222
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := SignPayload(node.APIKey, ts, body)

	scheme := "https"
	if m.cfg.DevMode {
		scheme = "http"
	}
	url := fmt.Sprintf("%s://%s:%d%s", scheme, node.Host, port, path)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ClassicPanel-Timestamp", ts)
	req.Header.Set("X-ClassicPanel-Signature", sig)

	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(msg))
	}
	return nil
}
