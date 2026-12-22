package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const PanelVersion = "1.0.0"

// Config holds runtime configuration for the ClassicPanel daemon.
type Config struct {
	ListenAddr      string `json:"listen_addr"`
	DevMode         bool   `json:"dev_mode"`
	DataDir         string `json:"data_dir"`
	DBPath          string `json:"db_path"`
	TLSCertPath     string `json:"tls_cert_path"`
	TLSKeyPath      string `json:"tls_key_path"`
	Hostname        string `json:"hostname"`
	ServerIP        string `json:"server_ip"`
	Nameserver1     string `json:"nameserver1"`
	Nameserver2     string `json:"nameserver2"`
	BackupDir       string `json:"backup_dir"`
	HomeBaseDir     string `json:"home_base_dir"`
	DefaultPHP      string `json:"default_php"`
	DefaultWebStack string `json:"default_web_stack"`
	WebmailURL      string `json:"webmail_url"`
	PhpMyAdminURL   string `json:"phpmyadmin_url"`
	UpdateRepoURL   string `json:"update_repo_url"`
	UpdatePublicKey string `json:"update_public_key"`
	ClusterSecret   string `json:"cluster_secret"`
}

// Default returns sensible defaults for either AlmaLinux 9 production or local dev mode.
func Default(devMode bool) *Config {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "server.example.local"
	}

	if devMode {
		dataDir := filepath.Join(".", "dev-state")
		return &Config{
			ListenAddr:      "127.0.0.1:2222",
			DevMode:         true,
			DataDir:         dataDir,
			DBPath:          filepath.Join(dataDir, "classicpanel.db"),
			TLSCertPath:     "",
			TLSKeyPath:      "",
			Hostname:        host,
			ServerIP:        "192.168.1.100",
			Nameserver1:     "ns1." + host,
			Nameserver2:     "ns2." + host,
			BackupDir:       filepath.Join(dataDir, "backups"),
			HomeBaseDir:     filepath.Join(dataDir, "home"),
			DefaultPHP:      "8.3",
			DefaultWebStack: "nginx_apache",
			WebmailURL:      "/roundcube/",
			PhpMyAdminURL:   "/phpmyadmin/",
			UpdateRepoURL:   "",
			UpdatePublicKey: "",
		}
	}

	return &Config{
		ListenAddr:      ":2222",
		DevMode:         false,
		DataDir:         "/var/lib/classicpanel",
		DBPath:          "/var/lib/classicpanel/classicpanel.db",
		TLSCertPath:     "/etc/classicpanel/ssl/panel.crt",
		TLSKeyPath:      "/etc/classicpanel/ssl/panel.key",
		Hostname:        host,
		ServerIP:        "127.0.0.1",
		Nameserver1:     "ns1." + host,
		Nameserver2:     "ns2." + host,
		BackupDir:       "/home/admin/admin_backups",
		HomeBaseDir:     "/home",
		DefaultPHP:      "8.3",
		DefaultWebStack: "nginx_apache",
		WebmailURL:      "/roundcube/",
		PhpMyAdminURL:   "/phpmyadmin/",
		UpdateRepoURL:   "",
		UpdatePublicKey: "",
	}
}

// Load reads JSON configuration from path, merging with Default(devMode).
func Load(path string, devMode bool) (*Config, error) {
	cfg := Default(devMode)
	if path == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}
	if devMode {
		cfg.DevMode = true
	}
	if cfg.DBPath == "" {
		cfg.DBPath = filepath.Join(cfg.DataDir, "classicpanel.db")
	}
	if cfg.DefaultPHP == "" {
		cfg.DefaultPHP = "8.3"
	}
	if cfg.DefaultWebStack == "" {
		cfg.DefaultWebStack = "nginx_apache"
	}
	return cfg, nil
}

// Save writes the configuration cleanly with restrictive permissions.
func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
