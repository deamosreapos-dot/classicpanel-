package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/av"
	"classicpanel/internal/backup"
	"classicpanel/internal/config"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
	"classicpanel/internal/sysops/linux_alma9"
	"classicpanel/internal/sysops/mock"
	"classicpanel/internal/web"
)

func main() {
	devMode := flag.Bool("dev", false, "Run in local dev mock mode (HTTP, simulated OS driver)")
	cfgPath := flag.String("config", "/etc/classicpanel/config.json", "Path to config JSON file")
	initPass := flag.String("init-admin-password", "", "Optional initial password for admin user on first run")
	flag.Parse()

	// Handle subcommands: version, reset-admin-password, import-da
	args := flag.Args()
	if len(args) > 0 && args[0] == "version" {
		fmt.Printf("ClassicPanel v%s\n", config.PanelVersion)
		return
	}

	effectiveCfgPath := *cfgPath
	if *devMode && effectiveCfgPath == "/etc/classicpanel/config.json" {
		effectiveCfgPath = filepath.Join(".", "dev-state", "config.json")
	}

	cfg, err := config.Load(effectiveCfgPath, *devMode)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0750); err != nil {
		log.Fatalf("create data dir: %v", err)
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer st.Close()

	var drv sysops.SystemDriver
	if cfg.DevMode {
		drv = mock.New(cfg)
	} else {
		drv = linux_alma9.New(cfg)
	}

	created, adminPass, err := web.BootstrapDefaults(st, drv, cfg, *initPass)
	if err != nil {
		log.Fatalf("bootstrap defaults: %v", err)
	}
	if created {
		log.Printf("Initial admin account created: username=admin password=%s", adminPass)
	}

	if len(args) > 0 {
		switch args[0] {
		case "init":
			fmt.Println("ClassicPanel database and initial admin bootstrapped successfully.")
			return

		case "reset-admin-password":
			if len(args) < 2 {
				log.Fatalf("usage: classicpanel reset-admin-password <new-password>")
			}
			hash, err := auth.HashPassword(args[1])
			if err != nil {
				log.Fatalf("hash password: %v", err)
			}
			u, err := st.GetUserByUsername("admin")
			if err != nil {
				log.Fatalf("admin user not found: %v", err)
			}
			if err := st.UpdateUserPassword(u.ID, hash); err != nil {
				log.Fatalf("update password: %v", err)
			}
			_ = drv.SetLinuxPassword("admin", args[1])
			fmt.Println("Admin password updated successfully.")
			return

		case "scan-file":
			if len(args) < 2 {
				log.Fatalf("usage: classicpanel scan-file <filepath>")
			}
			avm := av.NewManager(st, drv, cfg)
			hit, threat, serr := avm.ScanSingleFile(args[1], true)
			if serr != nil {
				log.Fatalf("scan-file error: %v", serr)
			}
			if hit {
				fmt.Printf("INFECTED (quarantined): %s -> %s\n", args[1], threat)
				os.Exit(1)
			}
			fmt.Printf("CLEAN: %s\n", args[1])
			return

		case "import-da":
			if len(args) < 2 {
				log.Fatalf("usage: classicpanel import-da <user.admin.name.tar.gz>")
			}
			bm := backup.NewManager(st, drv, cfg)
			rep, err := bm.ImportDirectAdminBackup(args[1], 1, cfg.ServerIP)
			if err != nil {
				log.Fatalf("DirectAdmin import failed: %v", err)
			}
			fmt.Printf("Imported DirectAdmin user %s: %d domains, %d databases, %d emails, %d DNS records\n",
				rep.Username, len(rep.DomainsImported), len(rep.DatabasesImported), rep.EmailsImported, rep.DNSRecordsImported)
			fmt.Printf("Temporary password: %s\n", rep.TempPassword)
			return
		}
	}

	// Background session cleanup
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			_ = st.PurgeExpiredSessions()
		}
	}()

	srv, err := web.NewServer(cfg, effectiveCfgPath, st, drv)
	if err != nil {
		log.Fatalf("init web server: %v", err)
	}

	// Background LVE cgroups v2 telemetry & fault collector (every 60s)
	go func() {
		srv.CollectResourceSnapshots()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			srv.CollectResourceSnapshots()
		}
	}()

	// Background temporary firewall ban expiration cleanup (every 5m)
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			srv.CleanupExpiredFirewallBans()
		}
	}()

	// Background daily quick antivirus scan (files modified in last 24h)
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			srv.RunScheduledQuickAVScan()
			srv.RunScheduledAppAutoUpdates()
		}
	}()

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if cfg.DevMode {
		log.Printf("ClassicPanel v%s (DEV MOCK) listening on http://%s", config.PanelVersion, cfg.ListenAddr)
		log.Fatal(httpServer.ListenAndServe())
	}

	if err := ensureSelfSignedCert(cfg.TLSCertPath, cfg.TLSKeyPath, cfg.Hostname, cfg.ServerIP); err != nil {
		log.Fatalf("ensure TLS cert: %v", err)
	}
	httpServer.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	log.Printf("ClassicPanel v%s listening on https://%s", config.PanelVersion, cfg.ListenAddr)
	log.Fatal(httpServer.ListenAndServeTLS(cfg.TLSCertPath, cfg.TLSKeyPath))
}

func ensureSelfSignedCert(certPath, keyPath, hostname, ipStr string) error {
	if _, err := os.Stat(certPath); err == nil {
		if _, err2 := os.Stat(keyPath); err2 == nil {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0700); err != nil {
		return err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"ClassicPanel Self-Signed"},
			CommonName:   hostname,
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{hostname, "localhost"},
	}
	if ip := net.ParseIP(ipStr); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0600)
}
