package backup

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"classicpanel/internal/config"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
)

type Manager struct {
	st  *store.Store
	drv sysops.SystemDriver
	cfg *config.Config
}

func NewManager(st *store.Store, drv sysops.SystemDriver, cfg *config.Config) *Manager {
	return &Manager{st: st, drv: drv, cfg: cfg}
}

type UserManifest struct {
	ExportedAt string                 `json:"exported_at"`
	PanelVer   string                 `json:"panel_version"`
	User       store.User             `json:"user"`
	Domains    []store.Domain         `json:"domains"`
	Subdomains map[string][]store.Subdomain `json:"subdomains"`
	DNSRecords map[string][]store.DNSRecord `json:"dns_records"`
	Emails     map[string][]store.EmailAccount `json:"emails"`
	Forwarders map[string][]store.EmailForwarder `json:"forwarders"`
	Databases  []store.Database       `json:"databases"`
	FTP        []store.FTPAccount     `json:"ftp"`
	CronJobs   []store.CronJob        `json:"cron_jobs"`
}

// CreateUserBackup archives a ClassicPanel user's metadata, files, and MariaDB dumps to a .tar.gz.
func (m *Manager) CreateUserBackup(username, destDir string) (string, string, error) {
	u, err := m.st.GetUserByUsername(username)
	if err != nil {
		return "", "", fmt.Errorf("user not found: %w", err)
	}
	if destDir == "" {
		destDir = m.cfg.BackupDir
	}
	if err := os.MkdirAll(destDir, 0750); err != nil {
		return "", "", err
	}

	ts := time.Now().Format("2006-01-02_15-04-05")
	archivePath := filepath.Join(destDir, fmt.Sprintf("user.%s.%s.tar.gz", u.Username, ts))

	domains, _ := m.st.ListDomainsByUser(u.ID)
	dbs, _ := m.st.ListDatabases(u.ID)
	ftps, _ := m.st.ListFTPAccounts(u.ID)
	crons, _ := m.st.ListCronJobs(u.ID)

	manifest := UserManifest{
		ExportedAt: time.Now().Format(time.RFC3339),
		PanelVer:   config.PanelVersion,
		User:       *u,
		Domains:    domains,
		Subdomains: map[string][]store.Subdomain{},
		DNSRecords: map[string][]store.DNSRecord{},
		Emails:     map[string][]store.EmailAccount{},
		Forwarders: map[string][]store.EmailForwarder{},
		Databases:  dbs,
		FTP:        ftps,
		CronJobs:   crons,
	}
	manifest.User.PasswordHash = "" // Do not leak panel hash unnecessarily unless needed

	for _, dom := range domains {
		subs, _ := m.st.ListSubdomains(dom.ID)
		recs, _ := m.st.ListDNSRecords(dom.ID)
		emls, _ := m.st.ListEmailAccounts(dom.ID)
		fwds, _ := m.st.ListForwarders(dom.ID)
		manifest.Subdomains[dom.Name] = subs
		manifest.DNSRecords[dom.Name] = recs
		manifest.Emails[dom.Name] = emls
		manifest.Forwarders[dom.Name] = fwds
	}

	outFile, err := os.Create(archivePath)
	if err != nil {
		return "", "", err
	}
	defer outFile.Close()

	gz := gzip.NewWriter(outFile)
	defer gz.Close()

	tw := tar.NewWriter(gz)
	defer tw.Close()

	var logBuf strings.Builder
	logBuf.WriteString(fmt.Sprintf("Started backup for user %s at %s\n", u.Username, ts))

	// 1. Write manifest JSON
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", logBuf.String(), err
	}
	if err := writeTarBytes(tw, "classicpanel-manifest.json", manifestBytes, 0640); err != nil {
		return "", logBuf.String(), err
	}

	// 2. Dump all MariaDB databases
	tmpDir, err := os.MkdirTemp("", "cp-backup-*")
	if err != nil {
		return "", logBuf.String(), err
	}
	defer os.RemoveAll(tmpDir)

	for _, db := range dbs {
		dumpPath := filepath.Join(tmpDir, db.Name+".sql")
		if err := m.drv.DumpDatabase(db.Name, dumpPath); err != nil {
			logBuf.WriteString(fmt.Sprintf("WARN: dump DB %s failed: %v\n", db.Name, err))
			continue
		}
		if err := addFileToTar(tw, dumpPath, "mysql/"+db.Name+".sql"); err != nil {
			logBuf.WriteString(fmt.Sprintf("WARN: archive DB %s failed: %v\n", db.Name, err))
		} else {
			logBuf.WriteString(fmt.Sprintf("OK: dumped database %s\n", db.Name))
		}
	}

	// 3. Archive user's domains directory
	domainsRoot := filepath.Join(m.drv.UserHomeDir(u.Username), "domains")
	fileCount := 0
	if _, statErr := os.Stat(domainsRoot); statErr == nil {
		_ = filepath.Walk(domainsRoot, func(path string, info os.FileInfo, walkErr error) error {
			if walkErr != nil || info.IsDir() || !info.Mode().IsRegular() {
				return nil
			}
			rel, rerr := filepath.Rel(m.drv.UserHomeDir(u.Username), path)
			if rerr != nil {
				return nil
			}
			if aerr := addFileToTar(tw, path, filepath.ToSlash(rel)); aerr == nil {
				fileCount++
			}
			return nil
		})
	}
	logBuf.WriteString(fmt.Sprintf("OK: archived %d domain files, %d domains, %d databases -> %s\n",
		fileCount, len(domains), len(dbs), archivePath))

	return archivePath, logBuf.String(), nil
}

func writeTarBytes(tw *tar.Writer, name string, data []byte, mode int64) error {
	hdr := &tar.Header{
		Name:    name,
		Mode:    mode,
		Size:    int64(len(data)),
		ModTime: time.Now(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func addFileToTar(tw *tar.Writer, srcPath, tarName string) error {
	info, err := os.Stat(srcPath)
	if err != nil {
		return err
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()

	hdr := &tar.Header{
		Name:    tarName,
		Mode:    int64(info.Mode().Perm()),
		Size:    info.Size(),
		ModTime: info.ModTime(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}
