package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
)

// ImportReport summarizes the result of importing a DirectAdmin user backup archive.
type ImportReport struct {
	Username           string
	Email              string
	TempPassword       string
	DomainsImported    []string
	DatabasesImported  []string
	EmailsImported     int
	ForwardersImported int
	DNSRecordsImported int
	CronJobsImported   int
	FilesExtracted     int
	Warnings           []string
}

// ImportDirectAdminBackup parses a DirectAdmin user.<creator>.<user>.tar.gz (or .tar.zst) backup
// and recreates the account, domains, files, MariaDB databases, email accounts, DNS records, and cronjobs.
func (m *Manager) ImportDirectAdminBackup(archivePath string, creatorID int64, defaultIP string) (*ImportReport, error) {
	tmpDir, err := os.MkdirTemp("", "da-import-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	if err := extractArchive(archivePath, tmpDir); err != nil {
		return nil, fmt.Errorf("extract archive: %w", err)
	}

	report := &ImportReport{}

	// 1. Parse backup/user.conf
	userConf := parseKeyValFile(filepath.Join(tmpDir, "backup", "user.conf"))
	username := strings.ToLower(strings.TrimSpace(userConf["username"]))
	if username == "" {
		// Fallback: derive from DirectAdmin filename pattern user.<reseller>.<username>.tar.gz
		base := filepath.Base(archivePath)
		parts := strings.Split(base, ".")
		if len(parts) >= 3 && parts[0] == "user" {
			username = strings.ToLower(parts[2])
		}
	}
	if !auth.ValidUsername(username) {
		return nil, fmt.Errorf("could not determine valid DirectAdmin username from backup (got %q)", username)
	}
	report.Username = username
	report.Email = userConf["email"]
	if report.Email == "" {
		report.Email = username + "@" + m.cfg.Hostname
	}

	// 2. Create or reuse ClassicPanel user
	tempPass, _ := auth.GenerateToken(8)
	report.TempPassword = tempPass
	var u *store.User
	existing, err := m.st.GetUserByUsername(username)
	if err == nil {
		u = existing
		report.Warnings = append(report.Warnings, fmt.Sprintf("Gebruiker %s bestond al; domeinen en data worden samengevoegd.", username))
	} else {
		pwHash, err := auth.HashPassword(tempPass)
		if err != nil {
			return nil, err
		}
		pkgs, _ := m.st.ListPackages("user")
		var pkgID int64
		if len(pkgs) > 0 {
			pkgID = pkgs[0].ID
		}
		uid, err := m.drv.EnsureLinuxUser(username, tempPass, userConf["ssh"] == "ON")
		if err != nil {
			return nil, fmt.Errorf("create linux user %s: %w", username, err)
		}
		if defaultIP == "" {
			defaultIP = m.cfg.ServerIP
		}
		newUser := &store.User{
			Username:     username,
			PasswordHash: pwHash,
			Email:        report.Email,
			Role:         store.RoleUser,
			CreatorID:    creatorID,
			PackageID:    pkgID,
			IPAddress:    defaultIP,
			LinuxUID:     uid,
		}
		id, err := m.st.CreateUser(newUser)
		if err != nil {
			return nil, err
		}
		newUser.ID = id
		u = newUser
		if pkgID > 0 {
			if pkg, perr := m.st.GetPackageByID(pkgID); perr == nil {
				_ = m.drv.ApplyCgroupLimits(u.Username, u.LinuxUID, pkg)
			}
		}
	}

	// 3. Discover domains from backup/domains.list or domains/ directory
	domainSet := map[string]bool{}
	if b, err := os.ReadFile(filepath.Join(tmpDir, "backup", "domains.list")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			dom := strings.ToLower(strings.TrimSpace(line))
			if auth.ValidDomain(dom) {
				domainSet[dom] = true
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(tmpDir, "domains")); err == nil {
		for _, e := range entries {
			if e.IsDir() && auth.ValidDomain(strings.ToLower(e.Name())) {
				domainSet[strings.ToLower(e.Name())] = true
			}
		}
	}
	if d0 := strings.ToLower(strings.TrimSpace(userConf["domain"])); auth.ValidDomain(d0) {
		domainSet[d0] = true
	}

	userHome := m.drv.UserHomeDir(u.Username)

	for domName := range domainSet {
		docRoot := filepath.Join(userHome, "domains", domName, "public_html")
		dom, derr := m.st.GetDomainByName(domName)
		if derr != nil {
			newDom := &store.Domain{
				UserID:       u.ID,
				Username:     u.Username,
				Name:         domName,
				DocRoot:      docRoot,
				PHPVersion:   m.cfg.DefaultPHP,
				WebStack:     m.cfg.DefaultWebStack,
				SSLEnabled:   false,
				SSLProvider:  "none",
				DKIMSelector: "x",
			}
			domID, cerr := m.st.CreateDomain(newDom)
			if cerr != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("Domein %s overslaan: %v", domName, cerr))
				continue
			}
			newDom.ID = domID
			dom = newDom
		}
		report.DomainsImported = append(report.DomainsImported, domName)

		// Copy domain files (domains/<domName>/...) safely into user's home
		srcDomDir := filepath.Join(tmpDir, "domains", domName)
		if _, statErr := os.Stat(srcDomDir); statErr == nil {
			nFiles := copyTreeSafe(srcDomDir, userHome, filepath.Join("domains", domName))
			report.FilesExtracted += nFiles
		}

		// Import BIND DNS records from backup/<domName>/<domName>.db
		zonePath := filepath.Join(tmpDir, "backup", domName, domName+".db")
		if recs := parseDAZoneFile(zonePath, dom.ID); len(recs) > 0 {
			if err := m.st.ReplaceDNSRecords(dom.ID, recs); err == nil {
				report.DNSRecordsImported += len(recs)
				_ = m.drv.SyncDNSZone(domName, recs, m.cfg.Nameserver1, m.cfg.Nameserver2, "hostmaster."+domName)
			}
		} else {
			// Create standard DNS zone if DA backup had no .db
			recs := defaultDNSRecords(dom.ID, domName, m.cfg.ServerIP, m.cfg.Nameserver1, m.cfg.Nameserver2)
			_ = m.st.ReplaceDNSRecords(dom.ID, recs)
			_ = m.drv.SyncDNSZone(domName, recs, m.cfg.Nameserver1, m.cfg.Nameserver2, "hostmaster."+domName)
		}

		// Import E-mail accounts from backup/<domName>/email/passwd
		emailPasswd := filepath.Join(tmpDir, "backup", domName, "email", "passwd")
		if f, ferr := os.Open(emailPasswd); ferr == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				parts := strings.Split(sc.Text(), ":")
				if len(parts) < 2 {
					continue
				}
				local := strings.ToLower(strings.TrimSpace(parts[0]))
				if !auth.ValidEmailLocal(local) {
					continue
				}
				// Preserve DA crypt hash prefix for Dovecot ({CRYPT}...)
				pwHash := parts[1]
				if !strings.HasPrefix(pwHash, "{") {
					pwHash = "{CRYPT}" + pwHash
				}
				_, cerr := m.st.CreateEmailAccount(&store.EmailAccount{
					DomainID:     dom.ID,
					UserID:       u.ID,
					LocalPart:    local,
					Address:      local + "@" + domName,
					PasswordHash: pwHash,
					QuotaMB:      1024,
				})
				if cerr == nil {
					report.EmailsImported++
				}
			}
			_ = f.Close()
		}

		// Import Forwarders from backup/<domName>/email/aliases
		aliasesPath := filepath.Join(tmpDir, "backup", domName, "email", "aliases")
		if f, ferr := os.Open(aliasesPath); ferr == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				parts := strings.SplitN(sc.Text(), ":", 2)
				if len(parts) != 2 {
					continue
				}
				src := strings.ToLower(strings.TrimSpace(parts[0]))
				dst := strings.TrimSpace(parts[1])
				if src == "" || dst == "" || src == "*" || strings.HasPrefix(dst, ":") {
					continue
				}
				if !strings.Contains(src, "@") {
					src = src + "@" + domName
				}
				if _, ferr := m.st.CreateForwarder(&store.EmailForwarder{
					DomainID:    dom.ID,
					Source:      src,
					Destination: dst,
				}); ferr == nil {
					report.ForwardersImported++
				}
			}
			_ = f.Close()
		}

		_ = m.drv.SyncDomainWeb(u, dom, nil, nil, nil, nil, nil)
	}

	// 4. Import MySQL/MariaDB dumps from backup/mysql/*.sql (or backup/*.sql)
	mysqlDirs := []string{
		filepath.Join(tmpDir, "backup", "mysql"),
		filepath.Join(tmpDir, "backup"),
	}
	seenDB := map[string]bool{}
	for _, mdir := range mysqlDirs {
		entries, err := os.ReadDir(mdir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
				continue
			}
			dbName := strings.TrimSuffix(e.Name(), ".sql")
			if seenDB[dbName] || !auth.ValidDBIdent(dbName) {
				continue
			}
			seenDB[dbName] = true
			dbPass, _ := auth.GenerateToken(10)
			if err := m.drv.CreateDatabase(dbName, dbName, dbPass); err != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("Database %s aanmaken mislukt: %v", dbName, err))
				continue
			}
			if err := m.drv.RestoreDatabase(dbName, filepath.Join(mdir, e.Name())); err != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("Database %s restore mislukt: %v", dbName, err))
			}
			_, _ = m.st.CreateDatabase(&store.Database{
				UserID: u.ID,
				Name:   dbName,
				DBUser: dbName,
				SizeMB: m.drv.GetDatabaseSizeMB(dbName),
			})
			report.DatabasesImported = append(report.DatabasesImported, dbName)
		}
	}

	// 5. Import Cronjobs from backup/crontab.conf
	if b, err := os.ReadFile(filepath.Join(tmpDir, "backup", "crontab.conf")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// DA format is often: 1=0 * * * * /usr/bin/php ...
			if eq := strings.Index(line, "="); eq > 0 && eq < 6 {
				line = strings.TrimSpace(line[eq+1:])
			}
			fields := strings.Fields(line)
			if len(fields) >= 6 {
				_, cerr := m.st.CreateCronJob(&store.CronJob{
					UserID:     u.ID,
					Minute:     fields[0],
					Hour:       fields[1],
					DayOfMonth: fields[2],
					Month:      fields[3],
					DayOfWeek:  fields[4],
					Command:    strings.Join(fields[5:], " "),
					Enabled:    true,
				})
				if cerr == nil {
					report.CronJobsImported++
				}
			}
		}
		if jobs, err := m.st.ListCronJobs(u.ID); err == nil {
			_ = m.drv.SyncCronJobs(u.Username, jobs)
		}
	}

	// 6. Refresh global mail & DNS indexes
	allDoms, _ := m.st.ListAllDomains()
	allEmails, _ := m.st.ListAllEmailAccounts()
	allFwds, _ := m.st.ListAllForwarders()
	_ = m.drv.SyncMailConfig(allDoms, allEmails, allFwds)

	var domNames []string
	for _, d := range allDoms {
		domNames = append(domNames, d.Name)
	}
	_ = m.drv.RebuildDNSIndex(domNames, nil, "")

	return report, nil
}

func extractArchive(archivePath, destDir string) error {
	var r io.Reader
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	if strings.HasSuffix(strings.ToLower(archivePath), ".zst") || strings.HasSuffix(strings.ToLower(archivePath), ".zstd") {
		cmd := exec.Command("zstd", "-dc", archivePath)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("zstd binary required for .tar.zst DirectAdmin archives: %w", err)
		}
		defer func() { _ = cmd.Wait() }()
		r = stdout
	} else {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		target, err := auth.SafeJoin(destDir, hdr.Name)
		if err != nil {
			continue // Skip unsafe paths
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = os.MkdirAll(target, 0755)
		case tar.TypeReg:
			_ = os.MkdirAll(filepath.Dir(target), 0755)
			out, cerr := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
			if cerr != nil {
				continue
			}
			_, _ = io.Copy(out, io.LimitReader(tr, 512*1024*1024))
			_ = out.Close()
		}
	}
	return nil
}

func parseKeyValFile(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) == 2 {
			out[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	return out
}

func parseDAZoneFile(path string, domainID int64) []store.DNSRecord {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []store.DNSRecord
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "$") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		// Match: <name> [ttl] IN <TYPE> [prio] <value...>
		inIdx := -1
		for i, f := range fields {
			if strings.EqualFold(f, "IN") {
				inIdx = i
				break
			}
		}
		if inIdx < 1 || inIdx+2 >= len(fields) {
			continue
		}
		recType := strings.ToUpper(fields[inIdx+1])
		switch recType {
		case "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA", "PTR":
		default:
			continue
		}
		ttl := 3600
		if inIdx >= 2 {
			if v, err := strconv.Atoi(fields[inIdx-1]); err == nil && v > 0 {
				ttl = v
			}
		}
		prio := 0
		valStart := inIdx + 2
		if recType == "MX" && len(fields) > valStart+1 {
			if p, err := strconv.Atoi(fields[valStart]); err == nil {
				prio = p
				valStart++
			}
		}
		val := strings.Join(fields[valStart:], " ")
		val = strings.Trim(val, `"`)
		out = append(out, store.DNSRecord{
			DomainID: domainID,
			Name:     fields[0],
			Type:     recType,
			Value:    val,
			TTL:      ttl,
			Priority: prio,
		})
	}
	return out
}

func defaultDNSRecords(domainID int64, domain, ip, ns1, ns2 string) []store.DNSRecord {
	if ip == "" {
		ip = "127.0.0.1"
	}
	return []store.DNSRecord{
		{DomainID: domainID, Name: "@", Type: "NS", Value: ns1 + ".", TTL: 3600},
		{DomainID: domainID, Name: "@", Type: "NS", Value: ns2 + ".", TTL: 3600},
		{DomainID: domainID, Name: "@", Type: "A", Value: ip, TTL: 3600},
		{DomainID: domainID, Name: "www", Type: "A", Value: ip, TTL: 3600},
		{DomainID: domainID, Name: "mail", Type: "A", Value: ip, TTL: 3600},
		{DomainID: domainID, Name: "ftp", Type: "A", Value: ip, TTL: 3600},
		{DomainID: domainID, Name: "@", Type: "MX", Value: "mail." + domain + ".", TTL: 3600, Priority: 10},
		{DomainID: domainID, Name: "@", Type: "TXT", Value: "v=spf1 a mx ip4:" + ip + " ~all", TTL: 3600},
	}
}

func copyTreeSafe(srcDir, userHome, relPrefix string) int {
	count := 0
	_ = filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		rel, rerr := filepath.Rel(srcDir, path)
		if rerr != nil {
			return nil
		}
		dst, serr := auth.SafeJoin(userHome, filepath.Join(relPrefix, rel))
		if serr != nil {
			return nil
		}
		_ = os.MkdirAll(filepath.Dir(dst), 0755)
		in, oerr := os.Open(path)
		if oerr != nil {
			return nil
		}
		defer in.Close()
		out, cerr := os.Create(dst)
		if cerr != nil {
			return nil
		}
		_, _ = io.Copy(out, in)
		_ = out.Close()
		count++
		return nil
	})
	return count
}
