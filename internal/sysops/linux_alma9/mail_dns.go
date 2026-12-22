package linux_alma9

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
)

// --- MariaDB ---

func (d *Driver) CreateDatabase(dbName, dbUser, dbPass string) error {
	if !auth.ValidDBIdent(dbName) || !auth.ValidDBIdent(dbUser) {
		return fmt.Errorf("invalid database or username identifier")
	}
	escapedPass := strings.ReplaceAll(dbPass, "'", "''")
	sql := fmt.Sprintf(
		"CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"+
			"CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s';\n"+
			"ALTER USER '%s'@'localhost' IDENTIFIED BY '%s';\n"+
			"GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost';\n"+
			"FLUSH PRIVILEGES;\n",
		dbName, dbUser, escapedPass, dbUser, escapedPass, dbName, dbUser,
	)
	return execMariaDB(sql)
}

func (d *Driver) DropDatabase(dbName, dbUser string) error {
	if !auth.ValidDBIdent(dbName) || !auth.ValidDBIdent(dbUser) {
		return fmt.Errorf("invalid database identifier")
	}
	sql := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\nDROP USER IF EXISTS '%s'@'localhost';\nFLUSH PRIVILEGES;\n", dbName, dbUser)
	return execMariaDB(sql)
}

func (d *Driver) DumpDatabase(dbName, outputPath string) error {
	if !auth.ValidDBIdent(dbName) {
		return fmt.Errorf("invalid database name")
	}
	outFile, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer outFile.Close()
	args := []string{}
	if fileExists(mariadbCredFile) {
		args = append(args, "--defaults-extra-file="+mariadbCredFile)
	}
	args = append(args, "--single-transaction", "--routines", "--triggers", dbName)
	cmd := exec.Command("mysqldump", args...)
	cmd.Stdout = outFile
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("mysqldump %s: %v (%s)", dbName, err, stderr.String())
	}
	return nil
}

func (d *Driver) RestoreDatabase(dbName, inputPath string) error {
	if !auth.ValidDBIdent(dbName) {
		return fmt.Errorf("invalid database name")
	}
	inFile, err := os.Open(inputPath)
	if err != nil {
		return err
	}
	defer inFile.Close()
	args := []string{}
	if fileExists(mariadbCredFile) {
		args = append(args, "--defaults-extra-file="+mariadbCredFile)
	}
	args = append(args, dbName)
	cmd := exec.Command("mysql", args...)
	cmd.Stdin = inFile
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("mysql restore %s: %v (%s)", dbName, err, stderr.String())
	}
	return nil
}

func (d *Driver) GetDatabaseSizeMB(dbName string) float64 {
	if !auth.ValidDBIdent(dbName) {
		return 0
	}
	args := []string{}
	if fileExists(mariadbCredFile) {
		args = append(args, "--defaults-extra-file="+mariadbCredFile)
	}
	query := fmt.Sprintf("SELECT COALESCE(ROUND(SUM(data_length + index_length) / 1024 / 1024, 2), 0) FROM information_schema.tables WHERE table_schema = '%s';", dbName)
	args = append(args, "-N", "-B", "-e", query)
	out, err := runCmd("mysql", args...)
	if err != nil {
		return 0
	}
	f, _ := strconv.ParseFloat(strings.TrimSpace(out), 64)
	return f
}

func execMariaDB(sqlText string) error {
	args := []string{}
	if fileExists(mariadbCredFile) {
		args = append(args, "--defaults-extra-file="+mariadbCredFile)
	}
	cmd := exec.Command("mysql", args...)
	cmd.Stdin = strings.NewReader(sqlText)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("mariadb exec failed: %v (%s)", err, out.String())
	}
	return nil
}

// --- Mail (Postfix + Dovecot + Rspamd) ---

func (d *Driver) SyncMailConfig(domains []store.Domain, accounts []store.EmailAccount, forwarders []store.EmailForwarder) error {
	if err := os.MkdirAll(mailConfDir, 0750); err != nil {
		return err
	}
	_ = os.MkdirAll("/var/vmail", 0770)

	var domBuf, mboxBuf, aliasBuf, passwdBuf strings.Builder
	for _, dom := range domains {
		if !dom.Suspended {
			domBuf.WriteString(dom.Name + " OK\n")
		}
	}
	for _, acc := range accounts {
		if acc.Suspended {
			continue
		}
		parts := strings.SplitN(acc.Address, "@", 2)
		if len(parts) != 2 {
			continue
		}
		mailDir := fmt.Sprintf("/var/vmail/%s/%s", parts[1], parts[0])
		_ = os.MkdirAll(mailDir, 0770)
		_, _ = runCmd("chown", "-R", "vmail:vmail", filepath.Dir(mailDir))

		mboxBuf.WriteString(fmt.Sprintf("%s %s/%s/\n", acc.Address, parts[1], parts[0]))
		quotaRule := fmt.Sprintf("*:storage=%dM", acc.QuotaMB)
		if acc.QuotaMB <= 0 {
			quotaRule = "*:storage=0"
		}
		passwdBuf.WriteString(fmt.Sprintf("%s:%s:5000:5000::%s::userdb_quota_rule=%s\n",
			acc.Address, acc.PasswordHash, mailDir, quotaRule))
	}
	for _, fwd := range forwarders {
		aliasBuf.WriteString(fmt.Sprintf("%s %s\n", fwd.Source, fwd.Destination))
	}

	vDomains := filepath.Join(mailConfDir, "virtual_domains")
	vMailboxes := filepath.Join(mailConfDir, "virtual_mailbox_maps")
	vAliases := filepath.Join(mailConfDir, "virtual_alias_maps")
	dovecotPasswd := filepath.Join(mailConfDir, "dovecot-passwd")

	if err := atomicWriteFile(vDomains, []byte(domBuf.String()), 0644); err != nil {
		return err
	}
	if err := atomicWriteFile(vMailboxes, []byte(mboxBuf.String()), 0644); err != nil {
		return err
	}
	if err := atomicWriteFile(vAliases, []byte(aliasBuf.String()), 0644); err != nil {
		return err
	}
	if err := atomicWriteFile(dovecotPasswd, []byte(passwdBuf.String()), 0640); err != nil {
		return err
	}
	_, _ = runCmd("chown", "root:dovecot", dovecotPasswd)
	_, _ = runCmd("postmap", vDomains)
	_, _ = runCmd("postmap", vMailboxes)
	_, _ = runCmd("postmap", vAliases)
	_, _ = runCmd("systemctl", "reload", "postfix")
	_, _ = runCmd("systemctl", "reload", "dovecot")
	return nil
}

func (d *Driver) EnsureDKIM(domain, selector string) (string, error) {
	if !auth.ValidDomain(domain) {
		return "", fmt.Errorf("invalid domain")
	}
	if selector == "" {
		selector = "x"
	}
	dkimDir := "/var/lib/rspamd/dkim"
	_ = os.MkdirAll(dkimDir, 0750)
	keyPath := filepath.Join(dkimDir, fmt.Sprintf("%s.%s.key", domain, selector))
	pubPath := filepath.Join(dkimDir, fmt.Sprintf("%s.%s.txt", domain, selector))

	if b, err := os.ReadFile(pubPath); err == nil && len(b) > 20 {
		return strings.TrimSpace(string(b)), nil
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
	})
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return "", err
	}
	txtVal := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pubDER)

	if err := atomicWriteFile(keyPath, privPEM, 0640); err != nil {
		return "", err
	}
	if err := atomicWriteFile(pubPath, []byte(txtVal+"\n"), 0644); err != nil {
		return "", err
	}
	_, _ = runCmd("chown", "_rspamd:_rspamd", keyPath)
	_, _ = runCmd("systemctl", "reload", "rspamd")
	return txtVal, nil
}

func (d *Driver) SyncAutoresponder(domain, address, subject, body string, enabled bool) error {
	parts := strings.SplitN(address, "@", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid email address")
	}
	sieveDir := fmt.Sprintf("/var/vmail/%s/%s/sieve", parts[1], parts[0])
	sieveFile := filepath.Join(sieveDir, "vacation.sieve")
	if !enabled {
		_ = os.Remove(sieveFile)
		return nil
	}
	_ = os.MkdirAll(sieveDir, 0770)
	escapedSubj := strings.ReplaceAll(subject, `"`, `\"`)
	escapedBody := strings.ReplaceAll(body, `"`, `\"`)
	script := fmt.Sprintf(`require ["vacation"];
vacation
  :days 1
  :subject "%s"
  :addresses ["%s"]
"%s";
`, escapedSubj, address, escapedBody)
	if err := atomicWriteFile(sieveFile, []byte(script), 0640); err != nil {
		return err
	}
	_, _ = runCmd("chown", "-R", "vmail:vmail", sieveDir)
	return nil
}

// --- BIND 9 DNS ---

func (d *Driver) SyncDNSZone(domain string, records []store.DNSRecord, ns1, ns2, hostmaster string) error {
	if !auth.ValidDomain(domain) {
		return fmt.Errorf("invalid domain")
	}
	if ns1 == "" {
		ns1 = d.cfg.Nameserver1
	}
	if ns2 == "" {
		ns2 = d.cfg.Nameserver2
	}
	if hostmaster == "" {
		hostmaster = "hostmaster." + domain
	}
	serial := time.Now().Format("2006010215")

	var buf strings.Builder
	buf.WriteString(fmt.Sprintf(`$TTL 3600
@       IN      SOA     %s. %s. (
                        %s      ; Serial
                        14400           ; Refresh
                        3600            ; Retry
                        1209600         ; Expire
                        3600 )          ; Minimum TTL
`, strings.TrimSuffix(ns1, "."), strings.TrimSuffix(hostmaster, "."), serial))

	for _, r := range records {
		ttl := r.TTL
		if ttl <= 0 {
			ttl = 3600
		}
		val := r.Value
		if r.Type == "TXT" && !strings.HasPrefix(val, "\"") {
			val = splitTXTRecord(val)
		}
		if r.Type == "MX" || r.Type == "SRV" {
			buf.WriteString(fmt.Sprintf("%-24s %d IN %-6s %d %s\n", r.Name, ttl, r.Type, r.Priority, val))
		} else {
			buf.WriteString(fmt.Sprintf("%-24s %d IN %-6s %s\n", r.Name, ttl, r.Type, val))
		}
	}

	if err := os.MkdirAll(bindZonesDir, 0755); err != nil {
		return err
	}
	zoneFile := filepath.Join(bindZonesDir, domain+".db")
	tmpFile := zoneFile + ".tmp"
	if err := os.WriteFile(tmpFile, []byte(buf.String()), 0644); err != nil {
		return err
	}
	if out, err := runCmd("named-checkzone", domain, tmpFile); err != nil {
		_ = os.Remove(tmpFile)
		return fmt.Errorf("BIND zone syntax error: %s", out)
	}
	if err := os.Rename(tmpFile, zoneFile); err != nil {
		return err
	}
	_, _ = runCmd("chown", "root:named", zoneFile)
	_, _ = runCmd("rndc", "reload", domain)
	return nil
}

func (d *Driver) RemoveDNSZone(domain string) error {
	_ = os.Remove(filepath.Join(bindZonesDir, domain+".db"))
	return nil
}

func (d *Driver) RebuildDNSIndex(allDomains []string, slaveZones []string, masterIP string) error {
	var buf strings.Builder
	buf.WriteString("// Managed by ClassicPanel - do not edit manually\n")
	for _, dom := range allDomains {
		if !auth.ValidDomain(dom) {
			continue
		}
		buf.WriteString(fmt.Sprintf("zone \"%s\" { type master; file \"%s/%s.db\"; };\n", dom, bindZonesDir, dom))
	}
	for _, dom := range slaveZones {
		if !auth.ValidDomain(dom) || masterIP == "" {
			continue
		}
		buf.WriteString(fmt.Sprintf("zone \"%s\" { type slave; masters { %s; }; file \"slaves/%s.db\"; };\n", dom, masterIP, dom))
	}
	if err := atomicWriteFile(bindIndexFile, []byte(buf.String()), 0644); err != nil {
		return err
	}
	if out, err := runCmd("named-checkconf"); err != nil {
		return fmt.Errorf("named-checkconf failed: %s", out)
	}
	_, _ = runCmd("systemctl", "reload", "named")
	return nil
}

func splitTXTRecord(val string) string {
	val = strings.ReplaceAll(val, `"`, `\"`)
	if len(val) <= 250 {
		return `"` + val + `"`
	}
	var chunks []string
	for len(val) > 250 {
		chunks = append(chunks, `"`+val[:250]+`"`)
		val = val[250:]
	}
	if len(val) > 0 {
		chunks = append(chunks, `"`+val+`"`)
	}
	return "( " + strings.Join(chunks, " ") + " )"
}
