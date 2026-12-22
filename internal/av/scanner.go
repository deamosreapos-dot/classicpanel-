package av

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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

type heuristicRule struct {
	Name    string
	Exts    []string // empty = any scanned text file
	Pattern *regexp.Regexp
}

const eicarSignature = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

var phpRules = []heuristicRule{
	{
		Name:    "PHP.Webshell.EvalObfuscated",
		Exts:    []string{".php", ".phtml", ".php5", ".php7", ".inc"},
		Pattern: regexp.MustCompile(`(?i)\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\s*\(`),
	},
	{
		Name:    "PHP.Webshell.KnownSignature",
		Exts:    []string{".php", ".phtml", ".php5", ".inc"},
		Pattern: regexp.MustCompile(`(?i)(FilesMan|c99shell|r57shell|b374k|IndoXploit|Alfa-Team|WSO\s+2\.|Web\s*Shell\s*by\s*oRb)`),
	},
	{
		Name:    "PHP.Backdoor.PregReplaceEval",
		Exts:    []string{".php", ".phtml", ".php5", ".inc"},
		Pattern: regexp.MustCompile(`(?i)preg_replace\s*\(\s*['"]/[^'"]*/[a-z]*e[a-z]*['"]\s*,.*\$_(POST|GET|REQUEST|COOKIE)`),
	},
	{
		Name:    "PHP.Backdoor.DynamicExec",
		Exts:    []string{".php", ".phtml", ".php5", ".inc"},
		Pattern: regexp.MustCompile(`(?i)\b(system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\b`),
	},
	{
		Name:    "PHP.Backdoor.CreateFunction",
		Exts:    []string{".php", ".phtml", ".php5", ".inc"},
		Pattern: regexp.MustCompile(`(?i)create_function\s*\(\s*['"]['"]\s*,\s*(base64_decode|\$_(POST|GET|REQUEST))`),
	},
	{
		Name:    "PHP.Disguised.ImageScript",
		Exts:    []string{".ico", ".jpg", ".jpeg", ".png", ".gif", ".webp"},
		Pattern: regexp.MustCompile(`(?i)<\?php\s+.*(eval|base64_decode|system|shell_exec|include|require)`),
	},
	{
		Name:    "Apache.Htaccess.MaliciousInject",
		Exts:    []string{".htaccess"},
		Pattern: regexp.MustCompile(`(?i)(auto_prepend_file|auto_append_file|RewriteCond\s+%\{HTTP_USER_AGENT\}.*googlebot.*RewriteRule.*https?://)`),
	},
	{
		Name:    "Crypto.Miner.Script",
		Exts:    []string{".php", ".sh", ".js", ".py", ".pl"},
		Pattern: regexp.MustCompile(`(?i)(stratum\+tcp://|xmrig|coinhive\.min\.js|cryptonight)`),
	},
}

// ScanBytes inspects an uploaded or read file payload in memory (used by File Manager uploads & directory scans).
func (m *Manager) ScanBytes(filename string, data []byte) (threatName, snippet, shaHex string, infected bool) {
	sum := sha256.Sum256(data)
	shaHex = hex.EncodeToString(sum[:])
	if m.st != nil && m.st.IsAVWhitelisted(shaHex) {
		return "", "", shaHex, false
	}
	if bytes.Contains(data, []byte(eicarSignature)) {
		return "Test.EICAR.Standard", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE", shaHex, true
	}

	ext := strings.ToLower(filepath.Ext(filename))
	base := strings.ToLower(filepath.Base(filename))
	if base == ".htaccess" {
		ext = ".htaccess"
	}

	// Only inspect up to 2 MB for regex heuristics
	sample := data
	if len(sample) > 2*1024*1024 {
		sample = sample[:2*1024*1024]
	}

	for _, rule := range phpRules {
		if !extMatches(ext, rule.Exts) {
			continue
		}
		if loc := rule.Pattern.FindIndex(sample); loc != nil {
			start := loc[0] - 20
			if start < 0 {
				start = 0
			}
			end := loc[1] + 40
			if end > len(sample) {
				end = len(sample)
			}
			snip := strings.ReplaceAll(strings.TrimSpace(string(sample[start:end])), "\n", " ")
			if len(snip) > 160 {
				snip = snip[:160] + "..."
			}
			return rule.Name, snip, shaHex, true
		}
	}
	return "", "", shaHex, false
}

// ScanDirectory runs both the native Go webshell scanner and ClamAV (if active) across rootDir.
func (m *Manager) ScanDirectory(scope, targetUser string, userID int64, rootDir string, quickOnly bool, autoQuarantine bool) (*store.AVScan, error) {
	cutoff := time.Now().Add(-24 * time.Hour)
	scanType := "full"
	if quickOnly {
		scanType = "quick"
	}
	filesScanned := 0
	threatsFound := 0
	var logBuf strings.Builder
	logBuf.WriteString(fmt.Sprintf("Start %s scan op %s (%s)\n", scanType, rootDir, time.Now().Format(time.RFC3339)))

	_ = filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() == 0 || info.Size() > 10*1024*1024 {
			return nil
		}
		if quickOnly && info.ModTime().Before(cutoff) {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		base := strings.ToLower(filepath.Base(path))
		if !shouldHeuristicScan(ext, base) {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		filesScanned++
		threat, snippet, shaHex, hit := m.ScanBytes(path, data)
		if hit {
			threatsFound++
			logBuf.WriteString(fmt.Sprintf("HIT [heuristic] %s -> %s\n", path, threat))
			fid, _ := m.st.CreateAVFinding(&store.AVFinding{
				UserID:     userID,
				Username:   targetUser,
				FilePath:   path,
				SHA256:     shaHex,
				Engine:     "heuristic",
				ThreatName: threat,
				Snippet:    snippet,
				Status:     "detected",
				OrigMode:   uint32(info.Mode().Perm()),
			})
			if autoQuarantine && fid > 0 {
				_ = m.QuarantineFinding(fid)
			}
		}
		return nil
	})

	// Run ClamAV daemon scan if active on server
	avSt := m.drv.GetAVStatus()
	if avSt.ClamdActive {
		clamHits, cerr := m.drv.ClamScanPath(rootDir)
		if cerr != nil {
			logBuf.WriteString("WARN ClamAV: " + cerr.Error() + "\n")
		} else {
			for fpath, threat := range clamHits {
				data, _ := os.ReadFile(fpath)
				sum := sha256.Sum256(data)
				shaHex := hex.EncodeToString(sum[:])
				if m.st.IsAVWhitelisted(shaHex) {
					continue
				}
				var mode uint32 = 0644
				if st, serr := os.Stat(fpath); serr == nil {
					mode = uint32(st.Mode().Perm())
				}
				threatsFound++
				logBuf.WriteString(fmt.Sprintf("HIT [clamav] %s -> %s\n", fpath, threat))
				fid, _ := m.st.CreateAVFinding(&store.AVFinding{
					UserID:     userID,
					Username:   targetUser,
					FilePath:   fpath,
					SHA256:     shaHex,
					Engine:     "clamav",
					ThreatName: threat,
					Snippet:    "ClamAV signature match",
					Status:     "detected",
					OrigMode:   mode,
				})
				if autoQuarantine && fid > 0 {
					_ = m.QuarantineFinding(fid)
				}
			}
		}
	} else {
		logBuf.WriteString("INFO: clamd@scan niet actief; scan uitgevoerd met ingebouwde Go PHP/Webshell-engine.\n")
	}

	sc := &store.AVScan{
		Scope:        scope,
		TargetUser:   targetUser,
		ScanType:     scanType,
		FilesScanned: filesScanned,
		ThreatsFound: threatsFound,
		Status:       "completed",
		Log:          logBuf.String(),
		FinishedAt:   time.Now().Format("2006-01-02 15:04:05"),
	}
	sc.ID, _ = m.st.CreateAVScan(sc)
	return sc, nil
}

// ScanSingleFile is invoked by Pure-FTPd upload hook (`classicpanel scan-file <path>`).
func (m *Manager) ScanSingleFile(path string, autoQuarantine bool) (bool, string, error) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false, "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, "", err
	}
	threat, snippet, shaHex, hit := m.ScanBytes(path, data)
	engine := "heuristic"

	if !hit && m.drv.GetAVStatus().ClamdActive {
		if hits, cerr := m.drv.ClamScanPath(path); cerr == nil {
			for _, t := range hits {
				hit = true
				threat = t
				snippet = "ClamAV upload match"
				engine = "clamav"
				break
			}
		}
	}
	if !hit {
		return false, "", nil
	}

	// Best-effort owner lookup from /home/<user>/...
	ownerName := "ftp-upload"
	var ownerID int64
	clean := filepath.ToSlash(path)
	if strings.HasPrefix(clean, "/home/") {
		parts := strings.Split(strings.TrimPrefix(clean, "/home/"), "/")
		if len(parts) > 0 {
			if u, uerr := m.st.GetUserByUsername(parts[0]); uerr == nil {
				ownerName = u.Username
				ownerID = u.ID
			}
		}
	}

	fid, _ := m.st.CreateAVFinding(&store.AVFinding{
		UserID:     ownerID,
		Username:   ownerName,
		FilePath:   path,
		SHA256:     shaHex,
		Engine:     engine,
		ThreatName: threat,
		Snippet:    snippet,
		Status:     "detected",
		OrigMode:   uint32(info.Mode().Perm()),
	})
	if autoQuarantine && fid > 0 {
		_ = m.QuarantineFinding(fid)
	}
	return true, threat, nil
}

func (m *Manager) QuarantineDir() string {
	return filepath.Join(m.cfg.DataDir, "quarantine")
}

func (m *Manager) QuarantineFinding(id int64) error {
	f, err := m.st.GetAVFindingByID(id)
	if err != nil {
		return err
	}
	if f.Status == "quarantined" {
		return nil
	}
	if err := os.MkdirAll(m.QuarantineDir(), 0700); err != nil {
		return err
	}
	shortHash := f.SHA256
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	qPath := filepath.Join(m.QuarantineDir(), fmt.Sprintf("q_%d_%s.bin", f.ID, shortHash))
	data, err := os.ReadFile(f.FilePath)
	if err != nil {
		return fmt.Errorf("kan bestand niet lezen voor quarantaine: %w", err)
	}
	if err := os.WriteFile(qPath, data, 0600); err != nil {
		return err
	}
	if err := os.Remove(f.FilePath); err != nil {
		return err
	}
	return m.st.UpdateAVFindingStatus(f.ID, "quarantined", qPath)
}

func (m *Manager) RestoreFinding(id int64) error {
	f, err := m.st.GetAVFindingByID(id)
	if err != nil {
		return err
	}
	if f.Status != "quarantined" || f.QuarantinePath == "" {
		return fmt.Errorf("bestand staat niet in quarantaine")
	}
	data, err := os.ReadFile(f.QuarantinePath)
	if err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Dir(f.FilePath), 0755)
	mode := os.FileMode(f.OrigMode)
	if mode == 0 {
		mode = 0644
	}
	if err := os.WriteFile(f.FilePath, data, mode); err != nil {
		return err
	}
	_ = os.Remove(f.QuarantinePath)
	return m.st.UpdateAVFindingStatus(f.ID, "restored", "")
}

func (m *Manager) DeleteFinding(id int64) error {
	f, err := m.st.GetAVFindingByID(id)
	if err != nil {
		return err
	}
	if f.Status == "quarantined" && f.QuarantinePath != "" {
		_ = os.Remove(f.QuarantinePath)
	} else {
		_ = os.Remove(f.FilePath)
	}
	return m.st.UpdateAVFindingStatus(f.ID, "deleted", "")
}

func (m *Manager) WhitelistFinding(id int64, note string) error {
	f, err := m.st.GetAVFindingByID(id)
	if err != nil {
		return err
	}
	if err := m.st.AddAVWhitelist(f.SHA256, f.FilePath, note); err != nil {
		return err
	}
	if f.Status == "quarantined" {
		_ = m.RestoreFinding(f.ID)
	}
	return m.st.UpdateAVFindingStatus(f.ID, "whitelisted", "")
}

func extMatches(ext string, list []string) bool {
	if len(list) == 0 {
		return true
	}
	for _, e := range list {
		if e == ext {
			return true
		}
	}
	return false
}

func shouldHeuristicScan(ext, base string) bool {
	if base == ".htaccess" || strings.Contains(base, "eicar") {
		return true
	}
	switch ext {
	case ".php", ".phtml", ".php5", ".php7", ".inc", ".sh", ".pl", ".py", ".js",
		".ico", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".txt":
		return true
	default:
		return false
	}
}
