package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"classicpanel/internal/config"
)

type ReleaseInfo struct {
	TagName     string
	AssetName   string
	AssetURL    string
	ChecksumURL string
	SigURL      string
	PublishedAt string
	Notes       string
}

type Manager struct {
	cfg    *config.Config
	client *http.Client
}

func NewManager(cfg *config.Config) *Manager {
	return &Manager{
		cfg:    cfg,
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

type ghRelease struct {
	TagName     string `json:"tag_name"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// CheckRelease checks GitHub Releases (e.g. "owner/classicpanel") for a newer binary release.
func (m *Manager) CheckRelease() (*ReleaseInfo, bool, error) {
	repo := strings.TrimSpace(m.cfg.UpdateRepoURL)
	if repo == "" {
		return nil, false, fmt.Errorf("geen update-repository geconfigureerd (stel update_repo_url in op bijv. gebruiker/classicpanel)")
	}
	repo = strings.TrimPrefix(repo, "https://github.com/")
	repo = strings.TrimSuffix(repo, ".git")
	repo = strings.Trim(repo, "/")

	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	req, err := http.NewRequest(http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ClassicPanel/"+config.PanelVersion)

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, false, fmt.Errorf("nog geen GitHub Release gevonden in %s (gebruik 'Update vanuit lokale Git-bron' of maak een Release aan op GitHub)", repo)
	}
	if resp.StatusCode != 200 {
		return nil, false, fmt.Errorf("GitHub API status %d", resp.StatusCode)
	}
	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, false, err
	}

	wantAsset := fmt.Sprintf("classicpanel-%s-%s", runtime.GOOS, runtime.GOARCH)
	info := &ReleaseInfo{
		TagName:     rel.TagName,
		AssetName:   wantAsset,
		PublishedAt: rel.PublishedAt,
		Notes:       rel.Body,
	}
	for _, a := range rel.Assets {
		switch a.Name {
		case wantAsset:
			info.AssetURL = a.BrowserDownloadURL
		case "SHA256SUMS":
			info.ChecksumURL = a.BrowserDownloadURL
		case wantAsset + ".sig":
			info.SigURL = a.BrowserDownloadURL
		}
	}
	latest := strings.TrimPrefix(rel.TagName, "v")
	hasNewer := latest != "" && latest != config.PanelVersion
	return info, hasNewer, nil
}

// ApplyBinaryUpdate downloads, cryptographically verifies (SHA-256 + optional Ed25519),
// backs up the active binary to .prev, and atomically swaps in the new binary.
func (m *Manager) ApplyBinaryUpdate(rel *ReleaseInfo) (string, error) {
	if m.cfg.DevMode {
		return "Dev mode: binary update gesimuleerd.", nil
	}
	if rel == nil || rel.AssetURL == "" {
		return "", fmt.Errorf("geen geschikte binary gevonden voor %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	exePath, _ = filepath.EvalSymlinks(exePath)

	binData, err := m.downloadBytes(rel.AssetURL)
	if err != nil {
		return "", fmt.Errorf("download binary: %w", err)
	}
	sum := sha256.Sum256(binData)
	gotHex := hex.EncodeToString(sum[:])

	if rel.ChecksumURL != "" {
		sumFile, err := m.downloadBytes(rel.ChecksumURL)
		if err != nil {
			return "", fmt.Errorf("download SHA256SUMS: %w", err)
		}
		if !matchChecksum(string(sumFile), rel.AssetName, gotHex) {
			return "", fmt.Errorf("SHA-256 verificatie mislukt voor %s (berekend: %s)", rel.AssetName, gotHex)
		}
	}

	if pubHex := strings.TrimSpace(m.cfg.UpdatePublicKey); pubHex != "" {
		if rel.SigURL == "" {
			return "", fmt.Errorf("update_public_key is ingesteld maar release bevat geen .sig bestand")
		}
		pubBytes, err := hex.DecodeString(pubHex)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return "", fmt.Errorf("ongeldige Ed25519 public key")
		}
		sigBytes, err := m.downloadBytes(rel.SigURL)
		if err != nil {
			return "", fmt.Errorf("download signature: %w", err)
		}
		sigRaw, err := hex.DecodeString(strings.TrimSpace(string(sigBytes)))
		if err != nil || !ed25519.Verify(ed25519.PublicKey(pubBytes), binData, sigRaw) {
			return "", fmt.Errorf("Ed25519 handtekening ongeldig — update afgebroken")
		}
	}

	return swapBinaryAndRestart(exePath, binData)
}

// UpdateFromGitSource pulls the latest commits in /opt/classicpanel-src and rebuilds cleanly.
func (m *Manager) UpdateFromGitSource(srcDir string) (string, error) {
	if m.cfg.DevMode {
		return "Dev mode: git source update gesimuleerd.", nil
	}
	if srcDir == "" {
		srcDir = "/opt/classicpanel-src"
	}
	if _, err := os.Stat(filepath.Join(srcDir, ".git")); err != nil {
		return "", fmt.Errorf("geen git repository gevonden in %s", srcDir)
	}
	_ = exec.Command("git", "-C", srcDir, "fetch", "origin").Run()
	outPull, err := exec.Command("git", "-C", srcDir, "reset", "--hard", "origin/main").CombinedOutput()
	if err != nil {
		outPull, err = exec.Command("git", "-C", srcDir, "pull", "--ff-only").CombinedOutput()
		if err != nil {
			return string(outPull), fmt.Errorf("git update mislukt: %w", err)
		}
	}
	tmpBin := filepath.Join(os.TempDir(), "classicpanel-build-new")
	goBin := "go"
	if _, serr := os.Stat("/usr/local/go/bin/go"); serr == nil {
		goBin = "/usr/local/go/bin/go"
	}
	buildCmd := exec.Command(goBin, "build", "-trimpath", "-o", tmpBin, "./cmd/classicpanel")
	buildCmd.Dir = srcDir
	buildCmd.Env = append(os.Environ(), "PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root")
	outBuild, err := buildCmd.CombinedOutput()
	if err != nil {
		return string(outPull) + "\n" + string(outBuild), fmt.Errorf("go build mislukt: %w", err)
	}
	binData, err := os.ReadFile(tmpBin)
	_ = os.Remove(tmpBin)
	if err != nil {
		return "", err
	}
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	exePath, _ = filepath.EvalSymlinks(exePath)
	msg, err := swapBinaryAndRestart(exePath, binData)
	return string(outPull) + "\n" + msg, err
}

// Rollback restores the previous .prev binary and restarts systemd.
func (m *Manager) Rollback() error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exePath, _ = filepath.EvalSymlinks(exePath)
	prevPath := exePath + ".prev"
	if _, err := os.Stat(prevPath); err != nil {
		return fmt.Errorf("geen vorige versie (%s) beschikbaar voor rollback", prevPath)
	}
	if err := os.Rename(prevPath, exePath); err != nil {
		return err
	}
	go func() {
		time.Sleep(500 * time.Millisecond)
		_ = exec.Command("systemctl", "restart", "classicpanel").Run()
	}()
	return nil
}

func swapBinaryAndRestart(exePath string, newBin []byte) (string, error) {
	newPath := exePath + ".new"
	prevPath := exePath + ".prev"
	if err := os.WriteFile(newPath, newBin, 0755); err != nil {
		return "", err
	}
	// Backup active binary for rollback
	if curBytes, err := os.ReadFile(exePath); err == nil {
		_ = os.WriteFile(prevPath, curBytes, 0755)
	}
	if err := os.Rename(newPath, exePath); err != nil {
		return "", err
	}
	_ = exec.Command("restorecon", exePath).Run()
	_ = exec.Command("chcon", "-t", "bin_t", exePath).Run()
	go func() {
		time.Sleep(800 * time.Millisecond)
		_ = exec.Command("systemctl", "restart", "classicpanel").Run()
	}()
	return fmt.Sprintf("Binary atomair bijgewerkt (%s) met rollback-kopie in %s. Daemon herstart...", exePath, prevPath), nil
}

func (m *Manager) downloadBytes(url string) ([]byte, error) {
	resp, err := m.client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d bij download %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 128*1024*1024))
}

func matchChecksum(sumFile, assetName, gotHex string) bool {
	for _, line := range strings.Split(sumFile, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == assetName {
			return strings.EqualFold(fields[0], gotHex)
		}
	}
	return false
}
