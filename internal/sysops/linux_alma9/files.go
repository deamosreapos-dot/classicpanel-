package linux_alma9

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"classicpanel/internal/auth"
	"classicpanel/internal/sysops"
)

const maxEditableFileSize = 2 * 1024 * 1024 // 2 MB

func (d *Driver) ListDir(username, relPath string) ([]sysops.FileEntry, error) {
	base := d.UserHomeDir(username)
	target, err := auth.SafeJoin(base, relPath)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return nil, err
	}
	var out []sysops.FileEntry
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		childRel := filepath.ToSlash(filepath.Join(relPath, e.Name()))
		childRel = strings.TrimPrefix(childRel, "/")
		out = append(out, sysops.FileEntry{
			Name:    e.Name(),
			RelPath: childRel,
			IsDir:   e.IsDir(),
			Size:    info.Size(),
			Mode:    fmt.Sprintf("%04o", info.Mode().Perm()),
			ModTime: info.ModTime(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (d *Driver) ReadFile(username, relPath string) ([]byte, error) {
	target, err := auth.SafeJoin(d.UserHomeDir(username), relPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("cannot read directory as file")
	}
	if info.Size() > maxEditableFileSize {
		return nil, fmt.Errorf("file exceeds 2 MB editor limit")
	}
	return os.ReadFile(target)
}

func (d *Driver) WriteFile(username, relPath string, data []byte) error {
	target, err := auth.SafeJoin(d.UserHomeDir(username), relPath)
	if err != nil {
		return err
	}
	if err := atomicWriteFile(target, data, 0644); err != nil {
		return err
	}
	_, _ = runCmd("chown", username+":"+username, target)
	return nil
}

func (d *Driver) MkDir(username, relPath string) error {
	target, err := auth.SafeJoin(d.UserHomeDir(username), relPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(target, 0755); err != nil {
		return err
	}
	_, _ = runCmd("chown", username+":"+username, target)
	return nil
}

func (d *Driver) DeletePath(username, relPath string) error {
	clean := strings.Trim(strings.ReplaceAll(relPath, "\\", "/"), "/")
	if clean == "" || clean == "." {
		return fmt.Errorf("cannot delete user home root")
	}
	target, err := auth.SafeJoin(d.UserHomeDir(username), relPath)
	if err != nil {
		return err
	}
	return os.RemoveAll(target)
}

func (d *Driver) ChmodPath(username, relPath string, mode uint32) error {
	target, err := auth.SafeJoin(d.UserHomeDir(username), relPath)
	if err != nil {
		return err
	}
	return os.Chmod(target, os.FileMode(mode&0777))
}

func (d *Driver) ProtectedDirHtpasswd(username, domainName, relPath, realm, authUser, authPass string) error {
	if !auth.ValidUsername(username) || !auth.ValidDomain(domainName) {
		return fmt.Errorf("invalid parameters")
	}
	docRoot := filepath.Join(d.UserHomeDir(username), "domains", domainName, "public_html")
	targetDir, err := auth.SafeJoin(docRoot, relPath)
	if err != nil {
		return err
	}
	_ = os.MkdirAll(targetDir, 0755)
	htpasswdDir := filepath.Join(d.UserHomeDir(username), "domains", domainName, ".htpasswd")
	_ = os.MkdirAll(htpasswdDir, 0750)
	htpasswdFile := filepath.Join(htpasswdDir, "passwd_"+strings.ReplaceAll(strings.Trim(relPath, "/"), "/", "_"))

	// Use htpasswd -B (bcrypt) from httpd-tools
	args := []string{"-b", "-B"}
	if !fileExists(htpasswdFile) {
		args = append(args, "-c")
	}
	args = append(args, htpasswdFile, authUser, authPass)
	if out, err := runCmd("htpasswd", args...); err != nil {
		return fmt.Errorf("htpasswd failed: %s", out)
	}

	htaccess := fmt.Sprintf("AuthType Basic\nAuthName \"%s\"\nAuthUserFile %s\nRequire valid-user\n",
		strings.ReplaceAll(realm, `"`, ``), htpasswdFile)
	htaccessPath := filepath.Join(targetDir, ".htaccess")
	if err := atomicWriteFile(htaccessPath, []byte(htaccess), 0644); err != nil {
		return err
	}
	_, _ = runCmd("chown", username+":"+username, htpasswdFile, htaccessPath)
	return nil
}
