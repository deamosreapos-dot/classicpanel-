package auth

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	reUsername  = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,20}$`)
	reDomain    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	reSubLabel  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reMailLocal = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}$`)
	reDBIdent   = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	reCronField = regexp.MustCompile(`^[0-9*,/-]{1,32}$`)
	reGitBranch = regexp.MustCompile(`^[a-zA-Z0-9._/-]{1,120}$`)
)

var reservedUsers = map[string]bool{
	"root": true, "bin": true, "daemon": true, "adm": true, "lp": true,
	"sync": true, "shutdown": true, "halt": true, "mail": true, "operator": true,
	"nobody": true, "systemd-network": true, "dbus": true, "polkitd": true,
	"sshd": true, "apache": true, "nginx": true, "postfix": true, "dovecot": true,
	"dovenull": true, "mysql": true, "mariadb": true, "named": true, "valkey": true,
	"redis": true, "rspamd": true, "_rspamd": true, "ftp": true, "classicpanel": true,
}

func ValidUsername(name string) bool {
	if !reUsername.MatchString(name) {
		return false
	}
	return !reservedUsers[name]
}

func ValidDomain(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if len(domain) < 4 || len(domain) > 253 {
		return false
	}
	return reDomain.MatchString(domain)
}

func ValidSubdomainLabel(label string) bool {
	return reSubLabel.MatchString(strings.ToLower(strings.TrimSpace(label)))
}

func ValidEmailLocal(local string) bool {
	return reMailLocal.MatchString(strings.ToLower(strings.TrimSpace(local)))
}

func ValidDBIdent(ident string) bool {
	return reDBIdent.MatchString(ident)
}

func ValidIP(ip string) bool {
	return net.ParseIP(strings.TrimSpace(ip)) != nil
}

func ValidCIDRorIP(s string) bool {
	s = strings.TrimSpace(s)
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func ValidPortSpec(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	return regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?$`).MatchString(s)
}

func ValidPHPVersion(v string) bool {
	switch v {
	case "8.1", "8.2", "8.3", "8.4", "8.5":
		return true
	default:
		return false
	}
}

func ValidWebStack(s string) bool {
	switch s {
	case "nginx_apache", "apache", "nginx":
		return true
	default:
		return false
	}
}

func ValidCronField(s string) bool {
	return reCronField.MatchString(strings.TrimSpace(s))
}

func ValidGitBranch(s string) bool {
	s = strings.TrimSpace(s)
	if !reGitBranch.MatchString(s) || strings.Contains(s, "..") || strings.HasPrefix(s, "-") {
		return false
	}
	return true
}

func ValidGitURL(u string) bool {
	u = strings.TrimSpace(u)
	if u == "" || strings.HasPrefix(u, "-") || strings.ContainsAny(u, " \t\r\n;|&$`") {
		return false
	}
	return strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "git@") || strings.HasPrefix(u, "ssh://")
}

// SafeJoin resolves relPath strictly inside baseDir, blocking path traversal and symlink escapes.
func SafeJoin(baseDir, relPath string) (string, error) {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	cleanRel := filepath.Clean("/" + strings.ReplaceAll(relPath, "\\", "/"))
	cleanRel = strings.TrimPrefix(cleanRel, string(filepath.Separator))
	target := filepath.Join(absBase, cleanRel)

	rel, err := filepath.Rel(absBase, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("path escapes user home directory")
	}

	resolvedBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		if os.IsNotExist(err) {
			return target, nil
		}
		return "", err
	}

	// Check deepest existing ancestor to prevent symlink traversal.
	check := target
	for {
		if _, statErr := os.Lstat(check); statErr == nil {
			resolvedCheck, evalErr := filepath.EvalSymlinks(check)
			if evalErr != nil {
				return "", evalErr
			}
			relResolved, relErr := filepath.Rel(resolvedBase, resolvedCheck)
			if relErr != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
				return "", errors.New("symlink escapes user home directory")
			}
			break
		}
		parent := filepath.Dir(check)
		if parent == check || parent == absBase {
			break
		}
		check = parent
	}

	return target, nil
}
