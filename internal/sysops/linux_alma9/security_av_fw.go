package linux_alma9

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"classicpanel/internal/auth"
	"classicpanel/internal/store"
	"classicpanel/internal/sysops"
)

const (
	rspamdAVConf     = "/etc/rspamd/local.d/antivirus.conf"
	sysctlNetHarden  = "/etc/sysctl.d/99-classicpanel-network.conf"
)

// --- Antivirus (ClamAV + Freshclam + Rspamd Mail AV) ---

func (d *Driver) GetAVStatus() sysops.AVStatus {
	st := sysops.AVStatus{
		RspamdMailAV: fileExists(rspamdAVConf),
	}
	if out, err := runCmd("systemctl", "show", "clamd@scan", "--property=LoadState,ActiveState,MemoryCurrent", "--no-pager"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			kv := strings.SplitN(line, "=", 2)
			if len(kv) != 2 {
				continue
			}
			switch kv[0] {
			case "LoadState":
				st.ClamdInstalled = kv[1] == "loaded"
			case "ActiveState":
				st.ClamdActive = kv[1] == "active"
			case "MemoryCurrent":
				if v, perr := strconv.ParseInt(kv[1], 10, 64); perr == nil && v > 0 && v < (1<<50) {
					st.ClamdMemoryMB = float64(v) / (1024 * 1024)
				}
			}
		}
	}
	if out, err := runCmd("systemctl", "is-active", "clamav-freshclam"); err == nil && strings.TrimSpace(out) == "active" {
		st.FreshclamActive = true
	}
	if info, err := os.Stat("/var/lib/clamav/daily.cld"); err == nil {
		st.SignatureDate = info.ModTime().Format("2006-01-02 15:04")
	} else if info, err := os.Stat("/var/lib/clamav/daily.cvd"); err == nil {
		st.SignatureDate = info.ModTime().Format("2006-01-02 15:04")
	} else {
		st.SignatureDate = "onbekend"
	}
	return st
}

func (d *Driver) RunFreshclam() (string, error) {
	out, err := runCmd("freshclam")
	if err != nil {
		return out, fmt.Errorf("freshclam mislukt: %v (%s)", err, out)
	}
	_, _ = runCmd("systemctl", "reload-or-restart", "clamd@scan")
	return out, nil
}

func (d *Driver) SetRspamdMailAV(enabled bool) error {
	if !enabled {
		_ = os.Remove(rspamdAVConf)
		_, _ = runCmd("systemctl", "reload", "rspamd")
		return nil
	}
	conf := `# Managed by ClassicPanel Mail Antivirus (Rspamd + ClamAV)
clamav {
  action = "reject";
  attachments_only = false;
  symbol = "CLAM_VIRUS";
  type = "clamav";
  servers = "/run/clamd.scan/clamd.sock";
  scan_mime_parts = true;
}
`
	if err := atomicWriteFile(rspamdAVConf, []byte(conf), 0644); err != nil {
		return err
	}
	_, _ = runCmd("systemctl", "enable", "--now", "clamd@scan")
	_, _ = runCmd("systemctl", "reload", "rspamd")
	return nil
}

func (d *Driver) ClamScanPath(targetPath string) (map[string]string, error) {
	hits := map[string]string{}
	// clamdscan exits 0 (clean), 1 (virus found), 2 (error)
	cmd := exec.Command("clamdscan", "--no-summary", "--fdpass", "--infected", targetPath)
	outBytes, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() > 1 {
		return hits, fmt.Errorf("clamdscan fout: %s", strings.TrimSpace(string(outBytes)))
	}
	for _, line := range strings.Split(string(outBytes), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasSuffix(line, " FOUND") {
			continue
		}
		trimmed := strings.TrimSuffix(line, " FOUND")
		idx := strings.LastIndex(trimmed, ": ")
		if idx > 0 {
			fpath := strings.TrimSpace(trimmed[:idx])
			threat := strings.TrimSpace(trimmed[idx+2:])
			hits[fpath] = threat
		}
	}
	return hits, nil
}

// --- Production Firewall & IPS (firewalld / nftables + Fail2Ban — CSF/LFD Equivalent) ---

func (d *Driver) GetFirewallStatus() sysops.FirewallStatus {
	st := sysops.FirewallStatus{}
	if out, err := runCmd("systemctl", "is-active", "firewalld"); err == nil && strings.TrimSpace(out) == "active" {
		st.FirewalldActive = true
	}
	if out, err := runCmd("firewall-cmd", "--get-default-zone"); err == nil {
		st.DefaultZone = strings.TrimSpace(out)
	}
	if out, err := runCmd("firewall-cmd", "--list-ports"); err == nil && strings.TrimSpace(out) != "" {
		st.OpenPorts = strings.Fields(out)
	}
	if out, err := runCmd("firewall-cmd", "--list-rich-rules"); err == nil && strings.TrimSpace(out) != "" {
		for _, line := range strings.Split(out, "\n") {
			if t := strings.TrimSpace(line); t != "" {
				st.RichRules = append(st.RichRules, t)
			}
		}
	}
	if b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_syncookies"); err == nil && strings.TrimSpace(string(b)) == "1" {
		st.SynCookies = true
	}
	if out, err := runCmd("systemctl", "is-active", "fail2ban"); err == nil && strings.TrimSpace(out) == "active" {
		st.Fail2BanActive = true
		if jOut, jerr := runCmd("fail2ban-client", "status"); jerr == nil {
			for _, line := range strings.Split(jOut, "\n") {
				if strings.Contains(line, "Jail list:") {
					raw := strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
					for _, jname := range strings.Split(raw, ",") {
						jname = strings.TrimSpace(jname)
						if jname == "" {
							continue
						}
						st.Jails = append(st.Jails, inspectFail2BanJail(jname))
					}
				}
			}
		}
	}
	return st
}

func inspectFail2BanJail(name string) sysops.Fail2BanJail {
	j := sysops.Fail2BanJail{Name: name, Active: true}
	out, err := runCmd("fail2ban-client", "status", name)
	if err != nil {
		j.Active = false
		return j
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "Currently banned:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				j.CurrentlyBanned, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
			}
		} else if strings.Contains(line, "Total banned:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				j.TotalBanned, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
			}
		} else if strings.Contains(line, "Banned IP list:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
				j.BannedIPs = strings.Fields(strings.TrimSpace(parts[1]))
			}
		}
	}
	return j
}

func (d *Driver) OpenFirewallPort(port, proto string) error {
	if !auth.ValidPortSpec(port) || (proto != "tcp" && proto != "udp") {
		return fmt.Errorf("ongeldige poort of protocol")
	}
	if out, err := runCmd("firewall-cmd", "--permanent", "--add-port="+port+"/"+proto); err != nil {
		return fmt.Errorf("firewall-cmd open port: %s", out)
	}
	_, err := runCmd("firewall-cmd", "--reload")
	return err
}

func (d *Driver) CloseFirewallPort(port, proto string) error {
	if !auth.ValidPortSpec(port) || (proto != "tcp" && proto != "udp") {
		return fmt.Errorf("ongeldige poort of protocol")
	}
	if port == "22" || port == "2222" {
		return fmt.Errorf("anti-lockout bescherming: poort %s kan niet volledig worden gesloten (gebruik IP-restrictie)", port)
	}
	if out, err := runCmd("firewall-cmd", "--permanent", "--remove-port="+port+"/"+proto); err != nil {
		return fmt.Errorf("firewall-cmd close port: %s", out)
	}
	_, err := runCmd("firewall-cmd", "--reload")
	return err
}

func ipFamily(ip string) string {
	if strings.Contains(ip, ":") {
		return "ipv6"
	}
	return "ipv4"
}

func (d *Driver) AllowIP(ip string) error {
	if !auth.ValidCIDRorIP(ip) {
		return fmt.Errorf("ongeldig IP of CIDR: %s", ip)
	}
	rule := fmt.Sprintf("rule family='%s' source address='%s' accept", ipFamily(ip), ip)
	_, _ = runCmd("firewall-cmd", "--permanent", "--add-rich-rule="+rule)
	_, err := runCmd("firewall-cmd", "--reload")
	return err
}

func (d *Driver) DenyIP(ip string) error {
	if !auth.ValidCIDRorIP(ip) {
		return fmt.Errorf("ongeldig IP of CIDR: %s", ip)
	}
	rule := fmt.Sprintf("rule family='%s' source address='%s' drop", ipFamily(ip), ip)
	_, _ = runCmd("firewall-cmd", "--permanent", "--add-rich-rule="+rule)
	_, err := runCmd("firewall-cmd", "--reload")
	return err
}

func (d *Driver) RemoveIPRule(ip, action string) error {
	if !auth.ValidCIDRorIP(ip) {
		return fmt.Errorf("ongeldig IP of CIDR: %s", ip)
	}
	verb := "drop"
	if action == "allow" {
		verb = "accept"
	}
	rule := fmt.Sprintf("rule family='%s' source address='%s' %s", ipFamily(ip), ip, verb)
	_, _ = runCmd("firewall-cmd", "--permanent", "--remove-rich-rule="+rule)
	// Also clean up any reject rule created by BFM
	ruleRej := fmt.Sprintf("rule family='%s' source address='%s' reject", ipFamily(ip), ip)
	_, _ = runCmd("firewall-cmd", "--permanent", "--remove-rich-rule="+ruleRej)
	_, err := runCmd("firewall-cmd", "--reload")
	return err
}

func (d *Driver) SyncFirewallRules(rules []store.FirewallRule, adminIP string) error {
	// Anti-lockout guarantee: ensure adminIP is accepted and SSH/2222 remain reachable
	if auth.ValidIP(adminIP) && adminIP != "127.0.0.1" && adminIP != "::1" {
		_ = d.AllowIP(adminIP)
	}
	for _, r := range rules {
		if r.SourceIP != "" && r.Port == "" {
			if r.Action == "allow" {
				_ = d.AllowIP(r.SourceIP)
			} else if r.Action == "deny" {
				_ = d.DenyIP(r.SourceIP)
			}
		} else if r.Port != "" && r.SourceIP == "" && r.Action == "allow" {
			_ = d.OpenFirewallPort(r.Port, r.Proto)
		} else if r.Port != "" && r.SourceIP != "" {
			verb := "accept"
			if r.Action == "deny" {
				verb = "drop"
			}
			rule := fmt.Sprintf("rule family='%s' source address='%s' port port='%s' protocol='%s' %s",
				ipFamily(r.SourceIP), r.SourceIP, r.Port, r.Proto, verb)
			_, _ = runCmd("firewall-cmd", "--permanent", "--add-rich-rule="+rule)
		}
	}
	_, err := runCmd("firewall-cmd", "--reload")
	return err
}

func (d *Driver) Fail2BanUnban(jail, ip string) error {
	if !auth.ValidIP(ip) || strings.ContainsAny(jail, " \t\r\n;|&$`") {
		return fmt.Errorf("ongeldige jail of IP")
	}
	if out, err := runCmd("fail2ban-client", "set", jail, "unbanip", ip); err != nil {
		return fmt.Errorf("fail2ban unban mislukt: %s", out)
	}
	return nil
}

func (d *Driver) EnforceNetworkHardening() error {
	conf := `# ClassicPanel Network & DDoS/SYN-Flood Hardening
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 2
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
`
	if err := atomicWriteFile(sysctlNetHarden, []byte(conf), 0644); err != nil {
		return err
	}
	_, err := runCmd("sysctl", "--system")
	return err
}
