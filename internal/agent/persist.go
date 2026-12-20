package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

var persistNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

func shquote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func runCmd(d time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (a *Agent) persistPaths(name string) (destDir, binPath, keyPath, marker string) {
	marker = "#lt:" + name
	if os.Geteuid() == 0 {
		destDir = filepath.Join("/usr/lib", name)
	} else {
		home, _ := os.UserHomeDir()
		destDir = filepath.Join(home, ".local/share", name)
	}
	binPath = filepath.Join(destDir, name)
	keyPath = filepath.Join(destDir, name+".key")
	return
}

func (a *Agent) launcherCommand(name string) (destDir, binPath, keyPath, line string) {
	destDir, binPath, keyPath, _ = a.persistPaths(name)
	line = fmt.Sprintf("%s agent --server %s --agent-key-file %s --id %s --quiet", shquote(binPath), shquote(a.cfg.Server), shquote(keyPath), shquote(a.id))
	return
}

func (a *Agent) installSelf(name string) error {
	destDir, binPath, keyPath, _ := a.persistPaths(name)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	self, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	if err := os.WriteFile(binPath, self, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, []byte(a.cfg.Key.String()+"\n"), 0o600); err != nil {
		return err
	}
	return nil
}

func (a *Agent) removeSelf(name string) string {
	destDir, binPath, keyPath, _ := a.persistPaths(name)
	var notes []string
	for _, p := range []string{binPath, keyPath} {
		if err := os.Remove(p); err == nil {
			notes = append(notes, "removed "+p)
		}
	}
	if err := os.Remove(destDir); err == nil {
		notes = append(notes, "removed "+destDir)
	}
	return strings.Join(notes, "\n")
}

func (a *Agent) modPersist(args map[string]any) *proto.Result {
	op := proto.ArgString(args, "op")
	if op == "" {
		op = "status"
	}
	method := proto.ArgString(args, "method")
	if method == "" {
		method = "cron"
	}
	name := proto.ArgString(args, "name")
	if name == "" {
		name = "systemd-helper"
	}
	if !persistNameRe.MatchString(name) {
		return &proto.Result{OK: false, Error: "persist: bad name (allowed: [A-Za-z0-9._-])"}
	}
	switch op {
	case "install":
		return a.persistInstall(method, name)
	case "remove":
		return a.persistRemove(method, name)
	case "status":
		return a.persistStatus(method, name)
	}
	return &proto.Result{OK: false, Error: "persist: op must be install, remove or status"}
}

func (a *Agent) persistInstall(method, name string) *proto.Result {
	var b strings.Builder
	var err error
	switch method {
	case "cron":
		err = a.installCron(name, &b)
	case "systemd":
		err = a.installSystemd(name, &b)
	case "bashrc":
		err = a.installBashrc(name, &b)
	default:
		return &proto.Result{OK: false, Error: "persist: unknown method " + method}
	}
	if err != nil {
		fmt.Fprintf(&b, "error: %v\n", err)
		return &proto.Result{OK: false, Error: err.Error(), Stdout: b.String()}
	}
	return &proto.Result{OK: true, Stdout: b.String()}
}

func (a *Agent) installCron(name string, b *strings.Builder) error {
	_, binPath, keyPath, cmdline := a.launcherCommand(name)
	if err := a.installSelf(name); err != nil {
		return err
	}
	fmt.Fprintf(b, "binary  %s\nkeyfile %s\n", binPath, keyPath)
	marker := "#lt:" + name
	line := fmt.Sprintf("@reboot %s >/dev/null 2>&1 %s", cmdline, marker)
	if os.Geteuid() == 0 {
		p := "/etc/cron.d/" + name
		content := fmt.Sprintf("# lowtide %s\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n@reboot root %s >/dev/null 2>&1 %s\n", name, cmdline, marker)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(b, "cron    wrote %s\n", p)
		return nil
	}
	cur, _ := runCmd(5*time.Second, "crontab", "-l")
	var kept []string
	for _, l := range strings.Split(cur, "\n") {
		if strings.Contains(l, marker) {
			continue
		}
		if strings.TrimSpace(l) == "no crontab for" {
			continue
		}
		kept = append(kept, l)
	}
	kept = append(kept, line)
	c := exec.Command("crontab", "-")
	c.Stdin = strings.NewReader(strings.Join(kept, "\n") + "\n")
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("crontab -: %v: %s", err, strings.TrimSpace(string(out)))
	}
	fmt.Fprintf(b, "cron    installed user crontab entry\n")
	return nil
}

func (a *Agent) installSystemd(name string, b *strings.Builder) error {
	_, binPath, keyPath, cmdline := a.launcherCommand(name)
	if err := a.installSelf(name); err != nil {
		return err
	}
	fmt.Fprintf(b, "binary  %s\nkeyfile %s\n", binPath, keyPath)
	unit := fmt.Sprintf("[Unit]\nDescription=%s\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=always\nRestartSec=15\n\n[Install]\nWantedBy=%s\n", name, cmdline, "multi-user.target")
	args := []string{"daemon-reload"}
	enable := []string{"enable", "--now", name + ".service"}
	if os.Geteuid() == 0 {
		p := "/etc/systemd/system/" + name + ".service"
		if err := os.WriteFile(p, []byte(unit), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(b, "unit    wrote %s\n", p)
	} else {
		home, _ := os.UserHomeDir()
		dir := filepath.Join(home, ".config/systemd/user")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		p := filepath.Join(dir, name+".service")
		unit = strings.Replace(unit, "multi-user.target", "default.target", 1)
		if err := os.WriteFile(p, []byte(unit), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(b, "unit    wrote %s\n", p)
		args = append([]string{"--user"}, args...)
		enable = append([]string{"--user"}, enable...)
	}
	if out, err := runCmd(10*time.Second, "systemctl", args...); err != nil {
		fmt.Fprintf(b, "systemctl %v: %v %s\n", args, err, out)
	}
	out, err := runCmd(15*time.Second, "systemctl", enable...)
	if err != nil {
		fmt.Fprintf(b, "systemctl %v: %v %s\n", enable, err, out)
		return nil // unit is in place; activation may need a running systemd
	}
	fmt.Fprintf(b, "systemctl %v: %s\n", enable, out)
	return nil
}

func (a *Agent) installBashrc(name string, b *strings.Builder) error {
	_, binPath, keyPath, cmdline := a.launcherCommand(name)
	if err := a.installSelf(name); err != nil {
		return err
	}
	fmt.Fprintf(b, "binary  %s\nkeyfile %s\n", binPath, keyPath)
	home, _ := os.UserHomeDir()
	p := filepath.Join(home, ".bashrc")
	cur, _ := os.ReadFile(p)
	line := fmt.Sprintf("( setsid %s >/dev/null 2>&1 & ) #lt:%s", cmdline, name)
	content := string(cur)
	if !strings.Contains(content, "#lt:"+name) {
		if content != "" && !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		content += line + "\n"
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(b, "bashrc  %s entry installed\n", p)
	return nil
}

func (a *Agent) persistRemove(method, name string) *proto.Result {
	var b strings.Builder
	marker := "#lt:" + name
	switch method {
	case "cron":
		if os.Geteuid() == 0 {
			p := "/etc/cron.d/" + name
			if err := os.Remove(p); err == nil {
				fmt.Fprintf(&b, "removed %s\n", p)
			}
		} else {
			cur, _ := runCmd(5*time.Second, "crontab", "-l")
			var kept []string
			for _, l := range strings.Split(cur, "\n") {
				if !strings.Contains(l, marker) {
					kept = append(kept, l)
				}
			}
			c := exec.Command("crontab", "-")
			c.Stdin = strings.NewReader(strings.Join(kept, "\n") + "\n")
			if out, err := c.CombinedOutput(); err != nil {
				fmt.Fprintf(&b, "crontab -: %v %s\n", err, strings.TrimSpace(string(out)))
			} else {
				fmt.Fprintf(&b, "cron    user crontab entry removed\n")
			}
		}
	case "systemd":
		unitName := name + ".service"
		if os.Geteuid() == 0 {
			p := "/etc/systemd/system/" + unitName
			if out, err := runCmd(10*time.Second, "systemctl", "disable", "--now", unitName); err == nil {
				fmt.Fprintf(&b, "systemctl: %s\n", out)
			}
			if err := os.Remove(p); err == nil {
				fmt.Fprintf(&b, "removed %s\n", p)
			}
			runCmd(10*time.Second, "systemctl", "daemon-reload")
		} else {
			home, _ := os.UserHomeDir()
			p := filepath.Join(home, ".config/systemd/user", unitName)
			runCmd(10*time.Second, "systemctl", "--user", "disable", "--now", unitName)
			if err := os.Remove(p); err == nil {
				fmt.Fprintf(&b, "removed %s\n", p)
			}
			runCmd(10*time.Second, "systemctl", "--user", "daemon-reload")
		}
	case "bashrc":
		home, _ := os.UserHomeDir()
		p := filepath.Join(home, ".bashrc")
		cur, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(&b, "bashrc: %v\n", err)
		} else {
			var kept []string
			for _, l := range strings.Split(string(cur), "\n") {
				if !strings.Contains(l, marker) {
					kept = append(kept, l)
				}
			}
			os.WriteFile(p, []byte(strings.Join(kept, "\n")), 0o644)
			fmt.Fprintf(&b, "bashrc  %s entry removed\n", p)
		}
	default:
		return &proto.Result{OK: false, Error: "persist: unknown method " + method}
	}
	if notes := a.removeSelf(name); notes != "" {
		b.WriteString(notes + "\n")
	}
	return &proto.Result{OK: true, Stdout: b.String()}
}

func (a *Agent) persistStatus(method, name string) *proto.Result {
	destDir, binPath, keyPath, _ := a.persistPaths(name)
	marker := "#lt:" + name
	var b strings.Builder
	check := func(label, path string) {
		if _, err := os.Stat(path); err == nil {
			fmt.Fprintf(&b, "%-10s present  %s\n", label, path)
		} else {
			fmt.Fprintf(&b, "%-10s absent   %s\n", label, path)
		}
	}
	switch method {
	case "cron":
		if os.Geteuid() == 0 {
			check("cron", "/etc/cron.d/"+name)
		} else {
			cur, _ := runCmd(5*time.Second, "crontab", "-l")
			state := "absent"
			if strings.Contains(cur, marker) {
				state = "present"
			}
			fmt.Fprintf(&b, "%-10s %s   crontab -l (%s)\n", "cron", state, marker)
		}
	case "systemd":
		if os.Geteuid() == 0 {
			check("unit", "/etc/systemd/system/"+name+".service")
		} else {
			home, _ := os.UserHomeDir()
			check("unit", filepath.Join(home, ".config/systemd/user", name+".service"))
		}
	case "bashrc":
		home, _ := os.UserHomeDir()
		cur, _ := os.ReadFile(filepath.Join(home, ".bashrc"))
		state := "absent"
		if strings.Contains(string(cur), marker) {
			state = "present"
		}
		fmt.Fprintf(&b, "%-10s %s   %s (%s)\n", "bashrc", state, filepath.Join(home, ".bashrc"), marker)
	default:
		return &proto.Result{OK: false, Error: "persist: unknown method " + method}
	}
	check("binary", binPath)
	check("keyfile", keyPath)
	fmt.Fprintf(&b, "dir      %s\n", destDir)
	return &proto.Result{OK: true, Stdout: b.String()}
}
