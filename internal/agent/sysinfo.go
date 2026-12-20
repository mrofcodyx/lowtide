package agent

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

func cstrArr[T ~int8 | ~uint8](arr []T) string {
	b := make([]byte, 0, len(arr))
	for _, c := range arr {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

func unameInfo() (sysname, nodename, release, version, machine string) {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return "Linux", "?", "unknown", "", "?"
	}
	return cstrArr(u.Sysname[:]), cstrArr(u.Nodename[:]), cstrArr(u.Release[:]), cstrArr(u.Version[:]), cstrArr(u.Machine[:])
}

func kernelRelease() string {
	_, _, rel, _, _ := unameInfo()
	return rel
}

// lsMode renders a mode the way ls -l does (rws, rwx, drwx...).
func lsMode(m os.FileMode) string {
	var b [10]byte
	switch {
	case m.IsDir():
		b[0] = 'd'
	case m&os.ModeSymlink != 0:
		b[0] = 'l'
	case m&os.ModeNamedPipe != 0:
		b[0] = 'p'
	case m&os.ModeSocket != 0:
		b[0] = 's'
	case m&os.ModeCharDevice != 0:
		b[0] = 'c'
	case m&os.ModeDevice != 0:
		b[0] = 'b'
	default:
		b[0] = '-'
	}
	const rwx = "rwxrwxrwx"
	for i := 0; i < 9; i++ {
		if m.Perm()&(1<<uint(8-i)) != 0 {
			b[i+1] = rwx[i]
		} else {
			b[i+1] = '-'
		}
	}
	if m&os.ModeSetuid != 0 {
		if b[3] == 'x' {
			b[3] = 's'
		} else {
			b[3] = 'S'
		}
	}
	if m&os.ModeSetgid != 0 {
		if b[6] == 'x' {
			b[6] = 's'
		} else {
			b[6] = 'S'
		}
	}
	if m&os.ModeSticky != 0 {
		if b[9] == 'x' {
			b[9] = 't'
		} else {
			b[9] = 'T'
		}
	}
	return string(b[:])
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func osPrettyName() string {
	for _, line := range strings.Split(readTrim("/etc/os-release"), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			v := strings.TrimPrefix(line, "PRETTY_NAME=")
			return strings.Trim(v, "\"")
		}
	}
	return "unknown"
}

func memInfo() (totalKB, availKB int64) {
	for _, line := range strings.Split(readTrim("/proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			totalKB = n
		case "MemAvailable:":
			availKB = n
		}
	}
	return
}

func uptime() time.Duration {
	f := strings.Fields(readTrim("/proc/uptime"))
	if len(f) == 0 {
		return 0
	}
	sec, _ := strconv.ParseFloat(f[0], 64)
	return time.Duration(sec * float64(time.Second))
}

func fmtDur(d time.Duration) string {
	d = d.Round(time.Second)
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	return fmt.Sprintf("%dh %dm", hours, mins)
}

func defaultRoute() string {
	for _, line := range strings.Split(readTrim("/proc/net/route"), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		if f[1] != "00000000" {
			continue
		}
		gw := f[2]
		if len(gw) == 8 {
			if b, err := hex.DecodeString(gw); err == nil && len(b) == 4 {
				ip := net.IPv4(b[3], b[2], b[1], b[0])
				return fmt.Sprintf("default via %s dev %s", ip.String(), f[0])
			}
		}
	}
	return "no default route"
}

func listenSockets() []string {
	var out []string
	for _, spec := range []struct {
		path string
		v6   bool
	}{
		{"/proc/net/tcp", false}, {"/proc/net/tcp6", true},
	} {
		lines := strings.Split(readTrim(spec.path), "\n")
		for _, line := range lines[1:] {
			f := strings.Fields(line)
			if len(f) < 4 || f[3] != "0A" {
				continue
			}
			addr := f[1]
			i := strings.LastIndex(addr, ":")
			if i < 0 {
				continue
			}
			port64, err := strconv.ParseInt(addr[i+1:], 16, 32)
			if err != nil {
				continue
			}
			ipHex := addr[:i]
			ipStr := ipHex
			if !spec.v6 && len(ipHex) == 8 {
				if b, err := hex.DecodeString(ipHex); err == nil && len(b) == 4 {
					ipStr = net.IPv4(b[3], b[2], b[1], b[0]).String()
				}
			}
			if spec.v6 && len(ipHex) == 32 {
				if b, err := hex.DecodeString(ipHex); err == nil && len(b) == 16 {
					// kernel prints each 32-bit group in host order
					sw := make([]byte, 16)
					for g := 0; g < 4; g++ {
						sw[g*4+0] = b[g*4+3]
						sw[g*4+1] = b[g*4+2]
						sw[g*4+2] = b[g*4+1]
						sw[g*4+3] = b[g*4+0]
					}
					ipStr = net.IP(sw).String()
				}
			}
			out = append(out, fmt.Sprintf("%s:%d", ipStr, port64))
		}
	}
	sort.Strings(out)
	return out
}

func (a *Agent) modSysinfo() *proto.Result {
	sys, host, rel, _, mach := unameInfo()
	var b strings.Builder
	gid := os.Getgid()
	groups, _ := os.Getgroups()
	fmt.Fprintf(&b, "host      %s (%s %s)\n", host, sys, rel)
	fmt.Fprintf(&b, "arch      %s (agent %s/%s)\n", mach, a.beaconOS(), a.beaconArch())
	fmt.Fprintf(&b, "os        %s\n", osPrettyName())
	fmt.Fprintf(&b, "user      %s uid=%d gid=%d groups=%v\n", os.Getenv("USER"), os.Getuid(), gid, groups)
	fmt.Fprintf(&b, "pid       %d ppid=%d\n", os.Getpid(), os.Getppid())
	fmt.Fprintf(&b, "uptime    %s\n", fmtDur(uptime()))
	fmt.Fprintf(&b, "cpu       %d cores\n", numCPU())
	total, avail := memInfo()
	fmt.Fprintf(&b, "memory    total %.2f GiB  available %.2f GiB\n", float64(total)/1048576, float64(avail)/1048576)
	fmt.Fprintf(&b, "route     %s\n", defaultRoute())
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		var ips []string
		for _, ad := range addrs {
			ips = append(ips, ad.String())
		}
		if len(ips) > 0 {
			fmt.Fprintf(&b, "iface     %s %s %v\n", ifc.Name, strings.Join(ips, ","), ifc.Flags)
		}
	}
	ls := listenSockets()
	fmt.Fprintf(&b, "listen    %d sockets: %s\n", len(ls), strings.Join(ls, " "))
	return &proto.Result{OK: true, Stdout: b.String()}
}

func (a *Agent) beaconOS() string   { return runtime.GOOS }
func (a *Agent) beaconArch() string { return runtime.GOARCH }

func numCPU() int {
	n := 0
	for _, line := range strings.Split(readTrim("/proc/cpuinfo"), "\n") {
		if strings.HasPrefix(line, "processor") {
			n++
		}
	}
	if n == 0 {
		return 1
	}
	return n
}

func (a *Agent) modPS() *proto.Result {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	type proc struct {
		pid, ppid  int
		uid        string
		comm, args string
	}
	var list []proc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		stat, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(stat)
		open := strings.IndexByte(s, '(')
		close := strings.LastIndexByte(s, ')')
		if open < 0 || close < open {
			continue
		}
		comm := s[open+1 : close]
		rest := strings.Fields(s[close+1:])
		if len(rest) < 2 {
			continue
		}
		ppid, _ := strconv.Atoi(rest[1])
		uid := "?"
		if st, err := os.ReadFile("/proc/" + e.Name() + "/status"); err == nil {
			for _, l := range strings.Split(string(st), "\n") {
				if strings.HasPrefix(l, "Uid:") {
					uid = strings.Fields(l)[1]
					break
				}
			}
		}
		args := ""
		if cl, err := os.ReadFile("/proc/" + e.Name() + "/cmdline"); err == nil {
			args = strings.TrimSpace(strings.ReplaceAll(strings.TrimRight(string(cl), "\x00"), "\x00", " "))
		}
		if len(args) > 110 {
			args = args[:110] + "..."
		}
		if args == "" {
			args = "[" + comm + "]"
		}
		list = append(list, proc{pid: pid, ppid: ppid, uid: uid, comm: comm, args: args})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].pid < list[j].pid })
	var b strings.Builder
	fmt.Fprintf(&b, "%7s %7s %6s %s\n", "PID", "PPID", "UID", "COMMAND")
	for _, p := range list {
		fmt.Fprintf(&b, "%7d %7d %6s %s\n", p.pid, p.ppid, p.uid, p.args)
	}
	return &proto.Result{OK: true, Stdout: b.String()}
}
