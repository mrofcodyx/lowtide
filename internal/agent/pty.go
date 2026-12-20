package agent

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

type winsize struct {
	Row, Col, Xpixel, Ypixel uint16
}

// openPTY allocates a pseudo-terminal pair via /dev/ptmx.
func openPTY() (*os.File, *os.File, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var ptn uint32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(syscall.TIOCGPTN), uintptr(unsafe.Pointer(&ptn))); e != 0 {
		master.Close()
		return nil, nil, e
	}
	var unlock int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(syscall.TIOCSPTLCK), uintptr(unsafe.Pointer(&unlock))); e != 0 {
		master.Close()
		return nil, nil, e
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(ptn)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

func setWinsize(fd uintptr, cols, rows int) {
	ws := winsize{Row: uint16(rows), Col: uint16(cols)}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCSWINSZ), uintptr(unsafe.Pointer(&ws)))
}

// runPTY serves an interactive shell over the tunnel frame channel: frames
// with kind "data" carry stdin/stdout bytes, "resize" carries window size.
func (a *Agent) runPTY(id string, args map[string]any) {
	shell := proto.ArgString(args, "shell")
	if shell == "" {
		shell = os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/bash"
		}
		if _, err := os.Stat(shell); err != nil {
			shell = "/bin/sh"
		}
	}
	termName := proto.ArgString(args, "term")
	if termName == "" {
		termName = "xterm-256color"
	}
	cols := proto.ArgInt(args, "cols", 80)
	rows := proto.ArgInt(args, "rows", 24)
	fail := func(err error) {
		_ = a.tunnelUpMsg(id, proto.TMsg{Err: "pty: " + err.Error()})
	}
	master, slave, err := openPTY()
	if err != nil {
		fail(err)
		return
	}
	defer master.Close()
	cmd := exec.Command(shell)
	cmd.Env = append(os.Environ(), "TERM="+termName)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		slave.Close()
		fail(err)
		return
	}
	slave.Close()
	setWinsize(master.Fd(), cols, rows)

	var once sync.Once
	pid := cmd.Process.Pid
	killGroup := func() {
		once.Do(func() {
			_ = syscall.Kill(-pid, syscall.SIGHUP)
			time.AfterFunc(2*time.Second, func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
		})
	}
	go func() {
		for {
			msg := a.tunnelDown(context.Background(), id)
			if msg.Err != "" || msg.Kind == "close" {
				killGroup()
				master.Close()
				return
			}
			switch msg.Kind {
			case "resize":
				if msg.Cols > 0 && msg.Rows > 0 {
					setWinsize(master.Fd(), msg.Cols, msg.Rows)
				}
			case "eof":
				_, _ = master.Write([]byte{4}) // ^D to the line discipline
			default:
				if msg.Data != "" {
					b, derr := base64.StdEncoding.DecodeString(msg.Data)
					if derr == nil {
						if _, werr := master.Write(b); werr != nil {
							return
						}
					}
				}
			}
		}
	}()
	buf := make([]byte, 16*1024)
	for {
		n, rerr := master.Read(buf)
		if n > 0 {
			if uerr := a.tunnelUpMsg(id, proto.TMsg{Kind: "data", Data: base64.StdEncoding.EncodeToString(buf[:n])}); uerr != nil {
				killGroup()
				_ = cmd.Wait()
				return
			}
		}
		if rerr != nil {
			break
		}
	}
	_ = a.tunnelUpMsg(id, proto.TMsg{EOF: true})
	_ = cmd.Wait()
}
