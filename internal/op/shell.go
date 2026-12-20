package op

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

type winsize struct {
	Row, Col, Xpixel, Ypixel uint16
}

func terminalSize(fd uintptr) (int, int) {
	var ws winsize
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws))); e != 0 || ws.Col == 0 || ws.Row == 0 {
		return 80, 24
	}
	return int(ws.Col), int(ws.Row)
}

// makeRaw puts fd in raw mode and returns the previous terminal state.
func makeRaw(fd uintptr) (*syscall.Termios, error) {
	var old syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&old))); e != 0 {
		return nil, e
	}
	raw := old
	raw.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Oflag &^= syscall.OPOST
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag &^= syscall.CSIZE | syscall.PARENB
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&raw))); e != 0 {
		return nil, e
	}
	return &old, nil
}

func restoreTerm(fd uintptr, old *syscall.Termios) {
	if old == nil {
		return
	}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(old)))
}

// stdinReadable reports whether fd 0 has bytes ready without blocking.
func stdinReadable() bool {
	var rfds syscall.FdSet
	rfds.Bits[0] = 1
	tv := syscall.Timeval{}
	n, err := syscall.Select(1, &rfds, nil, nil, &tv)
	return err == nil && n > 0
}

type ptyFrame struct {
	msg  proto.TMsg
	done bool
}

// shell opens an interactive PTY session on the agent and bridges it to the
// local terminal. Ctrl-] detaches; exiting the remote shell returns to the
// console automatically.
func (s *session) shell(rest string, fields []string) error {
	id, err := s.need()
	if err != nil {
		return err
	}
	if !s.interactive {
		return fmt.Errorf("shell requires an interactive terminal")
	}
	shellPath := ""
	if rest != "" {
		shellPath = strings.Fields(rest)[0]
	}
	cols, rows := terminalSize(0)
	args := map[string]any{"term": os.Getenv("TERM"), "cols": cols, "rows": rows}
	if shellPath != "" {
		args["shell"] = shellPath
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	tid, err := s.c.OpenTunnelArgs(ctx, id, "pty", 0, args)
	cancel()
	if err != nil {
		return err
	}
	old, err := makeRaw(0)
	if err != nil {
		_ = s.c.TunnelClose(context.Background(), tid)
		return fmt.Errorf("raw terminal: %v", err)
	}
	defer restoreTerm(0, old)
	fmt.Fprintf(os.Stderr, "[pty shell via %s — Ctrl-] detaches]\r\n", id)

	frames := make(chan ptyFrame, 64)
	go func() {
		for {
			rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
			msg, rerr := s.c.TunnelRecv(rctx, tid, 20*time.Second)
			rcancel()
			if rerr != nil || msg.Err != "" || msg.EOF {
				frames <- ptyFrame{msg: msg, done: true}
				return
			}
			if msg.Data != "" {
				frames <- ptyFrame{msg: msg}
			}
		}
	}()

	lastCols, lastRows := cols, rows
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	buf := make([]byte, 4096)
loop:
	for {
		select {
		case fr := <-frames:
			if fr.msg.Err != "" && fr.msg.Err != "closed" {
				fmt.Fprintf(os.Stderr, "\r\n[%s]\r\n", fr.msg.Err)
			}
			if fr.done {
				break loop
			}
			if fr.msg.Data != "" {
				if b, derr := base64.StdEncoding.DecodeString(fr.msg.Data); derr == nil {
					_, _ = os.Stdout.Write(b)
				}
			}
		case <-tick.C:
			if c, r := terminalSize(0); c != lastCols || r != lastRows {
				lastCols, lastRows = c, r
				sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = s.c.TunnelSendMsg(sctx, proto.TMsg{TunnelID: tid, Kind: "resize", Cols: c, Rows: r})
				scancel()
			}
			if stdinReadable() {
				n, rerr := syscall.Read(0, buf)
				if n > 0 {
					detach := false
					cut := n
					for i := 0; i < n; i++ {
						if buf[i] == 0x1d {
							cut = i
							detach = true
							break
						}
					}
					if cut > 0 {
						sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
						_ = s.c.TunnelSendMsg(sctx, proto.TMsg{TunnelID: tid, Kind: "data", Data: base64.StdEncoding.EncodeToString(buf[:cut])})
						scancel()
					}
					if detach {
						break loop
					}
				}
				if rerr != nil {
					break loop
				}
			}
		}
	}
	_ = s.c.TunnelClose(context.Background(), tid)
	restoreTerm(0, old)
	os.Stderr.WriteString("\r\n")
	return nil
}
