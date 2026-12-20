package agent

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

const maxOutput = 1 << 20

// capBuffer keeps the first max bytes written and counts the rest.
type capBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	if room > 0 {
		if len(p) <= room {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:room])
			c.truncated = true
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

func (c *capBuffer) String() string {
	s := c.buf.String()
	if c.truncated {
		s += "\n[truncated at 1 MiB]\n"
	}
	return s
}

func (a *Agent) modExec(args map[string]any) *proto.Result {
	cmdline := proto.ArgString(args, "cmd")
	if strings.TrimSpace(cmdline) == "" {
		return &proto.Result{OK: false, Error: "exec: empty cmd"}
	}
	timeout := 60 * time.Second
	if s := proto.ArgString(args, "timeout"); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			timeout = d
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmdline)
	out := &capBuffer{max: maxOutput}
	errb := &capBuffer{max: maxOutput}
	c.Stdout, c.Stderr = out, errb
	err := c.Run()
	res := &proto.Result{OK: true, Stdout: out.String(), Stderr: errb.String()}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if ctx.Err() == context.DeadlineExceeded {
				res.OK = false
				res.Error = "timeout after " + timeout.String()
			}
			res.Data = map[string]any{"exit": ee.ExitCode()}
			return res
		}
		res.OK = false
		res.Error = err.Error()
	}
	return res
}
