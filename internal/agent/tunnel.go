package agent

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

const tunnelChunk = 32 * 1024

func (a *Agent) startTunnel(args map[string]any) {
	id := proto.ArgString(args, "tunnel_id")
	host := proto.ArgString(args, "host")
	port := proto.ArgInt(args, "port", 0)
	if id == "" || host == "" {
		a.logf("tunnel_open: bad args")
		return
	}
	if host == "pty" {
		go a.runPTY(id, args)
		return
	}
	if port <= 0 || port > 65535 {
		a.logf("tunnel_open: bad port")
		return
	}
	go a.runTunnel(id, net.JoinHostPort(host, strconv.Itoa(port)))
}

func (a *Agent) runTunnel(id, addr string) {
	a.logf("tunnel %s dial %s", id, addr)
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		_ = a.tunnelUpMsg(id, proto.TMsg{Err: "dial " + addr + ": " + err.Error()})
		return
	}
	defer conn.Close()
	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		for {
			msg := a.tunnelDown(context.Background(), id)
			if msg.Err != "" || msg.Kind == "close" {
				conn.Close()
				return
			}
			if msg.EOF {
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				return
			}
			if msg.Data == "" {
				continue
			}
			b, derr := base64.StdEncoding.DecodeString(msg.Data)
			if derr != nil {
				continue
			}
			if _, werr := conn.Write(b); werr != nil {
				conn.Close()
				return
			}
		}
	}()
	buf := make([]byte, tunnelChunk)
	for {
		n, rerr := conn.Read(buf)
		if n > 0 {
			if uerr := a.tunnelUpMsg(id, proto.TMsg{Kind: "data", Data: base64.StdEncoding.EncodeToString(buf[:n])}); uerr != nil {
				conn.Close()
				<-downDone
				return
			}
		}
		if rerr != nil {
			_ = a.tunnelUpMsg(id, proto.TMsg{EOF: true})
			break
		}
	}
	select {
	case <-downDone:
	case <-time.After(30 * time.Second):
	}
}

func (a *Agent) tunnelUpMsg(id string, msg proto.TMsg) error {
	msg.TunnelID = id
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var ack proto.Ack
	if err := a.request(ctx, "/v1/agent/tunnel/up", msg, &ack); err != nil {
		return err
	}
	if !ack.OK {
		return fmt.Errorf("tunnel up: %s", ack.Error)
	}
	return nil
}

func (a *Agent) tunnelDown(ctx context.Context, id string) proto.TMsg {
	c, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var msg proto.TMsg
	err := a.request(c, "/v1/agent/tunnel/down", proto.TMsg{TunnelID: id, Wait: "20s"}, &msg)
	if err != nil {
		return proto.TMsg{TunnelID: id, Err: err.Error()}
	}
	return msg
}
