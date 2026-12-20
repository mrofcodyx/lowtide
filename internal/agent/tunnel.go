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
	if id == "" || host == "" || port <= 0 {
		a.logf("tunnel_open: bad args")
		return
	}
	go a.runTunnel(id, net.JoinHostPort(host, strconv.Itoa(port)))
}

func (a *Agent) runTunnel(id, addr string) {
	a.logf("tunnel %s dial %s", id, addr)
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		a.tunnelUp(id, nil, false, "dial "+addr+": "+err.Error())
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			msg := a.tunnelDown(ctx, id)
			if msg.Err != "" {
				cancel()
				conn.Close()
				return
			}
			if msg.EOF {
				cancel()
				conn.Close()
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
				cancel()
				return
			}
		}
	}()
	buf := make([]byte, tunnelChunk)
	for {
		n, rerr := conn.Read(buf)
		if n > 0 {
			if uerr := a.tunnelUp(id, buf[:n], false, ""); uerr != nil {
				cancel()
				return
			}
		}
		if rerr != nil {
			_ = a.tunnelUp(id, nil, true, "")
			cancel()
			return
		}
	}
}

func (a *Agent) tunnelUp(id string, data []byte, eof bool, errMsg string) error {
	msg := proto.TMsg{TunnelID: id, AgentID: a.id, EOF: eof, Err: errMsg}
	if len(data) > 0 {
		msg.Data = base64.StdEncoding.EncodeToString(data)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var ack proto.Ack
	err := a.request(ctx, "/v1/agent/tunnel/up", msg, &ack)
	if err != nil {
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
	err := a.request(c, "/v1/agent/tunnel/down", proto.TMsg{TunnelID: id, AgentID: a.id, Wait: "20s"}, &msg)
	if err != nil {
		return proto.TMsg{TunnelID: id, Err: err.Error()}
	}
	return msg
}
