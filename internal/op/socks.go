package op

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

// SocksProxy is a local SOCKS5 listener that forwards CONNECT requests
// through the agent selected when it was started.
type SocksProxy struct {
	ln      net.Listener
	client  *Client
	agentID string
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closed  bool
}

func (c *Client) StartSocks(agentID, bind string) (*SocksProxy, error) {
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		return nil, err
	}
	p := &SocksProxy{ln: ln, client: c, agentID: agentID, conns: map[net.Conn]struct{}{}}
	go p.serve()
	return p, nil
}

func (p *SocksProxy) Addr() string { return p.ln.Addr().String() }

func (p *SocksProxy) Close() error {
	p.mu.Lock()
	p.closed = true
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
	return p.ln.Close()
}

func (p *SocksProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func socksReply(c net.Conn, code byte) {
	c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

func (p *SocksProxy) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 {
		return
	}
	if req[1] != 1 { // CONNECT only
		socksReply(c, 7)
		return
	}
	var host string
	switch req[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(br, lb); err != nil {
			return
		}
		hb := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(br, hb); err != nil {
			return
		}
		host = string(hb)
	case 4:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		socksReply(c, 8)
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(pb[0])<<8 | int(pb[1])
	c.SetDeadline(time.Time{})

	octx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	tid, err := p.client.OpenTunnel(octx, p.agentID, host, port)
	cancel()
	if err != nil {
		socksReply(c, 1)
		return
	}
	defer p.client.TunnelClose(context.Background(), tid)
	socksReply(c, 0)

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.conns[c] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.conns, c)
		p.mu.Unlock()
	}()

	done := make(chan struct{}, 2)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := br.Read(buf)
			if n > 0 {
				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
				err := p.client.TunnelSend(ctx, tid, buf[:n], false)
				cancel()
				if err != nil {
					done <- struct{}{}
					return
				}
			}
			if rerr != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = p.client.TunnelSend(ctx, tid, nil, true)
				cancel()
				done <- struct{}{}
				return
			}
		}
	}()
	go func() {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			msg, err := p.client.TunnelRecv(ctx, tid, 20*time.Second)
			cancel()
			if err != nil || msg.Err != "" || msg.EOF {
				done <- struct{}{}
				return
			}
			if msg.Data == "" {
				continue
			}
			b, derr := base64.StdEncoding.DecodeString(msg.Data)
			if derr != nil {
				done <- struct{}{}
				return
			}
			if _, werr := c.Write(b); werr != nil {
				done <- struct{}{}
				return
			}
		}
	}()
	<-done
	c.Close()
	_ = p.client.TunnelClose(context.Background(), tid)
	_ = fmt.Sprint // keep fmt for debug builds
	_ = proto.Version
}
