// Package op implements the operator client: an encrypted JSON client for
// the server API, an interactive console, a local SOCKS5 proxy that tunnels
// TCP through a selected agent, and a PTY session driver.
package op

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

type Config struct {
	Server         string
	Key            proto.Key
	Token          string
	Insecure       bool
	TLSFingerprint string
	NoProxy        bool
	UserAgent      string
}

type Client struct {
	cfg Config
	hc  *http.Client
	ua  string
}

func New(cfg Config) *Client {
	cfg.Server = strings.TrimRight(cfg.Server, "/")
	tlsCfg, err := proto.ClientTLS(cfg.Insecure, cfg.TLSFingerprint)
	if err != nil {
		tlsCfg = &tls.Config{InsecureSkipVerify: cfg.Insecure}
	}
	tr := &http.Transport{
		MaxIdleConns:        16,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     tlsCfg,
	}
	if !cfg.NoProxy {
		tr.Proxy = http.ProxyFromEnvironment
	}
	ua := cfg.UserAgent
	if ua == "" {
		ua = "lowtide-op/" + proto.Version
	}
	return &Client{cfg: cfg, hc: &http.Client{Transport: tr}, ua: ua}
}

func (c *Client) call(ctx context.Context, path string, req any, resp any) error {
	body, err := proto.Seal(c.cfg.Key, "op", "", req)
	if err != nil {
		return err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Server+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("User-Agent", c.ua)
	if c.cfg.Token != "" {
		hr.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	res, err := c.hc.Do(hr)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 128<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("server http %d: %s", res.StatusCode, msg)
	}
	if resp == nil {
		return nil
	}
	return proto.Open(c.cfg.Key, "op", "", data, resp)
}

func (c *Client) Agents(ctx context.Context) ([]proto.AgentSummary, error) {
	var out proto.OpAgents
	if err := c.call(ctx, "/v1/op/agents", struct{}{}, &out); err != nil {
		return nil, err
	}
	return out.Agents, nil
}

func (c *Client) Submit(ctx context.Context, agentID, typ string, args map[string]any) (string, error) {
	var out proto.OpTaskResp
	if err := c.call(ctx, "/v1/op/task", proto.OpTaskReq{AgentID: agentID, Type: typ, Args: args}, &out); err != nil {
		return "", err
	}
	if out.Error != "" {
		return "", fmt.Errorf("%s", out.Error)
	}
	return out.TaskID, nil
}

func (c *Client) Await(ctx context.Context, agentID, taskID string, wait time.Duration) (proto.Result, error) {
	var out proto.OpResultResp
	req := proto.OpResultReq{AgentID: agentID, TaskID: taskID, Wait: wait.String()}
	if err := c.call(ctx, "/v1/op/result", req, &out); err != nil {
		return proto.Result{}, err
	}
	if out.Error != "" {
		return proto.Result{}, fmt.Errorf("%s", out.Error)
	}
	return out.Result, nil
}

// Do submits a task and blocks for its result.
func (c *Client) Do(ctx context.Context, agentID, typ string, args map[string]any, wait time.Duration) (proto.Result, error) {
	id, err := c.Submit(ctx, agentID, typ, args)
	if err != nil {
		return proto.Result{}, err
	}
	return c.Await(ctx, agentID, id, wait)
}

func (c *Client) OpenTunnel(ctx context.Context, agentID, host string, port int) (string, error) {
	return c.OpenTunnelArgs(ctx, agentID, host, port, nil)
}

// OpenTunnelArgs opens a tunnel to host:port, or a PTY session when host is
// the sentinel "pty" (args then carry shell, term, cols and rows).
func (c *Client) OpenTunnelArgs(ctx context.Context, agentID, host string, port int, args map[string]any) (string, error) {
	var out proto.OpTunnelOpenResp
	req := proto.OpTunnelOpenReq{AgentID: agentID, Host: host, Port: port, Args: args}
	if err := c.call(ctx, "/v1/op/tunnel/open", req, &out); err != nil {
		return "", err
	}
	if out.Error != "" {
		return "", fmt.Errorf("%s", out.Error)
	}
	return out.TunnelID, nil
}

// TunnelSendMsg sends an arbitrary frame (data, resize, close, eof).
func (c *Client) TunnelSendMsg(ctx context.Context, msg proto.TMsg) error {
	var ack proto.Ack
	if err := c.call(ctx, "/v1/op/tunnel/send", msg, &ack); err != nil {
		return err
	}
	if !ack.OK {
		return fmt.Errorf("%s", ack.Error)
	}
	return nil
}

func (c *Client) TunnelSend(ctx context.Context, id string, data []byte, eof bool) error {
	msg := proto.TMsg{TunnelID: id, Kind: "data", EOF: eof}
	if len(data) > 0 {
		msg.Data = proto.EncodeB64(data)
	}
	return c.TunnelSendMsg(ctx, msg)
}

func (c *Client) TunnelRecv(ctx context.Context, id string, wait time.Duration) (proto.TMsg, error) {
	var msg proto.TMsg
	if err := c.call(ctx, "/v1/op/tunnel/recv", proto.TMsg{TunnelID: id, Wait: wait.String()}, &msg); err != nil {
		return msg, err
	}
	return msg, nil
}

func (c *Client) TunnelClose(ctx context.Context, id string) error {
	var ack proto.Ack
	return c.call(ctx, "/v1/op/tunnel/close", proto.OpTunnelCloseReq{TunnelID: id}, &ack)
}
