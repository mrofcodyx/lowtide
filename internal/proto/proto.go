// Package proto defines the wire format shared by the lowtide server, agent
// and operator client: AES-256-GCM sealed JSON envelopes over plain HTTP
// request/response bodies, with separate keys per direction.
package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const Version = "0.1.0"

// Key is the 32-byte pre-shared master key.
type Key [32]byte

// ParseKey accepts 64 hex characters (whitespace trimmed).
func ParseKey(s string) (Key, error) {
	var k Key
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return k, fmt.Errorf("key must be 64 hex chars, got %d", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return k, fmt.Errorf("key is not hex: %v", err)
	}
	copy(k[:], b)
	return k, nil
}

// NewKey returns a random master key.
func NewKey() (Key, error) {
	var k Key
	_, err := rand.Read(k[:])
	return k, err
}

func (k Key) String() string { return hex.EncodeToString(k[:]) }

// LoadKeyFile reads a key file (first non-empty, non-comment line).
func LoadKeyFile(path string) (Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return ParseKey(line)
	}
	return Key{}, errors.New("empty key file")
}

// direction keys: one per direction so nonces never collide across
// (agent->server) and (server->agent) traffic.
func (k Key) sub(label string) []byte {
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte("lowtide/" + label))
	return m.Sum(nil)
}

func (k Key) aead(label string) (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.sub(label))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Envelope is what travels on the wire.
type Envelope struct {
	V string `json:"v"`
	N string `json:"n"` // base64 nonce
	D string `json:"d"` // base64 ciphertext
}

// Seal marshals v, encrypts it under the label ("a2s", "s2a" or "op") and
// returns JSON bytes of the envelope.
func Seal(key Key, label string, v any) ([]byte, error) {
	aead, err := key.aead(label)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plain, []byte(label))
	env := Envelope{V: Version, N: base64.StdEncoding.EncodeToString(nonce), D: base64.StdEncoding.EncodeToString(ct)}
	return json.Marshal(env)
}

// Open decrypts an envelope and unmarshals the plaintext into out.
func Open(key Key, label string, body []byte, out any) error {
	aead, err := key.aead(label)
	if err != nil {
		return err
	}
	var env Envelope
	if err := json.Unmarshal(body, &env); err != nil || env.D == "" || env.N == "" {
		return errors.New("bad envelope")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.N)
	if err != nil || len(nonce) != aead.NonceSize() {
		return errors.New("bad nonce")
	}
	ct, err := base64.StdEncoding.DecodeString(env.D)
	if err != nil {
		return errors.New("bad ciphertext")
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(label))
	if err != nil {
		return errors.New("authentication failed")
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(plain, out)
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

type Beacon struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	User     string `json:"user"`
	UID      int    `json:"uid"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Kernel   string `json:"kernel"`
	PID      int    `json:"pid"`
	PPID     int    `json:"ppid"`
	Sleep    string `json:"sleep,omitempty"`
}

type Task struct {
	ID   string         `json:"id"`
	Type string         `json:"type"`
	Args map[string]any `json:"args,omitempty"`
}

type Result struct {
	TaskID string         `json:"task_id"`
	OK     bool           `json:"ok"`
	Stdout string         `json:"stdout,omitempty"`
	Stderr string         `json:"stderr,omitempty"`
	Data   map[string]any `json:"data,omitempty"`
	Error  string         `json:"error,omitempty"`
}

// BeaconReq is agent -> server on every poll cycle.
type BeaconReq struct {
	Beacon  Beacon   `json:"beacon"`
	Results []Result `json:"results,omitempty"`
	Wait    string   `json:"wait,omitempty"`
}

// BeaconResp is server -> agent.
type BeaconResp struct {
	Tasks []Task `json:"tasks,omitempty"`
}

type Ack struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// TMsg is one chunk on a tunnel. Wait is only used on down polls.
type TMsg struct {
	TunnelID string `json:"t"`
	AgentID  string `json:"a,omitempty"`
	Data     string `json:"d,omitempty"`
	EOF      bool   `json:"e,omitempty"`
	Err      string `json:"err,omitempty"`
	Wait     string `json:"w,omitempty"`
}

// --- operator API ---

type OpAgents struct {
	Agents []AgentSummary `json:"agents"`
}

type AgentSummary struct {
	ID       string    `json:"id"`
	Hostname string    `json:"hostname"`
	User     string    `json:"user"`
	UID      int       `json:"uid"`
	OS       string    `json:"os"`
	Arch     string    `json:"arch"`
	Kernel   string    `json:"kernel"`
	PID      int       `json:"pid"`
	First    time.Time `json:"first_seen"`
	Last     time.Time `json:"last_seen"`
	Online   bool      `json:"online"`
	Tasks    int       `json:"pending_tasks"`
	Tunnels  int       `json:"tunnels"`
}

type OpTaskReq struct {
	AgentID string         `json:"agent_id"`
	Type    string         `json:"type"`
	Args    map[string]any `json:"args,omitempty"`
}

type OpTaskResp struct {
	TaskID string `json:"task_id,omitempty"`
	Error  string `json:"error,omitempty"`
}

type OpResultReq struct {
	AgentID string `json:"agent_id,omitempty"`
	TaskID  string `json:"task_id"`
	Wait    string `json:"wait,omitempty"`
}

type OpResultResp struct {
	Found  bool   `json:"found"`
	Result Result `json:"result"`
	Error  string `json:"error,omitempty"`
}

type OpTunnelOpenReq struct {
	AgentID string `json:"agent_id"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
}

type OpTunnelOpenResp struct {
	TunnelID string `json:"tunnel_id,omitempty"`
	Error    string `json:"error,omitempty"`
}

type OpTunnelCloseReq struct {
	TunnelID string `json:"tunnel_id"`
}

// EncodeB64 and DecodeB64 wrap base64 std encoding for tunnel payloads.
func EncodeB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func DecodeB64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// Args helpers used by the agent.
func ArgString(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[k]; ok {
		if s, ok := v.(string); ok {
			return s
		}
		return fmt.Sprint(v)
	}
	return ""
}

func ArgInt(m map[string]any, k string, def int) int {
	if m == nil {
		return def
	}
	if v, ok := m[k]; ok {
		switch n := v.(type) {
		case float64:
			return int(n)
		case int:
			return n
		case json.Number:
			if i, err := n.Int64(); err == nil {
				return int(i)
			}
		}
	}
	return def
}

func ArgBool(m map[string]any, k string) bool {
	if m == nil {
		return false
	}
	if v, ok := m[k]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}
