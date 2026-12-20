// Package proto defines the wire format shared by the lowtide server, agent
// and operator client: AES-256-GCM sealed JSON envelopes over plain HTTP
// request/response bodies, with per-agent keys and separate keys per
// direction, plus replay and clock-skew metadata bound into the AAD.
package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const Version = "0.2.0"

// MaxSkew is the accepted difference between an envelope timestamp and the
// receiver clock.
const MaxSkew = 10 * time.Minute

// Key is a 32-byte key: the master key for server and operator, or a derived
// per-agent key inside an agent.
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

// NewKey returns a random key.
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

// AgentKey derives the per-agent key from the master key and the agent id.
// An agent only ever holds this derived key; the master key stays on the
// server and the operator workstation.
func (k Key) AgentKey(id string) Key {
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte("lowtide/agent/" + id))
	var out Key
	copy(out[:], m.Sum(nil))
	return out
}

// sub derives a direction key from whichever key space k belongs to.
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

// Envelope is what travels on the wire. ID is the agent id for /v1/agent/*
// traffic and empty for operator endpoints. T is a unix timestamp bound into
// the AEAD additional data together with the label and the id.
type Envelope struct {
	V  string `json:"v"`
	ID string `json:"id,omitempty"`
	T  int64  `json:"t"`
	N  string `json:"n"` // base64 nonce
	D  string `json:"d"` // base64 ciphertext
}

func aad(label, id string, t int64) []byte {
	return []byte("lowtide|" + label + "|" + id + "|" + strconv.FormatInt(t, 10))
}

// Seal marshals v, encrypts it under key+label for id and returns JSON bytes
// of the envelope.
func Seal(key Key, label, id string, v any) ([]byte, error) {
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
	t := time.Now().Unix()
	ct := aead.Seal(nil, nonce, plain, aad(label, id, t))
	env := Envelope{
		V: Version, ID: id, T: t,
		N: base64.StdEncoding.EncodeToString(nonce),
		D: base64.StdEncoding.EncodeToString(ct),
	}
	return json.Marshal(env)
}

// ParseEnvelope parses the envelope without opening it.
func ParseEnvelope(body []byte) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(body, &env); err != nil || env.D == "" || env.N == "" {
		return env, errors.New("bad envelope")
	}
	return env, nil
}

// Open decrypts env with key+label and unmarshals the plaintext into out.
// env.ID and env.T are authenticated as additional data.
func OpenEnv(key Key, label string, env Envelope, out any) error {
	aead, err := key.aead(label)
	if err != nil {
		return err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.N)
	if err != nil || len(nonce) != aead.NonceSize() {
		return errors.New("bad nonce")
	}
	ct, err := base64.StdEncoding.DecodeString(env.D)
	if err != nil {
		return errors.New("bad ciphertext")
	}
	plain, err := aead.Open(nil, nonce, ct, aad(label, env.ID, env.T))
	if err != nil {
		return errors.New("authentication failed")
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(plain, out)
}

// Open parses body as an envelope for id, decrypts it and unmarshals into out.
func Open(key Key, label, id string, body []byte, out any) error {
	env, err := ParseEnvelope(body)
	if err != nil {
		return err
	}
	if env.ID != id {
		return errors.New("envelope id mismatch")
	}
	return OpenEnv(key, label, env, out)
}

// Fresh reports whether timestamp t is within MaxSkew of now.
func Fresh(t int64, now time.Time) bool {
	d := now.Sub(time.Unix(t, 0))
	if d < 0 {
		d = -d
	}
	return d <= MaxSkew
}

// ClientTLS builds a TLS client configuration. With a non-empty fingerprint
// (hex sha256 of the server's DER certificate) the peer certificate is pinned
// and chain verification is skipped; otherwise the system roots are used
// unless insecure is set.
func ClientTLS(insecure bool, fingerprint string) (*tls.Config, error) {
	fp := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(fingerprint, "sha256:")))
	if fp == "" {
		return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure}, nil
	}
	want, err := hex.DecodeString(fp)
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("tls fingerprint must be 64 hex chars (sha256 of the DER certificate)")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pin check in VerifyPeerCertificate
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no peer certificate")
			}
			sum := sha256.Sum256(raw[0])
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errors.New("certificate fingerprint mismatch")
			}
			return nil
		},
	}, nil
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

// BeaconReq is agent -> server on every poll cycle. Results no longer ride
// the beacon; they are pushed as soon as a task finishes.
type BeaconReq struct {
	Beacon Beacon `json:"beacon"`
	Wait   string `json:"wait,omitempty"`
}

// BeaconResp is server -> agent.
type BeaconResp struct {
	Tasks []Task `json:"tasks,omitempty"`
}

// ResultPush is agent -> server, sent out of band of the beacon so results
// are delivered the moment a task completes. The server acknowledges every
// task id it accepted; unacknowledged results stay queued in the agent.
type ResultPush struct {
	Results []Result `json:"results"`
}

type ResultPushResp struct {
	Ack []string `json:"ack,omitempty"`
}

type Ack struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// TMsg is one frame on a tunnel (TCP pivot or PTY session).
// Kind is "" or "data" for payload, "resize" for PTY window changes (cols,
// rows) and "close" for an explicit teardown. EOF signals a half-close.
type TMsg struct {
	TunnelID string `json:"t"`
	Kind     string `json:"k,omitempty"`
	Data     string `json:"d,omitempty"`
	Cols     int    `json:"c,omitempty"`
	Rows     int    `json:"r,omitempty"`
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
	AgentID string         `json:"agent_id"`
	Host    string         `json:"host"` // hostname, IP or the sentinel "pty"
	Port    int            `json:"port"`
	Args    map[string]any `json:"args,omitempty"`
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

// Args helpers used by the agent and operator.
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
		case int64:
			return int(n)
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
