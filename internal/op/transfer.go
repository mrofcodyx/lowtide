package op

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

const transferChunk = 512 * 1024

// getFile downloads a file in 512 KiB chunks and verifies the whole-file
// sha256 reported by the agent before renaming the partial file into place.
func (s *session) getFile(remote, local string) error {
	metaRes, err := s.task("getmeta", map[string]any{"path": remote}, 30*time.Second)
	if err != nil {
		return err
	}
	if metaRes.Error != "" {
		return fmt.Errorf("%s", metaRes.Error)
	}
	size := int64(proto.ArgInt(metaRes.Data, "size", 0))
	wantSha := proto.ArgString(metaRes.Data, "sha256")
	tmp := local + ".ltpart"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	h := sha256.New()
	var off int64
	for {
		res, err := s.task("get", map[string]any{"path": remote, "offset": float64(off), "size": transferChunk}, 90*time.Second)
		if err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
		if res.Error != "" {
			f.Close()
			os.Remove(tmp)
			return fmt.Errorf("%s", res.Error)
		}
		data, derr := base64.StdEncoding.DecodeString(proto.ArgString(res.Data, "data"))
		if derr != nil {
			f.Close()
			os.Remove(tmp)
			return fmt.Errorf("bad chunk encoding")
		}
		if len(data) > 0 {
			if _, werr := f.Write(data); werr != nil {
				f.Close()
				os.Remove(tmp)
				return werr
			}
			h.Write(data)
			off += int64(len(data))
		}
		if proto.ArgBool(res.Data, "eof") {
			break
		}
		if len(data) == 0 {
			f.Close()
			os.Remove(tmp)
			return fmt.Errorf("empty chunk before end of file")
		}
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	gotSha := hex.EncodeToString(h.Sum(nil))
	if off != size {
		os.Remove(tmp)
		return fmt.Errorf("size mismatch: received %d of %d", off, size)
	}
	if wantSha != "" && gotSha != wantSha {
		os.Remove(tmp)
		return fmt.Errorf("sha256 mismatch: received %s, agent %s", gotSha, wantSha)
	}
	if err := os.Rename(tmp, local); err != nil {
		os.Remove(tmp)
		return err
	}
	fmt.Printf("saved %s (%d bytes, sha256 %s)\n", local, off, gotSha[:16]+"...")
	return nil
}

// putFile uploads a file in 512 KiB chunks through <remote>.ltpart and lets
// the agent verify, chmod and rename it on the final chunk.
func (s *session) putFile(local, remote, mode string) error {
	f, err := os.Open(local)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%s is a directory", local)
	}
	size := fi.Size()
	name := filepath.Base(local)
	h := sha256.New()
	var off int64
	first := true
	chunk := make([]byte, transferChunk)
	send := func(data []byte, final bool) (proto.Result, error) {
		args := map[string]any{
			"path": remote, "name": name, "offset": float64(off),
			"data": base64.StdEncoding.EncodeToString(data), "mode": mode,
			"start": first, "final": final,
		}
		return s.task("putchunk", args, 90*time.Second)
	}
	if size == 0 {
		res, err := send(nil, true)
		if err != nil {
			return err
		}
		if res.Error != "" {
			return fmt.Errorf("%s", res.Error)
		}
		fmt.Printf("uploaded %s (0 bytes)\n", remote)
		return nil
	}
	for {
		n, rerr := io.ReadFull(f, chunk)
		if n > 0 {
			h.Write(chunk[:n])
			final := off+int64(n) >= size
			res, err := send(chunk[:n], final)
			if err != nil {
				return err
			}
			if res.Error != "" {
				return fmt.Errorf("%s", res.Error)
			}
			if final {
				want := hex.EncodeToString(h.Sum(nil))
				got := proto.ArgString(res.Data, "sha256")
				if got != "" && got != want {
					return fmt.Errorf("sha256 mismatch: agent %s, local %s", got, want)
				}
				fmt.Printf("uploaded %s (%d bytes, sha256 %s)\n", remote, off+int64(n), want[:16]+"...")
				return nil
			}
			off += int64(n)
			first = false
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return fmt.Errorf("unexpected end of local file after %d of %d bytes", off, size)
}
