package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mrofcodyx/lowtide/internal/proto"
)

const (
	maxCat   = 8 << 20
	maxChunk = 1 << 20 // largest single get/putchunk payload
)

func (a *Agent) modLs(args map[string]any) *proto.Result {
	dir := proto.ArgString(args, "path")
	if dir == "" {
		dir = "."
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var b strings.Builder
	var list []map[string]any
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		name := e.Name()
		mode := lsMode(fi.Mode())
		extra := ""
		kind := "file"
		if fi.IsDir() {
			kind = "dir"
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			kind = "symlink"
			if tgt, err := os.Readlink(filepath.Join(dir, name)); err == nil {
				extra = " -> " + tgt
			}
		}
		fmt.Fprintf(&b, "%s %10d %s %s%s\n", mode, fi.Size(), fi.ModTime().Format("2006-01-02 15:04"), name, extra)
		list = append(list, map[string]any{
			"name": name, "type": kind, "size": fi.Size(),
			"mode": mode, "mtime": fi.ModTime().Format(time.RFC3339),
		})
	}
	return &proto.Result{OK: true, Stdout: b.String(), Data: map[string]any{"path": dir, "count": len(list), "entries": list}}
}

func (a *Agent) modCat(args map[string]any) *proto.Result {
	path := proto.ArgString(args, "path")
	if path == "" {
		return &proto.Result{OK: false, Error: "cat: path required"}
	}
	limit := proto.ArgInt(args, "max", 2<<20)
	if limit <= 0 || limit > maxCat {
		limit = 2 << 20
	}
	f, err := os.Open(path)
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	truncated := false
	if len(data) > limit {
		data = data[:limit]
		truncated = true
	}
	binary := bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data)
	if binary {
		return &proto.Result{OK: true, Stdout: fmt.Sprintf("[binary %d bytes; base64 held in data]\n", len(data)), Data: map[string]any{
			"encoding": "base64", "size": len(data), "data": base64.StdEncoding.EncodeToString(data), "truncated": truncated,
		}}
	}
	return &proto.Result{OK: true, Stdout: string(data), Data: map[string]any{"encoding": "text", "size": len(data), "truncated": truncated}}
}

// modGetMeta returns size, mode and whole-file sha256 so the operator can
// verify a chunked download.
func (a *Agent) modGetMeta(args map[string]any) *proto.Result {
	path := proto.ArgString(args, "path")
	if path == "" {
		return &proto.Result{OK: false, Error: "getmeta: path required"}
	}
	f, err := os.Open(path)
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	if fi.IsDir() {
		return &proto.Result{OK: false, Error: "getmeta: is a directory"}
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	return &proto.Result{OK: true, Data: map[string]any{
		"name": filepath.Base(path), "size": fi.Size(), "mode": lsMode(fi.Mode()),
		"mtime": fi.ModTime().Format(time.RFC3339), "sha256": hex.EncodeToString(h.Sum(nil)),
	}}
}

// modGet returns one chunk of a file: args path, offset, size (capped at
// 1 MiB). eof is true when the returned chunk reaches the end of the file.
func (a *Agent) modGet(args map[string]any) *proto.Result {
	path := proto.ArgString(args, "path")
	if path == "" {
		return &proto.Result{OK: false, Error: "get: path required"}
	}
	offset := int64(proto.ArgInt(args, "offset", 0))
	size := proto.ArgInt(args, "size", 512<<10)
	if size <= 0 || size > maxChunk {
		size = 512 << 10
	}
	if offset < 0 {
		return &proto.Result{OK: false, Error: "get: negative offset"}
	}
	f, err := os.Open(path)
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	if fi.IsDir() {
		return &proto.Result{OK: false, Error: "get: is a directory"}
	}
	total := fi.Size()
	if offset > total {
		return &proto.Result{OK: false, Error: "get: offset beyond end of file"}
	}
	buf := make([]byte, size)
	n, rerr := f.ReadAt(buf, offset)
	if rerr != nil && rerr != io.EOF {
		return &proto.Result{OK: false, Error: rerr.Error()}
	}
	eof := offset+int64(n) >= total
	return &proto.Result{OK: true, Data: map[string]any{
		"offset": offset, "n": n, "size": total, "eof": eof,
		"data": base64.StdEncoding.EncodeToString(buf[:n]),
	}}
}

// modPutChunk writes one chunk of an upload at offset into <path>.ltpart.
// start truncates the partial file; final fsyncs, chmods, hashes and renames
// it over the destination. args: path, name, offset, data, mode, start, final.
func (a *Agent) modPutChunk(args map[string]any) *proto.Result {
	path := proto.ArgString(args, "path")
	if path == "" {
		return &proto.Result{OK: false, Error: "putchunk: path required"}
	}
	name := proto.ArgString(args, "name")
	if name == "" {
		name = "upload.bin"
	}
	if strings.HasSuffix(path, "/") {
		path = filepath.Join(path, name)
	} else if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		path = filepath.Join(path, name)
	}
	b64 := proto.ArgString(args, "data")
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return &proto.Result{OK: false, Error: "putchunk: bad base64"}
	}
	if len(data) > maxChunk {
		return &proto.Result{OK: false, Error: fmt.Sprintf("putchunk: chunk %d exceeds 1 MiB", len(data))}
	}
	offset := int64(proto.ArgInt(args, "offset", 0))
	start := proto.ArgBool(args, "start")
	final := proto.ArgBool(args, "final")
	if offset < 0 {
		return &proto.Result{OK: false, Error: "putchunk: negative offset"}
	}
	mode := os.FileMode(0o644)
	if s := proto.ArgString(args, "mode"); s != "" {
		if n, err := strconv.ParseUint(s, 8, 32); err == nil {
			mode = os.FileMode(n)
		}
	}
	part := path + ".ltpart"
	flags := os.O_CREATE | os.O_WRONLY
	if start {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(part, flags, 0o600)
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	fail := func(err error) *proto.Result {
		f.Close()
		return &proto.Result{OK: false, Error: err.Error()}
	}
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if st.Size() != offset {
		return fail(fmt.Errorf("putchunk: offset %d does not match partial size %d", offset, st.Size()))
	}
	if _, err := f.WriteAt(data, offset); err != nil {
		return fail(err)
	}
	end := offset + int64(len(data))
	if !final {
		if err := f.Close(); err != nil {
			return &proto.Result{OK: false, Error: err.Error()}
		}
		return &proto.Result{OK: true, Data: map[string]any{"offset": end, "text": "ok", "finalized": false}}
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	if err := os.Chmod(part, mode); err != nil {
		os.Remove(part)
		return &proto.Result{OK: false, Error: err.Error()}
	}
	h := sha256.New()
	pf, err := os.Open(part)
	if err != nil {
		os.Remove(part)
		return &proto.Result{OK: false, Error: err.Error()}
	}
	if _, err := io.Copy(h, pf); err != nil {
		pf.Close()
		os.Remove(part)
		return &proto.Result{OK: false, Error: err.Error()}
	}
	pf.Close()
	if err := os.Rename(part, path); err != nil {
		os.Remove(part)
		return &proto.Result{OK: false, Error: err.Error()}
	}
	return &proto.Result{OK: true, Stdout: fmt.Sprintf("wrote %s (%d bytes)\n", path, end), Data: map[string]any{
		"path": path, "size": end, "sha256": hex.EncodeToString(h.Sum(nil)), "finalized": true,
	}}
}

func (a *Agent) modRm(args map[string]any) *proto.Result {
	path := proto.ArgString(args, "path")
	if path == "" {
		return &proto.Result{OK: false, Error: "rm: path required"}
	}
	if proto.ArgBool(args, "recursive") {
		if err := os.RemoveAll(path); err != nil {
			return &proto.Result{OK: false, Error: err.Error()}
		}
		return &proto.Result{OK: true, Stdout: "removed tree " + path + "\n"}
	}
	if err := os.Remove(path); err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	return &proto.Result{OK: true, Stdout: "removed " + path + "\n"}
}
