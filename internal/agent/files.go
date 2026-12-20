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

const maxGet = 32 << 20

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
	if limit <= 0 || limit > maxGet {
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

func (a *Agent) modGet(args map[string]any) *proto.Result {
	path := proto.ArgString(args, "path")
	if path == "" {
		return &proto.Result{OK: false, Error: "get: path required"}
	}
	limit := proto.ArgInt(args, "max", maxGet)
	if limit <= 0 || limit > maxGet {
		limit = maxGet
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
	if fi.Size() > int64(limit) {
		return &proto.Result{OK: false, Error: fmt.Sprintf("get: %d bytes exceeds cap %d", fi.Size(), limit)}
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	sum := sha256.Sum256(data)
	return &proto.Result{OK: true, Data: map[string]any{
		"name": filepath.Base(path), "size": len(data), "sha256": hex.EncodeToString(sum[:]),
		"encoding": "base64", "data": base64.StdEncoding.EncodeToString(data),
	}}
}

func (a *Agent) modPut(args map[string]any) *proto.Result {
	path := proto.ArgString(args, "path")
	b64 := proto.ArgString(args, "data")
	if path == "" || b64 == "" {
		return &proto.Result{OK: false, Error: "put: path and data required"}
	}
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return &proto.Result{OK: false, Error: "put: bad base64"}
	}
	if len(data) > maxGet {
		return &proto.Result{OK: false, Error: "put: payload exceeds cap"}
	}
	mode := os.FileMode(0o644)
	if s := proto.ArgString(args, "mode"); s != "" {
		if n, err := strconv.ParseUint(s, 8, 32); err == nil {
			mode = os.FileMode(n)
		}
	}
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		path = filepath.Join(path, filepath.Base(proto.ArgString(args, "name")))
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".lt-*")
	if err != nil {
		return &proto.Result{OK: false, Error: err.Error()}
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return &proto.Result{OK: false, Error: err.Error()}
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return &proto.Result{OK: false, Error: err.Error()}
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		os.Remove(tmpName)
		return &proto.Result{OK: false, Error: err.Error()}
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return &proto.Result{OK: false, Error: err.Error()}
	}
	sum := sha256.Sum256(data)
	return &proto.Result{OK: true, Stdout: fmt.Sprintf("wrote %s (%d bytes)\n", path, len(data)), Data: map[string]any{
		"path": path, "size": len(data), "sha256": hex.EncodeToString(sum[:]),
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
