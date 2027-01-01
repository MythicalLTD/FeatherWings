package networkmanager

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// LoadOrCreateNodeIdentity returns a stable, private identity for this Wings
// installation. It namespaces provider-side ownership across nodes sharing a DNS zone.
func LoadOrCreateNodeIdentity(path string) (string, error) {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "." || path == "" { return "", fmt.Errorf("node identity path is empty") }
	if !filepath.IsAbs(path) {
		absolute, err := filepath.Abs(path)
		if err != nil { return "", fmt.Errorf("resolve node identity path: %w", err) }
		path = absolute
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil { return "", fmt.Errorf("create node identity directory: %w", err) }
	if identity, err := readNodeIdentity(path); err == nil { return identity, nil } else if !os.IsNotExist(err) { return "", err }
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil { return "", fmt.Errorf("generate node identity: %w", err) }
	identity := hex.EncodeToString(raw[:])
	file, err := os.CreateTemp(dir, ".node-identity-*")
	if err != nil { return "", fmt.Errorf("create temporary node identity: %w", err) }
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil { _ = file.Close(); return "", fmt.Errorf("set node identity permissions: %w", err) }
	if _, err := file.WriteString(identity + "\n"); err != nil { _ = file.Close(); return "", fmt.Errorf("write node identity: %w", err) }
	if err := file.Sync(); err != nil { _ = file.Close(); return "", fmt.Errorf("sync node identity: %w", err) }
	if err := file.Close(); err != nil { return "", fmt.Errorf("close node identity: %w", err) }
	if err := os.Link(tempPath, path); err != nil {
		if os.IsExist(err) { return readNodeIdentity(path) }
		return "", fmt.Errorf("publish node identity atomically: %w", err)
	}
	if runtime.GOOS != "windows" {
		directory, err := os.Open(dir)
		if err != nil { return "", fmt.Errorf("open node identity directory: %w", err) }
		defer directory.Close()
		if err := directory.Sync(); err != nil { return "", fmt.Errorf("sync node identity directory: %w", err) }
	}
	return identity, nil
}

func readNodeIdentity(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil { return "", err }
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() { return "", fmt.Errorf("node identity must be a regular, non-symlink file") }
	data, err := os.ReadFile(path)
	if err != nil { return "", fmt.Errorf("read node identity: %w", err) }
	identity := strings.TrimSpace(string(data))
	if len(identity) != 32 { return "", fmt.Errorf("node identity file has an invalid value") }
	if _, err := hex.DecodeString(identity); err != nil { return "", fmt.Errorf("node identity file has an invalid value: %w", err) }
	return strings.ToLower(identity), nil
}
