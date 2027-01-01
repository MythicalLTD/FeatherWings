package networkmanager

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	contractSchemaVersion = 1
	maxContractFileSize   = 12 << 20
)

// ContractStoreSaveError reports whether a failed save had already replaced the destination file.
type ContractStoreSaveError struct {
	Published bool
	Err       error
}

func (e *ContractStoreSaveError) Error() string {
	if e == nil || e.Err == nil {
		return "network contract save failed"
	}
	return e.Err.Error()
}

func (e *ContractStoreSaveError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type ContractStore interface {
	Load(context.Context) (Contract, error)
	Save(context.Context, Contract) error
}

type contractDocument struct {
	Version  int      `json:"version"`
	Contract Contract `json:"contract"`
}

// FileContractStore persists endpoint identity and protected ports with atomic replacement.
// The file contains no credentials and is created with mode 0600.
type FileContractStore struct {
	path string
	mu   sync.Mutex
}

func NewFileContractStore(path string) (*FileContractStore, error) {
	path = filepath.Clean(strings.TrimSpace(path))
	if path == "." || path == "" || !filepath.IsAbs(path) {
		return nil, fmt.Errorf("contract store path must be absolute")
	}
	return &FileContractStore{path: path}, nil
}

func (s *FileContractStore) Load(ctx context.Context) (Contract, error) {
	if s == nil {
		return Contract{}, fmt.Errorf("contract store is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return Contract{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Lstat(s.path)
	if os.IsNotExist(err) {
		return Contract{}, nil
	}
	if err != nil {
		return Contract{}, fmt.Errorf("stat network contract: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return Contract{}, fmt.Errorf("network contract must be a regular, non-symlink file")
	}
	if info.Size() > maxContractFileSize {
		return Contract{}, fmt.Errorf("network contract exceeds %d bytes", maxContractFileSize)
	}
	file, err := os.Open(s.path)
	if err != nil {
		return Contract{}, fmt.Errorf("open network contract: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxContractFileSize+1))
	if err != nil {
		return Contract{}, fmt.Errorf("read network contract: %w", err)
	}
	if len(data) > maxContractFileSize {
		return Contract{}, fmt.Errorf("network contract exceeds %d bytes", maxContractFileSize)
	}
	var document contractDocument
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return Contract{}, fmt.Errorf("decode network contract: %w", err)
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Contract{}, fmt.Errorf("network contract contains trailing data")
	}
	if len(document.Contract.FeatherProxyTopology) > 0 {
		var compact bytes.Buffer
		if err := json.Compact(&compact, document.Contract.FeatherProxyTopology); err != nil {
			return Contract{}, fmt.Errorf("compact stored FeatherProxy topology: %w", err)
		}
		document.Contract.FeatherProxyTopology = compact.Bytes()
	}
	if document.Version != contractSchemaVersion {
		return Contract{}, fmt.Errorf("unsupported network contract schema version %d", document.Version)
	}
	if err := ValidateContract(document.Contract); err != nil {
		return Contract{}, fmt.Errorf("stored network contract is invalid: %w", err)
	}
	return cloneContract(document.Contract), nil
}

func (s *FileContractStore) Save(ctx context.Context, contract Contract) error {
	if s == nil {
		return fmt.Errorf("contract store is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateContractStructure(contract); err != nil {
		return err
	}
	document := contractDocument{Version: contractSchemaVersion, Contract: cloneContract(contract)}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return fmt.Errorf("encode network contract: %w", err)
	}
	data := bytes.TrimSuffix(encoded.Bytes(), []byte("\n"))
	if len(document.Contract.FeatherProxyTopology) > maxFeatherProxyTopologySize {
		return fmt.Errorf("FeatherProxy topology exceeds %d bytes after serialization", maxFeatherProxyTopologySize)
	}
	if len(data) > maxContractFileSize {
		return fmt.Errorf("network contract exceeds %d bytes", maxContractFileSize)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	directory := filepath.Dir(s.path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create network contract directory: %w", err)
	}
	if info, err := os.Lstat(s.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("network contract must be a regular, non-symlink file")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect network contract: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".network-contract-*")
	if err != nil {
		return fmt.Errorf("create temporary network contract: %w", err)
	}
	temporaryPath := temporary.Name()
	cleanup := func() { _ = os.Remove(temporaryPath) }
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		cleanup()
		return fmt.Errorf("secure temporary network contract: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		cleanup()
		return fmt.Errorf("write network contract: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		cleanup()
		return fmt.Errorf("sync network contract: %w", err)
	}
	if err := temporary.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close network contract: %w", err)
	}
	if err := ctx.Err(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(temporaryPath, s.path); err != nil {
		cleanup()
		return fmt.Errorf("replace network contract: %w", err)
	}
	dir, err := os.Open(directory)
	if err != nil {
		return &ContractStoreSaveError{Published: true, Err: fmt.Errorf("open network contract directory after replacement: %w", err)}
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return &ContractStoreSaveError{Published: true, Err: fmt.Errorf("sync network contract directory after replacement: %w", err)}
	}
	return nil
}

func cloneManagedForwardingPolicy(policy *ManagedForwardingPolicy) *ManagedForwardingPolicy {
	if policy == nil {
		return nil
	}
	cloned := &ManagedForwardingPolicy{}
	if policy.IPv4 != nil {
		value := *policy.IPv4
		cloned.IPv4 = &value
	}
	if policy.IPv6 != nil {
		value := *policy.IPv6
		cloned.IPv6 = &value
	}
	return cloned
}

func cloneManagedDockerNetworks(networks []ManagedDockerNetwork) []ManagedDockerNetwork {
	out := append([]ManagedDockerNetwork(nil), networks...)
	for i := range out {
		out[i].Options = cloneStringMap(out[i].Options)
		out[i].Labels = cloneStringMap(out[i].Labels)
		out[i].IPAMOptions = cloneStringMap(out[i].IPAMOptions)
		out[i].IPAM = append([]ManagedDockerIPAMConfig(nil), out[i].IPAM...)
	}
	return out
}

func cloneStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func cloneContract(contract Contract) Contract {
	reservations := append([]Reservation(nil), contract.Reservations...)
	for i := range reservations {
		reservations[i].ResolvedAddresses = append([]string(nil), reservations[i].ResolvedAddresses...)
	}
	dockerNetworks := cloneManagedDockerNetworks(contract.ManagedDockerNetworks)
	dockerAttachments := append([]ManagedDockerAttachment(nil), contract.ManagedDockerAttachments...)
	cloned := Contract{Reservations: reservations, Endpoints: append([]Endpoint(nil), contract.Endpoints...), ManagedLinks: append([]ManagedLink(nil), contract.ManagedLinks...), ManagedAddresses: append([]ManagedAddress(nil), contract.ManagedAddresses...), ManagedRoutes: append([]ManagedRoute(nil), contract.ManagedRoutes...), ManagedRules: append([]ManagedRule(nil), contract.ManagedRules...), FailoverGroups: append([]ManagedFailoverGroup(nil), contract.FailoverGroups...), ManagedDockerNetworks: dockerNetworks, ManagedDockerAttachments: dockerAttachments, ManagedFirewallRules: append([]ManagedFirewallRule(nil), contract.ManagedFirewallRules...), ManagedNATRules: append([]ManagedNATRule(nil), contract.ManagedNATRules...), ManagedSNATRules: append([]ManagedSNATRule(nil), contract.ManagedSNATRules...), ManagedDNSRecords: append([]ManagedDNSRecord(nil), contract.ManagedDNSRecords...), ManagedForwarding: cloneManagedForwardingPolicy(contract.ManagedForwarding), FeatherProxyTopology: append([]byte(nil), contract.FeatherProxyTopology...), allowedRemovals: append([]string(nil), contract.allowedRemovals...), validatedTopology: contract.validatedTopology}
	return cloned
}