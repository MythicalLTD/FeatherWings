package networkmanager

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeDNSProvider struct {
	records []DNSProviderRecord
	nextID  int
}

func (f *fakeDNSProvider) List(_ context.Context, name, recordType string) ([]DNSProviderRecord, error) {
	out := make([]DNSProviderRecord, 0)
	for _, record := range f.records {
		if record.Name == name && record.Type == recordType {
			out = append(out, record)
		}
	}
	return out, nil
}

func (f *fakeDNSProvider) Create(_ context.Context, record ManagedDNSRecord, comment string) (DNSProviderRecord, error) {
	f.nextID++
	created := DNSProviderRecord{ID: fmt.Sprintf("provider-%d", f.nextID), Name: record.Name, Type: record.Type, Content: record.Content, TTL: record.TTL, Proxied: record.Proxied, Comment: comment}
	f.records = append(f.records, created)
	return created, nil
}

func (f *fakeDNSProvider) Update(_ context.Context, id string, record ManagedDNSRecord, comment string) (DNSProviderRecord, error) {
	for i := range f.records {
		if f.records[i].ID == id {
			f.records[i] = DNSProviderRecord{ID: id, Name: record.Name, Type: record.Type, Content: record.Content, TTL: record.TTL, Proxied: record.Proxied, Comment: comment}
			return f.records[i], nil
		}
	}
	return DNSProviderRecord{}, fmt.Errorf("record %s not found", id)
}

func (f *fakeDNSProvider) Delete(_ context.Context, id string) error {
	for i := range f.records {
		if f.records[i].ID == id {
			f.records = append(f.records[:i], f.records[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("record %s not found", id)
}

func TestDNSDriverCreateAndRollback(t *testing.T) {
	provider := &fakeDNSProvider{}
	driver := NewDNSDriver(provider)
	desired := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID: "panel", Name: "panel.example.com", Type: "A", Content: "203.0.113.10", TTL: 300}}}
	plan, err := driver.Plan(context.Background(), Contract{}, desired)
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.Preflight(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	token, err := driver.Apply(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.HealthCheck(context.Background(), desired); err != nil {
		t.Fatal(err)
	}
	if len(provider.records) != 1 {
		t.Fatalf("expected one DNS record, got %d", len(provider.records))
	}
	if err := driver.Rollback(context.Background(), plan, token); err != nil {
		t.Fatal(err)
	}
	if len(provider.records) != 0 {
		t.Fatalf("expected rollback to remove created DNS record, got %#v", provider.records)
	}
}

func TestDNSDriverUpdateAndRollback(t *testing.T) {
	previous := ManagedDNSRecord{ID: "panel", Name: "panel.example.com", Type: "A", Content: "203.0.113.10", TTL: 300}
	provider := &fakeDNSProvider{records: []DNSProviderRecord{{ID: "cf-record-1", Name: previous.Name, Type: previous.Type, Content: previous.Content, TTL: previous.TTL, Comment: dnsOwnershipComment(previous.ID)}}}
	driver := NewDNSDriver(provider)
	desiredRecord := previous
	desiredRecord.Content = "203.0.113.20"
	previousContract := Contract{ManagedDNSRecords: []ManagedDNSRecord{previous}}
	desiredContract := Contract{ManagedDNSRecords: []ManagedDNSRecord{desiredRecord}}
	plan, err := driver.Plan(context.Background(), previousContract, desiredContract)
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.Preflight(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	token, err := driver.Apply(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.HealthCheck(context.Background(), desiredContract); err != nil {
		t.Fatal(err)
	}
	if err := driver.Rollback(context.Background(), plan, token); err != nil {
		t.Fatal(err)
	}
	if len(provider.records) != 1 || provider.records[0].Content != previous.Content {
		t.Fatalf("expected rollback to restore previous DNS content, got %#v", provider.records)
	}
}

func TestDNSDriverRefusesUnownedRecordCollision(t *testing.T) {
	provider := &fakeDNSProvider{records: []DNSProviderRecord{{ID: "manual", Name: "panel.example.com", Type: "A", Content: "203.0.113.5", TTL: 300}}}
	driver := NewDNSDriver(provider)
	desired := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID: "panel", Name: "panel.example.com", Type: "A", Content: "203.0.113.10", TTL: 300}}}
	if _, err := driver.Plan(context.Background(), Contract{}, desired); err == nil {
		t.Fatal("expected an unowned DNS record collision to be rejected")
	}
}

func TestManagedDNSRecordRequiresApprovalForChanges(t *testing.T) {
	previous := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID: "panel", Name: "panel.example.com", Type: "A", Content: "203.0.113.10", TTL: 300}}}
	desired := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID: "panel", Name: "panel.example.com", Type: "A", Content: "203.0.113.20", TTL: 300}}}
	if err := ValidateTransition(previous, desired, nil); err == nil {
		t.Fatal("expected DNS record change approval")
	}
	if err := ValidateTransition(previous, desired, []string{"dns:panel"}); err != nil {
		t.Fatalf("approved DNS record change rejected: %v", err)
	}
}

func TestManagedDNSRecordValidation(t *testing.T) {
	valid := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID: "panel", Name: "panel.example.com", Type: "A", Content: "203.0.113.10", TTL: 300}}}
	if err := ValidateContract(valid); err != nil {
		t.Fatalf("valid DNS record rejected: %v", err)
	}
	invalid := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID: "panel", Name: "panel.example.com", Type: "A", Content: "not-an-ip", TTL: 300}}}
	if err := ValidateContract(invalid); err == nil {
		t.Fatal("expected invalid A record rejection")
	}
}



func TestDNSRecoveryAcceptsRestoredRecordWithNewProviderID(t *testing.T) {
	provider := &fakeDNSProvider{records: []DNSProviderRecord{{
		ID:"provider-record-old",Name:"panel.example.com",Type:"A",Content:"203.0.113.10",TTL:300,
		Comment:dnsOwnershipComment("panel"),
	}}}
	driver := NewDNSDriver(provider)
	previous := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID:"panel",Name:"panel.example.com",Type:"A",Content:"203.0.113.10",TTL:300}}}
	desired := Contract{}
	plan, err := driver.Plan(context.Background(), previous, desired)
	if err != nil { t.Fatal(err) }
	provider.records[0].ID = "provider-record-restored"
	if err := driver.RecoveryCheckPlan(context.Background(), previous, plan); err != nil {
		t.Fatalf("restored DNS baseline with a new provider ID should be accepted: %v", err)
	}
}

func TestDNSDriverRollbackContinuesAfterUnownedConflict(t *testing.T) {
	provider := &fakeDNSProvider{}
	driver := NewDNSDriver(provider)
	desired := Contract{ManagedDNSRecords: []ManagedDNSRecord{
		{ID:"a-record", Name:"a.example.com", Type:"A", Content:"203.0.113.10", TTL:300},
		{ID:"b-record", Name:"b.example.com", Type:"A", Content:"203.0.113.20", TTL:300},
	}}
	plan, err := driver.Plan(context.Background(), Contract{}, desired)
	if err != nil { t.Fatal(err) }
	token, err := driver.Apply(context.Background(), plan)
	if err != nil { t.Fatal(err) }
	provider.records = append(provider.records, DNSProviderRecord{ID:"manual", Name:"a.example.com", Type:"A", Content:"203.0.113.99", TTL:300})
	if err := driver.Rollback(context.Background(), plan, token); err == nil { t.Fatal("expected the unowned collision to be reported") }
	for _, record := range provider.records {
		if record.ID == "b-record" || record.Name == "b.example.com" { t.Fatalf("independent DNS operation was not rolled back: %#v", provider.records) }
	}
	if len(provider.records) != 2 { t.Fatalf("expected only the conflicted managed record and unowned record to remain, got %#v", provider.records) }
}

func TestDNSDriverOwnershipIsNodeScopedAndCreateRollbackUsesExactMarker(t *testing.T) {
	const ownerA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const ownerB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	provider := &fakeDNSProvider{records: []DNSProviderRecord{{
		ID:"owned-by-a", Name:"panel.example.com", Type:"A", Content:"203.0.113.10", TTL:300,
		Comment:dnsOwnershipPrefix + ownerA + ":panel:original",
	}}}
	previous := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID:"panel", Name:"panel.example.com", Type:"A", Content:"203.0.113.10", TTL:300}}}
	desired := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID:"panel", Name:"panel.example.com", Type:"A", Content:"203.0.113.20", TTL:300}}}
	if _, err := NewDNSDriver(provider, ownerB).Plan(context.Background(), previous, desired); err == nil {
		t.Fatal("a second Wings node must not claim or modify another node's DNS record")
	}

	emptyProvider := &fakeDNSProvider{}
	driver := NewDNSDriver(emptyProvider, ownerA)
	createPlan, err := driver.Plan(context.Background(), Contract{}, Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID:"panel", Name:"panel.example.com", Type:"A", Content:"203.0.113.10", TTL:300}}})
	if err != nil { t.Fatal(err) }
	var planned dnsDriverPlan
	if err := json.Unmarshal(createPlan.Opaque, &planned); err != nil { t.Fatal(err) }
	if len(planned.Operations) != 1 || !strings.HasPrefix(planned.Operations[0].OwnershipComment, dnsOwnershipPrefix+ownerA+":panel:") {
		t.Fatalf("create plan has no node-scoped unique ownership marker: %#v", planned.Operations)
	}
	// Simulate an equivalent successor written by another operation after the
	// failed create. It has the same owner prefix but a different nonce.
	emptyProvider.records = append(emptyProvider.records, DNSProviderRecord{
		ID:"successor", Name:"panel.example.com", Type:"A", Content:"203.0.113.10", TTL:300,
		Comment:dnsOwnershipPrefix + ownerA + ":panel:successor",
	})
	if err := driver.Rollback(context.Background(), createPlan, RollbackToken(createPlan.Opaque)); err == nil {
		t.Fatal("rollback must refuse to delete a record without this operation's exact ownership marker")
	}
	if len(emptyProvider.records) != 1 || emptyProvider.records[0].ID != "successor" {
		t.Fatalf("rollback deleted a successor record it did not create: %#v", emptyProvider.records)
	}
}

func TestManagedTXTRecordAllowsUnderscoreOwnerLabels(t *testing.T) {
	contract := Contract{ManagedDNSRecords: []ManagedDNSRecord{{
		ID:"acme-challenge", Name:"_acme-challenge.example.com", Type:"TXT", Content:"challenge-token", TTL:300,
	}}}
	if err := ValidateContract(contract); err != nil { t.Fatalf("valid TXT owner name rejected: %v", err) }
	contract.ManagedDNSRecords[0].Type = "CNAME"
	contract.ManagedDNSRecords[0].Content = "_target.example.com"
	if err := ValidateContract(contract); err == nil { t.Fatal("CNAME target must retain hostname validation") }
}

func TestDNSDriverRollbackRefusesToOverwriteProviderDrift(t *testing.T) {
	provider := &fakeDNSProvider{}
	driver := NewDNSDriver(provider)
	desired := Contract{ManagedDNSRecords: []ManagedDNSRecord{{ID: "panel", Name: "panel.example.com", Type: "A", Content: "203.0.113.10", TTL: 300}}}
	plan, err := driver.Plan(context.Background(), Contract{}, desired)
	if err != nil {
		t.Fatal(err)
	}
	token, err := driver.Apply(context.Background(), plan)
	if err != nil {
		t.Fatal(err)
	}
	provider.records[0].Content = "203.0.113.99" // external drift after apply
	if err := driver.Rollback(context.Background(), plan, token); err == nil {
		t.Fatal("expected rollback to refuse overwriting an externally modified DNS record")
	}
	if provider.records[0].Content != "203.0.113.99" {
		t.Fatalf("rollback overwrote external provider state: %#v", provider.records[0])
	}
}


func TestCloudflareDNSProviderUsesDedicatedVerifiedTransport(t *testing.T) {
	original := http.DefaultTransport
	http.DefaultTransport = &http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS10}}
	defer func(){ http.DefaultTransport = original }()
	provider, err := NewCloudflareDNSProvider("api-token","zone-id",nil)
	if err != nil { t.Fatal(err) }
	transport, ok := provider.client.Transport.(*http.Transport)
	if !ok || transport == http.DefaultTransport || transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("Cloudflare DNS must use its own certificate-verifying transport")
	}
}

func TestCloudflareDNSProviderListPaginatesAndAuthenticates(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("unexpected authorization header: %q", r.Header.Get("Authorization"))
		}
		if r.URL.Query().Get("name") != "panel.example.com" || r.URL.Query().Get("type") != "A" || r.URL.Query().Get("per_page") != "100" {
			t.Errorf("unexpected DNS query: %s", r.URL.RawQuery)
		}
		page := r.URL.Query().Get("page")
		w.Header().Set("Content-Type", "application/json")
		if page == "1" {
			records := make([]DNSProviderRecord, 100)
			for i := range records {
				records[i] = DNSProviderRecord{ID: fmt.Sprintf("record-%d", i), Name: "panel.example.com", Type: "A", Content: "203.0.113.10", TTL: 300}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": records, "result_info": map[string]any{"total_pages": 2}})
			return
		}
		if page == "2" {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []DNSProviderRecord{{ID: "record-100", Name: "panel.example.com", Type: "A", Content: "203.0.113.10", TTL: 300}}, "result_info": map[string]any{"total_pages": 2}})
			return
		}
		t.Errorf("unexpected page %q", page)
	}))
	defer server.Close()
	provider, err := NewCloudflareDNSProvider("zone-id", "test-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	provider.baseURL = server.URL
	records, err := provider.List(context.Background(), "panel.example.com", "A")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 101 || requests.Load() != 2 {
		t.Fatalf("expected 101 records over two pages, got %d records and %d requests", len(records), requests)
	}
}

func TestCloudflareDNSProviderRejectsAPIErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"authentication error"}],"result":null}`))
	}))
	defer server.Close()
	provider, err := NewCloudflareDNSProvider("zone-id", "bad-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	provider.baseURL = server.URL
	if _, err := provider.List(context.Background(), "panel.example.com", "A"); err == nil {
		t.Fatal("expected Cloudflare API authorization error")
	}
}