package networkmanager

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const cloudflareDNSAPI = "https://api.cloudflare.com/client/v4"
const dnsOwnershipPrefix = "featherwings-network-manager:"

type ManagedDNSRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl,omitempty"`
	Proxied bool   `json:"proxied,omitempty"`
}

type DNSProviderRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment,omitempty"`
}

type DNSRecordProvider interface {
	List(context.Context, string, string) ([]DNSProviderRecord, error)
	Create(context.Context, ManagedDNSRecord, string) (DNSProviderRecord, error)
	Update(context.Context, string, ManagedDNSRecord, string) (DNSProviderRecord, error)
	Delete(context.Context, string) error
}

type CloudflareDNSProvider struct {
	zoneID  string
	token   string
	client  *http.Client
	baseURL string
}

func NewCloudflareDNSProvider(zoneID, token string, client *http.Client) (*CloudflareDNSProvider, error) {
	zoneID = strings.TrimSpace(zoneID)
	token = strings.TrimSpace(token)
	if zoneID == "" || token == "" {
		return nil, fmt.Errorf("Cloudflare DNS requires both zone_id and api_token")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	}
	return &CloudflareDNSProvider{zoneID: zoneID, token: token, client: client, baseURL: cloudflareDNSAPI}, nil
}

type cloudflareDNSResponse struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

type cloudflareDNSRecordInput struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment"`
}

func (p *CloudflareDNSProvider) request(ctx context.Context, method, path string, query url.Values, body any, result any, resultInfo *struct {
	TotalPages int `json:"total_pages"`
}) error {
	if p == nil || p.client == nil {
		return fmt.Errorf("Cloudflare DNS provider is not initialized")
	}
	endpoint := strings.TrimRight(p.baseURL, "/") + "/zones/" + url.PathEscape(p.zoneID) + "/dns_records" + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode Cloudflare DNS request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return fmt.Errorf("create Cloudflare DNS request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare DNS request failed: %w", err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read Cloudflare DNS response: %w", err)
	}
	var envelope cloudflareDNSResponse
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return fmt.Errorf("decode Cloudflare DNS response (HTTP %d): %w", response.StatusCode, err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || !envelope.Success {
		messages := make([]string, 0, len(envelope.Errors))
		for _, item := range envelope.Errors {
			messages = append(messages, item.Message)
		}
		return fmt.Errorf("Cloudflare DNS API returned HTTP %d: %s", response.StatusCode, strings.Join(messages, "; "))
	}
	if result != nil && len(envelope.Result) > 0 {
		if err := json.Unmarshal(envelope.Result, result); err != nil {
			return fmt.Errorf("decode Cloudflare DNS result: %w", err)
		}
	}
	if resultInfo != nil {
		resultInfo.TotalPages = envelope.ResultInfo.TotalPages
	}
	return nil
}

func (p *CloudflareDNSProvider) List(ctx context.Context, name, recordType string) ([]DNSProviderRecord, error) {
	const pageSize = 100
	const maxPages = 100
	all := make([]DNSProviderRecord, 0)
	for page := 1; page <= maxPages; page++ {
		query := url.Values{
			"name": {name}, "type": {recordType},
			"per_page": {fmt.Sprint(pageSize)}, "page": {fmt.Sprint(page)},
		}
		var records []DNSProviderRecord
		var info struct {
			TotalPages int `json:"total_pages"`
		}
		if err := p.request(ctx, http.MethodGet, "", query, nil, &records, &info); err != nil {
			return nil, err
		}
		all = append(all, records...)
		if len(all) > pageSize*maxPages {
			return nil, fmt.Errorf("Cloudflare DNS lookup for %s %s exceeded the 10000-record safety limit", recordType, name)
		}
		if info.TotalPages > 0 {
			if page >= info.TotalPages {
				return all, nil
			}
			continue
		}
		if len(records) < pageSize {
			return all, nil
		}
	}
	return nil, fmt.Errorf("Cloudflare DNS lookup for %s %s exceeded the 100-page safety limit", recordType, name)
}

func (p *CloudflareDNSProvider) Create(ctx context.Context, record ManagedDNSRecord, comment string) (DNSProviderRecord, error) {
	input := cloudflareDNSRecordInput{Type: record.Type, Name: record.Name, Content: record.Content, TTL: record.TTL, Proxied: record.Proxied, Comment: comment}
	var created DNSProviderRecord
	if err := p.request(ctx, http.MethodPost, "", nil, input, &created, nil); err != nil {
		return DNSProviderRecord{}, err
	}
	return created, nil
}

func (p *CloudflareDNSProvider) Update(ctx context.Context, id string, record ManagedDNSRecord, comment string) (DNSProviderRecord, error) {
	input := cloudflareDNSRecordInput{Type: record.Type, Name: record.Name, Content: record.Content, TTL: record.TTL, Proxied: record.Proxied, Comment: comment}
	var updated DNSProviderRecord
	if err := p.request(ctx, http.MethodPut, "/"+url.PathEscape(id), nil, input, &updated, nil); err != nil {
		return DNSProviderRecord{}, err
	}
	return updated, nil
}

func (p *CloudflareDNSProvider) Delete(ctx context.Context, id string) error {
	return p.request(ctx, http.MethodDelete, "/"+url.PathEscape(id), nil, nil, nil, nil)
}

type dnsOperation struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	Before *DNSProviderRecord `json:"before,omitempty"`
	Desired *ManagedDNSRecord `json:"desired,omitempty"`
	OwnershipComment string `json:"ownership_comment,omitempty"`
}

type dnsDriverPlan struct {
	Operations []dnsOperation `json:"operations,omitempty"`
}

type DNSDriver struct {
	provider DNSRecordProvider
	ownerID string
}

func NewDNSDriver(provider DNSRecordProvider, ownerIDs ...string) *DNSDriver {
	ownerID := "legacy"
	if len(ownerIDs) > 0 && strings.TrimSpace(ownerIDs[0]) != "" { ownerID = strings.TrimSpace(ownerIDs[0]) }
	return &DNSDriver{provider: provider, ownerID: ownerID}
}
func (d *DNSDriver) Name() string                        { return "dns-provider" }

func (d *DNSDriver) Plan(ctx context.Context, previous, desired Contract) (DriverPlan, error) {
	if len(previous.ManagedDNSRecords) == 0 && len(desired.ManagedDNSRecords) == 0 {
		return DriverPlan{Driver: d.Name()}, nil
	}
	if d == nil || d.provider == nil {
		return DriverPlan{}, fmt.Errorf("managed DNS records require a configured DNS provider")
	}
	oldRecords := make(map[string]ManagedDNSRecord, len(previous.ManagedDNSRecords))
	newRecords := make(map[string]ManagedDNSRecord, len(desired.ManagedDNSRecords))
	ids := make(map[string]struct{}, len(oldRecords)+len(newRecords))
	for _, record := range previous.ManagedDNSRecords {
		oldRecords[record.ID] = record
		ids[record.ID] = struct{}{}
	}
	for _, record := range desired.ManagedDNSRecords {
		newRecords[record.ID] = record
		ids[record.ID] = struct{}{}
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	state := dnsDriverPlan{Operations: []dnsOperation{}}
	changes := []Change{}
	for _, id := range ordered {
		old, hadOld := oldRecords[id]
		next, hasNext := newRecords[id]
		selected := next
		if !hasNext {
			selected = old
		}
		live, err := d.provider.List(ctx, selected.Name, selected.Type)
		if err != nil {
			return DriverPlan{}, fmt.Errorf("inspect DNS record %s: %w", id, err)
		}
		owned := d.ownedDNSRecords(live, id)
		if len(owned) > 1 || (len(owned) == 1 && len(live) != 1) {
			return DriverPlan{}, fmt.Errorf("DNS record %q has duplicate provider records; refusing to manage an ambiguous name/type", id)
		}
		if hadOld && !hasNext && len(owned) == 0 {
			return DriverPlan{}, fmt.Errorf("managed DNS record %q is missing from the provider; refusing implicit repair", id)
		}
		if len(owned) == 0 && len(live) > 0 {
			return DriverPlan{}, fmt.Errorf("DNS name %s %s already exists but is not owned by FeatherWings", selected.Type, selected.Name)
		}
		var before *DNSProviderRecord
		if len(owned) == 1 {
			copy := owned[0]
			before = &copy
		}
		if hadOld && (before == nil || !sameDNSProviderRecord(*before, old, before.Comment)) {
			return DriverPlan{}, fmt.Errorf("managed DNS record %q has drifted from the previous contract; refusing implicit repair", id)
		}
		if !hasNext {
			if before != nil {
				state.Operations = append(state.Operations, dnsOperation{ID: id, Name: selected.Name, Type: selected.Type, Before: before})
				changes = append(changes, Change{Resource: "dns:" + id, Action: "delete", Risk: "high"})
			}
			continue
		}
		if before == nil || !sameDNSProviderRecord(*before, next, before.Comment) {
			ownershipComment := ""
			if before != nil { ownershipComment = before.Comment } else {
				var commentErr error
				ownershipComment, commentErr = d.newOwnershipComment(id)
				if commentErr != nil { return DriverPlan{}, fmt.Errorf("generate DNS ownership marker for %s: %w", id, commentErr) }
			}
			state.Operations = append(state.Operations, dnsOperation{ID: id, Name: next.Name, Type: next.Type, Before: before, Desired: &next, OwnershipComment: ownershipComment})
			action := "create"
			if before != nil {
				action = "update"
			}
			changes = append(changes, Change{Resource: "dns:" + id, Action: action, Risk: "high"})
		}
	}
	opaque, err := json.Marshal(state)
	if err != nil {
		return DriverPlan{}, fmt.Errorf("encode DNS plan: %w", err)
	}
	return DriverPlan{Driver: d.Name(), Changes: changes, Opaque: opaque}, nil
}

func (d *DNSDriver) Preflight(ctx context.Context, plan DriverPlan) error {
	if len(plan.Changes) == 0 {
		return nil
	}
	if d == nil || d.provider == nil {
		return fmt.Errorf("managed DNS records require a configured DNS provider")
	}
	var state dnsDriverPlan
	if err := json.Unmarshal(plan.Opaque, &state); err != nil {
		return fmt.Errorf("decode DNS plan: %w", err)
	}
	for _, operation := range state.Operations {
		live, err := d.provider.List(ctx, operation.Name, operation.Type)
		if err != nil {
			return err
		}
		owned := d.ownedDNSRecords(live, operation.ID)
		if len(owned) > 1 || (len(owned) == 1 && len(live) != 1) {
			return fmt.Errorf("DNS record %q has duplicate provider records", operation.ID)
		}
		if operation.Before == nil {
			if len(live) != 0 {
				return fmt.Errorf("DNS record %q appeared after preflight", operation.ID)
			}
		} else if len(owned) != 1 || !sameDNSProviderSnapshot(owned[0], *operation.Before) {
			return fmt.Errorf("DNS record %q changed after the network plan was prepared", operation.ID)
		}
	}
	return nil
}

func (d *DNSDriver) Apply(ctx context.Context, plan DriverPlan) (RollbackToken, error) {
	if len(plan.Changes) == 0 {
		return nil, nil
	}
	var state dnsDriverPlan
	if err := json.Unmarshal(plan.Opaque, &state); err != nil {
		return nil, fmt.Errorf("decode DNS plan: %w", err)
	}
	token, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("encode DNS rollback token: %w", err)
	}
	for _, operation := range state.Operations {
		live, inspectErr := d.provider.List(ctx, operation.Name, operation.Type)
		if inspectErr != nil {
			return RollbackToken(token), inspectErr
		}
		owned := d.ownedDNSRecords(live, operation.ID)
		if operation.Before == nil {
			if len(live) != 0 {
				return RollbackToken(token), fmt.Errorf("DNS record %q appeared after preflight", operation.ID)
			}
		} else if len(owned) != 1 || len(live) != 1 || !sameDNSProviderSnapshot(owned[0], *operation.Before) {
			return RollbackToken(token), fmt.Errorf("DNS record %q changed after preflight", operation.ID)
		}
		comment := operation.OwnershipComment
		if operation.Before != nil { comment = operation.Before.Comment }
		if comment == "" { return RollbackToken(token), fmt.Errorf("DNS record %q has no transaction ownership marker", operation.ID) }
		if operation.Desired == nil {
			if operation.Before != nil {
				if err := d.provider.Delete(ctx, operation.Before.ID); err != nil {
					return RollbackToken(token), fmt.Errorf("delete DNS record %q: %w", operation.ID, err)
				}
			}
			continue
		}
		if operation.Before == nil {
			if _, err := d.provider.Create(ctx, *operation.Desired, comment); err != nil {
				return RollbackToken(token), fmt.Errorf("create DNS record %q: %w", operation.ID, err)
			}
		} else {
			if _, err := d.provider.Update(ctx, operation.Before.ID, *operation.Desired, comment); err != nil {
				return RollbackToken(token), fmt.Errorf("update DNS record %q: %w", operation.ID, err)
			}
		}
	}
	return RollbackToken(token), nil
}

func (d *DNSDriver) HealthCheck(ctx context.Context, desired Contract) error {
	if len(desired.ManagedDNSRecords) == 0 {
		return nil
	}
	if d == nil || d.provider == nil {
		return fmt.Errorf("managed DNS records require a configured DNS provider")
	}
	for _, record := range desired.ManagedDNSRecords {
		live, err := d.provider.List(ctx, record.Name, record.Type)
		if err != nil {
			return err
		}
		owned := d.ownedDNSRecords(live, record.ID)
		if len(owned) != 1 || len(live) != 1 || !sameDNSProviderRecord(owned[0], record, owned[0].Comment) {
			return fmt.Errorf("DNS record %q does not match the managed contract", record.ID)
		}
	}
	return nil
}

// RecoveryCheckPlan verifies the provider has returned to the exact
// provider-side baseline captured before the interrupted transaction began.
func (d *DNSDriver) RecoveryCheckPlan(ctx context.Context, previous Contract, plan DriverPlan) error {
	if err := d.HealthCheck(ctx, previous); err != nil {
		return err
	}
	if len(plan.Changes) == 0 {
		return nil
	}
	if d == nil || d.provider == nil {
		return fmt.Errorf("managed DNS records require a configured DNS provider")
	}
	var state dnsDriverPlan
	if err := json.Unmarshal(plan.Opaque, &state); err != nil {
		return fmt.Errorf("decode DNS recovery plan: %w", err)
	}
	for _, operation := range state.Operations {
		live, err := d.provider.List(ctx, operation.Name, operation.Type)
		if err != nil {
			return err
		}
		owned := d.ownedDNSRecords(live, operation.ID)
		if operation.Before == nil {
			if len(live) != 0 || len(owned) != 0 {
				return fmt.Errorf("DNS record %q created by the interrupted transaction is still present", operation.ID)
			}
			continue
		}
		previous := ManagedDNSRecord{ID: operation.ID, Name: operation.Before.Name, Type: operation.Before.Type, Content: operation.Before.Content, TTL: operation.Before.TTL, Proxied: operation.Before.Proxied}
		if len(live) != 1 || len(owned) != 1 || !sameDNSProviderRecord(owned[0], previous, operation.Before.Comment) {
			return fmt.Errorf("DNS record %q has not returned to its captured provider baseline", operation.ID)
		}
	}
	return nil
}

func (d *DNSDriver) HealthCheckPlan(ctx context.Context, desired Contract, plan DriverPlan) error {
	if err := d.HealthCheck(ctx, desired); err != nil {
		return err
	}
	if len(plan.Changes) == 0 {
		return nil
	}
	var state dnsDriverPlan
	if err := json.Unmarshal(plan.Opaque, &state); err != nil {
		return fmt.Errorf("decode DNS recovery plan: %w", err)
	}
	for _, operation := range state.Operations {
		if operation.Desired != nil {
			continue
		}
		live, err := d.provider.List(ctx, operation.Name, operation.Type)
		if err != nil {
			return err
		}
		if len(d.ownedDNSRecords(live, operation.ID)) != 0 {
			return fmt.Errorf("removed DNS record %q is still present after transaction", operation.ID)
		}
	}
	return nil
}

func (d *DNSDriver) Rollback(ctx context.Context, _ DriverPlan, token RollbackToken) error {
	if len(token) == 0 { return nil }
	if d == nil || d.provider == nil { return fmt.Errorf("managed DNS records require a configured DNS provider") }
	var state dnsDriverPlan
	if err := json.Unmarshal(token, &state); err != nil { return fmt.Errorf("decode DNS rollback token: %w", err) }
	var rollbackErrors []error
	for i := len(state.Operations)-1; i >= 0; i-- {
		op := state.Operations[i]
		live, err := d.provider.List(ctx, op.Name, op.Type)
		if err != nil { rollbackErrors = append(rollbackErrors, fmt.Errorf("inspect DNS record %q during rollback: %w", op.ID, err)); continue }
		owned := d.ownedDNSRecords(live, op.ID)
		if len(owned) > 1 || (len(owned) == 1 && len(live) != 1) {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("cannot roll back DNS record %q: duplicate provider records exist", op.ID)); continue
		}
		if op.Before == nil {
			if len(live) > 1 {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("cannot roll back newly created DNS record %q: name/type is ambiguous", op.ID)); continue
			}
			if len(owned) == 1 {
				if op.OwnershipComment == "" || owned[0].Comment != op.OwnershipComment || op.Desired == nil || !sameDNSProviderRecord(owned[0], *op.Desired, op.OwnershipComment) {
					rollbackErrors = append(rollbackErrors, fmt.Errorf("cannot remove DNS record %q during rollback because it drifted after apply", op.ID)); continue
				}
				if err := d.provider.Delete(ctx, owned[0].ID); err != nil {
					rollbackErrors = append(rollbackErrors, fmt.Errorf("remove newly created DNS record %q during rollback: %w", op.ID, err))
				}
			} else if len(live) != 0 {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("cannot roll back DNS record %q: an unowned record now occupies its name and type", op.ID))
			}
			continue
		}
		previous := ManagedDNSRecord{ID: op.ID, Name: op.Before.Name, Type: op.Before.Type, Content: op.Before.Content, TTL: op.Before.TTL, Proxied: op.Before.Proxied}
		if len(owned) == 0 {
			if len(live) != 0 {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("cannot restore DNS record %q because an unowned record now occupies its name and type", op.ID)); continue
			}
			if op.Before.Comment == "" { rollbackErrors = append(rollbackErrors, fmt.Errorf("cannot restore DNS record %q: captured ownership marker is missing", op.ID)); continue }
			if _, err := d.provider.Create(ctx, previous, op.Before.Comment); err != nil {
				rollbackErrors = append(rollbackErrors, fmt.Errorf("restore deleted DNS record %q: %w", op.ID, err))
			}
			continue
		}
		if sameDNSProviderSnapshot(owned[0], *op.Before) { continue }
		if op.Desired == nil || !sameDNSProviderRecord(owned[0], *op.Desired, op.Before.Comment) {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("cannot restore DNS record %q: provider state drifted after apply", op.ID)); continue
		}
		if _, err := d.provider.Update(ctx, owned[0].ID, previous, op.Before.Comment); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore DNS record %q: %w", op.ID, err))
		}
	}
	return errors.Join(rollbackErrors...)
}
func (d *DNSDriver) ownershipPrefix(id string) string {
	if d == nil || d.ownerID == "" || d.ownerID == "legacy" { return dnsOwnershipComment(id) }
	return dnsOwnershipPrefix + d.ownerID + ":" + id + ":"
}
func (d *DNSDriver) ownedDNSRecords(records []DNSProviderRecord, id string) []DNSProviderRecord {
	prefix := d.ownershipPrefix(id)
	out := make([]DNSProviderRecord, 0, 1)
	for _, record := range records {
		owned := strings.HasPrefix(record.Comment, prefix)
		if d == nil || d.ownerID == "" || d.ownerID == "legacy" {
			legacy := dnsOwnershipComment(id)
			owned = record.Comment == legacy || strings.HasPrefix(record.Comment, legacy+":")
		}
		if owned { out = append(out, record) }
	}
	return out
}
func (d *DNSDriver) newOwnershipComment(id string) (string, error) {
	if d == nil || d.ownerID == "" || d.ownerID == "legacy" { return dnsOwnershipComment(id), nil }
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil { return "", err }
	return d.ownershipPrefix(id) + hex.EncodeToString(nonce[:]), nil
}

func dnsOwnershipComment(id string) string { return dnsOwnershipPrefix + id }

func ownedDNSRecords(records []DNSProviderRecord, id string) []DNSProviderRecord {
	out := make([]DNSProviderRecord, 0, 1)
	for _, record := range records {
		if record.Comment == dnsOwnershipComment(id) {
			out = append(out, record)
		}
	}
	return out
}

func canonicalDNSContent(recordType,content string)string{
	if recordType=="A"||recordType=="AAAA"{if ip:=net.ParseIP(strings.TrimSpace(content));ip!=nil{return ip.String()}}
	return content
}
func sameDNSProviderSnapshot(a, b DNSProviderRecord) bool {
	return a.ID == b.ID && a.Name == b.Name && a.Type == b.Type && canonicalDNSContent(a.Type,a.Content) == canonicalDNSContent(b.Type,b.Content) && a.TTL == b.TTL && a.Proxied == b.Proxied && a.Comment == b.Comment
}
func sameDNSProviderRecord(live DNSProviderRecord, desired ManagedDNSRecord, comment string) bool {
	return live.Name == desired.Name && live.Type == desired.Type && canonicalDNSContent(live.Type,live.Content) == canonicalDNSContent(desired.Type,desired.Content) && live.TTL == desired.TTL && live.Proxied == desired.Proxied && live.Comment == comment
}
func sameManagedDNSRecord(a, b ManagedDNSRecord) bool {
	return a.ID == b.ID && a.Name == b.Name && a.Type == b.Type && canonicalDNSContent(a.Type,a.Content) == canonicalDNSContent(b.Type,b.Content) && a.TTL == b.TTL && a.Proxied == b.Proxied
}

func validateManagedDNSRecord(record ManagedDNSRecord) error {
	if !validDNSRecordID(record.ID) {
		return fmt.Errorf("managed DNS record ID %q is invalid", record.ID)
	}
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(record.Name)), ".")
	validName := validDNSName(name)
	if record.Type == "TXT" { validName = validDNSRecordOwnerName(name) }
	if !validName {
		return fmt.Errorf("managed DNS record %q has an invalid DNS name", record.ID)
	}
	if record.Name != name {
		return fmt.Errorf("managed DNS record %q name must be lowercase and omit the trailing dot", record.ID)
	}
	switch record.Type {
	case "A":
		ip := net.ParseIP(record.Content)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("managed A record %q requires an IPv4 address", record.ID)
		}
	case "AAAA":
		ip := net.ParseIP(record.Content)
		if ip == nil || ip.To16() == nil || ip.To4() != nil {
			return fmt.Errorf("managed AAAA record %q requires an IPv6 address", record.ID)
		}
	case "CNAME":
		if !validDNSName(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(record.Content)), ".")) {
			return fmt.Errorf("managed CNAME record %q requires a valid target hostname", record.ID)
		}
	case "TXT":
		if strings.TrimSpace(record.Content) == "" || len(record.Content) > 4096 {
			return fmt.Errorf("managed TXT record %q requires content up to 4096 bytes", record.ID)
		}
	default:
		return fmt.Errorf("managed DNS record %q type must be A, AAAA, CNAME, or TXT", record.ID)
	}
	if record.TTL != 1 && (record.TTL < 60 || record.TTL > 86400) {
		return fmt.Errorf("managed DNS record %q TTL must be 1 (automatic) or between 60 and 86400 seconds", record.ID)
	}
	if record.Proxied && record.Type != "A" && record.Type != "AAAA" && record.Type != "CNAME" {
		return fmt.Errorf("managed DNS record %q cannot proxy record type %s", record.ID, record.Type)
	}
	return nil
}

func validDNSRecordOwnerName(name string) bool {
	if len(name) == 0 || len(name) > 253 || strings.ContainsAny(name, " /:@") { return false }
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' { return false }
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' && char != '_' { return false }
		}
	}
	return true
}

func validDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 || strings.ContainsAny(name, " /:@") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func validDNSRecordID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for _, char := range id {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' && char != '_' {
			return false
		}
	}
	return true
}