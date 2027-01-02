package networkmanager

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mythicalltd/featherwings/internal/featherproxy"
)

// FeatherProxyTopologyClient is the subset of the local agent API needed for transactional topology changes.
type FeatherProxyTopologyClient interface {
	System(context.Context) (*featherproxy.System, error)
	Do(context.Context, string, string, url.Values, io.Reader) (*http.Response, error)
}

type featherProxyTopologyDriver struct { client FeatherProxyTopologyClient }

// NewFeatherProxyTopologyDriver returns the transaction driver for the existing FeatherProxy agent.
// Pass nil to resolve the client from the active Wings configuration at execution time.
func NewFeatherProxyTopologyDriver(client FeatherProxyTopologyClient) Driver { return &featherProxyTopologyDriver{client:client} }

func (d *featherProxyTopologyDriver) Name() string { return "featherproxy-topology" }

type featherProxyDriverPlan struct {
	Before []byte `json:"before"`
	After []byte `json:"after"`
	BeforeRevision uint64 `json:"before_revision"`
	AfterRevision uint64 `json:"after_revision"`
	Noop bool `json:"noop"`
}

func (d *featherProxyTopologyDriver) getClient() (FeatherProxyTopologyClient,error) {
	if d.client != nil { return d.client,nil }
	return featherproxy.Current()
}

func (d *featherProxyTopologyDriver) clientForPlan(plan DriverPlan) (FeatherProxyTopologyClient, error) {
	if plan.featherProxyClient != nil { return plan.featherProxyClient, nil }
	return d.getClient()
}

func (d *featherProxyTopologyDriver) Plan(ctx context.Context, previous, desired Contract) (DriverPlan,error) {
	plan:=DriverPlan{Driver:d.Name(),Changes:[]Change{},Warnings:[]string{}}
	if len(desired.FeatherProxyTopology)==0 {
		plan.Opaque,_=json.Marshal(featherProxyDriverPlan{Noop:true})
		return plan,nil
	}
	desiredTopology,err:=topologyForContract(desired);if err!=nil{return DriverPlan{},err}
	plan.validatedTopology = &desiredTopology
	if desiredTopology.Revision==0{return DriverPlan{},fmt.Errorf("desired FeatherProxy topology revision must be greater than zero")}
	// Reserve two revision values: one for a rollback and one for the next update.
	if desiredTopology.Revision > ^uint64(0)-2 { return DriverPlan{},fmt.Errorf("desired FeatherProxy topology revision must leave two revisions of headroom for rollback and a subsequent update") }
	client,err:=d.getClient();if err!=nil{return DriverPlan{},&FeatherProxyAgentError{Err:err}}
	plan.featherProxyClient = client
	system,err:=client.System(ctx);if err!=nil{return DriverPlan{},&FeatherProxyAgentError{Err:err}}
	plan.featherProxyNodeID = strings.TrimSpace(system.NodeID)
	if !system.Capabilities["private_networks"]{return DriverPlan{},fmt.Errorf("FeatherProxy agent does not advertise private_networks capability")}
	currentRaw,err:=readFeatherProxyTopology(ctx,client);if err!=nil{return DriverPlan{},&FeatherProxyAgentError{Err:err}}
	currentTopology,err:=decodeFeatherProxyTopology(currentRaw);if err!=nil{return DriverPlan{},&FeatherProxyAgentError{Err:fmt.Errorf("current FeatherProxy topology is invalid: %w",err)}}
	if system.Revision!=currentTopology.Revision{return DriverPlan{},&FeatherProxyAgentError{Err:fmt.Errorf("FeatherProxy reports revision %d but topology endpoint reports %d",system.Revision,currentTopology.Revision)}}
if len(previous.FeatherProxyTopology)>0 {
		storedTopology,decodeErr:=topologyForContract(previous);if decodeErr!=nil{return DriverPlan{},fmt.Errorf("stored FeatherProxy topology is invalid: %w",decodeErr)}
		// A rollback can restore the exact stored topology content at a newer,
		// monotonic agent revision. Treat that as the known baseline rather than
		// an out-of-band mutation; content changes and revision regressions remain
		// conflicts.
		if !sameFeatherProxyTopologyContent(storedTopology,currentTopology) || currentTopology.Revision < storedTopology.Revision {
			return DriverPlan{},fmt.Errorf("FeatherProxy topology changed outside Wings (stored revision %d, live revision %d)",storedTopology.Revision,currentTopology.Revision)
		}
	}
if desiredTopology.Revision < currentTopology.Revision {
		if sameFeatherProxyTopologyContent(desiredTopology, currentTopology) { return DriverPlan{}, &FeatherProxyTopologyStaleError{Current:currentTopology.Revision, Desired:desiredTopology.Revision} }
		return DriverPlan{}, &FeatherProxyTopologyRebaseError{Current:currentTopology.Revision, Desired:desiredTopology.Revision}
	}
	if plan.featherProxyNodeID!=""&&len(desiredTopology.Peers)>0 { if _,exists:=desiredTopology.peersByID[plan.featherProxyNodeID];!exists{return DriverPlan{},fmt.Errorf("FeatherProxy agent node %q is not present in the desired topology",plan.featherProxyNodeID)} }
	if err := validateFeatherProxyTopologyTransition(currentTopology, desiredTopology, desired.allowedRemovals); err != nil { return DriverPlan{}, err }
	if desiredTopology.Revision == currentTopology.Revision {
		if equalJSON(currentRaw,desired.FeatherProxyTopology) {
			plan.Opaque,_=json.Marshal(featherProxyDriverPlan{Before:currentRaw,After:append([]byte(nil),desired.FeatherProxyTopology...),BeforeRevision:currentTopology.Revision,AfterRevision:desiredTopology.Revision,Noop:true})
			return plan,nil
		}
		return DriverPlan{},fmt.Errorf("FeatherProxy topology content conflicts at existing revision %d",currentTopology.Revision)
	}
	change:=Change{Resource:"FeatherProxy topology",Action:"replace",Before:fmt.Sprintf("revision %d",currentTopology.Revision),After:fmt.Sprintf("revision %d",desiredTopology.Revision),Risk:"updates private mesh peers, networks, and L4 proxy state; public listener identities are validated as immutable"}
	plan.Changes=append(plan.Changes,change)
	plan.Opaque,err=json.Marshal(featherProxyDriverPlan{Before:currentRaw,After:append([]byte(nil),desired.FeatherProxyTopology...),BeforeRevision:currentTopology.Revision,AfterRevision:desiredTopology.Revision})
	if err!=nil{return DriverPlan{},fmt.Errorf("encode FeatherProxy transaction plan: %w",err)}
	return plan,nil
}

func (d *featherProxyTopologyDriver) Preflight(ctx context.Context, plan DriverPlan) error {
	prepared,err:=decodeFeatherProxyDriverPlan(plan);if err!=nil{return err};if prepared.Noop{return nil}
	client,err:=d.clientForPlan(plan);if err!=nil{return &FeatherProxyAgentError{Err:err}}
	system,err:=client.System(ctx);if err!=nil{return &FeatherProxyAgentError{Err:err}}
	if !system.Capabilities["private_networks"]{return fmt.Errorf("FeatherProxy private networks are not available")}
	if system.Revision!=prepared.BeforeRevision{return fmt.Errorf("FeatherProxy topology changed after planning (expected revision %d, got %d)",prepared.BeforeRevision,system.Revision)}
	current,err:=readFeatherProxyTopology(ctx,client);if err!=nil{return &FeatherProxyAgentError{Err:err}}
	if !equalJSON(current,prepared.Before){return fmt.Errorf("FeatherProxy topology changed after planning; refusing to overwrite out-of-band changes")}
	return nil
}

func (d *featherProxyTopologyDriver) Apply(ctx context.Context, plan DriverPlan) (RollbackToken,error) {
	prepared,err:=decodeFeatherProxyDriverPlan(plan);if err!=nil{return nil,err};if prepared.Noop{return nil,nil}
	client,err:=d.clientForPlan(plan);if err!=nil{return nil,&FeatherProxyAgentError{Err:err}}
	if err:=writeFeatherProxyTopologyValidated(ctx,client,prepared.After,plan.validatedTopology);err!=nil{return RollbackToken(prepared.Before),&FeatherProxyAgentError{Err:err}}
	return RollbackToken(append([]byte(nil),prepared.Before...)),nil
}

func (d *featherProxyTopologyDriver) HealthCheck(ctx context.Context, desired Contract) error {
	return d.healthCheck(ctx, desired, DriverPlan{})
}

func (d *featherProxyTopologyDriver) HealthCheckPlan(ctx context.Context, desired Contract, plan DriverPlan) error {
	return d.healthCheck(ctx, desired, plan)
}

func (d *featherProxyTopologyDriver) RecoveryCheckPlan(ctx context.Context, previous Contract, plan DriverPlan) error {
	prepared,err:=decodeFeatherProxyDriverPlan(plan);if err!=nil{return err}
	if prepared.Noop{return d.HealthCheck(ctx,previous)}
	before,err:=decodeFeatherProxyTopology(prepared.Before);if err!=nil{return err}
	client,err:=d.clientForPlan(plan);if err!=nil{return &FeatherProxyAgentError{Err:err}}
	system,err:=client.System(ctx);if err!=nil{return &FeatherProxyAgentError{Err:err}}
	currentRaw,err:=readFeatherProxyTopology(ctx,client);if err!=nil{return &FeatherProxyAgentError{Err:err}}
	current,err:=decodeFeatherProxyTopology(currentRaw);if err!=nil{return fmt.Errorf("read recovered FeatherProxy topology: %w",err)}
	if system.Revision!=current.Revision{return fmt.Errorf("FeatherProxy agent reports revision %d but recovered topology reports %d",system.Revision,current.Revision)}
	if !sameFeatherProxyTopologyContent(before,current){return fmt.Errorf("FeatherProxy recovery content does not match the captured previous topology")}
	if current.Revision<prepared.BeforeRevision || (current.Revision!=prepared.BeforeRevision && current.Revision<=prepared.AfterRevision) {
		return fmt.Errorf("FeatherProxy recovery revision %d is not the captured baseline %d or a monotonic rollback revision newer than applied revision %d",current.Revision,prepared.BeforeRevision,prepared.AfterRevision)
	}
	return nil
}

func (d *featherProxyTopologyDriver) healthCheck(ctx context.Context, desired Contract, plan DriverPlan) error {
	if len(desired.FeatherProxyTopology)==0{return nil}
	expected,err:=topologyForContract(desired);if err!=nil{return err}
	client,err:=d.clientForPlan(plan);if err!=nil{return &FeatherProxyAgentError{Err:err}}
	system,err:=client.System(ctx);if err!=nil{return &FeatherProxyAgentError{Err:err}}
	if system.Revision!=expected.Revision{return fmt.Errorf("FeatherProxy health check expected revision %d, got %d",expected.Revision,system.Revision)}
	actualRaw,err:=readFeatherProxyTopology(ctx,client);if err!=nil{return &FeatherProxyAgentError{Err:err}}
	actual,err:=decodeFeatherProxyTopology(actualRaw);if err!=nil{return fmt.Errorf("read applied FeatherProxy topology: %w",err)}
	if actual.Revision!=expected.Revision{return fmt.Errorf("FeatherProxy topology endpoint expected revision %d, got %d",expected.Revision,actual.Revision)}
	if !sameFeatherProxyTopologyContent(expected, actual) { return fmt.Errorf("FeatherProxy applied topology does not match the requested document") }
	return nil
}

func (d *featherProxyTopologyDriver) Rollback(ctx context.Context, plan DriverPlan, token RollbackToken) error {
	prepared, err := decodeFeatherProxyDriverPlan(plan)
	if err != nil { return err }
	if prepared.Noop { return nil }
	client, err := d.clientForPlan(plan)
	if err != nil { return fmt.Errorf("FeatherProxy agent unavailable during rollback: %w", err) }
	currentRaw, err := readFeatherProxyTopology(ctx, client)
	if err != nil { return err }
	current, err := decodeFeatherProxyTopology(currentRaw)
	if err != nil { return fmt.Errorf("decode current FeatherProxy topology during rollback: %w", err) }
	previous, err := decodeFeatherProxyTopology(prepared.Before)
	if err != nil { return fmt.Errorf("decode previous FeatherProxy topology for rollback: %w", err) }
	if sameFeatherProxyTopologyContent(current, previous) && current.Revision == prepared.BeforeRevision { return nil }
	desired, err := decodeFeatherProxyTopology(prepared.After)
	if err != nil { return fmt.Errorf("decode desired FeatherProxy topology for rollback: %w", err) }
	if current.Revision != prepared.AfterRevision { return fmt.Errorf("FeatherProxy topology revision changed after apply (expected %d, got %d); refusing to overwrite a later write", prepared.AfterRevision, current.Revision) }
	if !sameFeatherProxyTopologyContent(current, desired) { return fmt.Errorf("FeatherProxy topology changed unexpectedly during transaction; refusing to overwrite unknown state") }
	if current.Revision == ^uint64(0) { return fmt.Errorf("FeatherProxy topology revision cannot be incremented for rollback") }
	// The agent treats revisions as monotonic. Restore previous content using the live revision + 1.
	previous.Revision = current.Revision + 1
	rollbackDocument, err := json.Marshal(previous)
	if err != nil { return fmt.Errorf("encode FeatherProxy rollback topology: %w", err) }
	if err := writeFeatherProxyTopology(ctx, client, rollbackDocument); err != nil { return fmt.Errorf("restore previous FeatherProxy topology: %w", err) }
	system, err := client.System(ctx)
	if err != nil { return fmt.Errorf("verify FeatherProxy rollback: %w", err) }
	if system.Revision != previous.Revision { return fmt.Errorf("FeatherProxy rollback expected revision %d, got %d", previous.Revision, system.Revision) }
	actualRaw, err := readFeatherProxyTopology(ctx, client)
	if err != nil { return err }
	actual, err := decodeFeatherProxyTopology(actualRaw)
	if err != nil { return err }
	if !sameFeatherProxyTopology(actual, previous) { return fmt.Errorf("FeatherProxy rollback content did not match previous topology") }
	return nil
}

// RecoverContract records the new monotonic revision after the agent confirms that the prior topology content was restored.
func (d *featherProxyTopologyDriver) RecoverContract(ctx context.Context, previous Contract, plans []DriverPlan) (Contract, error) {
	var driverPlan *DriverPlan
	for i := range plans { if plans[i].Driver == d.Name() { driverPlan = &plans[i]; break } }
	if driverPlan == nil { return previous, nil }
	prepared, err := decodeFeatherProxyDriverPlan(*driverPlan)
	if err != nil { return previous, err }
	if prepared.Noop { return previous, nil }
	client, err := d.clientForPlan(*driverPlan)
	if err != nil { return previous, fmt.Errorf("FeatherProxy agent unavailable after rollback: %w", err) }
	currentRaw, err := readFeatherProxyTopology(ctx, client)
	if err != nil { return previous, err }
	current, err := decodeFeatherProxyTopology(currentRaw)
	if err != nil { return previous, err }
	before, err := decodeFeatherProxyTopology(prepared.Before)
	if err != nil { return previous, err }
	if !sameFeatherProxyTopologyContent(before, current) { return previous, fmt.Errorf("FeatherProxy rollback did not restore the previous topology content") }
	if current.Revision < prepared.BeforeRevision { return previous, fmt.Errorf("FeatherProxy rollback revision %d is older than baseline revision %d", current.Revision, prepared.BeforeRevision) }
	if current.Revision != prepared.BeforeRevision && current.Revision <= prepared.AfterRevision { return previous, fmt.Errorf("FeatherProxy rollback revision %d is not newer than applied revision %d", current.Revision, prepared.AfterRevision) }
	previous.FeatherProxyTopology = append([]byte(nil), currentRaw...)
	return previous, nil
}

func decodeFeatherProxyDriverPlan(plan DriverPlan)(featherProxyDriverPlan,error){
	var prepared featherProxyDriverPlan
	if err:=json.Unmarshal(plan.Opaque,&prepared);err!=nil{return prepared,fmt.Errorf("decode FeatherProxy driver plan: %w",err)}
	return prepared,nil
}

func readFeatherProxyTopology(ctx context.Context,client FeatherProxyTopologyClient)([]byte,error){
	requestCtx,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
	response,err:=client.Do(requestCtx,http.MethodGet,"/api/v1/topology",nil,nil);if err!=nil{return nil,fmt.Errorf("read current FeatherProxy topology: %w",err)}
	defer response.Body.Close()
	data,err:=io.ReadAll(io.LimitReader(response.Body,maxFeatherProxyTopologySize+1));if err!=nil{return nil,fmt.Errorf("read FeatherProxy topology response: %w",err)}
	if response.StatusCode<200||response.StatusCode>299{return nil,fmt.Errorf("FeatherProxy topology endpoint returned HTTP %d",response.StatusCode)}
	if len(data)>maxFeatherProxyTopologySize{return nil,fmt.Errorf("FeatherProxy topology exceeds %d bytes",maxFeatherProxyTopologySize)}
	if !json.Valid(data){return nil,fmt.Errorf("FeatherProxy topology endpoint returned invalid JSON")}
	return data,nil
}

func writeFeatherProxyTopology(ctx context.Context,client FeatherProxyTopologyClient,topology []byte)error{
	if _,err:=decodeFeatherProxyTopology(topology);err!=nil{return err}
	return putFeatherProxyTopology(ctx,client,topology)
}

// writeFeatherProxyTopologyValidated skips a second full decode only when the
// immutable validation snapshot is bound to these exact bytes.
func writeFeatherProxyTopologyValidated(ctx context.Context,client FeatherProxyTopologyClient,topology []byte,validated *featherProxyTopology)error{
	if validated == nil || validated.rawDigest != sha256.Sum256(topology) {
		return writeFeatherProxyTopology(ctx,client,topology)
	}
	return putFeatherProxyTopology(ctx,client,topology)
}

func putFeatherProxyTopology(ctx context.Context,client FeatherProxyTopologyClient,topology []byte)error{
	requestCtx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
	response,err:=client.Do(requestCtx,http.MethodPut,"/api/v1/topology",nil,bytes.NewReader(topology));if err!=nil{return fmt.Errorf("send FeatherProxy topology: %w",err)}
	defer response.Body.Close()
	_,_ = io.Copy(io.Discard,io.LimitReader(response.Body,64<<10))
	if response.StatusCode<200||response.StatusCode>299{return fmt.Errorf("FeatherProxy rejected topology with HTTP %d",response.StatusCode)}
	return nil
}

func equalJSON(left,right []byte)bool{
	decode:=func(raw []byte)(any,error){
		decoder:=json.NewDecoder(bytes.NewReader(raw));decoder.UseNumber()
		var value any
		if err:=decoder.Decode(&value);err!=nil{return nil,err}
		var trailing any
		if err:=decoder.Decode(&trailing);err!=io.EOF{return nil,fmt.Errorf("JSON contains trailing data")}
		return value,nil
	}
	leftValue,err:=decode(left);if err!=nil{return false};rightValue,err:=decode(right);if err!=nil{return false}
	leftCanonical,err:=json.Marshal(leftValue);if err!=nil{return false};rightCanonical,err:=json.Marshal(rightValue);if err!=nil{return false}
	return bytes.Equal(leftCanonical,rightCanonical)
}
