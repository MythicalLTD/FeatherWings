package schedules

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"emperror.dev/errors"
	"github.com/stretchr/testify/require"
)

type fakeEvent struct {
	name    string
	payload map[string]any
}

type fakeTarget struct {
	mu       sync.Mutex
	state    string
	usage    Usage
	commands []string
	powers   []string
	backups  []string
	events   []fakeEvent
	recent   []string
	subs     map[chan string]struct{}
	files    FileOps
	powerFn  func(action string)
}

func newFakeTarget() *fakeTarget {
	return &fakeTarget{state: "running", subs: map[chan string]struct{}{}}
}

func (f *fakeTarget) ID() string   { return "11111111-2222-4333-8444-555555555555" }
func (f *fakeTarget) Name() string { return "Survival" }
func (f *fakeTarget) State() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}
func (f *fakeTarget) setState(s string) {
	f.mu.Lock()
	f.state = s
	f.mu.Unlock()
}
func (f *fakeTarget) Usage() Usage {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.usage
}
func (f *fakeTarget) SendCommand(c string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, c)
	return nil
}
func (f *fakeTarget) Power(_ context.Context, a string) error {
	f.mu.Lock()
	f.powers = append(f.powers, a)
	fn := f.powerFn
	f.mu.Unlock()
	if fn != nil {
		fn(a)
	}
	return nil
}
func (f *fakeTarget) Backup(_ context.Context, adapter, ignore string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if adapter == "broken" {
		return "", errors.New("backup failed")
	}
	f.backups = append(f.backups, adapter+"|"+ignore)
	return "bbbbbbbb-0000-4000-8000-000000000001", nil
}
func (f *fakeTarget) SubscribeConsole() (<-chan string, func()) {
	ch := make(chan string, 64)
	f.mu.Lock()
	f.subs[ch] = struct{}{}
	f.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			f.mu.Lock()
			delete(f.subs, ch)
			f.mu.Unlock()
		})
	}
}
func (f *fakeTarget) subscribers() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.subs)
}
func (f *fakeTarget) emit(line string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for ch := range f.subs {
		ch <- line
	}
}
func (f *fakeTarget) RecentConsole(int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.recent...)
}
func (f *fakeTarget) Files() FileOps { return f.files }
func (f *fakeTarget) Publish(event string, payload any) {
	b, _ := json.Marshal(payload)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	f.mu.Lock()
	f.events = append(f.events, fakeEvent{event, m})
	f.mu.Unlock()
}
func (f *fakeTarget) eventNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, e := range f.events {
		out = append(out, e.name)
	}
	return out
}

func steps(t *testing.T, js string) []Step {
	t.Helper()
	var out []Step
	require.NoError(t, json.Unmarshal([]byte(js), &out))
	return out
}

const testScheduleID = "aaaaaaaa-0000-4000-8000-000000000001"

// runOnce runs the steps once through a manager and returns the run record.
func runOnce(t *testing.T, ft *fakeTarget, js string) (RunRecord, *Manager) {
	t.Helper()
	m := NewManager(context.Background(), ft, Options{})
	t.Cleanup(func() { require.True(t, m.Stop(5*time.Second)) })
	_, err := m.Replace([]Schedule{{UUID: testScheduleID, Name: "test", Steps: steps(t, js)}})
	require.NoError(t, err)
	_, err = m.Trigger(testScheduleID, "manual", true)
	require.NoError(t, err)
	return waitRun(t, m, testScheduleID), m
}

func waitRun(t *testing.T, m *Manager, id string) RunRecord {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	require.NoError(t, m.Wait(ctx, id))
	st, err := m.Get(id)
	require.NoError(t, err)
	require.NotEmpty(t, st.History)
	return st.History[len(st.History)-1]
}
