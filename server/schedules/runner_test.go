package schedules

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRunCommandPowerBackupAndPlaceholders(t *testing.T) {
	ft := newFakeTarget()
	rec, _ := runOnce(t, ft, `[
		{"type":"command","payload":{"command":"say {{schedule_name}} on {{server_name}} {{server_uuid}} {{unknown}}"}},
		{"action":"power","payload":"restart"},
		{"type":"backup","payload":{"adapter":"wings","ignore":"*.log"}},
		{"type":"command","payload":{"command":"say backup {{backup_uuid}} at {{timestamp}}"}}
	]`)
	require.Equal(t, StatusSuccess, rec.Status, rec.Error)
	require.Len(t, ft.commands, 2)
	require.Equal(t, "say test on Survival 11111111-2222-4333-8444-555555555555 {{unknown}}", ft.commands[0])
	require.True(t, strings.HasPrefix(ft.commands[1], "say backup bbbbbbbb-0000-4000-8000-000000000001 at "))
	require.NotContains(t, ft.commands[1], "{{timestamp}}")
	require.Equal(t, []string{"restart"}, ft.powers)
	require.Equal(t, []string{"wings|*.log"}, ft.backups)
	require.Len(t, rec.Steps, 4)
	names := ft.eventNames()
	require.Equal(t, EventRunStarted, names[0])
	require.Equal(t, EventRunCompleted, names[len(names)-1])
	require.Equal(t, 4, strings.Count(strings.Join(names, ","), EventStep))
}

func TestRunCommandFailsWhenOffline(t *testing.T) {
	ft := newFakeTarget()
	ft.state = "offline"
	rec, _ := runOnce(t, ft, `[{"type":"command","payload":{"command":"save-all"}},{"type":"command","payload":{"command":"never"}}]`)
	require.Equal(t, StatusFailed, rec.Status)
	require.Contains(t, rec.Error, "not running")
	require.Len(t, rec.Steps, 1)
	require.Empty(t, ft.commands)
}

func TestRunContinueOnFailureSetsLastError(t *testing.T) {
	ft := newFakeTarget()
	rec, _ := runOnce(t, ft, `[
		{"type":"backup","payload":{"adapter":"broken"},"continue_on_failure":true},
		{"type":"command","payload":{"command":"say {{last_error}}"}}
	]`)
	require.Equal(t, StatusSuccess, rec.Status)
	require.Equal(t, StatusFailed, rec.Steps[0].Status)
	require.Equal(t, []string{"say backup failed"}, ft.commands)
}

func TestRunSetVariableModes(t *testing.T) {
	ft := newFakeTarget()
	rec, _ := runOnce(t, ft, `[
		{"type":"set_variable","payload":{"name":"greeting","value":"hello"}},
		{"type":"set_variable","payload":{"name":"greeting","mode":"append","value":" world"}},
		{"type":"set_variable","payload":{"name":"n","mode":"increment"}},
		{"type":"set_variable","payload":{"name":"n","mode":"increment","value":"5"}},
		{"type":"set_variable","payload":{"name":"n","mode":"decrement","value":"2"}},
		{"type":"set_variable","payload":{"name":"ver","mode":"regex_extract","value":"Version 1.21.4 (build 7)","pattern":"Version (?P<v>[0-9.]+) \\(build (\\d+)\\)","group":"v"}},
		{"type":"set_variable","payload":{"name":"build","mode":"regex_extract","value":"Version 1.21.4 (build 7)","pattern":"build (\\d+)"}},
		{"type":"command","payload":{"command":"{{greeting}} {{n}} {{ver}} {{build}}"}}
	]`)
	require.Equal(t, StatusSuccess, rec.Status, rec.Error)
	require.Equal(t, []string{"hello world 4 1.21.4 7"}, ft.commands)
}

func TestRunBranching(t *testing.T) {
	js := `[
		{"type":"set_variable","payload":{"name":"players","value":"{{input}}"}},
		{"type":"if","payload":{"conditions":{"match":"all","rules":[{"subject":"variable","variable":"players","operator":"gt","value":10}]}}},
			{"type":"command","payload":{"command":"many"}},
			{"type":"if","payload":{"conditions":{"rules":[{"subject":"variable","variable":"players","operator":"gte","value":100}]}}},
				{"type":"command","payload":{"command":"huge"}},
			{"type":"end_if"},
		{"type":"else_if","payload":{"conditions":{"match":"any","rules":[{"subject":"variable","variable":"players","operator":"eq","value":0},{"subject":"state","operator":"eq","value":"offline"}]}}},
			{"type":"command","payload":{"command":"none"}},
		{"type":"else"},
			{"type":"command","payload":{"command":"few"}},
		{"type":"end_if"},
		{"type":"command","payload":{"command":"done"}}
	]`
	for input, want := range map[string][]string{
		"150": {"many", "huge", "done"},
		"20":  {"many", "done"},
		"0":   {"none", "done"},
		"5":   {"few", "done"},
	} {
		ft := newFakeTarget()
		m := NewManager(context.Background(), ft, Options{})
		st := steps(t, strings.ReplaceAll(js, "{{input}}", input))
		_, err := m.Replace([]Schedule{{UUID: testScheduleID, Name: "b", Steps: st}})
		require.NoError(t, err)
		_, err = m.Trigger(testScheduleID, "manual", true)
		require.NoError(t, err)
		rec := waitRun(t, m, testScheduleID)
		require.Equal(t, StatusSuccess, rec.Status, rec.Error)
		require.Equal(t, want, ft.commands, "input %s", input)
		require.True(t, m.Stop(time.Second))
	}
}

func TestValidateRejectsBadSchedules(t *testing.T) {
	for name, js := range map[string]string{
		"unbalanced":   `[{"type":"if","payload":{"conditions":{"rules":[]}}}]`,
		"stray end":    `[{"type":"end_if"}]`,
		"else twice":   `[{"type":"if","payload":{"conditions":{"rules":[]}}},{"type":"else"},{"type":"else"},{"type":"end_if"}]`,
		"elif after":   `[{"type":"if","payload":{"conditions":{"rules":[]}}},{"type":"else"},{"type":"else_if","payload":{"conditions":{"rules":[]}}},{"type":"end_if"}]`,
		"unknown":      `[{"type":"rm_rf"}]`,
		"power":        `[{"type":"power","payload":{"action":"explode"}}]`,
		"sleep":        `[{"type":"sleep","payload":{"seconds":99999}}]`,
		"var name":     `[{"type":"set_variable","payload":{"name":"1bad","value":"x"}}]`,
		"regex":        `[{"type":"wait_for_console_line","payload":{"pattern":"(unclosed"}}]`,
		"wait timeout": `[{"type":"wait_for_state","payload":{"state":"running","timeout":601}}]`,
		"subject":      `[{"type":"if","payload":{"conditions":{"rules":[{"subject":"weather","operator":"eq","value":1}]}}},{"type":"end_if"}]`,
	} {
		s := Schedule{Name: name, Steps: steps(t, js)}
		require.Error(t, s.Validate(), name)
	}
	s := Schedule{Name: "cron", Enabled: true, Cron: "61 * * * *"}
	require.Error(t, s.Validate())
	s = Schedule{Name: "tz", Cron: "* * * * *", Timezone: "Mars/Olympus"}
	require.Error(t, s.Validate())
	s = Schedule{Name: "ok", Enabled: true, Cron: "0 4 * * mon-fri", Timezone: "Europe/Vienna"}
	require.NoError(t, s.Validate())
	require.NotEmpty(t, s.UUID)
}

func TestWaitForState(t *testing.T) {
	ft := newFakeTarget()
	ft.state = "offline"
	ft.powerFn = func(a string) {
		go func() {
			time.Sleep(300 * time.Millisecond)
			ft.setState("starting")
			time.Sleep(300 * time.Millisecond)
			ft.setState("running")
		}()
	}
	rec, _ := runOnce(t, ft, `[
		{"type":"power","payload":{"action":"start"}},
		{"type":"wait_for_state","payload":{"state":"running","timeout":10}},
		{"type":"command","payload":{"command":"timed_out={{wait_timed_out}}"}}
	]`)
	require.Equal(t, StatusSuccess, rec.Status, rec.Error)
	require.Equal(t, []string{"timed_out=false"}, ft.commands)
}

func TestWaitForStateTimeout(t *testing.T) {
	ft := newFakeTarget()
	rec, _ := runOnce(t, ft, `[{"type":"wait_for_state","payload":{"state":"offline","timeout":1}}]`)
	require.Equal(t, StatusFailed, rec.Status)
	require.Contains(t, rec.Error, "timed out")

	ft = newFakeTarget()
	rec, _ = runOnce(t, ft, `[{"type":"wait_for_state","payload":{"state":"offline","timeout":1,"on_timeout":"continue"}},{"type":"command","payload":{"command":"t={{wait_timed_out}}"}}]`)
	require.Equal(t, StatusSuccess, rec.Status)
	require.Equal(t, []string{"t=true"}, ft.commands)
}

func TestWaitForConsoleLineRegexCaptures(t *testing.T) {
	ft := newFakeTarget()
	m := NewManager(context.Background(), ft, Options{})
	defer m.Stop(time.Second)
	_, err := m.Replace([]Schedule{{UUID: testScheduleID, Name: "c", Steps: steps(t, `[
		{"type":"wait_for_console_line","payload":{"pattern":"(?P<player>\\w+) joined the game from (\\S+)","mode":"regex","timeout":10}},
		{"type":"command","payload":{"command":"welcome {{player}} {{match_2}} | {{match}}"}}
	]`)}})
	require.NoError(t, err)
	_, err = m.Trigger(testScheduleID, "manual", true)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return ft.subscribers() == 1 }, 5*time.Second, 10*time.Millisecond)
	ft.emit("[12:00:00 INFO]: unrelated line")
	ft.emit("\x1b[33m[12:00:01 INFO]: Steve joined the game from 10.0.0.1\x1b[0m\r\nnext line")
	rec := waitRun(t, m, testScheduleID)
	require.Equal(t, StatusSuccess, rec.Status, rec.Error)
	require.Equal(t, []string{"welcome Steve 10.0.0.1 | Steve joined the game from 10.0.0.1"}, ft.commands)
	require.Equal(t, 0, ft.subscribers(), "the console subscription must be released")
}

func TestWaitForConsoleLineContainsAndRecent(t *testing.T) {
	ft := newFakeTarget()
	ft.recent = []string{"Loading", "[Server] Done (3.2s)! For help, type help"}
	rec, _ := runOnce(t, ft, `[
		{"type":"wait_for_console_line","payload":{"pattern":"done (","mode":"contains","case_insensitive":true,"include_recent":true,"timeout":5}},
		{"type":"command","payload":{"command":"{{console_line}}"}}
	]`)
	require.Equal(t, StatusSuccess, rec.Status, rec.Error)
	require.Equal(t, []string{"[Server] Done (3.2s)! For help, type help"}, ft.commands)
}

func TestWaitForConsoleLineTimeout(t *testing.T) {
	ft := newFakeTarget()
	start := time.Now()
	rec, _ := runOnce(t, ft, `[{"type":"wait_for_console_line","payload":{"pattern":"never","timeout":1}}]`)
	require.Equal(t, StatusFailed, rec.Status)
	require.Contains(t, rec.Error, "timed out")
	require.Less(t, time.Since(start), 5*time.Second)
	require.Equal(t, 0, ft.subscribers())
}

func TestConditionsOnUsage(t *testing.T) {
	ft := newFakeTarget()
	ft.usage = Usage{CPUPercent: 95.5, MemoryPercent: 40, DiskPercent: 91}
	c := Conditions{Match: "all", Rules: []Rule{
		{Subject: "cpu_percent", Operator: "gt", Value: 90.0},
		{Subject: "memory_percent", Operator: "lt", Value: "50%"},
		{Subject: "disk_percent", Operator: "gte", Value: 91.0},
		{Subject: "state", Operator: "matches", Value: "^RUN", CaseInsensitive: true},
	}}
	ok, err := c.Evaluate(ft, nil)
	require.NoError(t, err)
	require.True(t, ok)
	c.Rules = append(c.Rules, Rule{Subject: "variable", Variable: "x", Operator: "not_empty"})
	ok, _ = c.Evaluate(ft, map[string]string{})
	require.False(t, ok)
	c.Match = "any"
	ok, _ = c.Evaluate(ft, map[string]string{})
	require.True(t, ok)
	for op, want := range map[string]bool{"contains": true, "not_contains": false, "empty": false, "neq": true, "not_matches": false} {
		r := Rule{Subject: "variable", Variable: "v", Operator: op, Value: "ell"}
		if op == "not_matches" {
			r.Value = "^h"
		}
		got, err := (&Conditions{Rules: []Rule{r}}).Evaluate(ft, map[string]string{"v": "hello"})
		require.NoError(t, err)
		require.Equal(t, want, got, op)
	}
}

func TestOverlapGuardAbortAndHistory(t *testing.T) {
	ft := newFakeTarget()
	m := NewManager(context.Background(), ft, Options{})
	defer m.Stop(time.Second)
	_, err := m.Replace([]Schedule{{UUID: testScheduleID, Name: "slow", Steps: steps(t, `[{"type":"sleep","payload":{"seconds":30}},{"type":"command","payload":{"command":"after"}}]`)}})
	require.NoError(t, err)
	_, err = m.Trigger(testScheduleID, "manual", false)
	require.NoError(t, err)
	_, err = m.Trigger(testScheduleID, "manual", false)
	require.ErrorIs(t, err, ErrAlreadyRunning)
	// A cron tick while running records a skipped run.
	m.Tick(time.Now())
	st, _ := m.Get(testScheduleID)
	require.True(t, st.Running)

	require.NoError(t, m.Abort(testScheduleID))
	rec := waitRun(t, m, testScheduleID)
	require.Equal(t, StatusAborted, rec.Status)
	require.Empty(t, ft.commands)
	require.ErrorIs(t, m.Abort(testScheduleID), ErrNotRunning)
	require.ErrorIs(t, m.Abort("missing"), ErrNotFound)

	// History is a bounded ring.
	_, err = m.Replace([]Schedule{{UUID: testScheduleID, Name: "fast", Steps: steps(t, `[{"type":"set_variable","payload":{"name":"a","value":"b"}}]`)}})
	require.NoError(t, err)
	for i := 0; i < HistorySize+5; i++ {
		_, err = m.Trigger(testScheduleID, "manual", false)
		require.NoError(t, err)
		waitRun(t, m, testScheduleID)
	}
	st, _ = m.Get(testScheduleID)
	require.Len(t, st.History, HistorySize)
	require.Equal(t, StatusSuccess, st.History[HistorySize-1].Status)
}

func TestCronTickOnlyWhenOnlineAndConditions(t *testing.T) {
	ft := newFakeTarget()
	ft.state = "offline"
	m := NewManager(context.Background(), ft, Options{})
	defer m.Stop(time.Second)
	_, err := m.Replace([]Schedule{
		{UUID: testScheduleID, Name: "online", Enabled: true, Cron: "*/5 * * * *", OnlyWhenOnline: true, Steps: steps(t, `[{"type":"set_variable","payload":{"name":"a","value":"1"}}]`)},
		{UUID: "aaaaaaaa-0000-4000-8000-000000000002", Name: "cond", Enabled: true, Cron: "*/5 * * * *",
			Conditions: &Conditions{Rules: []Rule{{Subject: "cpu_percent", Operator: "gt", Value: 50.0}}}, Steps: steps(t, `[]`)},
		{UUID: "aaaaaaaa-0000-4000-8000-000000000003", Name: "disabled", Enabled: false, Cron: "*/5 * * * *", Steps: steps(t, `[]`)},
	})
	require.NoError(t, err)
	tick := time.Date(2026, 12, 11, 10, 5, 0, 0, time.Local)
	m.Tick(tick)
	for _, id := range []string{testScheduleID, "aaaaaaaa-0000-4000-8000-000000000002"} {
		st, _ := m.Get(id)
		require.Len(t, st.History, 1, id)
		require.Equal(t, StatusSkipped, st.History[0].Status)
	}
	st, _ := m.Get("aaaaaaaa-0000-4000-8000-000000000003")
	require.Empty(t, st.History)

	ft.setState("running")
	ft.usage.CPUPercent = 80
	m.Tick(tick.Add(time.Minute)) // 10:06 does not match
	m.Tick(tick.Add(5 * time.Minute))
	for _, id := range []string{testScheduleID, "aaaaaaaa-0000-4000-8000-000000000002"} {
		rec := waitRun(t, m, id)
		require.Equal(t, StatusSuccess, rec.Status, id)
		st, _ := m.Get(id)
		require.Len(t, st.History, 2)
		require.Equal(t, "cron", rec.Trigger)
		require.NotNil(t, st.NextRunAt)
	}

	// A manual trigger honors the conditions unless forced.
	ft.usage.CPUPercent = 10
	_, err = m.Trigger("aaaaaaaa-0000-4000-8000-000000000002", "manual", false)
	require.ErrorIs(t, err, ErrSkipped)
	_, err = m.Trigger("aaaaaaaa-0000-4000-8000-000000000002", "manual", true)
	require.NoError(t, err)
}

func TestReplaceSyncDeleteAndPersist(t *testing.T) {
	ft := newFakeTarget()
	var saved [][]Schedule
	m := NewManager(context.Background(), ft, Options{Persist: func(l []Schedule) error { saved = append(saved, l); return nil }})
	defer m.Stop(time.Second)
	a := Schedule{UUID: testScheduleID, Name: "a", Steps: steps(t, `[]`)}
	b := Schedule{UUID: "aaaaaaaa-0000-4000-8000-000000000002", Name: "b", Steps: steps(t, `[]`)}
	list, err := m.Replace([]Schedule{a, b})
	require.NoError(t, err)
	require.Len(t, list, 2)
	c := Schedule{Name: "c", Steps: steps(t, `[]`)}
	list, err = m.Sync([]Schedule{c})
	require.NoError(t, err)
	require.Len(t, list, 3)
	list, err = m.Replace([]Schedule{a})
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.NoError(t, m.Delete(testScheduleID))
	require.ErrorIs(t, m.Delete(testScheduleID), ErrNotFound)
	require.Len(t, saved, 4)
	require.Empty(t, saved[3])
	_, err = m.Replace([]Schedule{a, a})
	require.Error(t, err)
}

func TestStopAbortsRunsAndReturnsGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	ft := newFakeTarget()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := NewManager(ctx, ft, Options{})
	m.Start()
	m.Start()
	_, err := m.Replace([]Schedule{
		{UUID: testScheduleID, Name: "sleep", Steps: steps(t, `[{"type":"sleep","payload":{"seconds":60}}]`)},
		{UUID: "aaaaaaaa-0000-4000-8000-000000000002", Name: "wait", Steps: steps(t, `[{"type":"wait_for_console_line","payload":{"pattern":"x","timeout":600}}]`)},
	})
	require.NoError(t, err)
	_, err = m.Trigger(testScheduleID, "manual", true)
	require.NoError(t, err)
	_, err = m.Trigger("aaaaaaaa-0000-4000-8000-000000000002", "manual", true)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return ft.subscribers() == 1 }, 5*time.Second, 10*time.Millisecond)

	start := time.Now()
	require.True(t, m.Stop(5*time.Second))
	require.Less(t, time.Since(start), 3*time.Second)
	require.Equal(t, 0, ft.subscribers())
	for _, id := range []string{testScheduleID, "aaaaaaaa-0000-4000-8000-000000000002"} {
		st, _ := m.Get(id)
		require.False(t, st.Running)
		require.Equal(t, StatusAborted, st.History[len(st.History)-1].Status)
	}
	_, err = m.Trigger(testScheduleID, "manual", true)
	require.ErrorIs(t, err, ErrStopped)
	_, err = m.Replace(nil)
	require.ErrorIs(t, err, ErrStopped)
	requireGoroutinesBack(t, before)
}

func TestParentContextCancelStopsLoop(t *testing.T) {
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	m := NewManager(ctx, newFakeTarget(), Options{})
	m.Start()
	cancel()
	require.True(t, m.Stop(2*time.Second))
	requireGoroutinesBack(t, before)
}

// requireGoroutinesBack polls without starting goroutines of its own.
func requireGoroutinesBack(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			n := runtime.Stack(buf, true)
			t.Fatalf("goroutines did not return: %d > %d\n%s", runtime.NumGoroutine(), before, buf[:n])
		}
		time.Sleep(20 * time.Millisecond)
	}
}
