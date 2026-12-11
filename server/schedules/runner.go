package schedules

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	"emperror.dev/errors"
)

// runner executes the steps of one run.
type runner struct {
	m    *Manager
	s    Schedule
	rec  *RunRecord
	vars map[string]string
}

// frame tracks an if block. taken is set once one of its branches ran.
type frame struct {
	parentActive bool
	taken        bool
}

var ansiPattern = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r *runner) refreshBuiltins() {
	for k, v := range builtins(r.m.target, r.s.Name, r.m.now()) {
		r.vars[k] = v
	}
}

func (r *runner) str(st Step, keys ...string) string {
	return Interpolate(st.str(keys...), r.vars)
}

func (r *runner) execute(ctx context.Context) error {
	var stack []frame
	active := true
	for i, st := range r.s.Steps {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.refreshBuiltins()
		switch st.Type {
		case StepIf, StepElseIf, StepElse:
			if st.Type == StepIf {
				stack = append(stack, frame{parentActive: active})
			}
			f := &stack[len(stack)-1]
			if !f.parentActive || f.taken {
				active = false
				continue
			}
			if st.Type == StepElse {
				active = true
				f.taken = true
				r.record(i, st, StatusSuccess, "true", nil, 0)
				continue
			}
			start := time.Now()
			c, err := st.conditions()
			ok := false
			if err == nil {
				ok, err = c.Evaluate(r.m.target, r.vars)
			}
			if err != nil {
				r.record(i, st, StatusFailed, "", err, time.Since(start))
				return errors.Errorf("step %d (%s): %s", i+1, st.Type, err.Error())
			}
			active = ok
			f.taken = ok
			r.record(i, st, StatusSuccess, strconv.FormatBool(ok), nil, time.Since(start))
			continue
		case StepEndIf:
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			active = f.parentActive
			continue
		}
		if !active {
			continue
		}
		if st.TimeOffset > 0 {
			if err := sleepCtx(ctx, time.Duration(st.TimeOffset)*time.Second); err != nil {
				return err
			}
			r.refreshBuiltins()
		}
		start := time.Now()
		out, err := r.step(ctx, st)
		if ctx.Err() != nil {
			r.record(i, st, StatusAborted, out, ctx.Err(), time.Since(start))
			return ctx.Err()
		}
		r.vars["last_result"] = truncateValue(out)
		if err != nil {
			r.vars["last_error"] = truncateValue(err.Error())
			r.record(i, st, StatusFailed, out, err, time.Since(start))
			if !st.ContinueOnFailure {
				return errors.Errorf("step %d (%s): %s", i+1, st.Type, err.Error())
			}
			continue
		}
		r.vars["last_error"] = ""
		r.record(i, st, StatusSuccess, out, nil, time.Since(start))
	}
	return nil
}

func (r *runner) record(i int, st Step, status, out string, err error, d time.Duration) {
	if len(out) > 1024 {
		out = out[:1024]
	}
	sr := StepRecord{Index: i, Type: st.Type, Status: status, Output: out, DurationMs: d.Milliseconds()}
	if err != nil {
		sr.Error = err.Error()
	}
	r.rec.Steps = append(r.rec.Steps, sr)
	r.m.target.Publish(EventStep, map[string]any{
		"schedule": r.s.UUID, "run_id": r.rec.ID, "index": i, "type": st.Type, "status": status, "error": sr.Error,
	})
}

func (r *runner) step(ctx context.Context, st Step) (string, error) {
	t := r.m.target
	switch st.Type {
	case StepCommand:
		cmd := r.str(st, "command", "value")
		if t.State() != "running" {
			return "", errors.New("server is not running")
		}
		return cmd, t.SendCommand(cmd)
	case StepPower:
		action := st.str("action", "signal", "value")
		return action, t.Power(ctx, action)
	case StepBackup:
		adapter := st.str("adapter")
		if adapter == "" {
			adapter = "wings"
		}
		id, err := t.Backup(ctx, adapter, r.str(st, "ignore", "ignored", "value"))
		if id != "" {
			r.vars["backup_uuid"] = id
		}
		return id, err
	case StepSleep:
		n := st.num(0, "seconds", "duration", "value")
		return "", sleepCtx(ctx, time.Duration(n*float64(time.Second)))
	case StepSetVariable:
		return r.setVariable(st)
	case StepWaitForState:
		return r.waitForState(ctx, st)
	case StepWaitForConsoleLine:
		return r.waitForConsoleLine(ctx, st)
	case StepFileWrite:
		p := r.str(st, "path")
		appendMode := st.str("mode") == "append"
		return p, t.Files().Write(p, []byte(r.str(st, "content")), appendMode)
	case StepFileCopy:
		src := r.str(st, "source")
		dst := r.str(st, "destination")
		if name := r.str(st, "name"); name != "" {
			dst = strings.TrimSuffix(dst, "/") + "/" + name
		}
		if dst == "" {
			return "", errors.New("destination is required")
		}
		return dst, t.Files().Copy(src, dst, st.boolean("overwrite"))
	case StepFileDelete:
		paths := st.strings("paths", "path")
		for i := range paths {
			paths[i] = Interpolate(paths[i], r.vars)
		}
		return strings.Join(paths, ","), t.Files().Delete(paths, st.boolean("use_trash"))
	case StepFileCompress:
		files := st.strings("files")
		for i := range files {
			files[i] = Interpolate(files[i], r.vars)
		}
		name, err := t.Files().Compress(ctx, r.str(st, "root"), files, r.str(st, "name"), st.str("extension"))
		if err == nil {
			r.vars["archive_name"] = name
		}
		return name, err
	case StepFilePatch:
		return r.filePatch(st)
	}
	return "", errors.Errorf("unknown step type %q", st.Type)
}

func (r *runner) setVariable(st Step) (string, error) {
	name := st.str("name", "variable")
	value := r.str(st, "value")
	var out string
	switch st.str("mode") {
	case "", "set":
		out = value
	case "append":
		out = r.vars[name] + value
	case "increment", "decrement":
		cur, _ := parseNumber(r.vars[name])
		by := 1.0
		if strings.TrimSpace(value) != "" {
			f, ok := parseNumber(value)
			if !ok {
				return "", errors.Errorf("%q is not a number", value)
			}
			by = f
		}
		if st.str("mode") == "decrement" {
			by = -by
		}
		out = strconv.FormatFloat(cur+by, 'f', -1, 64)
	case "regex_extract":
		re, err := regexp.Compile(r.str(st, "pattern"))
		if err != nil {
			return "", errors.WrapIf(err, "invalid pattern")
		}
		m := re.FindStringSubmatch(value)
		if m == nil {
			out = ""
			break
		}
		group := st.str("group")
		idx := 0
		if group != "" {
			if n, err := strconv.Atoi(group); err == nil {
				idx = n
			} else {
				idx = re.SubexpIndex(group)
			}
		} else if len(m) > 1 {
			idx = 1
		}
		if idx < 0 || idx >= len(m) {
			return "", errors.Errorf("pattern has no group %q", group)
		}
		out = m[idx]
	}
	out = truncateValue(out)
	r.vars[name] = out
	return out, nil
}

func (r *runner) waitTimeout(st Step) time.Duration {
	return time.Duration(st.num(DefaultWaitSeconds, "timeout") * float64(time.Second))
}

func (r *runner) timedOut(st Step, what string) (string, error) {
	r.vars["wait_timed_out"] = "true"
	if st.str("on_timeout") == "continue" {
		return "", nil
	}
	return "", errors.Errorf("timed out waiting for %s", what)
}

func (r *runner) waitForState(ctx context.Context, st Step) (string, error) {
	want := st.str("state")
	r.vars["wait_timed_out"] = "false"
	deadline := time.NewTimer(r.waitTimeout(st))
	defer deadline.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		if r.m.target.State() == want {
			return want, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return r.timedOut(st, "state "+want)
		case <-tick.C:
		}
	}
}

// consoleMatcher matches console lines and stores captured values.
type consoleMatcher struct {
	re       *regexp.Regexp
	contains string
	ci       bool
}

func (c consoleMatcher) match(line string, vars map[string]string) bool {
	if c.re == nil {
		l, p := line, c.contains
		if c.ci {
			l, p = strings.ToLower(l), strings.ToLower(p)
		}
		if !strings.Contains(l, p) {
			return false
		}
		vars["match"] = truncateValue(line)
		vars["console_line"] = truncateValue(line)
		return true
	}
	m := c.re.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	vars["match"] = truncateValue(m[0])
	for i, v := range m {
		vars["match_"+strconv.Itoa(i)] = truncateValue(v)
	}
	for i, n := range c.re.SubexpNames() {
		if n != "" && variableNamePattern.MatchString(n) {
			vars[n] = truncateValue(m[i])
		}
	}
	vars["console_line"] = truncateValue(line)
	return true
}

func (r *runner) waitForConsoleLine(ctx context.Context, st Step) (string, error) {
	pattern := r.str(st, "pattern")
	cm := consoleMatcher{ci: st.boolean("case_insensitive")}
	if st.str("mode") == "contains" {
		cm.contains = pattern
	} else {
		p := pattern
		if cm.ci {
			p = "(?i)" + p
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return "", errors.WrapIf(err, "invalid pattern")
		}
		cm.re = re
	}
	r.vars["wait_timed_out"] = "false"
	// Subscribe before reading recent output so no line is missed.
	lines, stop := r.m.target.SubscribeConsole()
	defer stop()
	if st.boolean("include_recent") {
		recent := r.m.target.RecentConsole(100)
		for i := len(recent) - 1; i >= 0; i-- {
			line := ansiPattern.ReplaceAllString(recent[i], "")
			if cm.match(line, r.vars) {
				return line, nil
			}
		}
	}
	deadline := time.NewTimer(r.waitTimeout(st))
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return r.timedOut(st, "console line")
		case data, ok := <-lines:
			if !ok {
				return "", errors.New("console output closed")
			}
			for _, line := range strings.Split(data, "\n") {
				line = strings.TrimRight(ansiPattern.ReplaceAllString(line, ""), "\r")
				if cm.match(line, r.vars) {
					return line, nil
				}
			}
		}
	}
}

func (r *runner) filePatch(st Step) (string, error) {
	p := r.str(st, "path")
	files := r.m.target.Files()
	b, err := files.Read(p, MaxFileBytes)
	if err != nil {
		return "", err
	}
	search := r.str(st, "search")
	repl := r.str(st, "replace")
	content := string(b)
	var out string
	n := 0
	if st.str("mode") == "regex" {
		re, err := regexp.Compile(search)
		if err != nil {
			return "", errors.WrapIf(err, "invalid search pattern")
		}
		n = len(re.FindAllStringIndex(content, -1))
		out = re.ReplaceAllString(content, repl)
	} else {
		n = strings.Count(content, search)
		out = strings.ReplaceAll(content, search, repl)
	}
	r.vars["patch_replacements"] = strconv.Itoa(n)
	if n == 0 {
		if st.boolean("fail_if_unchanged") {
			return "0", errors.New("search text was not found")
		}
		return "0", nil
	}
	return strconv.Itoa(n), files.Write(p, []byte(out), false)
}
