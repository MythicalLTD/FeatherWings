package schedules

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"emperror.dev/errors"
	"github.com/google/uuid"
)

// Limits that keep a single server from using unbounded resources.
const (
	MaxSchedules       = 100
	MaxStepsPerRun     = 200
	MaxSleepSeconds    = 3600
	MaxWaitSeconds     = 600
	DefaultWaitSeconds = 60
)

// Step types.
const (
	StepCommand            = "command"
	StepPower              = "power"
	StepBackup             = "backup"
	StepSleep              = "sleep"
	StepSetVariable        = "set_variable"
	StepIf                 = "if"
	StepElseIf             = "else_if"
	StepElse               = "else"
	StepEndIf              = "end_if"
	StepWaitForState       = "wait_for_state"
	StepWaitForConsoleLine = "wait_for_console_line"
	StepFileWrite          = "file_write"
	StepFileCopy           = "file_copy"
	StepFileDelete         = "file_delete"
	StepFileCompress       = "file_compress"
	StepFilePatch          = "file_patch"
)

var stepTypes = map[string]bool{
	StepCommand: true, StepPower: true, StepBackup: true, StepSleep: true, StepSetVariable: true,
	StepIf: true, StepElseIf: true, StepElse: true, StepEndIf: true, StepWaitForState: true,
	StepWaitForConsoleLine: true, StepFileWrite: true, StepFileCopy: true, StepFileDelete: true,
	StepFileCompress: true, StepFilePatch: true,
}

// Schedule is a set of steps that runs on a cron expression or on demand.
type Schedule struct {
	UUID           string      `json:"uuid"`
	Name           string      `json:"name"`
	Enabled        bool        `json:"enabled"`
	Cron           string      `json:"cron"`
	Timezone       string      `json:"timezone,omitempty"`
	OnlyWhenOnline bool        `json:"only_when_online"`
	Conditions     *Conditions `json:"conditions,omitempty"`
	Steps          []Step      `json:"steps"`

	cron *Cron
	loc  *time.Location
}

// Step is one action of a schedule. Its options are read from "payload" (or
// "config"/"params") when present, otherwise from the step object itself. A
// payload that is a plain string, as sent for classic tasks, is available as
// the "value" option.
type Step struct {
	Type              string                     `json:"type"`
	Options           map[string]json.RawMessage `json:"payload,omitempty"`
	TimeOffset        int                        `json:"time_offset,omitempty"`
	ContinueOnFailure bool                       `json:"continue_on_failure,omitempty"`
}

// UnmarshalJSON accepts the formats described on Step.
func (s *Step) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	s.Type = ""
	for _, k := range []string{"type", "action"} {
		if v, ok := raw[k]; ok {
			var t string
			if err := json.Unmarshal(v, &t); err == nil && t != "" {
				s.Type = strings.ToLower(strings.TrimSpace(t))
				break
			}
		}
	}
	if v, ok := raw["time_offset"]; ok {
		_ = json.Unmarshal(v, &s.TimeOffset)
	}
	if v, ok := raw["continue_on_failure"]; ok {
		_ = json.Unmarshal(v, &s.ContinueOnFailure)
	}
	s.Options = raw
	for _, k := range []string{"payload", "config", "params"} {
		v, ok := raw[k]
		if !ok {
			continue
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(v, &obj); err == nil && obj != nil {
			s.Options = obj
			break
		}
		var str string
		if err := json.Unmarshal(v, &str); err == nil {
			s.Options = map[string]json.RawMessage{"value": v}
			break
		}
	}
	return nil
}

// MarshalJSON writes the step in its canonical form.
func (s Step) MarshalJSON() ([]byte, error) {
	opts := map[string]json.RawMessage{}
	for k, v := range s.Options {
		switch k {
		case "type", "action", "time_offset", "continue_on_failure":
			continue
		}
		opts[k] = v
	}
	return json.Marshal(struct {
		Type              string                     `json:"type"`
		Payload           map[string]json.RawMessage `json:"payload"`
		TimeOffset        int                        `json:"time_offset,omitempty"`
		ContinueOnFailure bool                       `json:"continue_on_failure,omitempty"`
	}{s.Type, opts, s.TimeOffset, s.ContinueOnFailure})
}

// str returns a string option. Numbers and booleans are returned in their
// JSON form.
func (s Step) str(keys ...string) string {
	for _, k := range keys {
		v, ok := s.Options[k]
		if !ok || string(v) == "null" {
			continue
		}
		var out string
		if err := json.Unmarshal(v, &out); err == nil {
			return out
		}
		return strings.TrimSpace(string(v))
	}
	return ""
}

func (s Step) num(def float64, keys ...string) float64 {
	for _, k := range keys {
		v, ok := s.Options[k]
		if !ok {
			continue
		}
		var f float64
		if err := json.Unmarshal(v, &f); err == nil {
			return f
		}
		var str string
		if err := json.Unmarshal(v, &str); err == nil {
			if f, ok := parseNumber(str); ok {
				return f
			}
		}
	}
	return def
}

func (s Step) boolean(keys ...string) bool {
	for _, k := range keys {
		v, ok := s.Options[k]
		if !ok {
			continue
		}
		var b bool
		if err := json.Unmarshal(v, &b); err == nil {
			return b
		}
		var str string
		if err := json.Unmarshal(v, &str); err == nil {
			return str == "true" || str == "1"
		}
		var n float64
		if err := json.Unmarshal(v, &n); err == nil {
			return n != 0
		}
	}
	return false
}

func (s Step) strings(keys ...string) []string {
	for _, k := range keys {
		v, ok := s.Options[k]
		if !ok {
			continue
		}
		var list []string
		if err := json.Unmarshal(v, &list); err == nil {
			return list
		}
		var one string
		if err := json.Unmarshal(v, &one); err == nil && one != "" {
			return []string{one}
		}
	}
	return nil
}

func (s Step) conditions() (*Conditions, error) {
	v, ok := s.Options["conditions"]
	if !ok {
		return nil, errors.New("missing conditions")
	}
	var c Conditions
	if err := json.Unmarshal(v, &c); err != nil {
		return nil, errors.WrapIf(err, "invalid conditions")
	}
	return &c, nil
}

// Validate checks a schedule and prepares it to be run. It fills in a UUID
// when none is set.
func (s *Schedule) Validate() error {
	if s.UUID == "" {
		s.UUID = uuid.NewString()
	}
	if _, err := uuid.Parse(s.UUID); err != nil {
		return errors.Errorf("schedules: %q is not a valid uuid", s.UUID)
	}
	s.Name = strings.TrimSpace(s.Name)
	if len(s.Name) > 191 {
		return errors.New("schedules: name is too long")
	}
	loc := time.Local
	if s.Timezone != "" {
		l, err := time.LoadLocation(s.Timezone)
		if err != nil {
			return errors.Errorf("schedules: unknown timezone %q", s.Timezone)
		}
		loc = l
	}
	s.loc = loc
	if strings.TrimSpace(s.Cron) == "" {
		if s.Enabled {
			return errors.New("schedules: an enabled schedule needs a cron expression")
		}
		s.cron = nil
	} else {
		c, err := ParseCron(s.Cron)
		if err != nil {
			return errors.WrapIf(err, "schedules: invalid cron expression")
		}
		s.cron = c
	}
	if s.Conditions != nil {
		if err := s.Conditions.validate(); err != nil {
			return errors.WrapIf(err, "schedules: invalid conditions")
		}
	}
	if len(s.Steps) > MaxStepsPerRun {
		return errors.Errorf("schedules: a schedule can have at most %d steps", MaxStepsPerRun)
	}
	depth := 0
	elseSeen := []bool{}
	for i, st := range s.Steps {
		if !stepTypes[st.Type] {
			return errors.Errorf("schedules: step %d has unknown type %q", i+1, st.Type)
		}
		if st.TimeOffset < 0 || st.TimeOffset > MaxSleepSeconds {
			return errors.Errorf("schedules: step %d has an invalid time_offset", i+1)
		}
		if err := validateStep(st); err != nil {
			return errors.Errorf("schedules: step %d (%s): %s", i+1, st.Type, err.Error())
		}
		switch st.Type {
		case StepIf:
			depth++
			elseSeen = append(elseSeen, false)
		case StepElseIf, StepElse:
			if depth == 0 {
				return errors.Errorf("schedules: step %d: %s without if", i+1, st.Type)
			}
			if elseSeen[depth-1] {
				return errors.Errorf("schedules: step %d: %s after else", i+1, st.Type)
			}
			if st.Type == StepElse {
				elseSeen[depth-1] = true
			}
		case StepEndIf:
			if depth == 0 {
				return errors.Errorf("schedules: step %d: end_if without if", i+1)
			}
			depth--
			elseSeen = elseSeen[:depth]
		}
	}
	if depth != 0 {
		return errors.New("schedules: if without end_if")
	}
	return nil
}

func validateStep(st Step) error {
	switch st.Type {
	case StepCommand:
		if strings.TrimSpace(st.str("command", "value")) == "" {
			return errors.New("command is required")
		}
	case StepPower:
		switch st.str("action", "signal", "value") {
		case "start", "stop", "restart", "kill":
		default:
			return errors.New("action must be start, stop, restart or kill")
		}
	case StepSleep:
		if n := st.num(-1, "seconds", "duration", "value"); n < 0 || n > MaxSleepSeconds {
			return errors.Errorf("seconds must be between 0 and %d", MaxSleepSeconds)
		}
	case StepSetVariable:
		if !variableNamePattern.MatchString(st.str("name", "variable")) {
			return errors.New("a valid variable name is required")
		}
		switch st.str("mode") {
		case "", "set", "append", "increment", "decrement":
		case "regex_extract":
			if _, err := regexp.Compile(st.str("pattern")); err != nil {
				return errors.WrapIf(err, "invalid pattern")
			}
		default:
			return errors.New("unknown mode")
		}
	case StepIf, StepElseIf:
		c, err := st.conditions()
		if err != nil {
			return err
		}
		return c.validate()
	case StepWaitForState:
		switch st.str("state") {
		case "offline", "starting", "running", "stopping":
		default:
			return errors.New("state must be offline, starting, running or stopping")
		}
		return validateWait(st)
	case StepWaitForConsoleLine:
		p := st.str("pattern")
		if p == "" {
			return errors.New("pattern is required")
		}
		if st.str("mode") != "contains" {
			if _, err := regexp.Compile(p); err != nil {
				return errors.WrapIf(err, "invalid pattern")
			}
		}
		return validateWait(st)
	case StepFileWrite:
		if st.str("path") == "" {
			return errors.New("path is required")
		}
	case StepFileCopy:
		if st.str("source") == "" {
			return errors.New("source is required")
		}
	case StepFileDelete:
		if len(st.strings("paths", "path")) == 0 {
			return errors.New("paths are required")
		}
	case StepFileCompress:
		if len(st.strings("files")) == 0 {
			return errors.New("files are required")
		}
	case StepFilePatch:
		if st.str("path") == "" || st.str("search") == "" {
			return errors.New("path and search are required")
		}
		if st.str("mode") == "regex" {
			if _, err := regexp.Compile(st.str("search")); err != nil {
				return errors.WrapIf(err, "invalid search pattern")
			}
		}
	}
	return nil
}

func validateWait(st Step) error {
	if t := st.num(DefaultWaitSeconds, "timeout"); t < 1 || t > MaxWaitSeconds {
		return errors.Errorf("timeout must be between 1 and %d", MaxWaitSeconds)
	}
	switch st.str("on_timeout") {
	case "", "fail", "continue":
	default:
		return errors.New("on_timeout must be fail or continue")
	}
	return nil
}
