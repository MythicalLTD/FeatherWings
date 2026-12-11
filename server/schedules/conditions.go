package schedules

import (
	"regexp"
	"strconv"
	"strings"

	"emperror.dev/errors"
)

// Conditions is a set of rules that either all or any have to match.
type Conditions struct {
	Match string `json:"match"`
	Rules []Rule `json:"rules"`
}

// Rule compares a subject to a value.
type Rule struct {
	Subject         string `json:"subject"`
	Operator        string `json:"operator"`
	Value           any    `json:"value"`
	Variable        string `json:"variable,omitempty"`
	CaseInsensitive bool   `json:"case_insensitive,omitempty"`
}

var subjects = map[string]bool{"variable": true, "state": true, "cpu_percent": true, "memory_percent": true, "disk_percent": true}
var operators = map[string]bool{
	"eq": true, "neq": true, "gt": true, "gte": true, "lt": true, "lte": true, "contains": true,
	"not_contains": true, "matches": true, "not_matches": true, "empty": true, "not_empty": true,
}

func (c *Conditions) validate() error {
	switch c.Match {
	case "", "all", "any":
	default:
		return errors.New("match must be all or any")
	}
	for i, r := range c.Rules {
		if !subjects[r.Subject] {
			return errors.Errorf("rule %d has unknown subject %q", i+1, r.Subject)
		}
		if !operators[r.Operator] {
			return errors.Errorf("rule %d has unknown operator %q", i+1, r.Operator)
		}
		if r.Subject == "variable" && !variableNamePattern.MatchString(r.Variable) {
			return errors.Errorf("rule %d needs a valid variable name", i+1)
		}
		if r.Operator == "matches" || r.Operator == "not_matches" {
			if _, err := regexp.Compile(valueString(r.Value)); err != nil {
				return errors.Errorf("rule %d has an invalid pattern", i+1)
			}
		}
	}
	return nil
}

func valueString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

func parseNumber(s string) (float64, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%")), 64)
	return f, err == nil
}

// Evaluate reports whether the conditions hold. An empty rule list holds.
func (c *Conditions) Evaluate(t Target, vars map[string]string) (bool, error) {
	if c == nil || len(c.Rules) == 0 {
		return true, nil
	}
	any := c.Match == "any"
	var usage *Usage
	for _, r := range c.Rules {
		var subject string
		switch r.Subject {
		case "variable":
			subject = vars[r.Variable]
		case "state":
			subject = t.State()
		default:
			if usage == nil {
				u := t.Usage()
				usage = &u
			}
			switch r.Subject {
			case "cpu_percent":
				subject = strconv.FormatFloat(usage.CPUPercent, 'f', -1, 64)
			case "memory_percent":
				subject = strconv.FormatFloat(usage.MemoryPercent, 'f', -1, 64)
			case "disk_percent":
				subject = strconv.FormatFloat(usage.DiskPercent, 'f', -1, 64)
			}
		}
		ok, err := r.compare(subject, Interpolate(valueString(r.Value), vars))
		if err != nil {
			return false, err
		}
		if any && ok {
			return true, nil
		}
		if !any && !ok {
			return false, nil
		}
	}
	return !any, nil
}

func (r Rule) compare(subject, value string) (bool, error) {
	a, b := subject, value
	if r.CaseInsensitive {
		a, b = strings.ToLower(a), strings.ToLower(b)
	}
	switch r.Operator {
	case "eq", "neq":
		eq := a == b
		if x, ok := parseNumber(a); ok {
			if y, ok := parseNumber(b); ok {
				eq = x == y
			}
		}
		return eq == (r.Operator == "eq"), nil
	case "gt", "gte", "lt", "lte":
		x, ok1 := parseNumber(a)
		y, ok2 := parseNumber(b)
		if !ok1 || !ok2 {
			return false, nil
		}
		switch r.Operator {
		case "gt":
			return x > y, nil
		case "gte":
			return x >= y, nil
		case "lt":
			return x < y, nil
		}
		return x <= y, nil
	case "contains":
		return strings.Contains(a, b), nil
	case "not_contains":
		return !strings.Contains(a, b), nil
	case "matches", "not_matches":
		p := value
		if r.CaseInsensitive {
			p = "(?i)" + p
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return false, errors.WrapIf(err, "invalid pattern")
		}
		return re.MatchString(subject) == (r.Operator == "matches"), nil
	case "empty":
		return strings.TrimSpace(subject) == "", nil
	case "not_empty":
		return strings.TrimSpace(subject) != "", nil
	}
	return false, errors.Errorf("unknown operator %q", r.Operator)
}
