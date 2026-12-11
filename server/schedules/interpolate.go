package schedules

import (
	"regexp"
	"strconv"
	"time"
)

var placeholderPattern = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]{0,63})\s*\}\}`)

// variableNamePattern is the set of names a user variable may have.
var variableNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// maxVariableBytes caps the size of a single variable value.
const maxVariableBytes = 64 * 1024

// builtins returns the values of the placeholders every run provides.
func builtins(t Target, scheduleName string, now time.Time) map[string]string {
	return map[string]string{
		"server_uuid":   t.ID(),
		"server_name":   t.Name(),
		"schedule_name": scheduleName,
		"now":           now.Format(time.RFC3339),
		"timestamp":     strconv.FormatInt(now.Unix(), 10),
		"date":          now.Format("2006-01-02"),
		"time":          now.Format("15:04:05"),
	}
}

// Interpolate replaces {{name}} placeholders with values from vars. A
// placeholder for an unknown name is kept as it is.
func Interpolate(s string, vars map[string]string) string {
	if len(s) < 4 {
		return s
	}
	return placeholderPattern.ReplaceAllStringFunc(s, func(m string) string {
		name := placeholderPattern.FindStringSubmatch(m)[1]
		if v, ok := vars[name]; ok {
			return v
		}
		return m
	})
}

func truncateValue(s string) string {
	if len(s) > maxVariableBytes {
		return s[:maxVariableBytes]
	}
	return s
}
