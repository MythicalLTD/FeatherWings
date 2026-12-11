package filesystem

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"emperror.dev/errors"
)

// PatchHunk is one hunk of a unified diff.
type PatchHunk struct {
	OldStart int
	OldLines int
	NewStart int
	NewLines int
	// Lines holds the hunk body. Each entry starts with ' ', '-' or '+', and
	// includes its trailing newline unless the line had none.
	Lines []string
}

// FilePatch is the set of changes to a single file in a unified diff.
type FilePatch struct {
	OldPath  string
	NewPath  string
	IsNew    bool
	IsDelete bool
	Hunks    []PatchHunk
}

// Path returns the path the patch applies to.
func (p FilePatch) Path() string {
	if p.IsDelete || p.NewPath == "" {
		return p.OldPath
	}
	return p.NewPath
}

// ErrPatchInvalid wraps every error caused by a malformed patch.
var ErrPatchInvalid = errors.New("invalid patch")

// ErrPatchMismatch is returned when a hunk does not match the file.
var ErrPatchMismatch = errors.New("patch does not apply")

func patchErrorf(format string, args ...any) error {
	return errors.WrapIf(fmt.Errorf(format, args...), ErrPatchInvalid.Error())
}

// stripPatchPath removes the first strip components of p, as patch -p does.
func stripPatchPath(p string, strip int) (string, bool) {
	if i := strings.IndexByte(p, '\t'); i >= 0 {
		p = p[:i]
	}
	p = strings.TrimSpace(p)
	if len(p) >= 2 && p[0] == '"' && p[len(p)-1] == '"' {
		if unq, err := strconv.Unquote(p); err == nil {
			p = unq
		}
	}
	if p == "/dev/null" {
		return "", true
	}
	for i := 0; i < strip; i++ {
		idx := strings.IndexByte(p, '/')
		if idx < 0 {
			return "", false
		}
		p = p[idx+1:]
	}
	if p == "" {
		return "", false
	}
	return p, true
}

func parseHunkRange(s string) (int, int, error) {
	start, count, found := strings.Cut(s, ",")
	a, err := strconv.Atoi(start)
	if err != nil || a < 0 {
		return 0, 0, patchErrorf("bad hunk range %q", s)
	}
	b := 1
	if found {
		if b, err = strconv.Atoi(count); err != nil || b < 0 {
			return 0, 0, patchErrorf("bad hunk range %q", s)
		}
	}
	return a, b, nil
}

// splitLinesKeep splits data into lines, keeping each trailing newline.
func splitLinesKeep(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	var out []string
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			out = append(out, string(data))
			break
		}
		out = append(out, string(data[:i+1]))
		data = data[i+1:]
	}
	return out
}

// ParseUnifiedPatch parses a unified or git style diff that may touch several
// files. strip removes leading path components, as patch -p does. Binary
// patches, renames and copies are refused.
func ParseUnifiedPatch(data []byte, strip int) ([]FilePatch, error) {
	if strip < 0 || strip > 64 {
		return nil, patchErrorf("strip must be between 0 and 64")
	}
	lines := splitLinesKeep(data)
	var (
		patches []FilePatch
		cur     *FilePatch
	)
	flush := func() {
		if cur != nil {
			patches = append(patches, *cur)
			cur = nil
		}
	}
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		line := strings.TrimRight(raw, "\r\n")
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flush()
			cur = &FilePatch{}
		case strings.HasPrefix(line, "GIT binary patch"), strings.HasPrefix(line, "Binary files "):
			return nil, patchErrorf("binary patches are not supported")
		case strings.HasPrefix(line, "rename from "), strings.HasPrefix(line, "rename to "),
			strings.HasPrefix(line, "copy from "), strings.HasPrefix(line, "copy to "):
			return nil, patchErrorf("renames and copies are not supported")
		case strings.HasPrefix(line, "new file mode"):
			if cur == nil {
				cur = &FilePatch{}
			}
			cur.IsNew = true
		case strings.HasPrefix(line, "deleted file mode"):
			if cur == nil {
				cur = &FilePatch{}
			}
			cur.IsDelete = true
		case strings.HasPrefix(line, "--- ") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ "):
			if cur == nil || len(cur.Hunks) > 0 || cur.OldPath != "" || cur.NewPath != "" {
				flush()
				cur = &FilePatch{}
			}
			oldPath, ok := stripPatchPath(line[4:], strip)
			if !ok {
				return nil, patchErrorf("cannot strip %d components from %q", strip, line[4:])
			}
			newLine := strings.TrimRight(lines[i+1], "\r\n")
			newPath, ok := stripPatchPath(newLine[4:], strip)
			if !ok {
				return nil, patchErrorf("cannot strip %d components from %q", strip, newLine[4:])
			}
			i++
			cur.OldPath, cur.NewPath = oldPath, newPath
			if oldPath == "" {
				cur.IsNew = true
			}
			if newPath == "" {
				cur.IsDelete = true
			}
			if oldPath == "" && newPath == "" {
				return nil, patchErrorf("patch has no file name")
			}
			if oldPath != "" && newPath != "" && oldPath != newPath {
				return nil, patchErrorf("renames and copies are not supported")
			}
		case strings.HasPrefix(line, "@@ "):
			if cur == nil || (cur.OldPath == "" && cur.NewPath == "") {
				return nil, patchErrorf("hunk without a file header")
			}
			end := strings.Index(line[3:], " @@")
			if end < 0 {
				return nil, patchErrorf("bad hunk header %q", line)
			}
			fields := strings.Fields(line[3 : 3+end])
			if len(fields) != 2 || !strings.HasPrefix(fields[0], "-") || !strings.HasPrefix(fields[1], "+") {
				return nil, patchErrorf("bad hunk header %q", line)
			}
			h := PatchHunk{}
			var err error
			if h.OldStart, h.OldLines, err = parseHunkRange(fields[0][1:]); err != nil {
				return nil, err
			}
			if h.NewStart, h.NewLines, err = parseHunkRange(fields[1][1:]); err != nil {
				return nil, err
			}
			oldSeen, newSeen := 0, 0
			for oldSeen < h.OldLines || newSeen < h.NewLines {
				i++
				if i >= len(lines) {
					return nil, patchErrorf("unexpected end of hunk")
				}
				body := lines[i]
				if strings.HasPrefix(body, "\\") {
					continue
				}
				// Some tools drop the single space of an empty context line.
				if body == "\n" || body == "\r\n" {
					body = " " + body
				}
				switch body[0] {
				case ' ':
					oldSeen++
					newSeen++
				case '-':
					oldSeen++
				case '+':
					newSeen++
				default:
					return nil, patchErrorf("unexpected line in hunk: %q", strings.TrimRight(body, "\r\n"))
				}
				if oldSeen > h.OldLines || newSeen > h.NewLines {
					return nil, patchErrorf("hunk is longer than its header says")
				}
				h.Lines = append(h.Lines, body)
			}
			// A "\ No newline at end of file" marker removes the newline from
			// the line before it.
			for i+1 < len(lines) && strings.HasPrefix(lines[i+1], "\\") {
				i++
				if n := len(h.Lines); n > 0 {
					h.Lines[n-1] = strings.TrimSuffix(strings.TrimSuffix(h.Lines[n-1], "\n"), "\r")
				}
			}
			cur.Hunks = append(cur.Hunks, h)
		}
	}
	flush()

	var out []FilePatch
	for _, p := range patches {
		if p.OldPath == "" && p.NewPath == "" {
			// A git header with no content changes, such as a mode change.
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, patchErrorf("patch does not contain any changes")
	}
	return out, nil
}

// ApplyPatchHunks applies hunks to original. Each hunk must match exactly; it
// is searched for near the position its header gives, after any earlier hunk.
func ApplyPatchHunks(original []byte, hunks []PatchHunk) ([]byte, error) {
	src := splitLinesKeep(original)
	var out []string
	pos := 0
	offset := 0
	for n, h := range hunks {
		var oldBlock, newBlock []string
		for _, l := range h.Lines {
			switch l[0] {
			case ' ':
				oldBlock = append(oldBlock, l[1:])
				newBlock = append(newBlock, l[1:])
			case '-':
				oldBlock = append(oldBlock, l[1:])
			case '+':
				newBlock = append(newBlock, l[1:])
			}
		}
		want := h.OldStart - 1
		if h.OldLines == 0 {
			want = h.OldStart
		}
		want += offset
		at := -1
		matches := func(i int) bool {
			if i < pos || i+len(oldBlock) > len(src) {
				return false
			}
			for k, l := range oldBlock {
				if src[i+k] != l {
					return false
				}
			}
			return true
		}
		for d := 0; d <= len(src); d++ {
			if matches(want + d) {
				at = want + d
				break
			}
			if d > 0 && matches(want-d) {
				at = want - d
				break
			}
		}
		if at < 0 {
			return nil, errors.WrapIf(fmt.Errorf("hunk %d does not match at line %d", n+1, h.OldStart), ErrPatchMismatch.Error())
		}
		out = append(out, src[pos:at]...)
		out = append(out, newBlock...)
		pos = at + len(oldBlock)
		offset = at - (want - offset)
	}
	out = append(out, src[pos:]...)
	var b bytes.Buffer
	for _, l := range out {
		b.WriteString(l)
	}
	return b.Bytes(), nil
}

// IsPatchError reports whether err came from parsing or applying a patch.
func IsPatchError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.HasPrefix(msg, ErrPatchInvalid.Error()+":") || strings.HasPrefix(msg, ErrPatchMismatch.Error()+":")
}
