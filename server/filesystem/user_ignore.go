package filesystem

import (
	"context"
	"path"
	"regexp"
	"strings"

	"emperror.dev/errors"
)

// MaxUserIgnorePatterns is the most patterns a single user may be given.
const MaxUserIgnorePatterns = 200

// maxUserIgnorePatternLength is the longest pattern that is accepted.
const maxUserIgnorePatternLength = 512

// UserIgnore holds the ignored_files patterns of a single user (for example a
// subuser of a server). Matching paths are hidden from that user and every
// read, write, rename, delete or archive operation on them is refused. It is
// applied on top of the server wide egg denylist, never instead of it.
//
// Pattern syntax:
//   - "*" matches any run of characters except "/", "?" one character except
//     "/", "**" any run of characters including "/", and [abc] a character set.
//   - A pattern without a "/" (such as "*.env") matches a file or directory of
//     that name at any depth.
//   - A pattern with a "/" (such as "secrets/*" or "/plugins/Private/**") is
//     matched from the server root; a leading "/" is optional.
//   - A trailing "/" or "/**" also matches the directory itself.
//   - A matching directory hides everything inside it.
//
// Empty lines and lines starting with "#" are ignored. Negation ("!") is not
// supported; such patterns are dropped.
type UserIgnore struct {
	patterns []userIgnorePattern
}

type userIgnorePattern struct {
	// anchored patterns are matched against the path from the server root,
	// others against every single path segment.
	anchored bool
	// literal is the leading part of an anchored pattern before the first
	// wildcard, used to tell whether a directory may contain a match.
	literal string
	re      *regexp.Regexp
}

// NormalizeUserIgnorePatterns trims the patterns, removes empty lines,
// comments, negations, duplicates and patterns that are too long, and caps the
// list at MaxUserIgnorePatterns.
func NormalizeUserIgnorePatterns(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		p := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
		if p == "" || strings.HasPrefix(p, "#") || strings.HasPrefix(p, "!") || len(p) > maxUserIgnorePatternLength {
			continue
		}
		if strings.ContainsRune(p, 0) {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
		if len(out) >= MaxUserIgnorePatterns {
			break
		}
	}
	return out
}

// CompileUserIgnore compiles patterns. It returns nil when no usable pattern
// is left, and a nil *UserIgnore matches nothing.
func CompileUserIgnore(patterns []string) *UserIgnore {
	var out []userIgnorePattern
	for _, p := range NormalizeUserIgnorePatterns(patterns) {
		if cp, ok := compileUserIgnorePattern(p); ok {
			out = append(out, cp)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return &UserIgnore{patterns: out}
}

func compileUserIgnorePattern(p string) (userIgnorePattern, bool) {
	anchored := strings.HasPrefix(p, "/")
	p = strings.TrimLeft(p, "/")
	dirSelf := false
	switch {
	case strings.HasSuffix(p, "/**"):
		p = strings.TrimSuffix(p, "/**")
		dirSelf = true
	case strings.HasSuffix(p, "/"):
		p = strings.TrimRight(p, "/")
		dirSelf = true
	}
	if p == "" || p == "**" {
		// A pattern for the whole server would hide everything; it is almost
		// always a mistake, so it is matched as "every entry".
		p = "**"
		anchored = true
	}
	// Collapse duplicate slashes and refuse parent references: a pattern
	// cannot point outside the server root.
	segs := strings.Split(p, "/")
	clean := segs[:0]
	for _, s := range segs {
		if s == "" || s == "." {
			continue
		}
		if s == ".." {
			return userIgnorePattern{}, false
		}
		clean = append(clean, s)
	}
	if len(clean) == 0 {
		return userIgnorePattern{}, false
	}
	p = strings.Join(clean, "/")
	if strings.Contains(p, "/") {
		anchored = true
	}

	expr := globToRegexp(p)
	if dirSelf {
		// "dir/" and "dir/**" both cover the directory and its contents; the
		// directory match already covers the contents (see Matches).
		expr = "(?:" + expr + ")"
	}
	re, err := regexp.Compile("^" + expr + "$")
	if err != nil {
		return userIgnorePattern{}, false
	}
	literal := ""
	if anchored {
		if i := strings.IndexAny(p, "*?["); i >= 0 {
			literal = p[:i]
			if j := strings.LastIndex(literal, "/"); j >= 0 {
				literal = literal[:j]
			} else {
				literal = ""
			}
		} else {
			literal = p
		}
	}
	return userIgnorePattern{anchored: anchored, literal: literal, re: re}, true
}

// globToRegexp converts a glob to a regular expression body.
func globToRegexp(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch c {
		case '*':
			if i+1 < len(p) && p[i+1] == '*' {
				i++
				// "**/" also matches no directory at all.
				if i+1 < len(p) && p[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			end := strings.IndexByte(p[i+1:], ']')
			if end < 0 {
				b.WriteString(regexp.QuoteMeta("["))
				continue
			}
			class := p[i+1 : i+1+end]
			i += end + 1
			neg := false
			if strings.HasPrefix(class, "!") || strings.HasPrefix(class, "^") {
				neg = true
				class = class[1:]
			}
			var cb strings.Builder
			for _, r := range class {
				if r == '/' {
					continue
				}
				if r == '-' {
					cb.WriteRune(r)
					continue
				}
				cb.WriteString(regexp.QuoteMeta(string(r)))
			}
			if cb.Len() == 0 {
				b.WriteString(regexp.QuoteMeta("[" + class + "]"))
				continue
			}
			if neg {
				b.WriteString("[^/" + cb.String() + "]")
			} else {
				b.WriteString("[" + cb.String() + "]")
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

// cleanUserPath turns p into a path relative to the server root without
// leading or trailing slashes. Parent references cannot leave the root.
func cleanUserPath(p string) string {
	p = path.Clean("/" + strings.ReplaceAll(p, "\\", "/"))
	return strings.Trim(p, "/")
}

// Empty reports whether u matches nothing.
func (u *UserIgnore) Empty() bool {
	return u == nil || len(u.patterns) == 0
}

// Matches reports whether p, or any directory that contains it, matches one
// of the patterns.
func (u *UserIgnore) Matches(p string) bool {
	if u.Empty() {
		return false
	}
	rel := cleanUserPath(p)
	if rel == "" {
		return false
	}
	segs := strings.Split(rel, "/")
	for _, pat := range u.patterns {
		if pat.anchored {
			for i := 1; i <= len(segs); i++ {
				if pat.re.MatchString(strings.Join(segs[:i], "/")) {
					return true
				}
			}
			continue
		}
		for _, s := range segs {
			if pat.re.MatchString(s) {
				return true
			}
		}
	}
	return false
}

// MayContain reports whether something inside directory dir could match a
// pattern. Patterns without a "/" can match at any depth, so they make every
// directory a possible match. It is used where the contents of a directory
// cannot be checked one by one.
func (u *UserIgnore) MayContain(dir string) bool {
	if u.Empty() {
		return false
	}
	if u.Matches(dir) {
		return true
	}
	rel := cleanUserPath(dir)
	for _, pat := range u.patterns {
		if !pat.anchored {
			return true
		}
		if rel == "" || pat.literal == "" {
			return true
		}
		if pat.literal == rel || strings.HasPrefix(pat.literal, rel+"/") {
			return true
		}
	}
	return false
}

// MayContainAnchored is MayContain for patterns with a "/" only. Moving or
// changing a directory does not change the names inside it, so patterns
// matched by name keep matching; only patterns matched from the root are
// affected.
func (u *UserIgnore) MayContainAnchored(dir string) bool {
	if u.Empty() {
		return false
	}
	if u.Matches(dir) {
		return true
	}
	rel := cleanUserPath(dir)
	for _, pat := range u.patterns {
		if !pat.anchored {
			continue
		}
		if rel == "" || pat.literal == "" || pat.literal == rel || strings.HasPrefix(pat.literal, rel+"/") {
			return true
		}
	}
	return false
}

type userIgnoreKey struct{}

// WithUserIgnore returns a context that carries u, so archive and download
// operations started with it also leave out the paths u matches.
func WithUserIgnore(ctx context.Context, u *UserIgnore) context.Context {
	if u.Empty() {
		return ctx
	}
	return context.WithValue(ctx, userIgnoreKey{}, u)
}

// UserIgnoreFromContext returns the patterns carried by ctx, if any.
func UserIgnoreFromContext(ctx context.Context) *UserIgnore {
	if ctx == nil {
		return nil
	}
	u, _ := ctx.Value(userIgnoreKey{}).(*UserIgnore)
	return u
}

// isIgnoredCtx is IsIgnored that also refuses paths matched by the user
// patterns carried by ctx.
func (fs *Filesystem) isIgnoredCtx(ctx context.Context, paths ...string) error {
	if err := fs.IsIgnored(paths...); err != nil {
		return err
	}
	if u := UserIgnoreFromContext(ctx); u != nil {
		for _, p := range paths {
			if u.Matches(p) {
				return errors.WithStack(&Error{code: ErrCodeDenylistFile, path: p, resolved: p})
			}
		}
	}
	return nil
}

// linkTargetPath returns the path, from the server root, that a link at p
// pointing at target refers to. Absolute targets are treated as paths from the
// server root.
func linkTargetPath(p, target string) string {
	target = strings.ReplaceAll(target, "\\", "/")
	if strings.HasPrefix(target, "/") {
		return cleanUserPath(target)
	}
	return cleanUserPath(path.Join(path.Dir("/"+strings.ReplaceAll(p, "\\", "/")), target))
}

// LinkTargetPath is linkTargetPath for callers outside the package.
func LinkTargetPath(p, target string) string {
	return linkTargetPath(p, target)
}
