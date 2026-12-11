package filesystem

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUserIgnoreMatches(t *testing.T) {
	u := CompileUserIgnore([]string{"*.env", "secrets/*", "plugins/Private/**", "/logs/", "  ", "# comment", "!keep.env", "config/**/token.txt", "data/??.db", "[ab].key"})
	require.False(t, u.Empty())

	cases := map[string]bool{
		".env":                      true,
		"/.env":                     true,
		"app/prod.env":              true,
		"app/prod.env/inner.txt":    true,
		"keep.env":                  true, // negation is not supported
		"env":                       false,
		"secrets":                   false,
		"secrets/key.pem":           true,
		"secrets/sub/key.pem":       true, // parent secrets/sub matches
		"other/secrets/key.pem":     false,
		"plugins/Private":           true,
		"plugins/Private/a/b.yml":   true,
		"plugins/PrivateX/a.yml":    false,
		"plugins/Public/a.yml":      false,
		"logs":                      true,
		"logs/latest.log":           true,
		"server/logs/latest.log":    false,
		"config/token.txt":          true,
		"config/a/b/token.txt":      true,
		"config/a/b/other.txt":      false,
		"data/ab.db":                true,
		"data/abc.db":               false,
		"a.key":                     true,
		"c.key":                     false,
		"/":                         false,
		"":                          false,
		"../secrets/key.pem":        true,
		"x/../secrets/key.pem":      true,
		"secrets/../public.txt":     false,
		"//secrets///key.pem":       true,
		"plugins\\Private\\cfg.yml": true,
	}
	for p, want := range cases {
		require.Equal(t, want, u.Matches(p), "path %q", p)
	}
}

func TestUserIgnoreNilAndEmpty(t *testing.T) {
	var u *UserIgnore
	require.True(t, u.Empty())
	require.False(t, u.Matches("a"))
	require.False(t, u.MayContain("/"))
	require.Nil(t, CompileUserIgnore(nil))
	require.Nil(t, CompileUserIgnore([]string{"", "#x", "!y", "../etc/passwd"}))
}

func TestUserIgnoreRejectsParentReferences(t *testing.T) {
	require.Nil(t, CompileUserIgnore([]string{"../../etc/*"}))
	u := CompileUserIgnore([]string{"a/../b", "ok.txt"})
	require.NotNil(t, u)
	require.True(t, u.Matches("ok.txt"))
	require.False(t, u.Matches("b"))
}

func TestUserIgnoreMayContain(t *testing.T) {
	u := CompileUserIgnore([]string{"data/secrets/*", "plugins/Private/**"})
	require.True(t, u.MayContain("/"))
	require.True(t, u.MayContain("data"))
	require.True(t, u.MayContain("data/secrets"))
	require.True(t, u.MayContain("plugins"))
	require.False(t, u.MayContain("world"))
	require.False(t, u.MayContain("datax"))
	require.True(t, u.MayContainAnchored("data"))
	require.False(t, u.MayContainAnchored("world"))

	byName := CompileUserIgnore([]string{"*.env"})
	require.True(t, byName.MayContain("world"))
	require.False(t, byName.MayContainAnchored("world"))
	require.True(t, byName.MayContainAnchored("x.env"))
}

func TestNormalizeUserIgnorePatterns(t *testing.T) {
	in := []string{" a ", "a", "", "#c", "!n", "b\\c"}
	for i := 0; i < MaxUserIgnorePatterns+10; i++ {
		in = append(in, fmt.Sprintf("p%d", i))
	}
	out := NormalizeUserIgnorePatterns(in)
	require.Len(t, out, MaxUserIgnorePatterns)
	require.Equal(t, "a", out[0])
	require.Equal(t, "b/c", out[1])
}

func TestUserIgnoreContext(t *testing.T) {
	ctx := context.Background()
	require.Nil(t, UserIgnoreFromContext(ctx))
	require.Equal(t, ctx, WithUserIgnore(ctx, nil))
	u := CompileUserIgnore([]string{"*.env"})
	ctx2 := WithUserIgnore(ctx, u)
	require.Same(t, u, UserIgnoreFromContext(ctx2))
	require.Nil(t, UserIgnoreFromContext(nil)) //nolint:staticcheck
}

func TestLinkTargetPath(t *testing.T) {
	require.Equal(t, "secrets/key", LinkTargetPath("a/link", "../secrets/key"))
	require.Equal(t, "secrets/key", LinkTargetPath("a/link", "/secrets/key"))
	require.Equal(t, "a/b", LinkTargetPath("a/link", "b"))
	require.Equal(t, "etc/passwd", LinkTargetPath("link", "../../../etc/passwd"))
}

func TestUserIgnoreConcurrent(t *testing.T) {
	u := CompileUserIgnore([]string{"*.env", "secrets/**"})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				require.True(t, u.Matches(fmt.Sprintf("d%d/x%d.env", i, j)))
				require.False(t, u.Matches(fmt.Sprintf("d%d/x%d.txt", i, j)))
			}
		}(i)
	}
	wg.Wait()
}
