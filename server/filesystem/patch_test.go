package filesystem

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseAndApplyUnifiedPatch(t *testing.T) {
	patch := "diff --git a/config.yml b/config.yml\n" +
		"index 1111111..2222222 100644\n" +
		"--- a/config.yml\n" +
		"+++ b/config.yml\n" +
		"@@ -1,3 +1,3 @@\n" +
		" a: 1\n" +
		"-b: 2\n" +
		"+b: 3\n" +
		" c: 4\n" +
		"diff --git a/new.txt b/new.txt\n" +
		"new file mode 100644\n" +
		"--- /dev/null\n" +
		"+++ b/new.txt\n" +
		"@@ -0,0 +1,2 @@\n" +
		"+hello\n" +
		"+world\n" +
		"\\ No newline at end of file\n" +
		"diff --git a/old.txt b/old.txt\n" +
		"deleted file mode 100644\n" +
		"--- a/old.txt\n" +
		"+++ /dev/null\n" +
		"@@ -1 +0,0 @@\n" +
		"-bye\n"
	patches, err := ParseUnifiedPatch([]byte(patch), 1)
	require.NoError(t, err)
	require.Len(t, patches, 3)
	require.Equal(t, "config.yml", patches[0].Path())
	require.True(t, patches[1].IsNew)
	require.Equal(t, "new.txt", patches[1].Path())
	require.True(t, patches[2].IsDelete)
	require.Equal(t, "old.txt", patches[2].Path())

	out, err := ApplyPatchHunks([]byte("a: 1\nb: 2\nc: 4\n"), patches[0].Hunks)
	require.NoError(t, err)
	require.Equal(t, "a: 1\nb: 3\nc: 4\n", string(out))

	out, err = ApplyPatchHunks(nil, patches[1].Hunks)
	require.NoError(t, err)
	require.Equal(t, "hello\nworld", string(out))

	out, err = ApplyPatchHunks([]byte("bye\n"), patches[2].Hunks)
	require.NoError(t, err)
	require.Empty(t, out)
}

func TestApplyPatchWithOffsetAndMismatch(t *testing.T) {
	patch := "--- a/f\n+++ b/f\n@@ -2,2 +2,2 @@\n x\n-y\n+Y\n@@ -10,1 +10,2 @@\n z\n+after\n"
	patches, err := ParseUnifiedPatch([]byte(patch), 1)
	require.NoError(t, err)
	// The file has two extra lines on top, so both hunks apply with an offset.
	out, err := ApplyPatchHunks([]byte("pre1\npre2\nw\nx\ny\n1\n2\n3\n4\n5\n6\nz\nend\n"), patches[0].Hunks)
	require.NoError(t, err)
	require.Equal(t, "pre1\npre2\nw\nx\nY\n1\n2\n3\n4\n5\n6\nz\nafter\nend\n", string(out))

	_, err = ApplyPatchHunks([]byte("nothing\nhere\n"), patches[0].Hunks)
	require.Error(t, err)
	require.True(t, IsPatchError(err))
}

func TestParseUnifiedPatchRejects(t *testing.T) {
	for name, patch := range map[string]string{
		"empty":     "",
		"binary":    "diff --git a/x b/x\nGIT binary patch\nliteral 0\n",
		"rename":    "diff --git a/x b/y\nsimilarity index 100%\nrename from x\nrename to y\n",
		"truncated": "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n a\n",
		"badline":   "--- a/f\n+++ b/f\n@@ -1 +1 @@\n?x\n",
		"nohdr":     "@@ -1 +1 @@\n-a\n+b\n",
		"diffnames": "--- a/f\n+++ b/g\n@@ -1 +1 @@\n-a\n+b\n",
	} {
		_, err := ParseUnifiedPatch([]byte(patch), 1)
		require.Error(t, err, name)
		require.True(t, IsPatchError(err), name)
	}
	_, err := ParseUnifiedPatch([]byte("--- f\n+++ f\n@@ -1 +1 @@\n-a\n+b\n"), 1)
	require.Error(t, err, "strip beyond the path")
	p, err := ParseUnifiedPatch([]byte("--- f\n+++ f\n@@ -1 +1 @@\n-a\n+b\n"), 0)
	require.NoError(t, err)
	require.Equal(t, "f", p[0].Path())
}
