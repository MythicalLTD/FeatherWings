package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mythicalltd/featherwings/config"
)

const (
	testPBSServer  = "0b9b7d6e-1c1e-4a55-9a0b-6d3f7d8a0c11"
	testPBSBackupA = "8a0c6a4e-5a7d-4b0f-9d55-2a8b1f0e3c21"
	testPBSBackupB = "c3d2e1f0-9b8a-4c7d-8e6f-5a4b3c2d1e02"
)

// withFakePBSClient points the PBS client at a script that prints a fixed
// snapshot list, so snapshot selection can be tested without a PBS server.
func withFakePBSClient(t *testing.T, list string) {
	t.Helper()
	dir := t.TempDir()
	listFile := filepath.Join(dir, "list.json")
	if err := os.WriteFile(listFile, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "pbs-client")
	script := "#!/bin/sh\nif [ \"$1 $2\" = \"snapshot list\" ]; then cat '" + listFile + "'; exit 0; fi\n" +
		"case \"$4\" in *T09:*) echo 'connection refused' >&2; exit 1;; esac\necho '\"\"'\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.NewAtPath(filepath.Join(dir, "config.yml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.AuthenticationToken = "test-token"
	cfg.System.Backups.PBS = config.PBSBackups{Binary: bin, Datastore: "store"}
	config.Set(cfg)
}

func TestFindSnapshotByPathRequiresMatchingNotes(t *testing.T) {
	snapA := "ct/" + testPBSServer + "/2026-12-01T10:00:00Z"
	snapB := "ct/" + testPBSServer + "/2026-12-02T10:00:00Z"
	snapLegacy := "ct/" + testPBSServer + "/2026-11-30T10:00:00Z"
	snapUnreadable := "ct/" + testPBSServer + "/2026-11-29T09:00:00Z"
	withFakePBSClient(t, `[
		{"snapshot":"`+snapA+`","size":10,"notes":"`+testPBSBackupA+`"},
		{"snapshot":"`+snapB+`","size":20,"notes":"`+testPBSBackupB+`"},
		{"snapshot":"`+snapLegacy+`","size":30},
		{"snapshot":"`+snapUnreadable+`","size":40}
	]`)

	b := NewPBS(nil, testPBSBackupA, testPBSServer, "")
	ctx := context.Background()

	if path, size, err := b.findSnapshotByPath(ctx, snapA, testPBSBackupA); err != nil || path != snapA || size != 10 {
		t.Fatalf("matching snapshot: got (%q, %d, %v)", path, size, err)
	}
	if _, _, err := b.findSnapshotByPath(ctx, snapB, testPBSBackupA); err == nil {
		t.Fatal("snapshot of another backup must not be selected")
	}
	if path, _, err := b.findSnapshotByPath(ctx, snapLegacy, testPBSBackupA); err != nil || path != snapLegacy {
		t.Fatalf("snapshot without notes should still match by path: got (%q, %v)", path, err)
	}
	if _, _, err := b.findSnapshotByPath(ctx, snapUnreadable, testPBSBackupA); err == nil {
		t.Fatal("a snapshot whose notes cannot be read must not be selected by path")
	}
	if _, err := LocatePBSBySnapshot(nil, testPBSBackupA, testPBSServer, snapB); err == nil {
		t.Fatal("LocatePBSBySnapshot must reject a snapshot of another backup")
	}
}
