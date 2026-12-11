package system

import "testing"

func TestFeaturesReportCapabilities(t *testing.T) {
	for _, f := range []string{
		"resumable_backup_upload", "cpu_burst", "backup_restore_from_source", "keep_backups_on_delete", "allocation_firewall",
		"file_op_progress", "file_history", "file_collaboration", "trash", "backup_abort", "install_abort",
		"directory_download", "files_patch", "sqlite_query", "largest_directories", "file_lines", "file_stat",
		"create_symlink", "aggregate_ws", "system_logs", "ws_live_permissions", "user_ignored_files",
		"device_passthrough", "crash_policy",
	} {
		if !Features[f] {
			t.Errorf("expected feature %q to be reported", f)
		}
	}
}
