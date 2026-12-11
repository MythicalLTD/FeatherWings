package backup

import "github.com/mythicalltd/featherwings/system"

func init() {
	// Reported in /api/system features when the adapter is enabled, configured
	// and its binary is installed.
	system.RegisterFeature("backup_restic", ResticAvailable)
	system.RegisterFeature("backup_kopia", KopiaAvailable)
}
