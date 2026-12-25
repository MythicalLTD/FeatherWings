package tokens

import (
	"strings"
	"sync"
	"time"
)

// PermissionOverride holds permissions the Panel pushed for a user on a
// server. They replace the permissions in any websocket token issued before
// the override was set, so a change takes effect on open connections without
// waiting for the token to expire.
type PermissionOverride struct {
	Permissions []string
	SetAt       time.Time
	// IgnoredFiles only counts when IgnoredSetAt is set: the Panel leaves the
	// patterns out when just the permissions changed.
	IgnoredFiles []string
	IgnoredSetAt time.Time
}

var (
	permissionOverrides sync.Map
	// pushMu keeps concurrent pushes from dropping each other's patterns.
	pushMu sync.Mutex
)

func overrideKey(server, user string) string {
	return server + ":" + user
}

// SetPushedPermissions stores the permissions for the user on the server. A nil
// ignoredFiles keeps the patterns that apply now; an empty list removes them.
func SetPushedPermissions(server, user string, permissions, ignoredFiles []string) {
	pushMu.Lock()
	defer pushMu.Unlock()

	o := &PermissionOverride{
		Permissions: append([]string(nil), permissions...),
		SetAt:       time.Now(),
	}
	if ignoredFiles != nil {
		o.IgnoredFiles = append([]string(nil), ignoredFiles...)
		o.IgnoredSetAt = o.SetAt
	} else if prev, ok := GetPushedPermissions(server, user); ok {
		o.IgnoredFiles, o.IgnoredSetAt = prev.IgnoredFiles, prev.IgnoredSetAt
	}
	permissionOverrides.Store(overrideKey(server, user), o)
}

// GetPushedPermissions returns the pushed permissions for the user on the
// server, if there are any.
func GetPushedPermissions(server, user string) (*PermissionOverride, bool) {
	v, ok := permissionOverrides.Load(overrideKey(server, user))
	if !ok {
		return nil, false
	}
	return v.(*PermissionOverride), true
}

// ClearPushedPermissions removes the pushed permissions for the user on the
// server, so the permissions in the user's token apply again.
func ClearPushedPermissions(server, user string) {
	permissionOverrides.Delete(overrideKey(server, user))
}

// ClearPushedPermissionsForServer removes every pushed permission for the
// server and returns the users that had one.
func ClearPushedPermissionsForServer(server string) []string {
	var users []string
	prefix := server + ":"
	permissionOverrides.Range(func(k, _ any) bool {
		key := k.(string)
		if strings.HasPrefix(key, prefix) {
			users = append(users, strings.TrimPrefix(key, prefix))
			permissionOverrides.Delete(key)
		}
		return true
	})
	return users
}

// ClearPushedPermissionsForUser removes every pushed permission for the user.
func ClearPushedPermissionsForUser(user string) {
	suffix := ":" + user
	permissionOverrides.Range(func(k, _ any) bool {
		key := k.(string)
		if strings.HasSuffix(key, suffix) {
			permissionOverrides.Delete(key)
		}
		return true
	})
}

// EffectiveIgnoredFiles returns the ignored_files patterns that apply to a
// token issued at issuedAt for the user on the server: the patterns pushed by
// the Panel when they were set after the token was issued, otherwise the
// patterns carried by the token itself.
func EffectiveIgnoredFiles(server, user string, issuedAt time.Time, own []string) []string {
	if server != "" && user != "" {
		if o, ok := GetPushedPermissions(server, user); ok && !o.IgnoredSetAt.IsZero() {
			if issuedAt.IsZero() || !issuedAt.After(o.IgnoredSetAt) {
				return o.IgnoredFiles
			}
		}
	}
	return own
}

// PermissionsAllow reports whether the permission list grants permission.
// A "*" grants everything except admin permissions.
func PermissionsAllow(permissions []string, permission string) bool {
	for _, k := range permissions {
		if k == permission || (!strings.HasPrefix(permission, "admin") && k == "*") {
			return true
		}
	}
	return false
}
