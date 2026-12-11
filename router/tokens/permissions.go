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
	Permissions  []string
	IgnoredFiles []string
	SetAt        time.Time
}

var permissionOverrides sync.Map

func overrideKey(server, user string) string {
	return server + ":" + user
}

// SetPushedPermissions stores the permissions for the user on the server.
func SetPushedPermissions(server, user string, permissions, ignoredFiles []string) {
	permissionOverrides.Store(overrideKey(server, user), &PermissionOverride{
		Permissions:  append([]string(nil), permissions...),
		IgnoredFiles: append([]string(nil), ignoredFiles...),
		SetAt:        time.Now(),
	})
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
