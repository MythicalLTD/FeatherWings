package tokens

import (
	"testing"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
	"github.com/stretchr/testify/require"
)

func TestPushedPermissionsOverrideOlderTokens(t *testing.T) {
	server, user := "srv-perm-test", "user-perm-test"
	t.Cleanup(func() { ClearPushedPermissionsForUser(user) })

	p := &WebsocketPayload{
		Payload:     jwt.Payload{IssuedAt: jwt.NumericDate(time.Now().Add(-time.Minute))},
		UserUUID:    user,
		ServerUUID:  server,
		Permissions: []string{"websocket.connect", "control.console", "backup.read"},
	}
	// The token is issued before Wings booted in this test process, which the
	// denylist refuses, so check the permission list directly.
	require.ElementsMatch(t, p.Permissions, p.effectivePermissionsLocked())

	SetPushedPermissions(server, user, []string{"websocket.connect"}, []string{"/secret"})
	require.Equal(t, []string{"websocket.connect"}, p.effectivePermissionsLocked())

	// A token issued after the push uses its own permissions again.
	newer := &WebsocketPayload{
		Payload:     jwt.Payload{IssuedAt: jwt.NumericDate(time.Now().Add(time.Hour))},
		UserUUID:    user,
		ServerUUID:  server,
		Permissions: p.Permissions,
	}
	require.ElementsMatch(t, p.Permissions, newer.effectivePermissionsLocked())

	o, ok := GetPushedPermissions(server, user)
	require.True(t, ok)
	require.Equal(t, []string{"/secret"}, o.IgnoredFiles)

	ClearPushedPermissions(server, user)
	require.ElementsMatch(t, p.Permissions, p.effectivePermissionsLocked())

	SetPushedPermissions(server, user, []string{"*"}, nil)
	SetPushedPermissions(server, "other", []string{"*"}, nil)
	users := ClearPushedPermissionsForServer(server)
	require.ElementsMatch(t, []string{user, "other"}, users)
	_, ok = GetPushedPermissions(server, user)
	require.False(t, ok)
}

func TestPushWithoutIgnoredFilesKeepsTokenPatterns(t *testing.T) {
	server, user := "srv-ignore-test", "user-ignore-test"
	t.Cleanup(func() { ClearPushedPermissionsForUser(user) })
	SetPushedPermissions(server, user, []string{"websocket.connect"}, nil)
	require.Equal(t, []string{"/own"}, EffectiveIgnoredFiles(server, user, time.Now().Add(-time.Minute), []string{"/own"}))
}

func TestHasPermissionUsesPushedPermissions(t *testing.T) {
	server, user := "srv-perm-test-2", "user-perm-test-2"
	t.Cleanup(func() { ClearPushedPermissionsForUser(user) })
	p := &WebsocketPayload{
		Payload:     jwt.Payload{IssuedAt: jwt.NumericDate(time.Now().Add(2 * time.Second))},
		UserUUID:    user,
		ServerUUID:  server,
		Permissions: []string{"websocket.connect", "control.console"},
	}
	require.True(t, p.HasPermission("control.console"))
	// Pushed after the token's issue time, so it applies.
	time.Sleep(10 * time.Millisecond)
	permissionOverrides.Store(overrideKey(server, user), &PermissionOverride{
		Permissions: []string{"websocket.connect"},
		SetAt:       time.Now().Add(3 * time.Second),
	})
	require.False(t, p.HasPermission("control.console"))
	require.True(t, p.HasPermission("websocket.connect"))
}

func TestPermissionsAllow(t *testing.T) {
	require.True(t, PermissionsAllow([]string{"*"}, "control.console"))
	require.False(t, PermissionsAllow([]string{"*"}, "admin.websocket.errors"))
	require.True(t, PermissionsAllow([]string{"admin.websocket.errors"}, "admin.websocket.errors"))
	require.False(t, PermissionsAllow(nil, "control.console"))
}

func TestPushedPermissionsConcurrent(t *testing.T) {
	done := make(chan struct{})
	p := &WebsocketPayload{UserUUID: "u-c", ServerUUID: "s-c", Permissions: []string{"*"}}
	go func() {
		for i := 0; i < 500; i++ {
			SetPushedPermissions("s-c", "u-c", []string{"websocket.connect"}, nil)
			ClearPushedPermissionsForServer("s-c")
		}
		close(done)
	}()
	for i := 0; i < 500; i++ {
		p.RLock()
		_ = p.effectivePermissionsLocked()
		p.RUnlock()
	}
	<-done
}
