package environment

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeDevicePermissions(t *testing.T) {
	for in, want := range map[string]string{"": "rwm", "rwm": "rwm", "mwr": "rwm", "r": "r", "RW": "rw", "mm": "m", " w ": "w"} {
		got, ok := NormalizeDevicePermissions(in)
		require.True(t, ok, in)
		require.Equal(t, want, got, in)
	}
	for _, in := range []string{"x", "rwx", "r w", "rw,m"} {
		_, ok := NormalizeDevicePermissions(in)
		require.False(t, ok, in)
	}
}

func TestDeviceNormalize(t *testing.T) {
	d, err := Device{HostPath: "/dev/net/tun"}.Normalize()
	require.NoError(t, err)
	require.Equal(t, Device{HostPath: "/dev/net/tun", ContainerPath: "/dev/net/tun", Permissions: "rwm"}, d)

	d, err = Device{HostPath: "/dev/nvidia0", ContainerPath: "/dev/nvidia1", CgroupPermissions: "rw"}.Normalize()
	require.NoError(t, err)
	require.Equal(t, "rw", d.Permissions)

	for _, bad := range []Device{
		{HostPath: ""},
		{HostPath: "/dev"},
		{HostPath: "/dev/"},
		{HostPath: "dev/fuse"},
		{HostPath: "/etc/passwd"},
		{HostPath: "/dev/../etc/passwd"},
		{HostPath: "/dev/./fuse"},
		{HostPath: "/dev//fuse"},
		{HostPath: "/dev/fuse/"},
		{HostPath: "/dev/fu se"},
		{HostPath: "/dev/fuse:/dev/x"},
		{HostPath: "/dev/fuse,rw"},
		{HostPath: "/dev/fuse", ContainerPath: "/home/container/x"},
		{HostPath: "/dev/fuse", ContainerPath: "/dev/../x"},
		{HostPath: "/dev/fuse", Permissions: "rwx"},
	} {
		_, err := bad.Normalize()
		require.Error(t, err, "%+v", bad)
	}
}

func TestSanitizeDevices(t *testing.T) {
	out, errs := SanitizeDevices(nil)
	require.Nil(t, out)
	require.Nil(t, errs)

	out, errs = SanitizeDevices([]Device{
		{HostPath: "/dev/fuse"},
		{HostPath: "/dev/fuse2", ContainerPath: "/dev/fuse"},
		{HostPath: "/bad"},
		{HostPath: "/dev/dri", Permissions: "rw"},
	})
	require.Len(t, errs, 2)
	require.Equal(t, []Device{
		{HostPath: "/dev/fuse", ContainerPath: "/dev/fuse", Permissions: "rwm"},
		{HostPath: "/dev/dri", ContainerPath: "/dev/dri", Permissions: "rw"},
	}, out)

	many := make([]Device, 0, MaxDevices+5)
	for i := 0; i < MaxDevices+5; i++ {
		many = append(many, Device{HostPath: fmt.Sprintf("/dev/d%d", i)})
	}
	out, errs = SanitizeDevices(many)
	require.Len(t, out, MaxDevices)
	require.NotEmpty(t, errs)

	out, _ = SanitizeDevices([]Device{{HostPath: "/nope"}})
	require.Nil(t, out)
}

func TestDeviceJSON(t *testing.T) {
	var devices []Device
	require.NoError(t, json.Unmarshal([]byte(`[{"host_path":"/dev/net/tun","container_path":"/dev/net/tun","permissions":"rwm"},{"host_path":"/dev/fuse","cgroup_permissions":"r"}]`), &devices))
	out, errs := SanitizeDevices(devices)
	require.Empty(t, errs)
	require.Equal(t, "r", out[1].Permissions)
	require.Equal(t, "/dev/fuse", out[1].ContainerPath)
}

func TestConfigurationDevices(t *testing.T) {
	c := NewConfiguration(Settings{Devices: []Device{{HostPath: "/dev/fuse", ContainerPath: "/dev/fuse", Permissions: "rwm"}}}, nil)
	require.Len(t, c.Devices(), 1)
	c.SetSettings(Settings{})
	require.Empty(t, c.Devices())
}
