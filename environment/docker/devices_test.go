package docker

import (
	"path/filepath"
	"testing"

	"github.com/docker/docker/api/types/container"
	"github.com/stretchr/testify/require"

	"github.com/mythicalltd/featherwings/config"
	"github.com/mythicalltd/featherwings/environment"
)

func TestConvertDevices(t *testing.T) {
	require.Nil(t, ConvertDevices(nil))
	require.Nil(t, ConvertDevices([]environment.Device{{HostPath: "/etc/passwd"}}))
	require.Equal(t, []container.DeviceMapping{
		{PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm"},
		{PathOnHost: "/dev/dri/renderD128", PathInContainer: "/dev/dri/renderD128", CgroupPermissions: "rw"},
	}, ConvertDevices([]environment.Device{
		{HostPath: "/dev/net/tun"},
		{HostPath: "/dev/../etc/shadow"},
		{HostPath: "/dev/dri/renderD128", Permissions: "wr"},
	}))
}

func TestCreateResourcesIncludeDevices(t *testing.T) {
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	require.NoError(t, err)
	cfg.AuthenticationToken = "test-token"
	config.Set(cfg)
	e := &Environment{Configuration: environment.NewConfiguration(environment.Settings{
		Limits:  environment.Limits{MemoryLimit: 512},
		Devices: []environment.Device{{HostPath: "/dev/fuse", ContainerPath: "/dev/fuse", Permissions: "rwm"}},
	}, nil)}
	r := e.createResources()
	require.Equal(t, []container.DeviceMapping{{PathOnHost: "/dev/fuse", PathInContainer: "/dev/fuse", CgroupPermissions: "rwm"}}, r.Devices)
	require.Equal(t, environment.Limits{MemoryLimit: 512}.AsContainerResources().Memory, r.Memory)

	// No devices: the resources are exactly the limits, as before.
	e = &Environment{Configuration: environment.NewConfiguration(environment.Settings{Limits: environment.Limits{MemoryLimit: 512}}, nil)}
	require.Nil(t, e.createResources().Devices)
}
