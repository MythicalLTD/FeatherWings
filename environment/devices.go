package environment

import (
	"fmt"
	"path"
	"strings"
)

// MaxDevices is the most host devices one server may be given.
const MaxDevices = 32

// Device is a host device the Panel passes through to a server container, such
// as /dev/net/tun, /dev/fuse or a GPU under /dev/dri.
type Device struct {
	// HostPath is the device on the host, for example /dev/net/tun.
	HostPath string `json:"host_path"`
	// ContainerPath is where the device appears in the container. It defaults
	// to HostPath when empty.
	ContainerPath string `json:"container_path"`
	// Permissions are the cgroup permissions: any of "r" (read), "w" (write)
	// and "m" (mknod). They default to "rwm" when empty.
	Permissions string `json:"permissions"`
	// CgroupPermissions is accepted as another name for Permissions.
	CgroupPermissions string `json:"cgroup_permissions,omitempty"`
}

// validDevicePath reports whether p is a clean absolute path under /dev that
// Docker can use as one side of a device mapping.
func validDevicePath(p string) bool {
	if len(p) < len("/dev/x") || len(p) > 255 {
		return false
	}
	if !strings.HasPrefix(p, "/dev/") || path.Clean(p) != p {
		return false
	}
	for _, r := range p {
		// Colons and commas have a meaning in Docker's device syntax, and
		// control or space characters are never part of a device name.
		if r <= ' ' || r == 0x7f || r == ':' || r == ',' || r == '\\' {
			return false
		}
	}
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// NormalizeDevicePermissions returns the permissions in the canonical "rwm"
// order, or false when they contain anything but r, w and m. Empty means
// "rwm".
func NormalizeDevicePermissions(p string) (string, bool) {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return "rwm", true
	}
	var r, w, m bool
	for _, c := range p {
		switch c {
		case 'r':
			r = true
		case 'w':
			w = true
		case 'm':
			m = true
		default:
			return "", false
		}
	}
	var b strings.Builder
	if r {
		b.WriteByte('r')
	}
	if w {
		b.WriteByte('w')
	}
	if m {
		b.WriteByte('m')
	}
	return b.String(), true
}

// Normalize returns the device with a default container path and canonical
// permissions, or an error when it cannot be passed through safely.
func (d Device) Normalize() (Device, error) {
	host := strings.TrimSpace(d.HostPath)
	if !validDevicePath(host) {
		return Device{}, fmt.Errorf("invalid device host path %q: must be a clean absolute path under /dev", d.HostPath)
	}
	container := strings.TrimSpace(d.ContainerPath)
	if container == "" {
		container = host
	}
	if !validDevicePath(container) {
		return Device{}, fmt.Errorf("invalid device container path %q: must be a clean absolute path under /dev", d.ContainerPath)
	}
	raw := d.Permissions
	if strings.TrimSpace(raw) == "" {
		raw = d.CgroupPermissions
	}
	perms, ok := NormalizeDevicePermissions(raw)
	if !ok {
		return Device{}, fmt.Errorf("invalid device permissions %q for %s: only r, w and m are allowed", raw, host)
	}
	return Device{HostPath: host, ContainerPath: container, Permissions: perms}, nil
}

// SanitizeDevices normalizes the devices sent by the Panel. Invalid entries
// and later entries for a container path that is already used are dropped
// and reported; at most MaxDevices are kept.
func SanitizeDevices(in []Device) ([]Device, []error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]Device, 0, len(in))
	var errs []error
	seen := make(map[string]struct{}, len(in))
	for _, d := range in {
		n, err := d.Normalize()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, ok := seen[n.ContainerPath]; ok {
			errs = append(errs, fmt.Errorf("device container path %s is used more than once", n.ContainerPath))
			continue
		}
		if len(out) >= MaxDevices {
			errs = append(errs, fmt.Errorf("too many devices, only the first %d are used", MaxDevices))
			break
		}
		seen[n.ContainerPath] = struct{}{}
		out = append(out, n)
	}
	if len(out) == 0 {
		out = nil
	}
	return out, errs
}
