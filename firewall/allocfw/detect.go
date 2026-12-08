package allocfw

import (
	"context"
	"strings"
)

// Backend names accepted in system.allocation_firewall.backend.
const (
	BackendAuto      = "auto"
	BackendIptables  = "iptables"
	BackendNftables  = "nftables"
	BackendUfw       = "ufw"
	BackendFirewalld = "firewalld"
)

// NormalizeBackend lower-cases the configured backend; an empty value means auto.
func NormalizeBackend(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return BackendAuto
	}
	return v
}

// resolveBackend returns the backend used for the configured value, or a
// reason when it cannot be used by this version.
func resolveBackend(setting string) (string, string) {
	switch setting {
	case BackendAuto, BackendIptables:
		return BackendIptables, ""
	case BackendNftables, BackendUfw, BackendFirewalld:
		return "", "the " + setting + " backend is not available in this version of Wings; use auto or iptables"
	default:
		return "", "unknown backend \"" + setting + "\"; use auto or iptables"
	}
}

// detectFrontends reports firewall managers that are active on the host. They
// are only reported; rules are always written to the DOCKER-USER chain.
func detectFrontends(ctx context.Context, r Runner) []string {
	var out []string
	if _, err := r.LookPath("firewall-cmd"); err == nil {
		if res, err := r.Run(ctx, nil, "firewall-cmd", "--state"); err == nil && strings.TrimSpace(string(res)) == "running" {
			out = append(out, BackendFirewalld)
		}
	}
	if _, err := r.LookPath("ufw"); err == nil {
		if res, err := r.Run(ctx, nil, "ufw", "status"); err == nil && strings.Contains(string(res), "Status: active") {
			out = append(out, BackendUfw)
		}
	}
	return out
}

func frontendNotes(frontends []string) []string {
	var notes []string
	for _, f := range frontends {
		switch f {
		case BackendUfw:
			notes = append(notes, "ufw is active. Its allow and deny rules apply to traffic for the host, not to published container ports, unless DOCKER-USER sends that traffic to ufw (ufw-docker setup). The FEATHER-ALLOC jump sits before the first DROP, REJECT or RETURN in DOCKER-USER.")
		case BackendFirewalld:
			notes = append(notes, "firewalld is running. Docker's docker-forwarding policy normally lets published ports through; a policy that blocks them is not changed by this version, which only writes to DOCKER-USER.")
		}
	}
	return notes
}
