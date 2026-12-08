package firewall

import "testing"

// TestValidateIPAcceptsPlainAddresses makes sure the validation used before any
// iptables call keeps accepting the values the panel sends.
func TestValidateIPAcceptsPlainAddresses(t *testing.T) {
	for _, ip := range []string{
		"203.0.113.7",
		"::1",
		"2001:db8::1",
		"10.0.0.0/8",
		"2001:db8::/32",
	} {
		if err := ValidateIP(ip); err != nil {
			t.Errorf("ValidateIP(%q) = %v, want nil", ip, err)
		}
	}
}

// TestValidateIPRejectsShellPayloads guards the firewall command builders: a rule
// row coming from the database must never reach iptables/shell as a command.
func TestValidateIPRejectsShellPayloads(t *testing.T) {
	for _, ip := range []string{
		"",
		"1.2.3.4; id",
		"1.2.3.4 && curl http://x",
		"$(id)",
		"`id`",
		"1.2.3.4\n-J ACCEPT",
		"--dport 22",
		"all",
	} {
		if err := ValidateIP(ip); err == nil {
			t.Errorf("ValidateIP(%q) = nil, want error", ip)
		}
	}
}
