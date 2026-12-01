package tokens

import (
	"time"

	"github.com/gbrlsnchs/jwt/v3"
)

type TransferPayload struct {
	jwt.Payload
	Scoped
}

// GetPayload returns the JWT payload.
func (p *TransferPayload) GetPayload() *jwt.Payload {
	return &p.Payload
}

// Denylisted returns true if the token was issued before Wings booted. Tokens
// that carry no issued-at claim are not subject to this check.
func (p *TransferPayload) Denylisted() bool {
	if p.IssuedAt == nil {
		return false
	}
	// IssuedAt is stored in whole seconds, so compare against a truncated boot time.
	// A token issued in the same second as the restart is still accepted.
	return p.IssuedAt.Time.Before(wingsBootTime.Truncate(time.Second))
}
