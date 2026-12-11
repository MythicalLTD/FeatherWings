package tokens

import (
	"github.com/gbrlsnchs/jwt/v3"
)

type UploadPayload struct {
	jwt.Payload
	Scoped

	ServerUuid string `json:"server_uuid"`
	UserUuid   string `json:"user_uuid"`
	UniqueId   string `json:"unique_id"`
	// IgnoredFiles are the user's ignored_files patterns (and, for uploads,
	// the egg denylist) set by the Panel when the token was issued.
	IgnoredFiles []string `json:"ignored_files,omitempty"`
}

// Returns the JWT payload.
func (p *UploadPayload) GetPayload() *jwt.Payload {
	return &p.Payload
}

// Determines if this JWT is valid for the given request cycle. If the
// unique ID passed in the token has already been seen before this will
// return false. This allows us to use this JWT as a one-time token that
// validates all of the request.
func (p *UploadPayload) IsUniqueRequest() bool {
	if p.UniqueId == "" {
		return false
	}
	return getTokenStore().IsValidTokenUntil(p.UniqueId, p.ExpirationTime)
}

// Denylisted returns true if this token was issued before the user's access to
// the server was revoked.
func (p *UploadPayload) Denylisted() bool {
	return isDenylisted(&p.Payload, p.ServerUuid, p.UserUuid)
}
