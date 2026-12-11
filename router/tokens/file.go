package tokens

import (
	"github.com/gbrlsnchs/jwt/v3"
)

type FilePayload struct {
	jwt.Payload
	Scoped

	FilePath   string `json:"file_path"`
	ServerUuid string `json:"server_uuid"`
	UserUuid   string `json:"user_uuid"`
	UniqueId   string `json:"unique_id"`
	// IgnoredFiles are the user's ignored_files patterns (and, for uploads,
	// the egg denylist) set by the Panel when the token was issued.
	IgnoredFiles []string `json:"ignored_files,omitempty"`
}

// Returns the JWT payload.
func (p *FilePayload) GetPayload() *jwt.Payload {
	return &p.Payload
}

// Denylisted returns true if this token was issued before the user's access to
// the server was revoked.
func (p *FilePayload) Denylisted() bool {
	return isDenylisted(&p.Payload, p.ServerUuid, p.UserUuid)
}
