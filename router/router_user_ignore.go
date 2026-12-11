package router

import (
	"net/http"
	"time"

	"github.com/gbrlsnchs/jwt/v3"
	"github.com/gin-gonic/gin"

	"github.com/mythicalltd/featherwings/router/tokens"
	"github.com/mythicalltd/featherwings/server/filesystem"
)

// abortUserIgnored ends a request for a path the user's ignored_files
// patterns cover.
func abortUserIgnored(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"error": "This file or directory is not available to you.",
	})
}

// userIgnoreForToken returns the ignored_files patterns of the token's user
// on the server, preferring patterns the Panel pushed after the token was
// issued over the ones the token carries.
func userIgnoreForToken(serverID, userUUID string, issuedAt *jwt.Time, own []string) *filesystem.UserIgnore {
	var iat time.Time
	if issuedAt != nil {
		iat = issuedAt.Time
	}
	return filesystem.CompileUserIgnore(tokens.EffectiveIgnoredFiles(serverID, userUUID, iat, own))
}
