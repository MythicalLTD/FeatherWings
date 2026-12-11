package tokens

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gbrlsnchs/jwt/v3"

	"github.com/mythicalltd/featherwings/config"
)

// A token that is not valid yet is refused.
func TestParseTokenRefusesTokenNotValidYet(t *testing.T) {
	config.Set(&config.Configuration{AuthenticationToken: "test-token"})

	sign := func(nbf time.Time) []byte {
		token, err := jwt.Sign(BackupPayload{
			Payload: jwt.Payload{
				ExpirationTime: jwt.NumericDate(time.Now().Add(15 * time.Minute)),
				NotBefore:      jwt.NumericDate(nbf),
			},
		}, config.GetJwtAlgorithm())
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	var payload BackupPayload
	err := ParseToken(sign(time.Now().Add(10*time.Minute)), &payload)
	if !errors.Is(err, ErrInvalidToken) || !errors.Is(err, jwt.ErrNbfValidation) {
		t.Fatalf("expected a token that is not valid yet to be refused with ErrNbfValidation, got %v", err)
	}
	if err := ParseToken(sign(time.Now().Add(-time.Minute)), &payload); err != nil {
		t.Fatalf("expected a token that is already valid to parse, got %v", err)
	}
}

// An upload token without a unique ID cannot be told apart from another one, so
// it is never accepted.
func TestUploadPayloadWithoutUniqueIdIsNotUnique(t *testing.T) {
	p := &UploadPayload{}
	if p.IsUniqueRequest() {
		t.Fatal("expected a token without a unique ID to be refused")
	}
	if p.IsUniqueRequest() {
		t.Fatal("expected a token without a unique ID to be refused every time")
	}
}

// Denylisted and HasPermission can be called while the payload is read and
// written by other goroutines.
func TestWebsocketPayloadDenylistedIsSafeToCallConcurrently(t *testing.T) {
	resetDenylistState(t, time.Now().Add(-time.Hour))
	p := &WebsocketPayload{
		Payload:     jwt.Payload{IssuedAt: jwt.NumericDate(time.Now()), JWTID: "id"},
		ServerUUID:  "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		UserUUID:    "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		Permissions: []string{"*"},
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = p.Denylisted()
			_ = p.HasPermission("websocket.connect")
		}()
		go func() {
			defer wg.Done()
			p.Lock()
			p.Permissions = []string{"*"}
			p.Unlock()
		}()
	}
	wg.Wait()

	if p.Denylisted() {
		t.Fatal("expected the token not to be denylisted")
	}
	if !p.HasPermission("websocket.connect") {
		t.Fatal("expected the permission to be granted")
	}
}
