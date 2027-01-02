package sftp

import (
	"sync"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"

	"github.com/mythicalltd/featherwings/internal/database"
	"github.com/mythicalltd/featherwings/internal/models"
	"github.com/mythicalltd/featherwings/server"
)

type eventHandler struct {
	ip     string
	user   string
	server string

	// The writes logged in the current minute, see isRepeatedWrite.
	mu     sync.Mutex
	minute time.Time
	writes map[string]struct{}
}

// maxRememberedWrites is the most writes a session remembers to find repeated
// ones. Once there are more, it starts over.
const maxRememberedWrites = 4096

// isRepeatedWrite reports whether the session already logged the same write in
// the current minute. The events of a minute are merged into one before they are
// sent to the Panel, so there is no need to store it again.
func (eh *eventHandler) isRepeatedWrite(e models.Event, fa FileAction) bool {
	if e != server.ActivitySftpWrite && e != server.ActivitySftpCreate {
		return false
	}
	minute := time.Now().Truncate(time.Minute)
	key := string(e) + "\x00" + fa.Entity

	eh.mu.Lock()
	defer eh.mu.Unlock()
	if eh.writes == nil || !eh.minute.Equal(minute) || len(eh.writes) >= maxRememberedWrites {
		eh.writes, eh.minute = make(map[string]struct{}), minute
	}
	_, ok := eh.writes[key]
	eh.writes[key] = struct{}{}
	return ok
}

type FileAction struct {
	// Entity is the targeted file or directory (depending on the event) that the action
	// is being performed _against_, such as "/foo/test.txt". This will always be the full
	// path to the element.
	Entity string
	// Target is an optional (often blank) field that only has a value in it when the event
	// is specifically modifying the entity, such as a rename or move event. In that case
	// the Target field will be the final value, such as "/bar/new.txt"
	Target string
}

// Log parses a SFTP specific file activity event and then passes it off to be stored
// in the normal activity database.
func (eh *eventHandler) Log(e models.Event, fa FileAction) error {
	if eh.isRepeatedWrite(e, fa) {
		return nil
	}

	metadata := map[string]interface{}{
		"files": []string{fa.Entity},
	}
	if fa.Target != "" {
		metadata = map[string]interface{}{
			"from": fa.Entity,
			"to":   fa.Target,
		}
	}

	a := models.Activity{
		Server:   eh.server,
		Event:    e,
		Metadata: metadata,
		IP:       eh.ip,
	}

	return errors.WithStack(models.StoreActivity(database.Instance(), a.SetUser(eh.user)))
}

// MustLog is a wrapper around log that will trigger a fatal error and exit the application
// if an error is encountered during the logging of the event.
func (eh *eventHandler) MustLog(e models.Event, fa FileAction) {
	if err := eh.Log(e, fa); err != nil {
		log.WithField("error", errors.WithStack(err)).WithField("event", e).Error("sftp: failed to log event")
	}
}
