package httpapi

import (
	"log/slog"
	"net/http"
	"regexp"

	"github.com/littlebitlabs/minimal-auth-resolver/internal/token"
)

// recorder notes how a request was answered, for its audit line and the
// metrics. It holds only names this program chose and the user id a verifier
// vouched for: nothing from the credential.
type recorder struct {
	http.ResponseWriter
	rung   string // the kind of credential sent, or "admin"
	reason string // "ok", or the refusal reason
	user   string // empty when nobody was identified
}

func noteReason(w http.ResponseWriter, reason string) {
	if rec, ok := w.(*recorder); ok {
		rec.reason = reason
	}
}

func noteUser(w http.ResponseWriter, user string) {
	if rec, ok := w.(*recorder); ok {
		rec.user = user
	}
}

// audit writes the one line every verdict leaves behind. Never add the
// credential, a hash of it, the URL or a header value.
func audit(log *slog.Logger, slug string, rec *recorder) {
	log.Info("audit", "workspace", logSlug(slug), "rung", rec.rung, "user", rec.user, "reason", rec.reason)
}

var slugRe = regexp.MustCompile(`^[A-Za-z0-9_-]{0,63}$`)

// logSlug is a slug as it may be written to the log. It comes from the request,
// so only something shaped like a host label goes in.
func logSlug(slug string) string {
	if !slugRe.MatchString(slug) || token.IsShape(slug) {
		return "(not a slug)"
	}
	return slug
}
