package pkg

import (
	"net/http"
	"time"

	"github.com/gorilla/sessions"
	"github.com/labstack/echo/v5"
)

const (
	// SessionKey locates the request's decoded session in the Echo context.
	SessionKey = "request:session"
	// SessionCookieName is the browser cookie decoded by session middleware.
	SessionCookieName = "notimux_session"
)

// NewSessionStore configures browser sessions with the supplied key material.
// ttl must be positive or the function panics. authKey, encryptionKey, and
// domain are passed to gorilla/sessions without local validation; secure controls
// the cookie's Secure attribute. The cookie is inaccessible to JavaScript and
// uses Lax same-site semantics.
func NewSessionStore(authKey, encryptionKey []byte, domain string, secure bool, ttl time.Duration) *sessions.CookieStore {
	IsFalse(ttl > 0, "session ttl must be positive")

	store := sessions.NewCookieStore(authKey, encryptionKey)
	store.Options = &sessions.Options{
		Path:     "/",
		Domain:   domain,
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
	store.MaxAge(int(ttl.Seconds()))
	return store
}

// SetSession attaches session to c under SessionKey. Both arguments must be
// non-nil or SetSession panics; an existing value under SessionKey is replaced.
func SetSession(c *echo.Context, session *sessions.Session) {
	IsNil(c, "context param is nil")
	IsNil(session, "session param is nil")
	c.Set(SessionKey, session)
}

// GetSession returns the session installed under SessionKey. c must be non-nil
// and the stored value must be a non-nil *sessions.Session; otherwise it panics.
func GetSession(c *echo.Context) *sessions.Session {
	IsNil(c, "context param is nil")
	session, ok := c.Get(SessionKey).(*sessions.Session)
	if !ok || session == nil {
		panic("no session provided or unknown session type")
	}
	return session
}

// SessionMiddleware decodes the OAuth browser session before handlers run and
// stores it in the Echo context. Cookie changes made by handlers are persisted
// when those handlers explicitly call session.Save.
func SessionMiddleware(store sessions.Store) echo.MiddlewareFunc {
	IsNil(store, "store param is nil")

	return func(next echo.HandlerFunc) echo.HandlerFunc {
		IsNil(next, "next param is nil")
		return func(c *echo.Context) error {
			session, err := store.Get(c.Request(), SessionCookieName)
			if err != nil {
				return echo.NewHTTPError(http.StatusInternalServerError, InternalErrStr).Wrap(err)
			}
			SetSession(c, session)
			return next(c)
		}
	}
}
