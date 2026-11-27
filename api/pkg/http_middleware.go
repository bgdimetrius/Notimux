package pkg

import (
	"mime"
	"net/http"

	"github.com/labstack/echo/v5"
)

// RequireJSON rejects requests whose Content-Type is not application/json.
// Media-type parameters such as charset are accepted.
func RequireJSON(next echo.HandlerFunc) echo.HandlerFunc {
	IsNil(next, "next param is nil")

	return func(c *echo.Context) error {
		contentType, _, err := mime.ParseMediaType(c.Request().Header.Get(echo.HeaderContentType))
		if err != nil || contentType != echo.MIMEApplicationJSON {
			return echo.NewHTTPError(http.StatusUnsupportedMediaType, "content type must be application/json")
		}

		return next(c)
	}
}

// RejectBody rejects requests to routes whose contract does not accept a body.
// A negative ContentLength represents an unknown-length body, including chunked input.
func RejectBody(next echo.HandlerFunc) echo.HandlerFunc {
	IsNil(next, "next param is nil")

	return func(c *echo.Context) error {
		if c.Request().ContentLength != 0 {
			return echo.NewHTTPError(http.StatusBadRequest, "request body is not allowed")
		}

		return next(c)
	}
}
