// Package paniccatcher provides HTTP panic recovery with structured logging.
package paniccatcher

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// Middleware recovers request-goroutine panics, logs the stack, and returns a
// generic response without exposing internal details. http.ErrAbortHandler is
// re-panicked so net/http can preserve its aborted-request behavior.
func Middleware(fallbackLog *zap.Logger) echo.MiddlewareFunc {
	if fallbackLog == nil {
		fallbackLog = zap.NewNop()
	}

	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) (err error) {
			defer func() {
				recovered := recover()
				if recovered == nil {
					return
				}
				if recovered == http.ErrAbortHandler {
					panic(recovered)
				}

				panicErr := recoveredError(recovered)
				requestLog := fallbackLog
				if scopedLog, ok := c.Get(pkg.LoggerKey).(*zap.Logger); ok && scopedLog != nil {
					requestLog = scopedLog
				}

				method, path := requestRoute(c)
				if errors.Is(panicErr, context.Canceled) {
					requestLog.Info("request canceled during panic recovery",
						zap.Error(panicErr),
						zap.String("method", method),
						zap.String("path", path),
					)
					err = context.Canceled
					return
				}

				requestLog.Error("panic recovered",
					zap.Error(panicErr),
					zap.String("method", method),
					zap.String("path", path),
					zap.String("stack_trace", string(debug.Stack())),
				)
				err = echo.NewHTTPError(http.StatusInternalServerError, pkg.InternalErrStr).Wrap(panicErr)
			}()

			return next(c)
		}
	}
}

func requestRoute(c *echo.Context) (string, string) {
	path := c.Path()
	request := c.Request()
	if request == nil {
		return "", path
	}
	if path == "" && request.URL != nil {
		path = request.URL.Path
	}
	return request.Method, path
}

func recoveredError(value any) error {
	if err, ok := value.(error); ok && strings.TrimSpace(err.Error()) != "" {
		return err
	}
	message := strings.TrimSpace(fmt.Sprint(value))
	if message == "" {
		message = "panic recovered without a message"
	}
	return errors.New(message)
}
