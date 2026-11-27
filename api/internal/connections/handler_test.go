package connections

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

type connectionEntitlementsStub struct {
	err          error
	userID       string
	currentCount int
}

func (*connectionEntitlementsStub) Get(context.Context, *zap.Logger, string, time.Time) (*entitlements.Entitlements, error) {
	return nil, nil
}

func (*connectionEntitlementsStub) CanCreateApp(context.Context, *zap.Logger, string, int, time.Time) error {
	return nil
}

func (*connectionEntitlementsStub) CanCreateDevice(context.Context, *zap.Logger, string, int, time.Time) error {
	return nil
}

func (stub *connectionEntitlementsStub) CanOpenConnection(_ context.Context, _ *zap.Logger, userID string, currentCount int, _ time.Time) error {
	stub.userID = userID
	stub.currentCount = currentCount
	return stub.err
}

func (*connectionEntitlementsStub) ConsumeAlert(context.Context, *zap.Logger, string, int64, time.Time) error {
	return nil
}

// TestNewWsConnectionRejectsUnavailableEntitlement verifies quota failures are returned before an upgrade attempt.
func TestNewWsConnectionRejectsUnavailableEntitlement(t *testing.T) {
	tests := []struct {
		name       string
		serviceErr error
		wantStatus int
	}{
		{name: "connection limit", serviceErr: entitlements.ErrConnectionLimit, wantStatus: http.StatusConflict},
		{name: "inactive plan", serviceErr: entitlements.ErrInactivePlan, wantStatus: http.StatusConflict},
		{name: "service failure", serviceErr: errors.New("database unavailable"), wantStatus: http.StatusInternalServerError},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clients := pkg.NewClientsStore()
			service := &connectionEntitlementsStub{err: test.serviceErr}
			handler := NewHandler(clients, service, func(*http.Request) bool { return true })
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, "/stream", nil)
			recorder := httptest.NewRecorder()
			c := e.NewContext(req, recorder)
			c.Set(pkg.UserIdKey, "user-1")
			c.Set(pkg.LoggerKey, zap.NewNop())

			err := handler.NewWsConnection(c)
			httpErr, ok := err.(*echo.HTTPError)
			if !ok || httpErr.Code != test.wantStatus {
				t.Fatalf("NewWsConnection() error = %#v; want HTTP %d", err, test.wantStatus)
			}
			if service.userID != "user-1" || service.currentCount != 0 {
				t.Fatalf("CanOpenConnection() inputs = %q, %d; want user-1, 0", service.userID, service.currentCount)
			}
			if len(clients.Get("user-1")) != 0 {
				t.Fatal("rejected connection was added to the client store")
			}
		})
	}
}
