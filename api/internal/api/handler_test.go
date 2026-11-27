package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

type apiServiceStub struct {
	err     error
	calls   int
	userID  string
	request sendAlertReq
}

func (stub *apiServiceStub) SendAlert(_ context.Context, _ *zap.Logger, userID string, request sendAlertReq) error {
	stub.calls++
	stub.userID = userID
	stub.request = request
	return stub.err
}

// TestApiHandlerSendAlert verifies request validation and documented HTTP outcomes.
func TestApiHandlerSendAlert(t *testing.T) {
	serviceFailure := errors.New("service unavailable")
	tests := []struct {
		name       string
		body       string
		serviceErr error
		wantStatus int
		wantCalls  int
	}{
		{name: "accepted alert", body: `{"type":"warning","roles":["admin"],"app_ids":["app-1"],"message":"hello"}`, wantStatus: http.StatusAccepted, wantCalls: 1},
		{name: "malformed JSON", body: `{"message":`, wantStatus: http.StatusBadRequest},
		{name: "unknown field", body: `{"message":"hello","unexpected":true}`, wantStatus: http.StatusBadRequest},
		{name: "trailing JSON", body: `{"message":"hello"}{"message":"again"}`, wantStatus: http.StatusBadRequest},
		{name: "unknown role", body: `{"message":"hello","roles":["missing"]}`, wantStatus: http.StatusUnprocessableEntity},
		{name: "quota exhausted", body: `{"message":"hello"}`, serviceErr: ErrAlertLimit, wantStatus: http.StatusTooManyRequests, wantCalls: 1},
		{name: "service failure", body: `{"message":"hello"}`, serviceErr: serviceFailure, wantStatus: http.StatusInternalServerError, wantCalls: 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			const userID = "user-1"
			roles := pkg.NewRolesStore()
			roles.Add(userID, []string{"admin"})
			types := pkg.NewTypesStore()
			types.Add(userID, []string{"warning"})
			appIDs := pkg.NewAppIDsStore()
			appIDs.Add(userID, []string{"app-1"})
			service := &apiServiceStub{err: test.serviceErr}
			handler := NewApiHandler(roles, types, appIDs, service, DefaultValidator())

			e := echo.New()
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/api/v1/send-alert", strings.NewReader(test.body))
			c := e.NewContext(request, recorder)
			c.Set(pkg.LoggerKey, zap.NewNop())
			c.Set(pkg.UserIdKey, userID)

			err := handler.SendAlert(c)
			status := recorder.Code
			if err != nil {
				var httpErr *echo.HTTPError
				if !errors.As(err, &httpErr) {
					t.Fatalf("SendAlert() error = %v; want *echo.HTTPError", err)
				}
				status = httpErr.Code
			}
			if status != test.wantStatus {
				t.Fatalf("status = %d; want %d", status, test.wantStatus)
			}
			if service.calls != test.wantCalls {
				t.Fatalf("service calls = %d; want %d", service.calls, test.wantCalls)
			}
			if test.wantCalls == 1 && service.userID != userID {
				t.Fatalf("service user ID = %q; want %q", service.userID, userID)
			}
		})
	}
}
