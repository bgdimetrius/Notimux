package connections

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// NewWsConnection requires c to contain a *zap.Logger under pkg.LoggerKey and a
// string user ID under pkg.UserIdKey. The user ID must satisfy the entitlement
// service's cached-user and length rules before the HTTP request is upgraded.
//
// @Summary Open an alert stream
// @Description Upgrades the authenticated request to a WebSocket connection used only for receiving alerts.
// @Description The handshake is rejected before upgrading when the authenticated user's connection quota is exhausted or the request Origin is not allowlisted.
// @Description A successful handshake returns X-Client-Id, a process-local connection identifier that is not stable across server restarts.
// @Description Outbound application messages are JSON object text frames containing string fields type and message. Example: {"type":"warning","message":"deployment completed"}.
// @Description Inbound application frames are consumed only to process WebSocket control traffic; their payloads are ignored and limited to 64 bytes.
// @Description The server sends a Ping control frame every 45 seconds. Each Pong extends the read deadline to 60 seconds; missing that deadline closes the connection.
// @Description Any read or write failure closes the socket and removes it from the user's active-connection count.
// @Tags Connections
// @Security CookieAuth
// @Success 101 "Switching Protocols"
// @Header 101 {string} X-Client-Id "Process-local, non-durable connection ID"
// @Failure 400 {string} string "Invalid WebSocket upgrade request"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 403 {string} string "Origin is not allowed"
// @Failure 409 {object} map[string]string "Connection plan limit reached"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Upgrade or internal server error"
// @Router /stream [get]
func (ch *connHandler) NewWsConnection(c *echo.Context) error {
	userId := c.Get(pkg.UserIdKey).(string)
	log := pkg.GetLogger(c)

	currentConnections := len(ch.clients.Get(userId))
	// Check the quota before upgrading because an established WebSocket can no
	// longer receive a normal HTTP error response.
	err := ch.entitlements.CanOpenConnection(c.Request().Context(), log, userId, currentConnections, time.Now())
	if err != nil {
		if errors.Is(err, entitlements.ErrConnectionLimit) || errors.Is(err, entitlements.ErrInactivePlan) {
			return echo.NewHTTPError(http.StatusConflict, entitlements.ErrConnectionLimit.Error())
		}
		return echo.NewHTTPError(http.StatusInternalServerError, pkg.InternalErrStr)
	}

	clientId := strconv.FormatUint(ch.nextId.Add(1), 10)
	headers := http.Header{}
	headers.Set("X-Client-Id", clientId)

	ws, err := ch.upgrader.Upgrade(c.Response(), c.Request(), headers)
	if err != nil {
		log.Error("unable to upgrade the http request", zap.Error(err))
		return err
	}

	client := pkg.NewClient(ws, clientId, []string{pkg.AllRoleJSONKey}, []string(nil))
	// Close callbacks keep the process-local count used by entitlement checks current.
	client.SetOnClose(func(closed *pkg.Client) {
		ch.clients.Remove(userId, closed)
	})
	ch.clients.Add(userId, client)

	go client.WriteLoop()
	go client.ReadLoop()

	return nil
}

// ConnectionsRouteMiddleware defines WebSocket handshake controls.
type ConnectionsRouteMiddleware struct {
	RejectBody          echo.MiddlewareFunc
	Authenticate        echo.MiddlewareFunc
	ConnectionRateLimit echo.MiddlewareFunc
}

// RegisterRoutes requires a non-nil e and non-nil middleware fields; violations panic.
func (ch *connHandler) RegisterRoutes(e *echo.Echo, m ConnectionsRouteMiddleware) {
	pkg.IsNil(e, "e param is nil")
	m.validate()

	e.GET("/stream", ch.NewWsConnection, m.RejectBody, m.Authenticate, m.ConnectionRateLimit)
}
