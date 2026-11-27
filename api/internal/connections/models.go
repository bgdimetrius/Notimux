// Package connections upgrades and tracks client WebSocket streams.
package connections

import (
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v5"
)

// WebSocket connections share temporary write buffers to bound per-connection memory.
var writeBufferPool sync.Pool

// ConnHandler exposes the WebSocket connection endpoint.
type ConnHandler interface {
	// RegisterRoutes requires a non-nil Echo instance and non-nil middleware fields;
	// invalid trusted arguments panic.
	RegisterRoutes(e *echo.Echo, m ConnectionsRouteMiddleware)
	// NewWsConnection requires c to contain a *zap.Logger under pkg.LoggerKey and
	// a string user ID under pkg.UserIdKey before attempting the WebSocket upgrade.
	NewWsConnection(c *echo.Context) error
}

type connHandler struct {
	clients      *pkg.ClientsStore
	entitlements entitlements.Service
	upgrader     websocket.Upgrader
	nextId       atomic.Uint64
}

// NewHandler requires non-nil clients, entitlementService, and checkOrigin values;
// violations panic. checkOrigin is called for each upgrade request and therefore
// must be safe for concurrent use.
func NewHandler(clients *pkg.ClientsStore, entitlementService entitlements.Service, checkOrigin func(*http.Request) bool) ConnHandler {
	pkg.IsNil(clients, "clients params is nil")
	pkg.IsNil(entitlementService, "entitlementService param is nil")
	pkg.IsNil(checkOrigin, "checkOrigin param is nil")

	return &connHandler{
		clients:      clients,
		entitlements: entitlementService,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 1024,
			WriteBufferPool: &writeBufferPool,
			CheckOrigin:     checkOrigin,
		},
	}
}
