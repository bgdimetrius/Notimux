// Package pkg contains shared request, session, WebSocket, and membership primitives.
package pkg

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	websocketWriteWait  = 2 * time.Second
	websocketPingPeriod = 45 * time.Second
	websocketPongWait   = 60 * time.Second
)

// These context keys and wire values are cross-package contracts. Producers and
// consumers must use the exact same strings.
const (
	AuthTokenKey = "request:key_id"
	LoggerKey    = "request:logger"
	UserIdKey    = "request:user_id"
	DeviceIdKey  = "request:device_id"
	AppIdKey     = "request:app_id"
	RoleKey      = "request:role"
	ProviderKey  = "request:provider"

	AllRoleJSONKey = "all"
	AdminRole      = "admin"
	UserRole       = "user"

	InvalidInputErrStr         = "invalid input"
	InternalErrStr             = "internal server error"
	UnprocessableContentErrStr = "unprocessable content in input data"
	ConflictingDataErrStr      = "some data is conflicting"
)

// The shared identifier sets are unsynchronized. Initialize them before serving
// requests and do not mutate them while handlers may read them.

// OSStore is the shared set of operating-system identifiers.
var OSStore map[string]struct{}

// ProviderStore is the allowlist used to validate authentication provider names.
var ProviderStore map[string]struct{}

// Client owns one WebSocket connection and the authorization scope captured when
// that connection was established. WriteLoop and ReadLoop may run concurrently.
type Client struct {
	conn *websocket.Conn

	// Id identifies this connection, not the authenticated user or application.
	Id string
	// Roles and AppIds are authorization snapshots for alert filtering. They must
	// not be mutated after concurrent delivery can access the client.
	Roles  []string
	AppIds []string

	// Write accepts complete outbound JSON values. Callers must not mutate a value
	// after enqueueing it or close either channel. Done closes exactly once.
	Write chan json.RawMessage
	Done  chan struct{}

	closeOnce sync.Once
	onClose   func(*Client)
}

// NewClient creates a connection with defensive copies of roles and appIds.
// conn must be non-nil before either I/O loop starts. id and list entries are
// stored verbatim; this function does not validate or normalize them.
func NewClient(conn *websocket.Conn, id string, roles, appIds []string) *Client {
	return &Client{
		conn:   conn,
		Id:     id,
		Roles:  append([]string(nil), roles...),
		AppIds: append([]string(nil), appIds...),
		Write:  make(chan json.RawMessage, 1),
		Done:   make(chan struct{}),
	}
}

// SetOnClose installs the callback invoked once when the client closes. A nil
// callback is allowed. Call SetOnClose before starting either I/O loop; setting
// it concurrently with Close is not synchronized. The receiver must be non-nil.
func (c *Client) SetOnClose(onClose func(*Client)) {
	c.onClose = onClose
}

// WriteLoop forwards queued messages and keepalive pings until I/O fails or the
// client closes. The receiver and its WebSocket connection must be non-nil, and
// WriteLoop must be the connection's only concurrent writer.
func (c *Client) WriteLoop() {
	pingTicker := time.NewTicker(websocketPingPeriod)
	defer pingTicker.Stop()
	defer c.Close()

	for {
		select {
		case message := <-c.Write:
			if err := c.conn.SetWriteDeadline(time.Now().Add(websocketWriteWait)); err != nil {
				return
			}
			if err := c.conn.WriteJSON(message); err != nil {
				return
			}
		case <-pingTicker.C:
			if err := c.conn.SetWriteDeadline(time.Now().Add(websocketWriteWait)); err != nil {
				return
			}
			if err := c.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(websocketWriteWait)); err != nil {
				return
			}
		case <-c.Done:
			return
		}
	}
}

// ReadLoop consumes frames solely to process control messages and detect a dead
// peer. The receiver and its WebSocket connection must be non-nil. Application
// messages from this connection are intentionally ignored.
func (c *Client) ReadLoop() {
	defer c.Close()

	c.conn.SetReadLimit(64)
	if err := c.conn.SetReadDeadline(time.Now().Add(websocketPongWait)); err != nil {
		return
	}

	c.conn.SetPongHandler(func(string) error {
		return c.conn.SetReadDeadline(time.Now().Add(websocketPongWait))
	})

	for {
		if _, _, err := c.conn.NextReader(); err != nil {
			return
		}
	}
}

// Close requires a non-nil receiver, tears down its connection, and invokes its
// callback exactly once. A nil connection and nil callback are allowed.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		// Leave Write open so concurrent producers cannot panic while shutdown is
		// signaled through Done.
		close(c.Done)
		if c.conn != nil {
			_ = c.conn.Close()
		}
		if c.onClose != nil {
			c.onClose(c)
		}
	})
}
