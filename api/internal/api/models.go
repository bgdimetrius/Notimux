// Package api validates, meters, and delivers alerts to connected clients.
package api

import (
	"context"
	"errors"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// Sentinel errors classify request validation and quota failures for HTTP mapping.
var (
	ErrRoleUnknown        = errors.New("role is unknown")
	ErrMessageTypeUnknown = errors.New("type is unknown")
	ErrMessageLength      = errors.New("length of the message exceeds the quota")
	ErrRoleLength         = errors.New("length of the role exceeds the quota")
	ErrMessageTypeLength  = errors.New("length of the type exceeds the quota")
	ErrAppIDLength        = errors.New("length of the app id exceeds the quota")
	ErrAppIdUnknown       = errors.New("app id is unknown")
	ErrListLength         = errors.New("number of filter values exceeds the quota")
	ErrNotEnoughData      = errors.New("not enough data to send an alert")
	ErrAlertLimit         = errors.New("monthly alert limit reached")
	ErrInvalidJSON        = errors.New("invalid json")
)

// ApiHandler exposes the alert delivery HTTP endpoint.
type ApiHandler interface {
	// RegisterRoutes requires a non-nil Echo instance and a version string of 1
	// through 16 bytes plus non-nil middleware fields; invalid trusted arguments
	// cause a panic.
	RegisterRoutes(e *echo.Echo, version string, m APIRouteMiddleware)
	// SendAlert requires a non-nil request context containing a *zap.Logger under
	// pkg.LoggerKey and a string user ID under pkg.UserIdKey.
	SendAlert(c *echo.Context) error
}

// ApiService validates, meters, and delivers alerts to connected clients.
type ApiService interface {
	// SendAlert requires non-nil ctx and log, a trimmed userId within the configured
	// bounds and present in the user cache, and a request satisfying the configured
	// message, type, role, application, and filter-count limits. Invalid arguments panic.
	SendAlert(ctx context.Context, log *zap.Logger, userId string, saReq sendAlertReq) error
}

// RoleReader provides the role-membership lookup needed by alert filtering.
type RoleReader interface {
	// ContainsRole reports whether ownerID has role. The alert service passes both
	// values without normalization, so implementations define exact matching semantics.
	ContainsRole(ownerID, role string) bool
}

// TypeReader provides the message-type membership lookup needed by alert filtering.
type TypeReader interface {
	// ContainsType reports whether ownerID has messageType. The alert service passes
	// both values without normalization, so implementations define exact matching semantics.
	ContainsType(ownerID, messageType string) bool
}

// AppIDReader provides the application-membership lookup needed by alert filtering.
type AppIDReader interface {
	// ContainsAppID reports whether appID belongs to ownerID. The alert service passes
	// both values without normalization, so implementations define exact matching semantics.
	ContainsAppID(ownerID, appID string) bool
}

type apiHandler struct {
	roles   RoleReader
	types   TypeReader
	appIds  AppIDReader
	service ApiService
	val     *Validator

	allowedRoleLength        int
	allowedMessageTypeLength int
	allowedMessageLength     int
	allowedAppLength         int
}

type apiService struct {
	roles        RoleReader
	types        TypeReader
	appIDs       AppIDReader
	userStore    *pkg.UserStore
	clientStore  *pkg.ClientsStore
	entitlements entitlements.Service
	val          *Validator

	allowedRoleLength        int
	allowedMessageTypeLength int
	allowedMessageLength     int
	allowedAppLength         int
}

// NewApiHandler requires non-nil roles, types, appIDs, service, and val values.
// val must define positive identifier and message minima, maxima no smaller than
// their minima, and non-negative filter bounds; otherwise NewApiHandler panics.
func NewApiHandler(roles RoleReader, types TypeReader, appIDs AppIDReader, service ApiService, val *Validator) ApiHandler {
	pkg.IsNil(roles, "roles param is nil")
	pkg.IsNil(types, "types param is nil")
	pkg.IsNil(appIDs, "appIDs param is nil")
	pkg.IsNil(service, "service param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	return &apiHandler{
		roles:                    roles,
		types:                    types,
		appIds:                   appIDs,
		service:                  service,
		val:                      val,
		allowedRoleLength:        val.MaxRoleLength,
		allowedMessageTypeLength: val.MaxTypeLength,
		allowedMessageLength:     val.MaxMessageLength,
		allowedAppLength:         val.MaxAppIdLength,
	}
}

// NewApiService requires every dependency and val to be non-nil. val must define
// positive identifier and message minima, maxima no smaller than their minima,
// and non-negative filter bounds; invalid trusted arguments cause a panic.
func NewApiService(roles RoleReader, types TypeReader, appIDs AppIDReader, userStore *pkg.UserStore, clientStore *pkg.ClientsStore, entitlementService entitlements.Service, val *Validator) ApiService {
	pkg.IsNil(roles, "roles param is nil")
	pkg.IsNil(types, "types param is nil")
	pkg.IsNil(appIDs, "appIDs param is nil")
	pkg.IsNil(userStore, "userStore param is nil")
	pkg.IsNil(clientStore, "clientStore param is nil")
	pkg.IsNil(entitlementService, "entitlementService param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	return &apiService{
		roles:                    roles,
		types:                    types,
		appIDs:                   appIDs,
		userStore:                userStore,
		clientStore:              clientStore,
		entitlements:             entitlementService,
		val:                      val,
		allowedRoleLength:        val.MaxRoleLength,
		allowedMessageTypeLength: val.MaxTypeLength,
		allowedMessageLength:     val.MaxMessageLength,
		allowedAppLength:         val.MaxAppIdLength,
	}
}

type sendAlertReq struct {
	Roles   []string `json:"roles,omitempty" json-default:"['all']"`
	AppId   []string `json:"app_ids,omitempty"`
	Type    string   `json:"type,omitempty" json-default:"warning"`
	Message string   `json:"message"`
}

type alertMessage struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

type rules struct {
	AllowedRoleLength    int
	AllowedTypeLength    int
	AllowedMessageLength int
	AllowedAppLength     int
	Roles                RoleReader
	Types                TypeReader
	AppIDs               AppIDReader
}

// Validator defines accepted identifier, message, and filter-list bounds.
// String lengths are byte counts; filter counts are numbers of list elements.
// Treat the validator as immutable after constructing handlers and services.
type Validator struct {
	MinUserIdLength  int
	MaxUserIdLength  int
	MinRoleLength    int
	MaxRoleLength    int
	MinTypeLength    int
	MaxTypeLength    int
	MinMessageLength int
	MaxMessageLength int
	MinAppIdLength   int
	MaxAppIdLength   int
	MinFilterCount   int
	MaxFilterCount   int
}
