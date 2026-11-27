// Package apps manages user-owned applications and their connection metadata.
package apps

import (
	"context"
	"errors"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// Sentinel errors classify application validation, storage, and quota failures.
var (
	ErrAppNameLength   = errors.New("length of the appname exceeds the quota")
	ErrDescLength      = errors.New("length of the description exceeds the quota")
	ErrUnknownAppId    = errors.New("uknown device id")
	ErrUnknownAvatar   = errors.New("unknown avatar id")
	ErrNothingToChange = errors.New("nothing to change")
	ErrDeviceIdEmpty   = errors.New("device id is empty")
	ErrInvalidJSON     = errors.New("invalid json")
	ErrDb              = errors.New("db responded with an error")
	ErrNotEnoughData   = errors.New("not enough data to create a new enitity")
	ErrAppLimit        = errors.New("app limit reached")
	ErrAvatarLength    = errors.New("length of the avatar exceeds the quota")
)

// DbHandler is the application repository contract required by this package.
// Every context must be non-nil. Parameter structs contain application values
// already validated by the service; implementations return storage failures as errors.
type DbHandler interface {
	// CreateApp persists an application and returns its identifier.
	CreateApp(ctx context.Context, params query.CreateAppParams) (string, error)
	// UpdateApp applies the supplied application fields.
	UpdateApp(ctx context.Context, params query.UpdateAppParams) error
	// GetApp returns the application selected by the query parameters.
	GetApp(ctx context.Context, params query.GetAppParams) (query.GetAppRow, error)
	// DeleteApp removes the application selected by the query parameters.
	DeleteApp(ctx context.Context, params query.DeleteAppParams) error
	// CountApps returns the number of applications owned by userID.
	CountApps(ctx context.Context, userID string) (int32, error)
}

// AppsHandler exposes application management over HTTP.
type AppsHandler interface {
	// RegisterRoutes requires a non-nil handler receiver, Echo instance, and
	// middleware fields; invalid trusted arguments cause a panic.
	RegisterRoutes(e *echo.Echo, m AppsRouteMiddleware)
	// NewApp requires c to contain a request logger and string user ID. Its JSON
	// body must provide non-empty app_name, description, and a configured avatar,
	// all within Validator's byte limits.
	NewApp(c *echo.Context) error
	// GetApp requires c to contain a request logger, string user ID, and string app
	// ID established by the ownership middleware.
	GetApp(c *echo.Context) error
	// ChangeApp has the same context requirements as GetApp. Its JSON body must set
	// at least one field; supplied fields must be non-empty and within Validator's limits.
	ChangeApp(c *echo.Context) error
	// DeleteApp requires c to contain a request logger and middleware-validated
	// string user and app IDs.
	DeleteApp(c *echo.Context) error
}

// AppsService owns application validation and persistence workflows.
type AppsService interface {
	// CreateNewApp requires non-nil ctx and log, a userId present in the user cache,
	// and non-empty app fields within Validator's bounds; app.Avatar must be configured.
	// Invalid trusted arguments cause a panic.
	CreateNewApp(ctx context.Context, log *zap.Logger, userId string, app newAppParams) (string, error)
	// GetApp requires non-nil ctx and log, a cached userId, and an appId associated
	// with that user in the application cache; violations panic.
	GetApp(ctx context.Context, log *zap.Logger, userId, appId string) (*appInfo, error)
	// ChangeApp has GetApp's ownership requirements. At least one app field must be
	// supplied, and every supplied field must be non-empty and within Validator's bounds.
	ChangeApp(ctx context.Context, log *zap.Logger, userId, appId string, app changeAppParams) error
	// DeleteApp requires non-nil ctx and log, a cached userId, and a cached appId
	// owned by that user; violations panic.
	DeleteApp(ctx context.Context, log *zap.Logger, userId, appId string) error
}

type appsHandler struct {
	db           DbHandler
	service      AppsService
	entitlements entitlements.Service
	val          *Validator
	appIDs       *pkg.AppIDsStore
}

// Validator defines application text limits and the avatar-to-path map.
// All string limits are measured in bytes.
// Treat the validator and AvatarPaths as immutable after service construction.
type Validator struct {
	AvatarPaths          map[string]string
	MaxAppNameLength     int
	MaxDescriptionLength int
	MaxAvatarLength      int
}

type appsService struct {
	db        DbHandler
	userStore *pkg.UserStore
	appIDs    *pkg.AppIDsStore
	val       *Validator
}

// NewAppsService requires non-nil persistence, cache, and validator values. val
// requires positive text limits and a non-empty AvatarPaths map whose keys and
// paths are non-empty and whose keys fit MaxAvatarLength; violations panic.
func NewAppsService(db DbHandler, userStore *pkg.UserStore, appIDs *pkg.AppIDsStore, val *Validator) AppsService {
	pkg.IsNil(db, "db param is nil")
	pkg.IsNil(userStore, "userStore param is nil")
	pkg.IsNil(appIDs, "appIDs param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(validateValidator(val), "val param is invalid")
	return &appsService{
		db:        db,
		userStore: userStore,
		appIDs:    appIDs,
		val:       val,
	}
}

// NewAppsHandler requires non-nil persistence, service, entitlement, app-cache,
// and validator values. val follows NewAppsService's rules; violations panic.
func NewAppsHandler(db DbHandler, srv AppsService, entitlementService entitlements.Service, appIDs *pkg.AppIDsStore, val *Validator) AppsHandler {
	pkg.IsNil(db, "db param is nil")
	pkg.IsNil(srv, "srv param is nil")
	pkg.IsNil(entitlementService, "entitlementService param is nil")
	pkg.IsNil(appIDs, "appIDs param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(validateValidator(val), "val param is invalid")
	return &appsHandler{
		db:           db,
		service:      srv,
		entitlements: entitlementService,
		appIDs:       appIDs,
		val:          val,
	}
}

func validateValidator(val *Validator) error {
	pkg.IsNil(val, "val param is nil")
	if val.MaxAppNameLength < 1 || val.MaxDescriptionLength < 1 || val.MaxAvatarLength < 1 || len(val.AvatarPaths) == 0 {
		return ErrNotEnoughData
	}
	for avatar, path := range val.AvatarPaths {
		if avatar == "" || path == "" || len(avatar) > val.MaxAvatarLength {
			return ErrNotEnoughData
		}
	}
	return nil
}

type newAppParams struct {
	Appname     string `json:"app_name"`
	Avatar      string `json:"avatar,omitempty" json-default:"default"`
	Description string `json:"description"`
}

type changeAppParams struct {
	Appname     *string `json:"app_name,omitempty"`
	Avatar      *string `json:"avatar,omitempty"`
	Description *string `json:"description,omitempty"`
}

type createResp struct {
	AppId string `json:"id"`
}

type appInfo struct {
	Appname     string   `json:"appname"`
	Avatar      string   `json:"avatar"`
	AvatarPath  string   `json:"avatar_path"`
	Description string   `json:"description"`
	OwnerId     string   `json:"owner_id"`
	ClientIds   []string `json:"client_ids"`
}
