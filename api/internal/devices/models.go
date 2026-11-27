// Package devices manages user-owned device profiles and application links.
package devices

import (
	"context"
	"errors"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// Sentinel errors classify device validation, storage, and quota failures.
var (
	ErrDb                = errors.New("db responded with an error")
	ErrInvalidJSON       = errors.New("invalid json")
	ErrUnknownDevice     = errors.New("unknown device id")
	ErrDeviceLimit       = errors.New("device limit")
	ErrIllegalSymbols    = errors.New("input contains illegal symbols")
	ErrOSLength          = errors.New("length of the operating system exceeds the quota")
	ErrNameLength        = errors.New("length of the device name exceeds the quota")
	ErrDescriptionLength = errors.New("length of the description exceeds the quota")
	ErrPictureLength     = errors.New("length of the picture id exceeds the quota")
	ErrUnknownOS         = errors.New("operating system is unknown")
	ErrUnknownPicture    = errors.New("picture id is unknown")
	ErrNothingToChange   = errors.New("nothing to change")
)

// DevicesHandler exposes device management over HTTP.
type DevicesHandler interface {
	// RegisterRoutes requires a non-nil Echo instance and non-nil middleware fields;
	// invalid trusted arguments panic.
	RegisterRoutes(e *echo.Echo, m DevicesRouteMiddleware)
	// AddNewDevice requires c to contain a request logger and string user ID. Its
	// JSON body must provide non-empty name, description, picture, and OS values
	// within Validator's byte limits and configured identifier sets.
	AddNewDevice(c *echo.Context) error
	// GetDevice requires c to contain a request logger plus string user and device
	// IDs established by authentication and ownership middleware.
	GetDevice(c *echo.Context) error
	// ChangeDeviceInfo has GetDevice's context requirements. Its JSON body must set
	// at least one field; supplied fields must be non-empty and valid under Validator.
	ChangeDeviceInfo(c *echo.Context) error
	// DeleteDevice requires c to contain a request logger and middleware-validated
	// string user and device IDs.
	DeleteDevice(c *echo.Context) error
}

// DevicesService owns device validation and persistence workflows.
type DevicesService interface {
	// AddNewDevice requires non-nil ctx, log, and params, a userId present in the
	// user cache, and non-empty device fields accepted by Validator; violations panic.
	AddNewDevice(ctx context.Context, log *zap.Logger, userId string, params *newDeviceParams) (string, error)
	// GetDevice requires non-nil ctx and log, a cached userId, and a deviceId owned
	// by that user according to the repository; violations panic.
	GetDevice(ctx context.Context, log *zap.Logger, userId, deviceId string) (*deviceParams, error)
	// ChangeDeviceInfo has GetDevice's ownership requirements. params must contain
	// at least one non-empty field, and supplied picture and OS values must be configured.
	ChangeDeviceInfo(ctx context.Context, log *zap.Logger, userId, deviceId string, params changeDeviceParams) error
	// DeleteDevice requires non-nil ctx and log, a cached userId, and a deviceId
	// owned by that user; violations panic.
	DeleteDevice(ctx context.Context, log *zap.Logger, userId, deviceId string) error
}

// DbHandler is the device repository contract required by this package. Every
// context must be non-nil. Mutation parameters contain values already validated
// by the service; implementations return storage failures as errors.
type DbHandler interface {
	// GetDeviceIds returns the device identifiers owned by userId.
	GetDeviceIds(ctx context.Context, userId string) ([]string, error)
	// CountDevices returns the number of devices owned by userId.
	CountDevices(ctx context.Context, userId string) (int32, error)
	// CreateDevice persists a device and returns its identifier.
	CreateDevice(ctx context.Context, params query.CreateDeviceParams) (string, error)
	// UpdateDevice applies the supplied device fields.
	UpdateDevice(ctx context.Context, params query.UpdateDeviceParams) error
	// GetDevice returns the device selected by the query parameters.
	GetDevice(ctx context.Context, params query.GetDeviceParams) (query.GetDeviceRow, error)
	// DeleteDevice removes the device selected by the query parameters.
	DeleteDevice(ctx context.Context, params query.DeleteDeviceParams) error
}

// Validator defines text bounds and the canonical picture and operating-system sets.
// All string limits are measured in bytes.
// Treat the validator and both maps as immutable after service construction.
type Validator struct {
	MaxDeviceNameLength  int
	MaxDescriptionLength int
	MaxOSLength          int
	MaxPictureLength     int
	PicturePaths         map[string]string
	OSStore              map[string]struct{}
}

type devHandler struct {
	db           DbHandler
	service      DevicesService
	entitlements entitlements.Service
	val          *Validator
}

type devService struct {
	db        DbHandler
	userStore *pkg.UserStore
	val       *Validator
}

// NewAuthHandler requires non-nil db, srv, entitlementService, and val values.
// val requires positive byte limits, a non-empty PicturePaths map with non-empty
// keys and paths, and a non-nil OSStore; violations panic.
func NewAuthHandler(db DbHandler, srv DevicesService, entitlementService entitlements.Service, val *Validator) DevicesHandler {
	pkg.IsNil(db, "db param is nil")
	pkg.IsNil(srv, "srv param is nil")
	pkg.IsNil(entitlementService, "entitlementService param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(validateValidator(val), "val param is invalid")
	return &devHandler{
		db:           db,
		service:      srv,
		entitlements: entitlementService,
		val:          val,
	}
}

// NewAuthService requires non-nil db, userStore, and val values. val follows the
// same positive-limit, PicturePaths, and OSStore rules as NewAuthHandler;
// violations panic.
func NewAuthService(db DbHandler, userStore *pkg.UserStore, val *Validator) DevicesService {
	pkg.IsNil(db, "db param is nil")
	pkg.IsNil(userStore, "userStore param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(validateValidator(val), "val param is invalid")
	return &devService{
		db:        db,
		userStore: userStore,
		val:       val,
	}
}

func validateValidator(val *Validator) error {
	pkg.IsNil(val, "val param is nil")
	if val.MaxDeviceNameLength < 1 || val.MaxDescriptionLength < 1 || val.MaxOSLength < 1 || val.MaxPictureLength < 1 || len(val.PicturePaths) == 0 || val.OSStore == nil {
		return ErrIllegalSymbols
	}
	for picture, path := range val.PicturePaths {
		if picture == "" || path == "" {
			return ErrIllegalSymbols
		}
	}
	return nil
}

type newDeviceParams struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Picture     string `json:"picture_id"`
	OS          string `json:"os"`
}

type changeDeviceParams struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Picture     *string `json:"picture_id,omitempty"`
	OS          *string `json:"os,omitempty"`
}

type deviceParams struct {
	newDeviceParams
	PicturePath string   `json:"picture_path"`
	ConnectedTo []string `json:"connected_to"`
}

type addDeviceResp struct {
	DeviceId string `json:"device_id"`
}
