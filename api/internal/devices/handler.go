package devices

import (
	"errors"
	"net/http"
	"time"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bytedance/sonic"
	"github.com/labstack/echo/v5"
)

const deviceIdParamKey = "device_id"

func handleHTTPError(c *echo.Context, err error) error {
	switch {
	case errors.Is(err, ErrDeviceLimit):
		c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationProblemJSON)
		return echo.NewHTTPError(http.StatusConflict, pkg.ConflictingDataErrStr)
	case errors.Is(err, ErrInvalidJSON):
		return echo.NewHTTPError(http.StatusBadRequest, pkg.InvalidInputErrStr)
	case errors.Is(err, ErrUnknownDevice) ||
		errors.Is(err, ErrIllegalSymbols) ||
		errors.Is(err, ErrOSLength) ||
		errors.Is(err, ErrNameLength) ||
		errors.Is(err, ErrDescriptionLength) ||
		errors.Is(err, ErrPictureLength) ||
		errors.Is(err, ErrUnknownOS) ||
		errors.Is(err, ErrUnknownPicture):
		return echo.NewHTTPError(http.StatusUnprocessableEntity, pkg.UnprocessableContentErrStr)
	default:
		return echo.NewHTTPError(http.StatusInternalServerError, pkg.InternalErrStr)
	}
}

func (dh *devHandler) middlewareValidatorDeviceId(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		deviceId := c.Param(deviceIdParamKey)
		userId := c.Get(pkg.UserIdKey).(string)
		err := validateDeviceId(c.Request().Context(), dh.db, userId, deviceId)
		if err != nil {
			return handleHTTPError(c, err)
		}
		c.Set(pkg.DeviceIdKey, deviceId)
		return next(c)
	}
}

func (dh *devHandler) middlewareCheckPermissions(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		userId := c.Get(pkg.UserIdKey).(string)
		role := c.Get(pkg.RoleKey).(string)
		if role != pkg.AdminRole {
			num, err := dh.db.CountDevices(c.Request().Context(), userId)
			if err != nil {
				return handleHTTPError(c, errors.Join(ErrDb, err))
			}
			if num < 0 {
				return handleHTTPError(c, errors.Join(ErrDb, ErrDeviceLimit))
			}
			err = dh.entitlements.CanCreateDevice(c.Request().Context(), pkg.GetLogger(c), userId, int(num), time.Now())
			if err != nil {
				if errors.Is(err, entitlements.ErrDeviceLimit) || errors.Is(err, entitlements.ErrInactivePlan) {
					return handleHTTPError(c, ErrDeviceLimit)
				}
				return handleHTTPError(c, errors.Join(ErrDb, err))
			}
		}
		return next(c)
	}
}

// AddNewDevice requires c to contain a *zap.Logger under pkg.LoggerKey and a
// string user ID under pkg.UserIdKey. The JSON body must provide non-empty name,
// description, picture, and OS values accepted by Validator.
//
// @Summary Create a device
// @Description Creates a device owned by the authenticated user, subject to the user's plan limit.
// @Tags Devices
// @Accept json
// @Produce json
// @Security CookieAuth
// @Param request body newDeviceParams true "Device details"
// @Success 201 {object} addDeviceResp "Device created"
// @Header 201 {string} Location "Device route template"
// @Failure 400 {object} map[string]string "Malformed JSON"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 409 {object} map[string]string "Device plan limit reached"
// @Failure 422 {object} map[string]string "Invalid device details"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /device/new [post]
func (dh *devHandler) AddNewDevice(c *echo.Context) error {
	var device newDeviceParams
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&device)
	if err != nil {
		return handleHTTPError(c, errors.Join(ErrInvalidJSON, err))
	}

	err = device.validate(dh.val)
	if err != nil {
		return handleHTTPError(c, err)
	}

	deviceId, err := dh.service.AddNewDevice(c.Request().Context(), log, userId, &device)
	if err != nil {
		return handleHTTPError(c, err)
	}

	c.Response().Header().Set(echo.HeaderLocation, "/device/:"+deviceIdParamKey)
	return c.JSON(http.StatusCreated, &addDeviceResp{DeviceId: deviceId})
}

// GetDevice requires c to contain a request logger plus string user and device
// IDs under pkg.UserIdKey and pkg.DeviceIdKey; ownership middleware must set the latter.
//
// @Summary Get a device
// @Description Returns a device owned by the authenticated user.
// @Tags Devices
// @Produce json
// @Security CookieAuth
// @Param device_id path string true "Device ID"
// @Success 200 {object} deviceParams "Device details"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 422 {object} map[string]string "Unknown or unowned device ID"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /device/{device_id} [get]
func (dh *devHandler) GetDevice(c *echo.Context) error {
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)
	deviceId := c.Get(pkg.DeviceIdKey).(string)

	deviceInfo, err := dh.service.GetDevice(c.Request().Context(), log, userId, deviceId)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.JSON(http.StatusOK, deviceInfo)
}

// ChangeDeviceInfo has GetDevice's context requirements. The JSON body must set
// at least one field; supplied values must be non-empty, within Validator's byte
// limits, and, for picture and OS, present in their configured sets.
//
// @Summary Update a device
// @Description Updates supplied fields on a device owned by the authenticated user.
// @Tags Devices
// @Accept json
// @Security CookieAuth
// @Param device_id path string true "Device ID"
// @Param request body changeDeviceParams true "Device fields to update"
// @Success 204 "Device updated"
// @Failure 400 {object} map[string]string "Malformed JSON"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 422 {object} map[string]string "Invalid fields or unknown device ID"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "No changes supplied or internal server error"
// @Router /device/{device_id} [patch]
func (dh *devHandler) ChangeDeviceInfo(c *echo.Context) error {
	var deviceInfo changeDeviceParams
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)
	deviceId := c.Get(pkg.DeviceIdKey).(string)

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&deviceInfo)
	if err != nil {
		return handleHTTPError(c, errors.Join(ErrInvalidJSON, err))
	}

	err = deviceInfo.validate(dh.val)
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = dh.service.ChangeDeviceInfo(c.Request().Context(), log, userId, deviceId, deviceInfo)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.NoContent(http.StatusNoContent)
}

// DeleteDevice requires c to contain a request logger plus middleware-validated
// string user and device IDs under pkg.UserIdKey and pkg.DeviceIdKey.
//
// @Summary Delete a device
// @Description Permanently deletes a device owned by the authenticated user.
// @Tags Devices
// @Security CookieAuth
// @Param device_id path string true "Device ID"
// @Success 204 "Device deleted"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 422 {object} map[string]string "Unknown or unowned device ID"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /device/{device_id} [delete]
func (dh *devHandler) DeleteDevice(c *echo.Context) error {
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)
	deviceId := c.Get(pkg.DeviceIdKey).(string)

	err := dh.service.DeleteDevice(c.Request().Context(), log, userId, deviceId)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.NoContent(http.StatusNoContent)
}

// DevicesRouteMiddleware defines transport, authentication, and mutation controls.
type DevicesRouteMiddleware struct {
	BodyLimit    echo.MiddlewareFunc
	RequireJSON  echo.MiddlewareFunc
	RejectBody   echo.MiddlewareFunc
	Authenticate echo.MiddlewareFunc

	CreationRateLimit echo.MiddlewareFunc
	MutationRateLimit echo.MiddlewareFunc
}

// RegisterRoutes requires a non-nil e and non-nil middleware fields; violations panic.
func (dh *devHandler) RegisterRoutes(e *echo.Echo, m DevicesRouteMiddleware) {
	pkg.IsNil(e, "e param is nil")
	m.validate()

	e.POST("/device/new", dh.AddNewDevice, m.BodyLimit, m.RequireJSON, m.Authenticate, m.CreationRateLimit, dh.middlewareCheckPermissions)
	e.GET("/device/:"+deviceIdParamKey, dh.GetDevice, m.RejectBody, m.Authenticate, dh.middlewareValidatorDeviceId)
	e.PATCH("/device/:"+deviceIdParamKey, dh.ChangeDeviceInfo, m.BodyLimit, m.RequireJSON, m.Authenticate, m.MutationRateLimit, dh.middlewareValidatorDeviceId)
	e.DELETE("/device/:"+deviceIdParamKey, dh.DeleteDevice, m.RejectBody, m.Authenticate, m.MutationRateLimit, dh.middlewareValidatorDeviceId)
}
