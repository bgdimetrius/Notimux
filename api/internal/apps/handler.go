package apps

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/bgdimetrius/Notimux/internal/entitlements"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bytedance/sonic"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

const (
	appIdParamKey = "app_id"
)

func isValidationError(err error) bool {
	return errors.Is(err, ErrAppNameLength) ||
		errors.Is(err, ErrDescLength) ||
		errors.Is(err, ErrUnknownAppId) ||
		errors.Is(err, ErrUnknownAvatar) ||
		errors.Is(err, ErrNothingToChange) ||
		errors.Is(err, ErrDeviceIdEmpty) ||
		errors.Is(err, ErrNotEnoughData)
}

func handleHTTPError(c *echo.Context, err error) error {
	log := pkg.GetLogger(c)
	switch {
	case errors.Is(err, ErrAppLimit):
		c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationProblemJSON)
		return echo.NewHTTPError(http.StatusConflict, pkg.ConflictingDataErrStr)
	case errors.Is(err, ErrInvalidJSON):
		log.Warn("unable to decode JSON request", zap.Error(err))
		return echo.NewHTTPError(http.StatusBadRequest, pkg.InvalidInputErrStr)
	case isValidationError(err):
		log.Warn("unable to validate request data", zap.Error(err))
		return echo.NewHTTPError(http.StatusUnprocessableEntity, pkg.UnprocessableContentErrStr)
	default:
		return echo.NewHTTPError(http.StatusInternalServerError, pkg.InternalErrStr)
	}
}

func (ah *appsHandler) middlewareValidatorAppId(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		userId := c.Get(pkg.UserIdKey).(string)
		appId := c.Param(appIdParamKey)

		savedAppIds := ah.appIDs.Get(userId)
		if !slices.Contains(savedAppIds, appId) {
			return handleHTTPError(c, ErrUnknownAppId)
		}

		c.Set(pkg.AppIdKey, appId)
		return next(c)
	}
}

func (ah *appsHandler) middlewareCheckPermissions(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		userId := c.Get(pkg.UserIdKey).(string)
		role := c.Get(pkg.RoleKey).(string)
		if role != pkg.AdminRole {
			num, err := ah.db.CountApps(c.Request().Context(), userId)
			if err != nil {
				return handleHTTPError(c, errors.Join(ErrDb, err))
			}
			if num < 0 {
				return handleHTTPError(c, errors.Join(ErrDb, ErrAppLimit))
			}
			err = ah.entitlements.CanCreateApp(c.Request().Context(), pkg.GetLogger(c), userId, int(num), time.Now())
			if err != nil {
				if errors.Is(err, entitlements.ErrAppLimit) || errors.Is(err, entitlements.ErrInactivePlan) {
					return handleHTTPError(c, ErrAppLimit)
				}
				return handleHTTPError(c, errors.Join(ErrDb, err))
			}
		}
		return next(c)
	}
}

// NewApp requires c to contain a *zap.Logger under pkg.LoggerKey and a string
// user ID under pkg.UserIdKey. The JSON body must provide non-empty app_name,
// description, and a configured avatar within Validator's byte limits.
//
// @Summary Create an application
// @Description Creates an application owned by the authenticated user, subject to the user's plan limit.
// @Tags Applications
// @Accept json
// @Produce json
// @Security CookieAuth
// @Param request body newAppParams true "Application details"
// @Success 201 {object} createResp "Application created"
// @Header 201 {string} Location "Created application URL"
// @Failure 400 {object} map[string]string "Malformed JSON"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 409 {object} map[string]string "Application plan limit reached"
// @Failure 422 {object} map[string]string "Invalid application details"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /app/new [post]
func (ah *appsHandler) NewApp(c *echo.Context) error {
	var app newAppParams
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&app)
	if err != nil {
		return handleHTTPError(c, errors.Join(ErrInvalidJSON, err))
	}

	err = app.validate(ah.val)
	if err != nil {
		return handleHTTPError(c, err)
	}

	appId, err := ah.service.CreateNewApp(c.Request().Context(), log, userId, app)
	if err != nil {
		return handleHTTPError(c, err)
	}

	c.Response().Header().Set(echo.HeaderLocation, "/app/"+appId)
	return c.JSON(http.StatusCreated, &createResp{AppId: appId})
}

// GetApp requires c to contain a request logger plus string user and app IDs under
// pkg.UserIdKey and pkg.AppIdKey; route middleware is expected to establish ownership.
//
// @Summary Get an application
// @Description Returns an application owned by the authenticated user.
// @Tags Applications
// @Produce json
// @Security CookieAuth
// @Param app_id path string true "Application ID"
// @Success 200 {object} appInfo "Application details"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 422 {object} map[string]string "Unknown or unowned application ID"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /app/{app_id} [get]
func (ah *appsHandler) GetApp(c *echo.Context) error {
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)
	appId := c.Get(pkg.AppIdKey).(string)

	app, err := ah.service.GetApp(c.Request().Context(), log, userId, appId)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.JSON(http.StatusOK, app)
}

// ChangeApp has GetApp's context requirements. The JSON body must supply at least
// one field; every supplied value must be non-empty, within Validator's byte
// limit, and, for avatar, present in AvatarPaths.
//
// @Summary Update an application
// @Description Updates supplied fields on an application owned by the authenticated user.
// @Tags Applications
// @Accept json
// @Security CookieAuth
// @Param app_id path string true "Application ID"
// @Param request body changeAppParams true "Application fields to update"
// @Success 204 "Application updated"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 422 {object} map[string]string "Invalid fields, no changes, or unknown application ID"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Malformed JSON or internal server error"
// @Router /app/{app_id} [patch]
func (ah *appsHandler) ChangeApp(c *echo.Context) error {
	var app changeAppParams
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)
	appId := c.Get(pkg.AppIdKey).(string)

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&app)
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = app.validate(ah.val)
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = ah.service.ChangeApp(c.Request().Context(), log, userId, appId, app)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.NoContent(http.StatusNoContent)
}

// DeleteApp requires c to contain a request logger plus middleware-validated
// string user and app IDs under pkg.UserIdKey and pkg.AppIdKey.
//
// @Summary Delete an application
// @Description Permanently deletes an application owned by the authenticated user.
// @Tags Applications
// @Security CookieAuth
// @Param app_id path string true "Application ID"
// @Success 204 "Application deleted"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 422 {object} map[string]string "Unknown or unowned application ID"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /app/{app_id} [delete]
func (ah *appsHandler) DeleteApp(c *echo.Context) error {
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)
	appId := c.Get(pkg.AppIdKey).(string)

	err := ah.service.DeleteApp(c.Request().Context(), log, userId, appId)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.NoContent(http.StatusNoContent)
}

// AppsRouteMiddleware defines transport, authentication, and mutation controls.
type AppsRouteMiddleware struct {
	BodyLimit    echo.MiddlewareFunc
	RequireJSON  echo.MiddlewareFunc
	RejectBody   echo.MiddlewareFunc
	Authenticate echo.MiddlewareFunc

	CreationRateLimit echo.MiddlewareFunc
	MutationRateLimit echo.MiddlewareFunc
}

// RegisterRoutes requires a non-nil receiver, e, and middleware fields; violations panic.
func (ah *appsHandler) RegisterRoutes(e *echo.Echo, m AppsRouteMiddleware) {
	pkg.IsNil(ah, "apps handler receiver is nil")
	pkg.IsNil(e, "e param is nil")
	m.validate()

	e.POST("/app/new", ah.NewApp, m.BodyLimit, m.RequireJSON, m.Authenticate, m.CreationRateLimit, ah.middlewareCheckPermissions)
	e.GET("/app/:"+appIdParamKey, ah.GetApp, m.RejectBody, m.Authenticate, ah.middlewareValidatorAppId)
	e.PATCH("/app/:"+appIdParamKey, ah.ChangeApp, m.BodyLimit, m.RequireJSON, m.Authenticate, m.MutationRateLimit, ah.middlewareValidatorAppId)
	e.DELETE("/app/:"+appIdParamKey, ah.DeleteApp, m.RejectBody, m.Authenticate, m.MutationRateLimit, ah.middlewareValidatorAppId)
}
