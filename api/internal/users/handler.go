package users

import (
	"errors"
	"net/http"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bytedance/sonic"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

func isValidationError(err error) bool {
	return errors.Is(err, ErrIllegalSymbols) ||
		errors.Is(err, ErrNameLength) ||
		errors.Is(err, ErrEmailLength) ||
		errors.Is(err, ErrInvalidEmail) ||
		errors.Is(err, ErrPictureLength) ||
		errors.Is(err, ErrNothingToChange)
}

func handleHTTPError(c *echo.Context, err error) error {
	log := pkg.GetLogger(c)

	switch {
	case errors.Is(err, ErrEmailConflict):
		c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationProblemJSON)
		return echo.NewHTTPError(http.StatusConflict, pkg.ConflictingDataErrStr)
	case errors.Is(err, ErrInvalidCode):
		return echo.NewHTTPError(http.StatusUnauthorized, ErrInvalidCode.Error())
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

// GetUser requires c to contain a *zap.Logger under pkg.LoggerKey and a string
// user ID under pkg.UserIdKey.
//
// @Summary Get the current user
// @Description Returns the authenticated user's profile.
// @Tags Users
// @Produce json
// @Security CookieAuth
// @Success 200 {object} userInfo "User profile"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /user/ [get]
func (uh *usersHandler) GetUser(c *echo.Context) error {
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)

	user, err := uh.service.GetUser(c.Request().Context(), log, userId)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.JSON(http.StatusOK, user)
}

// ChangeUserInfo requires GetUser's context values. The JSON body must set at
// least one field; supplied values must be non-empty and within Validator's byte
// limits, and email must parse to the same trimmed, lowercased address.
//
// @Summary Update the current user
// @Description Updates supplied profile fields. Changing email returns a confirmation-required status; other changes return no content.
// @Tags Users
// @Accept json
// @Produce json
// @Security CookieAuth
// @Param request body changeUserParams true "Profile fields to update"
// @Success 202 {object} map[string]string "Email confirmation required"
// @Success 204 "Profile updated"
// @Failure 400 {object} map[string]string "Malformed JSON"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 409 {object} map[string]string "Email is already in use"
// @Failure 422 {object} map[string]string "Invalid profile fields or no changes supplied"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /user/ [patch]
func (uh *usersHandler) ChangeUserInfo(c *echo.Context) error {
	var params changeUserParams
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&params)
	if err != nil {
		return handleHTTPError(c, errors.Join(ErrInvalidJSON, err))
	}

	if err = params.validate(uh.val); err != nil {
		return handleHTTPError(c, err)
	}

	if err = uh.service.ChangeUserInfo(c.Request().Context(), log, userId, params); err != nil {
		return handleHTTPError(c, err)
	}

	if params.Email != nil {
		return c.JSON(http.StatusAccepted, map[string]string{"status": "email_confirmation_required"})
	}

	return c.NoContent(http.StatusNoContent)
}

// ConfirmEmailChange requires GetUser's context values. The JSON body must contain
// a valid email within Validator's limit and an exactly six-digit decimal code.
//
// @Summary Confirm an email change
// @Description Verifies the six-digit confirmation code and applies the pending email address.
// @Tags Users
// @Accept json
// @Security CookieAuth
// @Param request body emailCodeParams true "Email and six-digit confirmation code"
// @Success 204 "Email changed"
// @Failure 400 {object} map[string]string "Malformed JSON"
// @Failure 401 {object} map[string]string "Missing access token or invalid confirmation code"
// @Failure 422 {object} map[string]string "Invalid email or code format"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /user/email/confirm [post]
func (uh *usersHandler) ConfirmEmailChange(c *echo.Context) error {
	var params emailCodeParams
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&params)
	if err != nil {
		return handleHTTPError(c, errors.Join(ErrInvalidJSON, err))
	}

	if err = params.validate(uh.val); err != nil {
		return handleHTTPError(c, err)
	}

	if err = uh.service.ConfirmEmailChange(c.Request().Context(), log, userId, params); err != nil {
		return handleHTTPError(c, err)
	}

	return c.NoContent(http.StatusNoContent)
}

// DeleteUser requires c to contain a request logger and string user ID under
// pkg.LoggerKey and pkg.UserIdKey.
//
// @Summary Delete the current user
// @Description Permanently deletes the authenticated user and dependent data.
// @Tags Users
// @Security CookieAuth
// @Success 204 "User deleted"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /user/ [delete]
func (uh *usersHandler) DeleteUser(c *echo.Context) error {
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)

	if err := uh.service.DeleteUser(c.Request().Context(), log, userId); err != nil {
		return handleHTTPError(c, err)
	}

	return c.NoContent(http.StatusNoContent)
}

// UsersRouteMiddleware defines transport, authentication, and mutation controls.
type UsersRouteMiddleware struct {
	BodyLimit    echo.MiddlewareFunc
	RequireJSON  echo.MiddlewareFunc
	RejectBody   echo.MiddlewareFunc
	Authenticate echo.MiddlewareFunc

	ProfileChangeRateLimit     echo.MiddlewareFunc
	EmailVerificationRateLimit echo.MiddlewareFunc
	AccountDeletionRateLimit   echo.MiddlewareFunc
}

// RegisterRoutes requires a non-nil e and non-nil middleware fields; violations panic.
func (uh *usersHandler) RegisterRoutes(e *echo.Echo, m UsersRouteMiddleware) {
	pkg.IsNil(e, "e param is nil")
	m.validate()

	g := e.Group("/user")
	g.GET("/", uh.GetUser, m.RejectBody, m.Authenticate)
	g.PATCH("/", uh.ChangeUserInfo, m.BodyLimit, m.RequireJSON, m.Authenticate, m.ProfileChangeRateLimit)
	g.POST("/email/confirm", uh.ConfirmEmailChange, m.BodyLimit, m.RequireJSON, m.Authenticate, m.EmailVerificationRateLimit)
	g.DELETE("/", uh.DeleteUser, m.RejectBody, m.Authenticate, m.AccountDeletionRateLimit)
}
