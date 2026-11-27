package api

import (
	"bytes"
	"errors"
	"io"
	"net/http"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bytedance/sonic"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// SendAlert requires c to contain a *zap.Logger under pkg.LoggerKey and a string
// user ID under pkg.UserIdKey. The body must contain exactly one JSON object with
// no unknown fields and fit the configured aggregate size. Message, optional type,
// roles, and app IDs must satisfy Validator and belong to that user where applicable.
//
// @Summary Send an alert
// @Description Validates, meters, and delivers an alert to connected clients selected by role and application filters.
// @Tags Alerts
// @Accept json
// @Security BearerAuth
// @Param version path string true "Configured API version" example(v1)
// @Param request body sendAlertReq true "Alert payload"
// @Success 202 "Alert accepted"
// @Failure 400 {object} map[string]string "Malformed JSON or unsupported fields"
// @Failure 401 {object} map[string]string "Missing or invalid API key"
// @Failure 422 {object} map[string]string "Invalid alert payload"
// @Failure 429 {object} map[string]string "Rate or monthly alert limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /api/{version}/send-alert [post]
func (ah *apiHandler) SendAlert(c *echo.Context) error {
	var saReq sendAlertReq
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)

	maxBodyLength := maxRequestBodyBytes(ah.val)
	body, err := io.ReadAll(io.LimitReader(c.Request().Body, maxBodyLength+1))
	if err == nil && (len(body) < 2 || int64(len(body)) > maxBodyLength) {
		err = ErrNotEnoughData
	}
	if err == nil {
		decoder := sonic.ConfigDefault.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		err = decoder.Decode(&saReq)
		if err == nil {
			var trailing any
			if trailingErr := decoder.Decode(&trailing); !errors.Is(trailingErr, io.EOF) {
				if trailingErr == nil {
					trailingErr = ErrInvalidJSON
				}
				err = trailingErr
			}
		}
	}
	if err != nil {
		log.Warn("unable to decode uncoming request", zap.Error(err))
		return echo.NewHTTPError(http.StatusBadRequest, pkg.InvalidInputErrStr)
	}

	err = saReq.validate(ah.val, &rules{
		AllowedRoleLength:    ah.allowedRoleLength,
		AllowedTypeLength:    ah.allowedMessageTypeLength,
		AllowedAppLength:     ah.allowedAppLength,
		AllowedMessageLength: ah.allowedMessageLength,
		Roles:                ah.roles,
		Types:                ah.types,
		AppIDs:               ah.appIds,
	}, userId)
	if err != nil {
		log.Warn("invalid input data", zap.Error(err))
		return echo.NewHTTPError(http.StatusUnprocessableEntity, pkg.InvalidInputErrStr)
	}

	if err = ah.service.SendAlert(c.Request().Context(), log, userId, saReq); err != nil {
		if errors.Is(err, ErrAlertLimit) {
			return echo.NewHTTPError(http.StatusTooManyRequests, ErrAlertLimit.Error())
		}
		return echo.NewHTTPError(http.StatusInternalServerError, pkg.InternalErrStr)
	}

	return c.NoContent(http.StatusAccepted)
}

// APIRouteMiddleware defines controls for bearer-authenticated public API routes.
type APIRouteMiddleware struct {
	BodyLimit          echo.MiddlewareFunc
	RequireJSON        echo.MiddlewareFunc
	Authenticate       echo.MiddlewareFunc
	SendAlertRateLimit echo.MiddlewareFunc
}

// RegisterRoutes requires a non-nil e and a version string of 1 through 16 bytes;
// invalid trusted arguments panic.
func (ah *apiHandler) RegisterRoutes(e *echo.Echo, version string, m APIRouteMiddleware) {
	pkg.IsNil(e, "e param is nil")
	if len(version) < 1 || len(version) > 16 {
		panic("version param is invalid")
	}
	m.validate()

	e.POST("/api/"+version+"/send-alert", ah.SendAlert, m.BodyLimit, m.RequireJSON, m.Authenticate, m.SendAlertRateLimit)
}
