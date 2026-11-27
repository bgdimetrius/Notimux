package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bytedance/sonic"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

const (
	keyIdParamKey       = "key_id"
	accessTokenCookie   = "access_token"
	refreshTokenCookie  = "refresh_token"
	refreshCookiePath   = "/auth/refresh"
	providerParamKey    = "provider"
	oauthStateKey       = "oauth_state_"
	oauthStateIssuedKey = "oauth_state_issued_"
	oauthStateTTL       = 10 * time.Minute
	bearerPrefix        = "Bearer "
)

// MaxRequestBodyBytes is the route-level limit for authentication JSON bodies.
const MaxRequestBodyBytes int64 = 4096

// ErrInvalidServiceOutput indicates that a trusted service returned malformed credentials.
var ErrInvalidServiceOutput = errors.New("invalid auth service output")

func contextLogger(c *echo.Context) *zap.Logger {
	if c == nil {
		return nil
	}
	log, _ := c.Get(pkg.LoggerKey).(*zap.Logger)
	return log
}

func cookieValue(c *echo.Context, name string, validate func(string) error) (string, error) {
	pkg.IsNil(c, "c param is nil")
	pkg.IsNil(validate, "validate param is nil")
	pkg.IsEmpty(name, "name param is empty")

	cookie, err := c.Cookie(name)
	if err != nil {
		return "", ErrUnauthorized
	}
	err = validate(cookie.Value)
	if err != nil {
		return "", ErrUnauthorized
	}

	return cookie.Value, nil
}

func handleHTTPError(c *echo.Context, err error) error {
	log := contextLogger(c)
	switch {
	case errors.Is(err, ErrInvalidJSON):
		if log != nil {
			log.Warn("unable to decode authentication request", zap.Error(err))
		}
		return echo.NewHTTPError(http.StatusBadRequest, pkg.InvalidInputErrStr)
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrProviderUnsupported):
		if log != nil {
			log.Warn("unable to validate authentication request", zap.Error(err))
		}
		return echo.NewHTTPError(http.StatusUnprocessableEntity, pkg.UnprocessableContentErrStr)
	case errors.Is(err, ErrInvalidCode), errors.Is(err, ErrUnauthorized), errors.Is(err, ErrSessionCompromised):
		return echo.NewHTTPError(http.StatusUnauthorized, ErrUnauthorized.Error())
	case errors.Is(err, ErrEmailNotVerified):
		return echo.NewHTTPError(http.StatusForbidden, err.Error())
	default:
		if log != nil {
			log.Error("authentication failed", zap.Error(err))
		}
		return echo.NewHTTPError(http.StatusInternalServerError, pkg.InternalErrStr)
	}
}

func middlewareValidateProvider(next echo.HandlerFunc) echo.HandlerFunc {
	pkg.IsNil(next, "next param is nil")

	return func(c *echo.Context) error {
		provider := c.Param(providerParamKey)
		err := validateOAuthProvider(provider)
		if err != nil {
			return handleHTTPError(c, err)
		}
		c.Set(pkg.ProviderKey, provider)
		return next(c)
	}
}

func newOAuthState() (string, error) {
	value := make([]byte, oauthStateLength/2)
	_, err := rand.Read(value)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func (ah *authHandler) callbackURL(provider string) string {
	return strings.TrimRight(ah.cfg.BaseURL, "/") + "/auth" + "/" + provider + "/callback"
}

func (ah *authHandler) clearCookie(c *echo.Context, name, path string) {
	c.SetCookie(&http.Cookie{
		Name:     name,
		Path:     path,
		Domain:   ah.cfg.CookieDomain,
		Expires:  time.Unix(1, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   ah.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (ah *authHandler) setTokenCookies(c *echo.Context, pair tokenPair) error {
	err := validateAccessToken(pair.AccessToken)
	if err != nil {
		return ErrInvalidServiceOutput
	}
	err = validateRefreshToken(pair.RefreshToken)
	if err != nil {
		return ErrInvalidServiceOutput
	}

	now := time.Now()
	c.SetCookie(&http.Cookie{
		Name:     accessTokenCookie,
		Value:    pair.AccessToken,
		Path:     "/",
		Domain:   ah.cfg.CookieDomain,
		Expires:  now.Add(accessTokenTTL),
		MaxAge:   int(accessTokenTTL.Seconds()),
		HttpOnly: true,
		Secure:   ah.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
	c.SetCookie(&http.Cookie{
		Name:  refreshTokenCookie,
		Value: pair.RefreshToken,
		// Restrict the long-lived credential to the one endpoint that consumes it.
		Path:     refreshCookiePath,
		Domain:   ah.cfg.CookieDomain,
		Expires:  now.Add(refreshTokenTTL),
		MaxAge:   int(refreshTokenTTL.Seconds()),
		HttpOnly: true,
		Secure:   ah.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// LoginViaProvider requires c to contain a *zap.Logger under pkg.LoggerKey and a
// non-nil *sessions.Session under pkg.SessionKey. The provider route value must
// be present in pkg.ProviderStore.
//
// @Summary Start OAuth login
// @Description Redirects the browser to the selected OAuth provider and stores a single-use state value in the session.
// @Tags Authentication
// @Param provider path string true "OAuth provider" Enums(google,github)
// @Success 307 "Temporary redirect to the provider"
// @Header 307 {string} Location "Provider authorization URL"
// @Failure 422 {object} map[string]string "Unsupported provider"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /auth/{provider}/login [get]
func (ah *authHandler) LoginViaProvider(c *echo.Context) error {
	provider := c.Param(providerParamKey)
	log := pkg.GetLogger(c)
	log.Debug("starting provider login", zap.String("provider", provider))

	err := validateOAuthProvider(provider)
	if err != nil {
		return handleHTTPError(c, err)
	}
	state, err := newOAuthState()
	if err != nil {
		return handleHTTPError(c, err)
	}
	providerURL, err := ah.service.ProviderURL(provider, state, ah.callbackURL(provider))
	if err != nil {
		return handleHTTPError(c, err)
	}
	session := pkg.GetSession(c)
	session.Values[oauthStateKey+provider] = state
	session.Values[oauthStateIssuedKey+provider] = time.Now().UTC().Unix()
	if err := session.Save(c.Request(), c.Response()); err != nil {
		return handleHTTPError(c, err)
	}
	return c.Redirect(http.StatusTemporaryRedirect, providerURL)
}

// ProviderCallback requires c to contain a request logger, browser session, and
// provider string under pkg.ProviderKey. The state query value must be exactly 64
// lowercase hexadecimal characters; code must be 1 through 2048 visible-ASCII bytes.
//
// @Summary Complete OAuth login
// @Description Validates the single-use OAuth state, exchanges the authorization code, sets authentication cookies, and redirects to the frontend.
// @Tags Authentication
// @Param provider path string true "OAuth provider" Enums(google,github)
// @Param state query string true "64-character OAuth state"
// @Param code query string true "Provider authorization code"
// @Success 307 "Temporary redirect to the frontend"
// @Header 307 {string} Location "Frontend URL"
// @Failure 401 {object} map[string]string "Invalid, expired, or reused OAuth state"
// @Failure 422 {object} map[string]string "Invalid provider or callback parameters"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /auth/{provider}/callback [get]
func (ah *authHandler) ProviderCallback(c *echo.Context) error {
	provider := c.Get(pkg.ProviderKey).(string)
	log := pkg.GetLogger(c)
	log.Debug("handling provider callback", zap.String("provider", provider))

	state := c.QueryParam("state")
	code := c.QueryParam("code")

	if !isLowerHex(state, oauthStateLength) {
		return handleHTTPError(c, ErrInvalidInput)
	}
	if !hasLength(code, minOAuthCodeLength, maxOAuthCodeLength) || !isVisibleASCII(code) {
		return handleHTTPError(c, ErrInvalidInput)
	}

	session := pkg.GetSession(c)
	stateKey := oauthStateKey + provider
	issuedKey := oauthStateIssuedKey + provider
	expectedState, ok := session.Values[stateKey].(string)
	issuedAt, issuedOK := session.Values[issuedKey].(int64)
	delete(session.Values, stateKey)
	delete(session.Values, issuedKey)

	// Persist removal before validation so every OAuth state is single-use, even
	// when the callback contains an invalid state or authorization code.
	err := session.Save(c.Request(), c.Response())
	if err != nil {
		return handleHTTPError(c, err)
	}
	issuedTime := time.Unix(issuedAt, 0)
	now := time.Now().UTC()
	if !ok || !issuedOK || issuedTime.After(now) || now.Sub(issuedTime) > oauthStateTTL ||
		!isLowerHex(expectedState, oauthStateLength) || subtle.ConstantTimeCompare([]byte(expectedState), []byte(state)) != 1 {
		return handleHTTPError(c, ErrUnauthorized)
	}

	pair, err := ah.service.LoginViaProvider(c.Request().Context(), log, provider, code, ah.callbackURL(provider))
	if err != nil {
		return handleHTTPError(c, err)
	}
	err = ah.setTokenCookies(c, pair)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.Redirect(http.StatusTemporaryRedirect, ah.cfg.FrontendURL)
}

// SignUpWithEmail requires c to contain a request logger. The JSON body requires
// a trimmed, control-free UTF-8 name of 1 through 100 runes and at most 400 bytes,
// an email that normalizes to a valid 3-through-320-byte address, and a password
// of 8 through 128 bytes.
//
// @Summary Register with email
// @Description Creates a pending account and sends an email confirmation code.
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body emailSignUpReq true "Account details"
// @Success 202 {object} statusResp "Confirmation required"
// @Failure 422 {object} map[string]string "Invalid account details"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Malformed JSON or internal server error"
// @Router /auth/email/sign-up [post]
func (ah *authHandler) SignUpWithEmail(c *echo.Context) error {
	var req emailSignUpReq
	log := pkg.GetLogger(c)
	log.Debug("handling email signup")

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&req)
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = req.validate()
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = ah.service.SignUpWithEmail(c.Request().Context(), log, req)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.JSON(http.StatusAccepted, &statusResp{Status: "confirmation_required"})
}

// ConfirmEmailSignUp requires c to contain a request logger. The JSON body must
// contain an email that normalizes to a valid 3-through-320-byte address and an
// integer code from 1000 through 9999.
//
// @Summary Confirm email registration
// @Description Verifies the registration code, creates the account, and sets access and refresh cookies.
// @Tags Authentication
// @Accept json
// @Param request body emailCodeReq true "Email and confirmation code"
// @Success 201 "Account created"
// @Failure 401 {object} map[string]string "Invalid or expired confirmation code"
// @Failure 422 {object} map[string]string "Invalid email or code format"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Malformed JSON or internal server error"
// @Router /auth/email/sign-up/confirm [post]
func (ah *authHandler) ConfirmEmailSignUp(c *echo.Context) error {
	var req emailCodeReq
	log := pkg.GetLogger(c)
	log.Debug("handling email signup confirmation")

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&req)
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = req.validate()
	if err != nil {
		return handleHTTPError(c, err)
	}

	pair, err := ah.service.ConfirmEmailSignUp(c.Request().Context(), log, req)
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = ah.setTokenCookies(c, pair)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.NoContent(http.StatusCreated)
}

// LoginWithEmail requires c to contain a request logger. The JSON body must
// contain an email that normalizes to a valid 3-through-320-byte address and a
// password of 8 through 128 bytes.
//
// @Summary Log in with email
// @Description Authenticates email credentials and sets access and refresh cookies.
// @Tags Authentication
// @Accept json
// @Param request body emailLoginReq true "Email credentials"
// @Success 200 "Authenticated"
// @Failure 401 {object} map[string]string "Invalid credentials"
// @Failure 403 {object} map[string]string "Email is not verified"
// @Failure 422 {object} map[string]string "Invalid email or password format"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Malformed JSON or internal server error"
// @Router /auth/email/login [post]
func (ah *authHandler) LoginWithEmail(c *echo.Context) error {
	var req emailLoginReq
	log := pkg.GetLogger(c)
	log.Debug("handling email login")

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&req)
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = req.validate()
	if err != nil {
		return handleHTTPError(c, err)
	}

	pair, err := ah.service.LoginWithEmail(c.Request().Context(), log, req)
	if err != nil {
		return handleHTTPError(c, err)
	}
	err = ah.setTokenCookies(c, pair)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.NoContent(http.StatusOK)
}

// ResetPassword requires c to contain a request logger. The JSON body must contain
// an email that normalizes to a valid address of 3 through 320 bytes.
//
// @Summary Request a password reset
// @Description Sends a password-reset confirmation code when the email is eligible for reset.
// @Tags Authentication
// @Accept json
// @Param request body map[string]string true "Email address" example({"email":"user@example.com"})
// @Success 202 "Reset confirmation required"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Malformed request, invalid email, or internal server error"
// @Router /auth/reset-password/ [post]
func (ah *authHandler) ResetPassword(c *echo.Context) error {
	var req struct {
		Email string `json:"email"`
	}

	log := pkg.GetLogger(c)
	log.Debug("handling reset password")

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&req)
	if err != nil {
		return handleHTTPError(c, err)
	}

	if normalizeEmail(req.Email) == "" {
		return handleHTTPError(c, ErrInvalidEmailFormat)
	}

	err = ah.service.ResetPassword(c.Request().Context(), log, req.Email)
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.NoContent(http.StatusAccepted)
}

// ConfirmResetPassword requires c to contain a request logger. The JSON body must
// contain a valid normalized email and an integer code from 1000 through 9999.
//
// @Summary Confirm a password reset
// @Description Verifies and consumes the password-reset confirmation code.
// @Tags Authentication
// @Accept json
// @Param request body emailCodeReq true "Email and confirmation code"
// @Success 202 "Reset code confirmed"
// @Failure 401 {object} map[string]string "Invalid, expired, or incorrectly formatted confirmation data"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Malformed JSON or internal server error"
// @Router /auth/reset-password/confirm [post]
func (ah *authHandler) ConfirmResetPassword(c *echo.Context) error {
	var req emailCodeReq

	log := pkg.GetLogger(c)
	log.Debug("handling conformation of reset password")

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&req)
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = req.validate()
	if err != nil {
		return handleHTTPError(c, ErrInvalidCode)
	}

	err = ah.service.ConfirmResetPassword(c.Request().Context(), log, req)
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.NoContent(http.StatusAccepted)
}

// Refresh requires c to contain a request logger, a bounded live_-prefixed compact
// JWT in the access_token cookie, and exactly 64 lowercase hexadecimal characters
// in the refresh_token cookie.
//
// @Summary Refresh an authentication session
// @Description Rotates the access and refresh cookies. A compromised session is revoked and both cookies are cleared.
// @Tags Authentication
// @Security RefreshCookieAuth
// @Success 201 "Session refreshed"
// @Failure 401 {object} map[string]string "Missing, invalid, expired, or compromised session"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /auth/refresh [post]
func (ah *authHandler) Refresh(c *echo.Context) error {
	log := pkg.GetLogger(c)
	log.Debug("refreshing authentication session")

	accessToken, err := cookieValue(c, accessTokenCookie, validateAccessToken)
	if err != nil {
		return handleHTTPError(c, err)
	}
	refreshToken, err := cookieValue(c, refreshTokenCookie, validateRefreshToken)
	if err != nil {
		return handleHTTPError(c, err)
	}
	pair, err := ah.service.Refresh(c.Request().Context(), log, accessToken, refreshToken)
	if err != nil {
		if errors.Is(err, ErrSessionCompromised) {
			ah.clearCookie(c, accessTokenCookie, "/")
			ah.clearCookie(c, refreshTokenCookie, refreshCookiePath)
		}
		return handleHTTPError(c, err)
	}
	err = ah.setTokenCookies(c, pair)
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.NoContent(http.StatusCreated)
}

// Logout requires c to contain a request logger and a bounded live_-prefixed
// compact JWT in the access_token cookie.
//
// @Summary Log out
// @Description Revokes the current session and clears access and refresh cookies.
// @Tags Authentication
// @Security CookieAuth
// @Success 204 "Logged out"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /auth/logout [delete]
func (ah *authHandler) Logout(c *echo.Context) error {
	log := pkg.GetLogger(c)
	log.Debug("logging out authentication session")

	accessToken, err := cookieValue(c, accessTokenCookie, validateAccessToken)
	if err != nil {
		return handleHTTPError(c, err)
	}
	err = ah.service.Logout(c.Request().Context(), log, accessToken)
	if err != nil {
		return handleHTTPError(c, err)
	}
	ah.clearCookie(c, accessTokenCookie, "/")
	ah.clearCookie(c, refreshTokenCookie, refreshCookiePath)

	return c.NoContent(http.StatusNoContent)
}

// Authenticate requires a non-nil next handler or panics. Each request passed to
// the returned middleware must contain a request logger and a bounded live_-prefixed
// compact JWT in the access_token cookie.
func (ah *authHandler) Authenticate(next echo.HandlerFunc) echo.HandlerFunc {
	pkg.IsNil(next, "next param is nil")
	return func(c *echo.Context) error {
		log := pkg.GetLogger(c)
		log.Debug("authenticating request")

		accessToken, err := cookieValue(c, accessTokenCookie, validateAccessToken)
		if err != nil {
			return handleHTTPError(c, err)
		}
		userId, err := ah.service.Authenticate(c.Request().Context(), log, accessToken)
		if err != nil {
			return handleHTTPError(c, err)
		}

		c.Set(pkg.UserIdKey, userId)
		c.Set(pkg.RoleKey, pkg.UserRole)
		return next(c)
	}
}

// AuthenticateAPI requires an Authorization header containing a stored API
// token as a Bearer credential. On success it stores the token owner as user ID.
func (ah *authHandler) AuthenticateAPI(next echo.HandlerFunc) echo.HandlerFunc {
	pkg.IsNil(next, "next param is nil")
	return func(c *echo.Context) error {
		log := pkg.GetLogger(c)
		authorization := c.Request().Header.Get(echo.HeaderAuthorization)
		if !strings.HasPrefix(authorization, bearerPrefix) {
			return handleHTTPError(c, ErrUnauthorized)
		}
		token := strings.TrimPrefix(authorization, bearerPrefix)
		if token == "" || strings.TrimSpace(token) != token {
			return handleHTTPError(c, ErrUnauthorized)
		}

		userID, err := ah.service.AuthenticateAPI(c.Request().Context(), log, token)
		if err != nil {
			return handleHTTPError(c, err)
		}
		c.Set(pkg.UserIdKey, userID)
		return next(c)
	}
}

// NewAuthApiKey requires c to contain a request logger and string user ID. The
// JSON title must be trimmed, valid UTF-8, control-free, 1 through 100 runes, and
// no longer than 400 bytes.
//
// @Summary Create an API key
// @Description Creates an API key for the authenticated user. The full key is returned only by this response and the dedicated retrieval endpoint.
// @Tags API keys
// @Accept json
// @Produce json
// @Security CookieAuth
// @Param request body apiKeyReq true "API key title"
// @Success 201 {object} map[string]string "Created key ID and token"
// @Failure 401 {object} map[string]string "Missing or invalid access token"
// @Failure 422 {object} map[string]string "Invalid key title"
// @Failure 429 {object} map[string]string "Rate limit exceeded"
// @Failure 500 {object} map[string]string "Malformed JSON or internal server error"
// @Router /auth/api/key [post]
func (ah *authHandler) NewAuthApiKey(c *echo.Context) error {
	var req struct {
		Title string `json:"title"`
	}
	log := pkg.GetLogger(c)
	userId := c.Get(pkg.UserIdKey).(string)

	err := sonic.ConfigDefault.NewDecoder(c.Request().Body).Decode(&req)
	if err != nil {
		return handleHTTPError(c, err)
	}

	err = validateApiKeyTitle(req.Title)
	if err != nil {
		return handleHTTPError(c, err)
	}

	id, token, err := ah.service.NewApiToken(c.Request().Context(), log, userId, req.Title)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.JSON(http.StatusCreated, map[string]string{"id": id, "key": token})
}

func middlewareValidateKeyId(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		keyId := c.Param(keyIdParamKey)

		if !strings.HasPrefix(keyId, defaultAuthPrefix) {
			return handleHTTPError(c, ErrAuthKeyInvalid)
		}

		trimedKeyId := strings.TrimPrefix(keyId, defaultAuthPrefix)
		err := uuid.Validate(trimedKeyId)
		if err != nil {
			return handleHTTPError(c, errors.Join(ErrAuthKeyInvalid, err))
		}

		c.Set(pkg.AuthTokenKey, keyId)
		return next(c)
	}
}

// GetAuthApiKey requires c to contain a request logger, string user ID, and a
// key ID established by middleware in the form "sk_" followed by a UUID.
//
// @Summary Get an API key
// @Description Returns the API key token owned by the authenticated user.
// @Tags API keys
// @Produce json
// @Security CookieAuth
// @Param key_id path string true "API key ID" example(sk_550e8400-e29b-41d4-a716-446655440000)
// @Success 200 {object} map[string]string "API key token"
// @Failure 401 {object} map[string]string "Missing or invalid access token, or unowned key ID"
// @Failure 500 {object} map[string]string "Malformed key ID or internal server error"
// @Router /auth/api/key/{key_id} [get]
func (ah *authHandler) GetAuthApiKey(c *echo.Context) error {
	userId := c.Get(pkg.UserIdKey).(string)
	keyId := c.Get(pkg.AuthTokenKey).(string)
	log := pkg.GetLogger(c)

	token, err := ah.service.GetApiToken(c.Request().Context(), log, userId, keyId)
	if err != nil {
		return handleHTTPError(c, err)
	}

	return c.JSON(http.StatusOK, map[string]string{"key": token})
}

// DeleteAuthApiKey has GetAuthApiKey's context and key-ID requirements.
//
// @Summary Delete an API key
// @Description Permanently revokes an API key owned by the authenticated user.
// @Tags API keys
// @Security CookieAuth
// @Param key_id path string true "API key ID" example(sk_550e8400-e29b-41d4-a716-446655440000)
// @Success 204 "API key deleted"
// @Failure 401 {object} map[string]string "Missing or invalid access token, or unowned key ID"
// @Failure 500 {object} map[string]string "Malformed key ID or internal server error"
// @Router /auth/api/key/{key_id} [delete]
func (ah *authHandler) DeleteAuthApiKey(c *echo.Context) error {
	keyId := c.Get(pkg.AuthTokenKey).(string)
	userId := c.Get(pkg.UserIdKey).(string)
	log := pkg.GetLogger(c)

	err := ah.service.DeleteApiToken(c.Request().Context(), log, userId, keyId)
	if err != nil {
		return handleHTTPError(c, err)
	}
	return c.NoContent(http.StatusNoContent)
}

// AuthRouteMiddleware defines transport and abuse controls for authentication routes.
type AuthRouteMiddleware struct {
	BodyLimit   echo.MiddlewareFunc
	RequireJSON echo.MiddlewareFunc
	RejectBody  echo.MiddlewareFunc

	AccountCreationRateLimit echo.MiddlewareFunc
	AuthenticationRateLimit  echo.MiddlewareFunc
	VerificationRateLimit    echo.MiddlewareFunc
	PasswordResetRateLimit   echo.MiddlewareFunc
	RefreshRateLimit         echo.MiddlewareFunc
	APIKeyCreationRateLimit  echo.MiddlewareFunc
	ProviderLoginRateLimit   echo.MiddlewareFunc
}

// RegisterRoutes requires a non-nil e and non-nil middleware fields; invalid
// trusted arguments panic while routes are registered.
func (ah *authHandler) RegisterRoutes(e *echo.Echo, m AuthRouteMiddleware) {
	pkg.IsNil(e, "e param is nil")
	m.validate()

	auth := e.Group("/auth")

	api := auth.Group("/api")
	api.POST("/key", ah.NewAuthApiKey, m.BodyLimit, m.RequireJSON, ah.Authenticate, m.APIKeyCreationRateLimit)
	api.GET("/key/:"+keyIdParamKey, ah.GetAuthApiKey, m.RejectBody, ah.Authenticate, middlewareValidateKeyId)
	api.DELETE("/key/:"+keyIdParamKey, ah.DeleteAuthApiKey, m.RejectBody, ah.Authenticate, middlewareValidateKeyId)

	provider := auth.Group("/:provider")
	provider.GET("/login", ah.LoginViaProvider, m.RejectBody, m.ProviderLoginRateLimit, middlewareValidateProvider)
	provider.GET("/callback", ah.ProviderCallback, m.RejectBody, middlewareValidateProvider)

	email := auth.Group("/email")
	email.POST("/sign-up", ah.SignUpWithEmail, m.BodyLimit, m.RequireJSON, m.AccountCreationRateLimit)
	email.POST("/sign-up/confirm", ah.ConfirmEmailSignUp, m.BodyLimit, m.RequireJSON, m.VerificationRateLimit)
	email.POST("/login", ah.LoginWithEmail, m.BodyLimit, m.RequireJSON, m.AuthenticationRateLimit)

	password := auth.Group("/reset-password")
	password.POST("/", ah.ResetPassword, m.BodyLimit, m.RequireJSON, m.PasswordResetRateLimit)
	password.POST("/confirm", ah.ConfirmResetPassword, m.BodyLimit, m.RequireJSON, m.VerificationRateLimit)

	auth.POST("/refresh", ah.Refresh, m.RejectBody, m.RefreshRateLimit)
	auth.DELETE("/logout", ah.Logout, m.RejectBody)
}
