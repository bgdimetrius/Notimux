// Package auth implements identity login, revocable sessions, and API keys.
package auth

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// Provider constants must match the auth_provider values enforced by the
// database schema.
const (
	ProviderGoogle = "google"
	ProviderGithub = "github"
	ProviderEmail  = "email"
)

// Sentinel errors classify authentication failures without exposing provider or
// database details at the HTTP boundary.
var (
	ErrInvalidInput        = errors.New("invalid input")
	ErrInvalidJSON         = errors.New("invalid json")
	ErrInvalidCode         = errors.New("invalid or expired confirmation code")
	ErrTokenInvalid        = errors.New("token is invalid")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrSessionCompromised  = errors.New("authentication session compromised")
	ErrEmailNotVerified    = errors.New("email is not verified")
	ErrProviderUnsupported = errors.New("authentication provider is not supported")
	ErrDb                  = errors.New("db responded with an error")
	ErrAuthKeyInvalid      = errors.New("invalid auth key")
	ErrInvalidEmailFormat  = errors.New("invalid email format")
)

// Config contains authentication endpoints, cookie policy, provider credentials,
// and the secret used for tokens and confirmation-code hashes.
type Config struct {
	JWTSecret          string
	BaseURL            string
	FrontendURL        string
	CookieDomain       string
	SecureCookies      bool
	GoogleClientID     string
	GoogleClientSecret string
	GithubClientID     string
	GithubClientSecret string
	GoogleUserInfoURL  string
	GithubUserInfoURL  string
	GithubEmailsURL    string
	DefaultPicture     string
	DefaultPicturePath string
}

// DbHandler is the persistence contract required by authentication workflows.
// Every context must be non-nil. This package supplies normalized or validated
// values but performs no validation inside the interface; implementations must
// reject malformed persistence parameters with errors rather than panic.
type DbHandler interface {
	// FindProviderUser returns the user linked to a provider identity.
	FindProviderUser(context.Context, query.FindProviderUserParams) (query.FindProviderUserRow, error)
	// CreateProviderUser persists a provider identity and returns the user identifier.
	CreateProviderUser(context.Context, query.CreateProviderUserParams) (string, error)
	// CreateEmailUser persists email credentials and returns the user identifier.
	CreateEmailUser(context.Context, query.CreateEmailUserParams) (string, error)
	// FindEmailCredentials returns credentials and verification state for an email address.
	FindEmailCredentials(context.Context, string) (query.FindEmailCredentialsRow, error)
	// SaveEmailChallenge stores or replaces a one-time email challenge.
	SaveEmailChallenge(context.Context, query.SaveEmailChallengeParams) error
	// ConsumeEmailChallenge validates and consumes a one-time challenge atomically.
	ConsumeEmailChallenge(context.Context, query.ConsumeEmailChallengeParams) (query.ConsumeEmailChallengeRow, error)
	// SaveSession persists a refresh session and its active access-token identifier.
	SaveSession(context.Context, query.SaveSessionParams) error
	// RotateSession atomically replaces a refresh session and returns its user identifier.
	RotateSession(context.Context, query.RotateSessionParams) (string, error)
	// GetAccessTokenID returns the currently active access-token identifier for a session.
	GetAccessTokenID(context.Context, query.GetAccessTokenIDParams) (string, error)
	// DeleteSession deletes the selected session and returns the number of affected rows.
	DeleteSession(context.Context, query.DeleteSessionParams) (int64, error)
	// CreateApiToken persists an API token and returns its database identifier.
	CreateApiToken(context.Context, query.CreateApiTokenParams) (string, error)
	// GetApiToken returns an API token selected by owner and key identifier.
	GetApiToken(context.Context, query.GetApiTokenParams) (string, error)
	// FindApiTokenOwner returns the owner of an exact stored API token.
	FindApiTokenOwner(context.Context, string) (string, error)
	// DeleteApiToken deletes an owned API token and returns the number of affected rows.
	DeleteApiToken(context.Context, query.DeleteApiTokenParams) (int64, error)
}

// EmailSender delivers authentication confirmation codes.
type EmailSender interface {
	// SendConfirmationCode receives a normalized email, PurposeSignUp or
	// PurposePasswordReset from pkg/email, and a four-digit decimal code. The
	// purpose must be forwarded unchanged because it also scopes the stored hash.
	SendConfirmationCode(ctx context.Context, email, purpose, code string) error
}

// AuthHandler exposes authentication endpoints and request authentication middleware.
type AuthHandler interface {
	// RegisterRoutes requires a non-nil Echo instance and non-nil middleware fields.
	// Invalid trusted arguments panic while routes are registered.
	RegisterRoutes(e *echo.Echo, m AuthRouteMiddleware)
	// LoginViaProvider requires c to contain a request logger and browser session;
	// its provider route value must exist in pkg.ProviderStore.
	LoginViaProvider(c *echo.Context) error
	// ProviderCallback requires c to contain a request logger, browser session, and
	// provider string under pkg.ProviderKey. state must be 64 lowercase hexadecimal
	// characters and code must be 1 through 2048 visible-ASCII bytes.
	ProviderCallback(c *echo.Context) error
	// SignUpWithEmail requires a request logger. The JSON body requires a trimmed,
	// control-free UTF-8 name of 1 through 100 runes, a valid normalized email of at
	// most 320 bytes, and a password of 8 through 128 bytes.
	SignUpWithEmail(c *echo.Context) error
	// ConfirmEmailSignUp requires a request logger and JSON containing a valid
	// normalized email plus an integer code from 1000 through 9999.
	ConfirmEmailSignUp(c *echo.Context) error
	// LoginWithEmail requires a request logger and JSON containing a valid normalized
	// email plus a password of 8 through 128 bytes.
	LoginWithEmail(c *echo.Context) error
	// Refresh requires a request logger plus access_token and refresh_token cookies.
	// The access token must be a bounded live_-prefixed compact JWT; the refresh
	// token must be exactly 64 lowercase hexadecimal characters.
	Refresh(c *echo.Context) error
	// Logout requires a request logger and a bounded live_-prefixed compact JWT in
	// the access_token cookie.
	Logout(c *echo.Context) error
	// Authenticate requires a non-nil next handler or panics. Each request passed to
	// the returned middleware must contain a request logger and a valid access_token cookie.
	Authenticate(next echo.HandlerFunc) echo.HandlerFunc
	// AuthenticateAPI requires a Bearer API token and stores its owner as the request user.
	AuthenticateAPI(next echo.HandlerFunc) echo.HandlerFunc
}

// AuthService implements provider login, email login, session rotation, and API keys.
type AuthService interface {
	// ProviderURL returns the authorization URL for a supported provider.
	ProviderURL(provider, state, redirectURL string) (string, error)
	// LoginViaProvider exchanges a provider code, finds or creates the user, and starts a session.
	LoginViaProvider(ctx context.Context, log *zap.Logger, provider, code, redirectURL string) (tokenPair, error)
	// SignUpWithEmail requires non-nil ctx and log and a request containing a
	// trimmed, control-free UTF-8 name of 1 through 100 runes, a normalized email
	// of at most 320 bytes, and a password of 8 through 128 bytes; violations panic.
	SignUpWithEmail(ctx context.Context, log *zap.Logger, req emailSignUpReq) error
	// ConfirmEmailSignUp requires non-nil ctx and log plus a valid normalized email
	// and integer code from 1000 through 9999; violations panic.
	ConfirmEmailSignUp(ctx context.Context, log *zap.Logger, req emailCodeReq) (tokenPair, error)
	// LoginWithEmail requires non-nil ctx and log, a valid normalized email, and a
	// password of 8 through 128 bytes; violations panic.
	LoginWithEmail(ctx context.Context, log *zap.Logger, req emailLoginReq) (tokenPair, error)
	// Refresh requires non-nil ctx and log, a bounded live_-prefixed compact JWT,
	// and an exactly 64-character lowercase hexadecimal refresh token; violations panic.
	Refresh(ctx context.Context, log *zap.Logger, accessToken, refreshToken string) (tokenPair, error)
	// Logout requires non-nil ctx and log and a bounded live_-prefixed compact JWT;
	// violations panic. The signed token may be expired because it is used as a locator.
	Logout(ctx context.Context, log *zap.Logger, accessToken string) error
	// Authenticate requires non-nil ctx and log and a bounded live_-prefixed compact
	// JWT; violations panic. The token must also have valid temporal claims.
	Authenticate(ctx context.Context, log *zap.Logger, accessToken string) (string, error)
	// AuthenticateAPI validates an exact stored API token and returns its owner.
	AuthenticateAPI(ctx context.Context, log *zap.Logger, apiToken string) (string, error)
	// NewApiToken requires non-nil ctx and log, a userId present in the user cache,
	// and a trimmed, control-free UTF-8 title of 1 through 100 runes; violations panic.
	NewApiToken(ctx context.Context, log *zap.Logger, userId string, title string) (id string, token string, err error)
	// GetApiToken requires non-nil ctx and log, a cached userId, and keyId formatted
	// as "sk_" followed by a UUID; violations panic.
	GetApiToken(ctx context.Context, log *zap.Logger, userId string, keyId string) (string, error)
	// DeleteApiToken applies GetApiToken's argument rules.
	DeleteApiToken(ctx context.Context, log *zap.Logger, userId string, keyId string) error
	// ResetPassword requires non-nil ctx and log and an email that normalizes to a
	// valid address of 3 through 320 bytes; violations panic.
	ResetPassword(ctx context.Context, log *zap.Logger, email string) error
	// ConfirmResetPassword requires non-nil ctx and log plus a valid normalized email
	// and an integer code from 1000 through 9999; violations panic.
	ConfirmResetPassword(ctx context.Context, log *zap.Logger, req emailCodeReq) error
}

type authHandler struct {
	service AuthService
	cfg     Config
}

type authService struct {
	db           DbHandler
	email        EmailSender
	userStore    *pkg.UserStore
	roles        *pkg.RolesStore
	types        *pkg.TypesStore
	defaultRoles []string
	defaultTypes []string
	cfg          Config
	secret       []byte
}

type tokenPair struct {
	AccessToken  string
	RefreshToken string
}

type emailSignUpReq struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type emailLoginReq struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type emailCodeReq struct {
	Email string `json:"email"`
	Code  int    `json:"code"`
}

type statusResp struct {
	Status string `json:"status"`
}

type apiKeyReq struct { //nolint:unused // Referenced by the Swagger request-body annotation.
	Title string `json:"title"`
}

func isHTTPURL(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return false
	}
	return parsed.User == nil
}

func isCookieDomain(value string) bool {
	if value == "" {
		return true
	}
	value = strings.TrimPrefix(value, ".")
	if len(value) == 0 || len(value) > 253 || strings.HasSuffix(value, ".") {
		return false
	}
	if net.ParseIP(value) != nil {
		return true
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if label[i] >= 'a' && label[i] <= 'z' ||
				label[i] >= 'A' && label[i] <= 'Z' ||
				label[i] >= '0' && label[i] <= '9' || label[i] == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func setConfigDefaults(cfg *Config) {
	if cfg.GoogleUserInfoURL == "" {
		cfg.GoogleUserInfoURL = "https://www.googleapis.com/oauth2/v2/userinfo"
	}
	if cfg.GithubUserInfoURL == "" {
		cfg.GithubUserInfoURL = "https://api.github.com/user"
	}
	if cfg.GithubEmailsURL == "" {
		cfg.GithubEmailsURL = "https://api.github.com/user/emails"
	}
}

func validateHandlerConfig(cfg Config) error {
	if len(cfg.BaseURL) > maxURLLength || !isHTTPURL(cfg.BaseURL) {
		return ErrInvalidInput
	}
	if len(cfg.FrontendURL) > maxURLLength || !isHTTPURL(cfg.FrontendURL) {
		return ErrInvalidInput
	}
	if !isCookieDomain(cfg.CookieDomain) {
		return ErrInvalidInput
	}
	return nil
}

func validateServiceConfig(cfg Config) error {
	if len(cfg.JWTSecret) < minJWTSecretLength || len(cfg.JWTSecret) > maxJWTSecretLength {
		return ErrInvalidInput
	}
	err := validateHandlerConfig(cfg)
	if err != nil {
		return err
	}
	if len(cfg.GoogleClientID) == 0 || len(cfg.GoogleClientID) > maxOAuthCredentialLength ||
		len(cfg.GoogleClientSecret) == 0 || len(cfg.GoogleClientSecret) > maxOAuthCredentialLength ||
		len(cfg.GithubClientID) == 0 || len(cfg.GithubClientID) > maxOAuthCredentialLength ||
		len(cfg.GithubClientSecret) == 0 || len(cfg.GithubClientSecret) > maxOAuthCredentialLength {
		return ErrInvalidInput
	}
	if len(cfg.GoogleUserInfoURL) > maxURLLength || !isHTTPURL(cfg.GoogleUserInfoURL) ||
		len(cfg.GithubUserInfoURL) > maxURLLength || !isHTTPURL(cfg.GithubUserInfoURL) ||
		len(cfg.GithubEmailsURL) > maxURLLength || !isHTTPURL(cfg.GithubEmailsURL) {
		return ErrInvalidInput
	}
	if len(cfg.DefaultPicture) == 0 || len(cfg.DefaultPicture) > maxPictureLength ||
		len(cfg.DefaultPicturePath) == 0 || len(cfg.DefaultPicturePath) > maxPictureLength {
		return ErrInvalidInput
	}
	return nil
}

// NewAuthHandler requires a non-nil service, absolute HTTP(S) BaseURL and
// FrontendURL values no longer than 2048 bytes, and an empty, IP-literal, or valid
// DNS CookieDomain. Invalid trusted arguments panic.
func NewAuthHandler(service AuthService, cfg Config) AuthHandler {
	pkg.IsNil(service, "service param is nil")
	pkg.IsError(validateHandlerConfig(cfg), "cfg param is invalid")
	return &authHandler{service: service, cfg: cfg}
}

// NewAuthService requires non-nil db, email, userStore, roles, and types values,
// plus non-empty defaultRoles and defaultTypes. cfg must satisfy NewAuthHandler's
// URL and cookie-domain rules, contain a JWTSecret of 32 through 4096 bytes, and
// provide non-empty provider credentials no longer than 4096 bytes. Empty provider
// API endpoints receive defaults; configured endpoints must be absolute HTTP(S)
// URLs no longer than 2048 bytes. Violations panic.
func NewAuthService(db DbHandler, email EmailSender, userStore *pkg.UserStore, roles *pkg.RolesStore, types *pkg.TypesStore, defaultRoles, defaultTypes []string, cfg Config) AuthService {
	pkg.IsNil(db, "db param is nil")
	pkg.IsNil(email, "email param is nil")
	pkg.IsNil(userStore, "userStore param is nil")
	pkg.IsNil(roles, "roles param is nil")
	pkg.IsNil(types, "types param is nil")
	if len(defaultRoles) == 0 || len(defaultTypes) == 0 {
		panic("default alert memberships are empty")
	}
	setConfigDefaults(&cfg)
	pkg.IsError(validateServiceConfig(cfg), "cfg param is invalid")

	return &authService{
		db:           db,
		email:        email,
		userStore:    userStore,
		roles:        roles,
		types:        types,
		defaultRoles: append([]string(nil), defaultRoles...),
		defaultTypes: append([]string(nil), defaultTypes...),
		cfg:          cfg,
		secret:       []byte(cfg.JWTSecret),
	}
}
