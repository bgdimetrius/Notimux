// Package users manages profiles and verified email-address changes.
package users

import (
	"context"
	"errors"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
)

// Sentinel errors classify user validation, storage, and confirmation failures.
var (
	ErrDb              = errors.New("db responded with an error")
	ErrInvalidJSON     = errors.New("invalid json")
	ErrIllegalSymbols  = errors.New("input contains illegal symbols")
	ErrNameLength      = errors.New("length of the user name exceeds the quota")
	ErrEmailLength     = errors.New("length of the email exceeds the quota")
	ErrInvalidEmail    = errors.New("email is invalid")
	ErrPictureLength   = errors.New("length of the picture exceeds the quota")
	ErrNothingToChange = errors.New("nothing to change")
	ErrEmailConflict   = errors.New("email is already in use")
	ErrInvalidCode     = errors.New("invalid or expired confirmation code")
	ErrEmailSend       = errors.New("unable to send confirmation code")
)

// Config defines email-change code signing, lifetime, and retry policy.
type Config struct {
	EmailChangeSecret string
	EmailChangeTTL    time.Duration
	MaxCodeAttempts   int
}

// UsersHandler exposes profile management over HTTP.
type UsersHandler interface {
	// RegisterRoutes requires a non-nil Echo instance and non-nil middleware fields;
	// invalid trusted arguments panic.
	RegisterRoutes(e *echo.Echo, m UsersRouteMiddleware)
	// GetUser requires c to contain a request logger and string user ID established
	// by middleware.
	GetUser(c *echo.Context) error
	// ChangeUserInfo has GetUser's context requirements. Its JSON body must set at
	// least one non-empty field within Validator's byte limits; email must parse to
	// the same normalized address.
	ChangeUserInfo(c *echo.Context) error
	// ConfirmEmailChange has GetUser's context requirements. Its JSON body requires
	// a valid email within Validator's limit and an exactly six-digit code.
	ConfirmEmailChange(c *echo.Context) error
	// DeleteUser requires c to contain a request logger and middleware-established
	// string user ID.
	DeleteUser(c *echo.Context) error
}

// UsersService owns profile changes and email-change confirmation workflows.
type UsersService interface {
	// GetUser requires non-nil ctx and log and a userId present in the process-local
	// user cache; violations panic.
	GetUser(ctx context.Context, log *zap.Logger, userId string) (*userInfo, error)
	// ChangeUserInfo applies GetUser's argument rules. params must set at least one
	// non-empty field within Validator's byte limits; email must be valid after
	// trimming and lowercasing. Invalid trusted arguments panic.
	ChangeUserInfo(ctx context.Context, log *zap.Logger, userId string, params changeUserParams) error
	// ConfirmEmailChange applies GetUser's argument rules. params requires a valid
	// email within Validator's limit and an exactly six-digit decimal code.
	ConfirmEmailChange(ctx context.Context, log *zap.Logger, userId string, params emailCodeParams) error
	// DeleteUser requires non-nil ctx and log and a userId present in the user cache;
	// violations panic.
	DeleteUser(ctx context.Context, log *zap.Logger, userId string) error
}

// DbHandler is the user repository contract required by this package. Every
// context must be non-nil. Mutation parameters contain normalized or validated
// values from the service; implementations return storage failures as errors.
type DbHandler interface {
	// GetUser returns the persisted profile for userID.
	GetUser(ctx context.Context, userID string) (query.GetUserRow, error)
	// UpdateUser applies the supplied profile fields.
	UpdateUser(ctx context.Context, params query.UpdateUserParams) error
	// IsEmailAvailable reports whether the candidate email can be assigned.
	IsEmailAvailable(ctx context.Context, params query.IsEmailAvailableParams) (bool, error)
	// SaveEmailChange stores a pending email-change challenge.
	SaveEmailChange(ctx context.Context, params query.SaveEmailChangeParams) error
	// ConfirmEmailChange consumes a challenge and applies the email change atomically.
	ConfirmEmailChange(ctx context.Context, params query.ConfirmEmailChangeParams) (query.ConfirmEmailChangeRow, error)
	// DeleteUser removes userID and its dependent persisted data.
	DeleteUser(ctx context.Context, userID string) error
}

// EmailSender delivers email-change confirmation codes.
type EmailSender interface {
	// SendConfirmationCode receives a normalized destination email,
	// PurposeEmailChange from pkg/email, and a six-digit decimal code. The purpose
	// must be forwarded unchanged because it also scopes the stored hash.
	SendConfirmationCode(ctx context.Context, email, purpose, code string) error
}

// Validator defines accepted profile field lengths, measured in bytes.
// Treat the validator as immutable after constructing handlers and services.
type Validator struct {
	MaxNameLength    int
	MaxEmailLength   int
	MaxPictureLength int
	PicturePaths     map[string]string
}

type usersHandler struct {
	service UsersService
	val     *Validator
}

type usersService struct {
	db        DbHandler
	email     EmailSender
	userStore *pkg.UserStore
	val       *Validator
	secret    []byte
	cfg       Config
}

// NewUsersHandler requires a non-nil service and a valid profile validator.
func NewUsersHandler(service UsersService, val *Validator) UsersHandler {
	pkg.IsNil(service, "service param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(validateValidator(val), "val param is invalid")
	return &usersHandler{
		service: service,
		val:     val,
	}
}

// NewUsersService requires non-nil persistence, email, user-store, and validator
// dependencies plus an EmailChangeSecret of at least 32 bytes. Zero TTL and
// attempt values default to ten minutes and five attempts.
func NewUsersService(db DbHandler, email EmailSender, userStore *pkg.UserStore, val *Validator, cfg Config) UsersService {
	pkg.IsNil(db, "db param is nil")
	pkg.IsNil(email, "email param is nil")
	pkg.IsNil(userStore, "userStore param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(validateValidator(val), "val param is invalid")
	if len(cfg.EmailChangeSecret) < 32 {
		panic("email change secret must contain at least 32 bytes")
	}
	if cfg.EmailChangeTTL == 0 {
		cfg.EmailChangeTTL = 10 * time.Minute
	}
	if cfg.MaxCodeAttempts == 0 {
		cfg.MaxCodeAttempts = 5
	}

	return &usersService{
		db:        db,
		email:     email,
		userStore: userStore,
		val:       val,
		secret:    []byte(cfg.EmailChangeSecret),
		cfg:       cfg,
	}
}

func validateValidator(val *Validator) error {
	if val.MaxNameLength < 1 || val.MaxEmailLength < 1 || val.MaxPictureLength < 1 || len(val.PicturePaths) == 0 {
		return ErrIllegalSymbols
	}
	for picture, picturePath := range val.PicturePaths {
		if picture == "" || picturePath == "" || len(picture) > val.MaxPictureLength {
			return ErrIllegalSymbols
		}
	}
	return nil
}

type changeUserParams struct {
	Name    *string `json:"name,omitempty"`
	Email   *string `json:"email,omitempty"`
	Picture *string `json:"picture,omitempty"`
}

type emailCodeParams struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

type userInfo struct {
	Id       string `json:"id"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Picture  string `json:"picture"`
	Provider string `json:"provider"`
}
