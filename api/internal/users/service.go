package users

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	emailpkg "github.com/bgdimetrius/Notimux/pkg/email"
	"go.uber.org/zap"
)

func (params *changeUserParams) validate(val *Validator) error {
	if params.Name == nil && params.Email == nil && params.Picture == nil {
		return ErrNothingToChange
	}

	if params.Name != nil {
		name := *params.Name
		if name == "" {
			return ErrIllegalSymbols
		}
		if val.MaxNameLength < len(name) {
			return ErrNameLength
		}
	}

	if params.Email != nil {
		email := *params.Email
		if email == "" {
			return ErrIllegalSymbols
		}
		if val.MaxEmailLength < len(email) {
			return ErrEmailLength
		}
		if normalizeEmail(email) == "" {
			return ErrInvalidEmail
		}
	}

	if params.Picture != nil {
		picture := *params.Picture
		if picture == "" {
			return ErrIllegalSymbols
		}
		if val.MaxPictureLength < len(picture) {
			return ErrPictureLength
		}
		if picturePath, ok := val.PicturePaths[picture]; !ok || picturePath == "" {
			return ErrIllegalSymbols
		}
	}

	return nil
}

func (params *emailCodeParams) validate(val *Validator) error {
	if params.Email == "" || params.Code == "" {
		return ErrIllegalSymbols
	}
	if val.MaxEmailLength < len(params.Email) {
		return ErrEmailLength
	}
	if normalizeEmail(params.Email) == "" {
		return ErrInvalidEmail
	}
	if len(params.Code) != 6 {
		return ErrInvalidCode
	}
	for _, r := range params.Code {
		if r < '0' || r > '9' {
			return ErrInvalidCode
		}
	}
	return nil
}

// GetUser requires non-nil ctx and log and a userId present in the process-local
// user cache; violations panic.
func (us *usersService) GetUser(ctx context.Context, log *zap.Logger, userId string) (*userInfo, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(us.userStore, userId, "userId is unknown")

	user, err := us.db.GetUser(ctx, userId)
	if err != nil {
		return nil, errors.Join(ErrDb, err)
	}

	return &userInfo{
		Id:       user.ID,
		Name:     user.Name,
		Email:    user.Email,
		Picture:  user.Picture,
		Provider: user.Provider,
	}, nil
}

// ChangeUserInfo applies GetUser's argument rules. params must set at least one
// field; supplied values must be non-empty and within Validator's byte limits.
// Email must be valid after trimming and lowercasing. Violations panic.
func (us *usersService) ChangeUserInfo(ctx context.Context, log *zap.Logger, userId string, params changeUserParams) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(us.userStore, userId, "userId is unknown")
	pkg.IsError(params.validate(us.val), "params param is invalid")

	if params.Name != nil || params.Picture != nil {
		var picturePath *string
		if params.Picture != nil {
			path := us.val.PicturePaths[*params.Picture]
			picturePath = &path
		}
		err := us.db.UpdateUser(ctx, query.UpdateUserParams{
			UserID:      userId,
			Name:        params.Name,
			Picture:     params.Picture,
			PicturePath: picturePath,
		})
		if err != nil {
			return errors.Join(ErrDb, err)
		}
	}

	if params.Email != nil {
		return us.sendEmailChangeCode(ctx, userId, *params.Email)
	}

	return nil
}

func (us *usersService) sendEmailChangeCode(ctx context.Context, userId, email string) error {
	email = normalizeEmail(email)
	user, err := us.db.GetUser(ctx, userId)
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if normalizeEmail(user.Email) == email {
		return ErrNothingToChange
	}

	available, err := us.db.IsEmailAvailable(ctx, query.IsEmailAvailableParams{
		UserID: userId,
		Email:  email,
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if !available {
		return ErrEmailConflict
	}

	code, err := confirmationCode()
	if err != nil {
		return err
	}
	err = us.db.SaveEmailChange(ctx, query.SaveEmailChangeParams{
		UserID:      userId,
		Email:       email,
		CodeHash:    us.hashEmailCode(userId, email, code),
		ExpiresAt:   time.Now().Add(us.cfg.EmailChangeTTL),
		MaxAttempts: int32(us.cfg.MaxCodeAttempts),
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if err = us.email.SendConfirmationCode(ctx, email, emailpkg.PurposeEmailChange, code); err != nil {
		return errors.Join(ErrEmailSend, err)
	}
	return nil
}

// ConfirmEmailChange applies GetUser's argument rules. params.Email must be a
// valid address within Validator's byte limit, and params.Code must contain
// exactly six decimal digits; violations panic.
func (us *usersService) ConfirmEmailChange(ctx context.Context, log *zap.Logger, userId string, params emailCodeParams) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(us.userStore, userId, "userId is unknown")
	pkg.IsError(params.validate(us.val), "params param is invalid")

	email := normalizeEmail(params.Email)
	result, err := us.db.ConfirmEmailChange(ctx, query.ConfirmEmailChangeParams{
		UserID:   userId,
		Email:    email,
		CodeHash: us.hashEmailCode(userId, email, params.Code),
		Now:      time.Now(),
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if !result.Available {
		return ErrEmailConflict
	}
	if !result.Confirmed {
		return ErrInvalidCode
	}
	return nil
}

func (us *usersService) hashEmailCode(userId, email, code string) string {
	h := hmac.New(sha256.New, us.secret)
	// NUL separators make the tuple unambiguous and bind the code to this user,
	// destination address, and operation.
	_, _ = h.Write([]byte(userId))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(email))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(emailpkg.PurposeEmailChange))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(code))
	return hex.EncodeToString(h.Sum(nil))
}

func confirmationCode() (string, error) {
	var value [4]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	n := uint32(value[0])<<24 | uint32(value[1])<<16 | uint32(value[2])<<8 | uint32(value[3])
	return fmt.Sprintf("%06d", n%1_000_000), nil
}

func normalizeEmail(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value {
		return ""
	}
	return value
}

// DeleteUser requires non-nil ctx and log and a userId present in the process-local
// user cache; violations panic.
func (us *usersService) DeleteUser(ctx context.Context, log *zap.Logger, userId string) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsUserIdValidInM(us.userStore, userId, "userId is unknown")

	if err := us.db.DeleteUser(ctx, userId); err != nil {
		return errors.Join(ErrDb, err)
	}

	us.userStore.Delete(userId)
	return nil
}
