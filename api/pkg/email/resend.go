// Package email supplies transactional email delivery adapters.
package email

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/bgdimetrius/Notimux/pkg"
	resendsdk "github.com/resend/resend-go/v4"
)

// PurposeSignUp, PurposePasswordReset, and PurposeEmailChange identify the
// workflow that issued a confirmation code. Persistence, hashing, and delivery
// must use the same value so a code cannot be replayed in another workflow.
const (
	PurposeSignUp        = "sign_up"
	PurposePasswordReset = "password_reset"
	PurposeEmailChange   = "email_change"
)

// ResendConfig contains the endpoint and credentials used for Resend delivery.
// BaseURL must be absolute; APIKey and From must be non-empty.
type ResendConfig struct {
	BaseURL string
	APIKey  string
	From    string
}

type resendEmails interface {
	SendWithContext(context.Context, *resendsdk.SendEmailRequest) (*resendsdk.SendEmailResponse, error)
}

// Resend delivers purpose-specific confirmation codes through Resend.
// Provider errors remain wrapped for classification with errors.Is or errors.As.
type Resend struct {
	emails resendEmails
	from   string
}

func messageText(purpose string) (string, string, error) {
	switch purpose {
	case PurposeSignUp:
		return "Confirm your Notimux account", "confirm your account", nil
	case PurposePasswordReset:
		return "Reset your Notimux password", "reset your password", nil
	case PurposeEmailChange:
		return "Confirm your new Notimux email", "confirm your new email address", nil
	default:
		return "", "", errors.New("unknown confirmation-code purpose")
	}
}

// SendConfirmationCode delivers code to destination using one of this package's
// Purpose constants. It panics for a nil receiver or context and for blank
// destination or code values. Unknown purposes fail before delivery; provider
// failures are wrapped without discarding their underlying errors.
func (r *Resend) SendConfirmationCode(ctx context.Context, destination, purpose, code string) error {
	pkg.IsNil(r, "resend receiver is nil")
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsFalse(strings.TrimSpace(destination) != "" && strings.TrimSpace(code) != "", "email or code param is invalid")

	subject, action, err := messageText(purpose)
	if err != nil {
		return err
	}
	_, err = r.emails.SendWithContext(ctx, &resendsdk.SendEmailRequest{
		From:    r.from,
		To:      []string{destination},
		Subject: subject,
		Html: fmt.Sprintf(
			"<p>Use this code to %s:</p><p><strong>%s</strong></p><p>If you did not request this, you can ignore this email.</p>",
			html.EscapeString(action),
			html.EscapeString(code),
		),
	})
	if err != nil {
		return fmt.Errorf("send confirmation code through Resend: %w", err)
	}
	return nil
}

// NewResend constructs a confirmation-code sender using client for all provider
// requests. It panics when client is nil or cfg contains an invalid endpoint or
// blank credential. The endpoint is normalized as a directory because the SDK
// resolves resource paths relative to BaseURL.
func NewResend(client *http.Client, cfg ResendConfig) *Resend {
	pkg.IsNil(client, "client param is nil")
	pkg.IsFalse(strings.TrimSpace(cfg.BaseURL) != "" && strings.TrimSpace(cfg.APIKey) != "" && strings.TrimSpace(cfg.From) != "", "cfg param is invalid")

	baseURL, err := url.Parse(strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/") + "/")
	pkg.IsError(err, "cfg base URL is invalid")
	pkg.IsFalse(baseURL.Scheme != "" && baseURL.Host != "", "cfg base URL is invalid")

	resendClient := resendsdk.NewCustomClient(client, strings.TrimSpace(cfg.APIKey))
	resendClient.BaseURL = baseURL

	return &Resend{
		emails: resendClient.Emails,
		from:   strings.TrimSpace(cfg.From),
	}
}
