package billing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	paddle "github.com/PaddleHQ/paddle-go-sdk/v5"
	"github.com/bgdimetrius/Notimux/pkg"
)

type paddleClient struct {
	cfg Config
	sdk *paddle.SDK
	val *Validator
}

// NewPaddleClient requires non-nil client and val values and an internally valid
// Validator. cfg requires absolute HTTP(S) API and success URLs, bounded non-empty
// API key and webhook secret values, a webhook tolerance from one second through
// ten minutes, and an HTTP timeout from one second through one minute. Violations
// panic. The SDK receives a copy of client so its timeout is not mutated.
func NewPaddleClient(cfg Config, client *http.Client, val *Validator) PaddleClient {
	pkg.IsNil(client, "client param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	pkg.IsError(cfg.validate(val), "cfg param is invalid")
	clientCopy := *client
	clientCopy.Timeout = cfg.HTTPTimeout
	sdk, err := paddle.New(
		cfg.APIKey,
		paddle.WithBaseURL(cfg.APIBaseURL),
		paddle.WithClient(&clientCopy),
	)
	pkg.IsError(err, "unable to initialize paddle SDK")
	return &paddleClient{cfg: cfg, sdk: sdk, val: val}
}

// CreateCheckout requires non-nil ctx. params.PriceId must fit Validator's
// Paddle-ID bounds and start with "pri_"; UserId must be unpadded and bounded;
// SuccessURL must be an unpadded absolute HTTP(S) URL. Violations panic.
func (p *paddleClient) CreateCheckout(ctx context.Context, params paddleCheckoutParams) (*paddleCheckout, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsError(validatePaddleId(params.PriceId, "pri_", p.val), "params price id is invalid")
	pkg.IsError(validateBoundedString(params.UserId, p.val.MinUserIdLength, p.val.MaxUserIdLength), "params user id is invalid")
	pkg.IsError(validateBoundedString(params.SuccessURL, p.val.MinURLLength, p.val.MaxURLLength), "params success url is invalid")
	pkg.IsError(validateAbsoluteURL(params.SuccessURL), "params success url is invalid")

	item := paddle.NewCreateTransactionItemsTransactionItemFromCatalog(&paddle.TransactionItemFromCatalog{
		PriceID:  params.PriceId,
		Quantity: 1,
	})
	transaction, err := p.sdk.CreateTransaction(ctx, &paddle.CreateTransactionRequest{
		Items:          []paddle.CreateTransactionItems{*item},
		CustomData:     paddle.CustomData{"user_id": params.UserId},
		CollectionMode: paddle.PtrTo(paddle.CollectionModeAutomatic),
		Checkout:       &paddle.TransactionCheckout{URL: paddle.PtrTo(params.SuccessURL)},
	})
	if err != nil {
		return nil, errors.Join(ErrPaddle, err)
	}
	if transaction == nil || transaction.Checkout == nil || transaction.Checkout.URL == nil {
		return nil, errors.Join(ErrPaddle, errors.New("checkout response is incomplete"))
	}
	if err = validatePaddleId(transaction.ID, "txn_", p.val); err != nil {
		return nil, errors.Join(ErrPaddle, err)
	}
	if err = validateBoundedString(*transaction.Checkout.URL, p.val.MinURLLength, p.val.MaxURLLength); err != nil {
		return nil, errors.Join(ErrPaddle, err)
	}
	if err = validateAbsoluteURL(*transaction.Checkout.URL); err != nil {
		return nil, errors.Join(ErrPaddle, err)
	}
	return &paddleCheckout{TransactionId: transaction.ID, CheckoutURL: *transaction.Checkout.URL}, nil
}

// CreatePortalSession requires a non-nil receiver and ctx. customerId must fit
// Validator's Paddle-ID bounds and start with "ctm_"; violations panic.
func (p *paddleClient) CreatePortalSession(ctx context.Context, customerId string) (string, error) {
	pkg.IsNil(p, "paddle client receiver is nil")
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsError(validatePaddleId(customerId, "ctm_", p.val), "customerId param is invalid")

	session, err := p.sdk.CreateCustomerPortalSession(ctx, &paddle.CreateCustomerPortalSessionRequest{
		CustomerID: customerId,
	})
	if err != nil {
		return "", errors.Join(ErrPaddle, err)
	}
	if session == nil {
		return "", errors.Join(ErrPaddle, errors.New("portal session response is empty"))
	}
	if err = validateBoundedString(session.URLs.General.Overview, p.val.MinURLLength, p.val.MaxURLLength); err != nil {
		return "", errors.Join(ErrPaddle, err)
	}
	if err = validateAbsoluteURL(session.URLs.General.Overview); err != nil {
		return "", errors.Join(ErrPaddle, err)
	}
	return session.URLs.General.Overview, nil
}

// ChangeSubscription requires a non-nil receiver and ctx, bounded identifiers
// prefixed with "sub_" and "pri_", and a lowercase subscriptionStatus equal to
// active, trialing, past_due, paused, or canceled. Violations panic.
func (p *paddleClient) ChangeSubscription(ctx context.Context, subscriptionId, priceId, subscriptionStatus string) error {
	pkg.IsNil(p, "paddle client receiver is nil")
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsError(validatePaddleId(subscriptionId, "sub_", p.val), "subscriptionId param is invalid")
	pkg.IsError(validatePaddleId(priceId, "pri_", p.val), "priceId param is invalid")
	pkg.IsError(validateSubscriptionStatus(subscriptionStatus, p.val), "subscriptionStatus param is invalid")

	prorationMode := paddle.ProrationBillingModeProratedImmediately
	if subscriptionStatus == StatusTrialing {
		// Changing a trial must not create an immediate prorated charge.
		prorationMode = paddle.ProrationBillingModeDoNotBill
	}
	item := paddle.NewUpdateSubscriptionItemsSubscriptionUpdateItemFromCatalog(&paddle.SubscriptionUpdateItemFromCatalog{
		PriceID:  priceId,
		Quantity: 1,
	})
	_, err := p.sdk.UpdateSubscription(ctx, &paddle.UpdateSubscriptionRequest{
		SubscriptionID:       subscriptionId,
		Items:                paddle.NewPatchField([]paddle.UpdateSubscriptionItems{*item}),
		ProrationBillingMode: paddle.NewPatchField(prorationMode),
	})
	if err != nil {
		return errors.Join(ErrPaddle, err)
	}
	return nil
}

// CancelSubscription requires a non-nil receiver and ctx and a subscriptionId
// within Validator's Paddle-ID bounds that starts with "sub_"; violations panic.
func (p *paddleClient) CancelSubscription(ctx context.Context, subscriptionId string) error {
	pkg.IsNil(p, "paddle client receiver is nil")
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsError(validatePaddleId(subscriptionId, "sub_", p.val), "subscriptionId param is invalid")

	_, err := p.sdk.CancelSubscription(ctx, &paddle.CancelSubscriptionRequest{
		SubscriptionID: subscriptionId,
		EffectiveFrom:  paddle.PtrTo(paddle.EffectiveFromNextBillingPeriod),
	})
	if err != nil {
		return errors.Join(ErrPaddle, err)
	}
	return nil
}

// GetInvoicePDF requires a non-nil receiver and ctx and a transactionId within
// Validator's Paddle-ID bounds that starts with "txn_"; violations panic.
func (p *paddleClient) GetInvoicePDF(ctx context.Context, transactionId string) (string, error) {
	pkg.IsNil(p, "paddle client receiver is nil")
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsError(validatePaddleId(transactionId, "txn_", p.val), "transactionId param is invalid")

	invoice, err := p.sdk.GetTransactionInvoice(ctx, &paddle.GetTransactionInvoiceRequest{
		TransactionID: transactionId,
	})
	if err != nil {
		return "", errors.Join(ErrPaddle, err)
	}
	if invoice == nil {
		return "", errors.Join(ErrPaddle, errors.New("invoice response is empty"))
	}
	if err = validateBoundedString(invoice.URL, p.val.MinURLLength, p.val.MaxURLLength); err != nil {
		return "", errors.Join(ErrPaddle, err)
	}
	if err = validateAbsoluteURL(invoice.URL); err != nil {
		return "", errors.Join(ErrPaddle, err)
	}
	return invoice.URL, nil
}

// VerifyWebhook requires a non-nil receiver and rawBody and body/signature lengths
// within Validator. now must be non-zero, no earlier than the Unix epoch, and no
// more than one minute in the future. Invalid trusted arguments panic.
func (p *paddleClient) VerifyWebhook(rawBody []byte, signature string, now time.Time) error {
	pkg.IsNil(p, "paddle client receiver is nil")
	pkg.IsNil(rawBody, "rawBody param is nil")
	if len(rawBody) < p.val.MinWebhookBodyLength || len(rawBody) > p.val.MaxWebhookBodyLength {
		panic("rawBody param length is invalid")
	}
	if len(signature) < p.val.MinWebhookSignatureLength || len(signature) > p.val.MaxWebhookSignatureLength {
		panic("signature param length is invalid")
	}
	if now.IsZero() || now.Before(time.Unix(0, 0)) || now.After(time.Now().Add(time.Minute)) {
		panic("now param is invalid")
	}

	timestamp, signatures, err := parsePaddleSignature(signature)
	if err != nil {
		return ErrInvalidSignature
	}
	createdAt := time.Unix(timestamp, 0)
	if createdAt.Before(now.Add(-p.cfg.WebhookTolerance)) || createdAt.After(now.Add(p.cfg.WebhookTolerance)) {
		return ErrInvalidSignature
	}

	message := strconv.FormatInt(timestamp, 10) + ":" + string(rawBody)
	mac := hmac.New(sha256.New, []byte(p.cfg.WebhookSecret))
	_, _ = mac.Write([]byte(message))
	expected := hex.EncodeToString(mac.Sum(nil))
	// The header may contain several candidate h1 signatures; one constant-time
	// match is sufficient, while unknown signature fields remain ignored.
	for _, candidate := range signatures {
		if subtle.ConstantTimeCompare([]byte(expected), []byte(candidate)) == 1 {
			return nil
		}
	}
	return ErrInvalidSignature
}

func parsePaddleSignature(header string) (int64, []string, error) {
	parts := strings.Split(header, ";")
	if len(parts) < 2 || len(parts) > 10 {
		return 0, nil, ErrInvalidSignature
	}

	var timestamp int64
	signatures := make([]string, 0, len(parts)-1)
	for _, part := range parts {
		keyValue := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(keyValue) != 2 {
			return 0, nil, ErrInvalidSignature
		}
		switch keyValue[0] {
		case "ts":
			parsed, err := strconv.ParseInt(keyValue[1], 10, 64)
			if err != nil || parsed < 1 {
				return 0, nil, ErrInvalidSignature
			}
			timestamp = parsed
		case "h1":
			if len(keyValue[1]) != sha256.Size*2 {
				return 0, nil, ErrInvalidSignature
			}
			signatures = append(signatures, keyValue[1])
		}
	}
	if timestamp < 1 || len(signatures) < 1 || len(signatures) > 5 {
		return 0, nil, ErrInvalidSignature
	}
	return timestamp, signatures, nil
}
