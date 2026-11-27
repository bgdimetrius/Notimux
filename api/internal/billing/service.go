package billing

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PaddleHQ/paddle-go-sdk/v5/pkg/paddlenotification"
	"github.com/bgdimetrius/Notimux/pkg"
	"github.com/bgdimetrius/Notimux/pkg/database/query"
	"github.com/bytedance/sonic"
	"go.uber.org/zap"
)

func resolveWebhookUser(ctx context.Context, db DbHandler, metadataUserId, customerId string) (string, error) {
	user, err := db.GetBillingUserByPaddleCustomer(ctx, customerId)
	if err != nil {
		return "", errors.Join(ErrDb, err)
	}
	return user.UserID, nil
}

func validateSubscriptionStatus(status string, val *Validator) error {
	if err := validateBoundedString(status, val.MinStatusLength, val.MaxStatusLength); err != nil {
		return err
	}
	if !slices.Contains([]string{StatusActive, StatusTrialing, StatusPastDue, StatusPaused, StatusCanceled}, strings.ToLower(status)) {
		return ErrInvalidInput
	}
	if status != strings.ToLower(status) {
		return ErrInvalidInput
	}
	return nil
}

func processTransactionWebhook(ctx context.Context, db DbHandler, val *Validator, log *zap.Logger, envelope webhookEnvelope) error {
	var data transactionWebhookData
	if err := sonic.Unmarshal(envelope.Data, &data); err != nil {
		return errors.Join(ErrInvalidWebhook, err)
	}
	userId, err := resolveWebhookUser(ctx, db, data.CustomData.UserId, data.CustomerId)
	if err != nil {
		return err
	}
	amount, err := strconv.ParseInt(data.Details.Totals.GrandTotal, 10, 64)
	if err != nil || amount < val.MinMoneyAmount || amount > val.MaxMoneyAmount {
		return ErrInvalidWebhook
	}
	if envelope.EventType == "transaction.payment_failed" {
		data.Status = "payment_failed"
	}
	err = db.UpsertPaddleTransaction(ctx, query.UpsertPaddleTransactionParams{
		PaddleTransactionID:   data.Id,
		UserID:                userId,
		PaddleCustomerID:      data.CustomerId,
		PaddleSubscriptionID:  data.SubscriptionId,
		InvoiceNumber:         data.InvoiceNumber,
		Amount:                amount,
		Currency:              data.CurrencyCode,
		Status:                data.Status,
		PaddleEventID:         envelope.EventId,
		PaddleEventOccurredAt: envelope.OccurredAt,
	})
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	return nil
}

func (bs *billingService) processSubscriptionWebhook(ctx context.Context, log *zap.Logger, envelope webhookEnvelope) error {
	var data subscriptionWebhookData
	if err := sonic.Unmarshal(envelope.Data, &data); err != nil {
		return errors.Join(ErrInvalidWebhook, err)
	}

	userId, err := resolveWebhookUser(ctx, bs.db, data.CustomData.UserId, data.CustomerId)
	if err != nil {
		return err
	}
	plan, interval, err := bs.catalog.ResolvePrice(data.Items[0].Price.Id)
	if err != nil {
		return err
	}
	amount, err := strconv.ParseInt(data.Items[0].Price.UnitPrice.Amount, 10, 64)
	if err != nil || amount < bs.val.MinMoneyAmount || amount > bs.val.MaxMoneyAmount {
		return ErrInvalidWebhook
	}

	scheduledAction := ""
	if data.ScheduledChange != nil {
		scheduledAction = data.ScheduledChange.Action
		if !slices.Contains([]string{"cancel", "pause", "resume"}, scheduledAction) {
			return ErrInvalidWebhook
		}
	}
	if envelope.EventType == "subscription.canceled" {
		data.Status = StatusCanceled
	}

	if err = bs.db.SavePaddleCustomer(ctx, query.SavePaddleCustomerParams{
		UserID:           userId,
		PaddleCustomerID: data.CustomerId,
	}); err != nil {
		return errors.Join(ErrDb, err)
	}
	if err = bs.db.UpsertPaddleSubscription(ctx, query.UpsertPaddleSubscriptionParams{
		UserID:                userId,
		PaddleSubscriptionID:  data.Id,
		PaddleCustomerID:      data.CustomerId,
		PaddlePriceID:         data.Items[0].Price.Id,
		PaddleProductID:       data.Items[0].Price.ProductId,
		PlanCode:              plan.Code,
		BillingInterval:       interval,
		Status:                data.Status,
		ScheduledChangeAction: scheduledAction,
		CurrentPeriodStart:    data.CurrentBillingPeriod.StartsAt,
		CurrentPeriodEnd:      data.CurrentBillingPeriod.EndsAt,
		Price:                 amount,
		Currency:              data.Items[0].Price.UnitPrice.CurrencyCode,
		MaxApps:               int32(plan.MaxApps),
		MaxDevices:            int32(plan.MaxDevices),
		MonthlyAlerts:         plan.MonthlyAlerts,
		MaxConnections:        int32(plan.MaxConnections),
		AlertHistoryDays:      int32(plan.AlertHistoryDays),
		PaddleEventID:         envelope.EventId,
		PaddleEventOccurredAt: envelope.OccurredAt,
	}); err != nil {
		return errors.Join(ErrDb, err)
	}
	return nil
}

func (bs *billingService) processWebhook(ctx context.Context, log *zap.Logger, payload []byte) error {
	var envelope webhookEnvelope

	err := sonic.Unmarshal(payload, &envelope)
	if err != nil {
		return errors.Join(ErrInvalidWebhook, err)
	}

	switch envelope.EventType {
	case paddlenotification.EventTypeNameSubscriptionCreated,
		paddlenotification.EventTypeNameSubscriptionUpdated,
		paddlenotification.EventTypeNameSubscriptionCanceled,
		paddlenotification.EventTypeNameSubscriptionPastDue,
		paddlenotification.EventTypeNameSubscriptionPaused,
		paddlenotification.EventTypeNameSubscriptionResumed,
		paddlenotification.EventTypeNameSubscriptionActivated,
		paddlenotification.EventTypeNameSubscriptionTrialing:
		return bs.processSubscriptionWebhook(ctx, log, envelope)

	case paddlenotification.EventTypeNameTransactionCompleted,
		paddlenotification.EventTypeNameTransactionPaymentFailed:
		return processTransactionWebhook(ctx, bs.db, bs.val, log, envelope)
	default:
		log.Debug(
			"paddle webhook does not require a local mutation",
			zap.String("event_type", string(envelope.EventType)),
		)
		return nil
	}
}

// GetPlans requires a non-nil receiver, ctx, and log; violations panic.
func (bs *billingService) GetPlans(ctx context.Context, log *zap.Logger) ([]Plan, error) {
	pkg.IsNil(bs, "billing service receiver is nil")
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")

	plans := bs.catalog.Plans()
	if len(plans) < bs.val.MinPlans || len(plans) > bs.val.MaxPlans {
		return nil, ErrInvalidPlan
	}
	return plans, nil
}

// CreateCheckout requires non-nil ctx and log, an unpadded userId within
// Validator's byte bounds and present in the user cache, and a configured plan
// with interval "month" or "year". Invalid trusted arguments panic.
func (bs *billingService) CreateCheckout(ctx context.Context, log *zap.Logger, userId string, req createCheckoutReq) (*checkoutResp, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateBoundedString(userId, bs.val.MinUserIdLength, bs.val.MaxUserIdLength), "userId param is invalid")
	pkg.IsUserIdValidInM(bs.userStore, userId, "userId is unknown")
	pkg.IsError(req.validate(bs.catalog, bs.val), "req param is invalid")

	_, priceId, err := bs.catalog.Resolve(req.PlanCode, req.Interval)
	if err != nil {
		return nil, err
	}
	checkout, err := bs.paddle.CreateCheckout(ctx, paddleCheckoutParams{
		PriceId:    priceId,
		UserId:     userId,
		SuccessURL: bs.cfg.SuccessURL,
	})
	if err != nil {
		return nil, errors.Join(ErrPaddle, err)
	}
	return &checkoutResp{TransactionId: checkout.TransactionId, CheckoutURL: checkout.CheckoutURL}, nil
}

// GetSummary requires non-nil ctx and log plus an unpadded userId within
// Validator's byte bounds and present in the user cache; violations panic.
func (bs *billingService) GetSummary(ctx context.Context, log *zap.Logger, userId string) (*summaryResp, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateBoundedString(userId, bs.val.MinUserIdLength, bs.val.MaxUserIdLength), "userId param is invalid")
	pkg.IsUserIdValidInM(bs.userStore, userId, "userId is unknown")

	summary, err := bs.db.GetBillingSummary(ctx, userId)
	if err != nil {
		return nil, errors.Join(ErrDb, err)
	}

	return &summaryResp{
		Plan:                  summary.PlanCode,
		Interval:              summary.BillingInterval,
		Status:                summary.Status,
		ScheduledChangeAction: summary.ScheduledChangeAction,
		CurrentPeriodStart:    summary.CurrentPeriodStart,
		CurrentPeriodEnd:      summary.CurrentPeriodEnd,
		Price:                 summary.Price,
		Currency:              summary.Currency,
		MaxApps:               int(summary.MaxApps),
		MaxDevices:            int(summary.MaxDevices),
		MonthlyAlerts:         summary.MonthlyAlerts,
		AlertsUsed:            summary.AlertsUsed,
		MaxConnections:        int(summary.MaxConnections),
		AlertHistoryDays:      int(summary.AlertHistoryDays),
	}, nil
}

// GetTransactions applies GetSummary's argument rules and returns at most
// Validator.MaxTransactions rows.
func (bs *billingService) GetTransactions(ctx context.Context, log *zap.Logger, userId string) ([]transactionResp, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateBoundedString(userId, bs.val.MinUserIdLength, bs.val.MaxUserIdLength), "userId param is invalid")
	pkg.IsUserIdValidInM(bs.userStore, userId, "userId is unknown")

	stored, err := bs.db.GetBillingTransactions(ctx, query.GetBillingTransactionsParams{
		UserID:     userId,
		LimitCount: int32(bs.val.MaxTransactions),
	})
	if err != nil {
		return nil, errors.Join(ErrDb, err)
	}

	transactions := make([]transactionResp, 0, len(stored))
	for _, transaction := range stored {
		transactions = append(transactions, transactionResp{
			TransactionId: transaction.PaddleTransactionID,
			InvoiceNumber: transaction.InvoiceNumber,
			Amount:        transaction.Amount,
			Currency:      transaction.Currency,
			Status:        transaction.Status,
			CreatedAt:     transaction.CreatedAt,
		})
	}
	return transactions, nil
}

// GetInvoiceLink applies GetSummary's rules and requires transactionId to fit
// Validator's Paddle-ID bounds and start with "txn_"; violations panic.
func (bs *billingService) GetInvoiceLink(ctx context.Context, log *zap.Logger, userId, transactionId string) (*invoiceLinkResp, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateBoundedString(userId, bs.val.MinUserIdLength, bs.val.MaxUserIdLength), "userId param is invalid")
	pkg.IsUserIdValidInM(bs.userStore, userId, "userId is unknown")
	pkg.IsError(validatePaddleId(transactionId, "txn_", bs.val), "transactionId param is invalid")

	owned, err := bs.db.BillingTransactionOwned(ctx, query.BillingTransactionOwnedParams{
		UserID:              userId,
		PaddleTransactionID: transactionId,
	})
	if err != nil {
		return nil, errors.Join(ErrDb, err)
	}
	if !owned {
		return nil, ErrNoBillingAccount
	}
	invoiceURL, err := bs.paddle.GetInvoicePDF(ctx, transactionId)
	if err != nil {
		return nil, errors.Join(ErrPaddle, err)
	}
	return &invoiceLinkResp{URL: invoiceURL}, nil
}

// OpenPortal applies GetSummary's argument rules. A valid call still returns
// ErrNoBillingAccount when the stored provider customer ID is missing or malformed.
func (bs *billingService) OpenPortal(ctx context.Context, log *zap.Logger, userId string) (*portalResp, error) {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateBoundedString(userId, bs.val.MinUserIdLength, bs.val.MaxUserIdLength), "userId param is invalid")
	pkg.IsUserIdValidInM(bs.userStore, userId, "userId is unknown")

	user, err := bs.db.GetBillingUser(ctx, userId)
	if err != nil {
		return nil, errors.Join(ErrDb, err)
	}
	if err = validatePaddleId(user.PaddleCustomerID, "ctm_", bs.val); err != nil {
		return nil, ErrNoBillingAccount
	}
	portalURL, err := bs.paddle.CreatePortalSession(ctx, user.PaddleCustomerID)
	if err != nil {
		return nil, errors.Join(ErrPaddle, err)
	}
	return &portalResp{URL: portalURL}, nil
}

// ChangePlan applies CreateCheckout's argument rules. The stored subscription must
// be active, trialing, or past_due or the method returns ErrSubscriptionLocked.
func (bs *billingService) ChangePlan(ctx context.Context, log *zap.Logger, userId string, req changePlanReq) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateBoundedString(userId, bs.val.MinUserIdLength, bs.val.MaxUserIdLength), "userId param is invalid")
	pkg.IsUserIdValidInM(bs.userStore, userId, "userId is unknown")
	pkg.IsError(req.validate(bs.catalog, bs.val), "req param is invalid")

	user, err := bs.db.GetBillingUser(ctx, userId)
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if !slices.Contains([]string{StatusActive, StatusTrialing, StatusPastDue}, user.SubscriptionStatus) {
		return ErrSubscriptionLocked
	}
	_, priceId, err := bs.catalog.Resolve(req.PlanCode, req.Interval)
	if err != nil {
		return err
	}
	if err = bs.paddle.ChangeSubscription(ctx, user.PaddleSubscriptionID, priceId, user.SubscriptionStatus); err != nil {
		return errors.Join(ErrPaddle, err)
	}
	return nil
}

// CancelSubscription applies GetSummary's argument rules. The stored subscription
// must be active, trialing, or past_due or the method returns ErrSubscriptionLocked.
func (bs *billingService) CancelSubscription(ctx context.Context, log *zap.Logger, userId string) error {
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsError(validateBoundedString(userId, bs.val.MinUserIdLength, bs.val.MaxUserIdLength), "userId param is invalid")
	pkg.IsUserIdValidInM(bs.userStore, userId, "userId is unknown")

	user, err := bs.db.GetBillingUser(ctx, userId)
	if err != nil {
		return errors.Join(ErrDb, err)
	}
	if !slices.Contains([]string{StatusActive, StatusTrialing, StatusPastDue}, user.SubscriptionStatus) {
		return ErrSubscriptionLocked
	}
	if err = bs.paddle.CancelSubscription(ctx, user.PaddleSubscriptionID); err != nil {
		return errors.Join(ErrPaddle, err)
	}
	return nil
}

// ReceivePaddleWebhook requires a non-nil receiver, ctx, log, and rawBody; body
// and signature lengths must fit Validator. now must be non-zero, no earlier than
// the Unix epoch, and no more than one minute in the future. Violations panic.
func (bs *billingService) ReceivePaddleWebhook(ctx context.Context, log *zap.Logger, rawBody []byte, signature string, now time.Time) (bool, error) {
	pkg.IsNil(bs, "billing service receiver is nil")
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	pkg.IsNil(rawBody, "rawBody param is nil")
	if len(rawBody) < bs.val.MinWebhookBodyLength || len(rawBody) > bs.val.MaxWebhookBodyLength {
		panic("rawBody param length is invalid")
	}
	if len(signature) < bs.val.MinWebhookSignatureLength || len(signature) > bs.val.MaxWebhookSignatureLength {
		panic("signature param length is invalid")
	}
	if now.IsZero() || now.Before(time.Unix(0, 0)) || now.After(time.Now().Add(time.Minute)) {
		panic("now param is invalid")
	}

	err := bs.paddle.VerifyWebhook(rawBody, signature, now)
	if err != nil {
		return false, errors.Join(ErrInvalidSignature, err)
	}
	// Signature verification must cover the exact bytes received, before JSON decoding.
	var envelope webhookEnvelope
	err = sonic.Unmarshal(rawBody, &envelope)
	if err != nil {
		return false, errors.Join(ErrInvalidWebhook, err)
	}
	err = envelope.validate(bs.val)
	if err != nil {
		return false, err
	}

	// A unique event ID makes repeated Paddle deliveries idempotent. Acknowledge
	// after durable queue insertion; mutation happens asynchronously in the worker.
	inserted, err := bs.db.InsertPaddleWebhookEvent(ctx, query.InsertPaddleWebhookEventParams{
		EventID:        envelope.EventId,
		NotificationID: envelope.NotificationId,
		EventType:      string(envelope.EventType),
		OccurredAt:     envelope.OccurredAt,
		Payload:        rawBody,
	})
	if err != nil {
		return false, errors.Join(ErrDb, err)
	}
	return inserted, nil
}

// ProcessPendingWebhooks requires a non-nil receiver, ctx, and log and a limit
// within Validator's webhook-batch bounds; violations panic. It may return a
// partial processed count with an error.
func (bs *billingService) ProcessPendingWebhooks(ctx context.Context, log *zap.Logger, limit int) (int, error) {
	pkg.IsNil(bs, "billing service receiver is nil")
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(log, "log param is nil")
	if limit < bs.val.MinWebhookBatchSize || limit > bs.val.MaxWebhookBatchSize {
		panic("limit param is invalid")
	}

	events, err := bs.db.GetPendingPaddleWebhookEvents(ctx, int32(limit))
	if err != nil {
		return 0, errors.Join(ErrDb, err)
	}
	if len(events) > limit {
		return 0, errors.Join(ErrDb, ErrInvalidWebhook)
	}

	processed := 0
	for _, stored := range events {
		err = bs.processWebhook(ctx, log, stored.Payload)
		if err != nil {
			// Record a per-event failure and continue so one malformed event cannot
			// starve later webhook deliveries in the same batch.
			markErr := bs.db.MarkPaddleWebhookEventFailed(ctx, query.MarkPaddleWebhookEventFailedParams{
				EventID:   stored.EventID,
				LastError: err.Error(),
			})
			if markErr != nil {
				return processed, errors.Join(err, ErrDb, markErr)
			}
			log.Error("unable to process paddle webhook", zap.String("event_id", stored.EventID), zap.Error(err))
			continue
		}
		if err = bs.db.MarkPaddleWebhookEventProcessed(ctx, query.MarkPaddleWebhookEventProcessedParams{
			EventID:     stored.EventID,
			ProcessedAt: time.Now(),
		}); err != nil {
			return processed, errors.Join(ErrDb, err)
		}
		processed++
	}
	return processed, nil
}

// NewBillingService requires non-nil db, paddle, catalog, userStore, and val
// values, an internally valid Validator, and cfg satisfying NewPaddleClient's URL,
// credential-length, tolerance, and timeout rules. Violations panic.
func NewBillingService(db DbHandler, paddle PaddleClient, catalog PlanCatalog, userStore *pkg.UserStore, cfg Config, val *Validator) BillingService {
	pkg.IsNil(db, "db param is nil")
	pkg.IsNil(paddle, "paddle param is nil")
	pkg.IsNil(catalog, "catalog param is nil")
	pkg.IsNil(userStore, "userStore param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	pkg.IsError(cfg.validate(val), "cfg param is invalid")
	return &billingService{db: db, paddle: paddle, catalog: catalog, userStore: userStore, cfg: cfg, val: val}
}
