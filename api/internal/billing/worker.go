package billing

import (
	"context"
	"time"

	"github.com/bgdimetrius/Notimux/pkg"
	"go.uber.org/zap"
)

// Worker polls the durable Paddle webhook queue until its context is canceled.
// Event failures that can be recorded do not stop the rest of their batch.
type Worker struct {
	service      BillingService
	log          *zap.Logger
	pollInterval time.Duration
	batchSize    int
	val          *Validator
}

// NewWorker requires non-nil service, log, and val values, an internally valid
// Validator, pollInterval from 100 milliseconds through one hour, and batchSize
// within Validator's webhook-batch bounds. Violations panic.
func NewWorker(service BillingService, log *zap.Logger, pollInterval time.Duration, batchSize int, val *Validator) *Worker {
	pkg.IsNil(service, "service param is nil")
	pkg.IsNil(log, "log param is nil")
	if pollInterval < 100*time.Millisecond || pollInterval > time.Hour {
		panic("pollInterval param is invalid")
	}
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	if batchSize < val.MinWebhookBatchSize || batchSize > val.MaxWebhookBatchSize {
		panic("batchSize param is invalid")
	}
	return &Worker{service: service, log: log, pollInterval: pollInterval, batchSize: batchSize, val: val}
}

// Run requires non-nil receiver and ctx values and revalidates the worker's
// service, logger, validator, polling interval, and batch size; violations panic.
// It returns ctx.Err when canceled. Cycle failures are retried on a later tick.
func (w *Worker) Run(ctx context.Context) error {
	pkg.IsNil(w, "worker receiver is nil")
	pkg.IsNil(ctx, "ctx param is nil")
	pkg.IsNil(w.service, "worker service is nil")
	pkg.IsNil(w.log, "worker logger is nil")
	pkg.IsNil(w.val, "worker validator is nil")
	pkg.IsError(w.val.validate(), "worker validator is invalid")
	if w.pollInterval < 100*time.Millisecond || w.pollInterval > time.Hour {
		panic("worker poll interval is invalid")
	}
	if w.batchSize < w.val.MinWebhookBatchSize || w.batchSize > w.val.MaxWebhookBatchSize {
		panic("worker batch size is invalid")
	}

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if _, err := w.service.ProcessPendingWebhooks(ctx, w.log, w.batchSize); err != nil {
				w.log.Error("paddle webhook worker cycle failed", zap.Error(err))
			}
		}
	}
}
