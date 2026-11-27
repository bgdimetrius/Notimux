package billing

import (
	"strings"

	"github.com/bgdimetrius/Notimux/pkg"
)

type planCatalog struct {
	plans  map[string]Plan
	prices map[string]catalogPrice
	val    *Validator
}

type catalogPrice struct {
	plan     Plan
	interval string
}

// Plans returns a copy of the configured catalog whose order is unspecified.
func (c *planCatalog) Plans() []Plan {
	plans := make([]Plan, 0, len(c.plans))
	for _, plan := range c.plans {
		plans = append(plans, plan)
	}
	return plans
}

// Resolve requires planCode to have no surrounding whitespace and fit Validator's
// byte bounds; matching is case-insensitive. interval must be exactly
// IntervalMonth or IntervalYear.
func (c *planCatalog) Resolve(planCode, interval string) (Plan, string, error) {
	err := validatePlanAndInterval(planCode, interval, c.val)
	if err != nil {
		return Plan{}, "", err
	}

	plan, ok := c.plans[strings.ToLower(strings.TrimSpace(planCode))]
	if !ok {
		return Plan{}, "", ErrInvalidPlan
	}
	if interval == IntervalMonth {
		return plan, plan.MonthlyPriceId, nil
	}
	return plan, plan.AnnualPriceId, nil
}

// ResolvePrice requires priceId to fit Validator's Paddle-ID byte bounds, start
// with "pri_", and identify a configured catalog price.
func (c *planCatalog) ResolvePrice(priceId string) (Plan, string, error) {
	err := validatePaddleId(priceId, "pri_", c.val)
	if err != nil {
		return Plan{}, "", ErrInvalidPlan
	}

	price, ok := c.prices[priceId]
	if !ok {
		return Plan{}, "", ErrInvalidPlan
	}
	return price.plan, price.interval, nil
}

// NewPlanCatalog requires a non-nil plans slice and val. The slice length must fit
// Validator's plan-count bounds. Every plan requires an unpadded bounded code,
// "pri_" monthly and annual IDs, and resource limits within Validator; normalized
// codes and all price IDs must be unique. Any violation panics.
func NewPlanCatalog(plans []Plan, val *Validator) PlanCatalog {
	pkg.IsNil(plans, "plans param is nil")
	pkg.IsNil(val, "val param is nil")
	pkg.IsError(val.validate(), "val param is invalid")
	if len(plans) < val.MinPlans || len(plans) > val.MaxPlans {
		panic("plans param length is invalid")
	}

	catalog := &planCatalog{
		plans:  make(map[string]Plan, len(plans)),
		prices: make(map[string]catalogPrice, len(plans)*2),
		val:    val,
	}
	for _, plan := range plans {
		pkg.IsError(plan.validate(val), "plan param is invalid")
		code := strings.ToLower(strings.TrimSpace(plan.Code))
		if _, ok := catalog.plans[code]; ok {
			panic("duplicate plan code")
		}
		if _, ok := catalog.prices[plan.MonthlyPriceId]; ok {
			panic("duplicate paddle price id")
		}
		if _, ok := catalog.prices[plan.AnnualPriceId]; ok {
			panic("duplicate paddle price id")
		}
		plan.Code = code
		catalog.plans[code] = plan
		catalog.prices[plan.MonthlyPriceId] = catalogPrice{plan: plan, interval: IntervalMonth}
		catalog.prices[plan.AnnualPriceId] = catalogPrice{plan: plan, interval: IntervalYear}
	}
	return catalog
}
