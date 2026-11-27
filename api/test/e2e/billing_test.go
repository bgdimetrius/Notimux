//go:build e2e

package e2e_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func runBilling(t *testing.T, environment *testEnvironment) {
	response := doRequest(t, newAPIClient(t), http.MethodGet, environment.baseURL+"/billing/plans", "", "")
	requireStatus(t, response, http.StatusOK)
	var catalog struct {
		Plans []struct {
			Code             string `json:"code"`
			MaxApps          int    `json:"max_apps"`
			MaxDevices       int    `json:"max_devices"`
			MonthlyAlerts    int64  `json:"monthly_alerts"`
			MaxConnections   int    `json:"max_connections"`
			AlertHistoryDays int    `json:"alert_history_days"`
		} `json:"plans"`
	}
	decodeJSON(t, response.Body, &catalog)
	_ = response.Body.Close()
	if len(catalog.Plans) != 1 || catalog.Plans[0].Code != "starter" || catalog.Plans[0].MaxApps != 2 ||
		catalog.Plans[0].MaxDevices != 2 || catalog.Plans[0].MonthlyAlerts != 2 ||
		catalog.Plans[0].MaxConnections != 1 || catalog.Plans[0].AlertHistoryDays != 30 {
		t.Fatalf("billing catalog = %#v; want configured starter plan", catalog.Plans)
	}

	response = doRequest(t, newAPIClient(t), http.MethodGet, environment.baseURL+"/billing/summary", "", "")
	requireStatus(t, response, http.StatusUnauthorized)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	client := signUpUser(t, environment, "Billing Reader", "billing-reader@example.com")
	userID := currentUserID(t, environment, client)
	seedSubscription(t, environment, userID, 2, 2, 2, 1)

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/billing/checkout", "application/json", `{"plan":"missing","interval":"month"}`)
	requireStatus(t, response, http.StatusUnprocessableEntity)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/billing/summary", "", "")
	requireStatus(t, response, http.StatusOK)
	var summary struct {
		Plan           string `json:"plan"`
		Interval       string `json:"interval"`
		Status         string `json:"status"`
		MaxApps        int    `json:"max_apps"`
		MaxDevices     int    `json:"max_devices"`
		MonthlyAlerts  int64  `json:"monthly_alerts"`
		MaxConnections int    `json:"max_connections"`
	}
	decodeJSON(t, response.Body, &summary)
	_ = response.Body.Close()
	if summary.Plan != "starter" || summary.Interval != "month" || summary.Status != "active" ||
		summary.MaxApps != 2 || summary.MaxDevices != 2 || summary.MonthlyAlerts != 2 || summary.MaxConnections != 1 {
		t.Fatalf("billing summary = %#v; want active seeded entitlement", summary)
	}

	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/billing/transactions", "", "")
	requireStatus(t, response, http.StatusOK)
	var transactions struct {
		Transactions []any `json:"transactions"`
	}
	decodeJSON(t, response.Body, &transactions)
	_ = response.Body.Close()
	if len(transactions.Transactions) != 0 {
		t.Fatalf("transactions = %#v; want empty collection", transactions.Transactions)
	}

	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/billing/invoice/not-a-transaction", "", "")
	requireStatus(t, response, http.StatusUnprocessableEntity)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	now := time.Now().UTC().Truncate(time.Second)
	body := []byte(fmt.Sprintf(
		`{"event_id":"evt_abcdefghijklmnopqrstuvwxyz","event_type":"subscription.created","occurred_at":%q,"notification_id":"ntf_abcdefghijklmnopqrstuvwxyz","data":{}}`,
		now.Format(time.RFC3339),
	))
	signature := paddleSignature(body, now.Unix())
	requestWebhook := func(signature string) *http.Response {
		request, err := http.NewRequest(http.MethodPost, environment.baseURL+"/billing/webhooks/paddle", strings.NewReader(string(body)))
		if err != nil {
			t.Fatalf("create Paddle webhook request: %v", err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Paddle-Signature", signature)
		result, err := newAPIClient(t).Do(request)
		if err != nil {
			t.Fatalf("send Paddle webhook request: %v", err)
		}
		return result
	}

	response = requestWebhook("ts=1;h1=" + strings.Repeat("0", 64))
	requireStatus(t, response, http.StatusUnauthorized)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = requestWebhook(signature)
	requireStatus(t, response, http.StatusOK)
	var firstReceipt map[string]bool
	decodeJSON(t, response.Body, &firstReceipt)
	_ = response.Body.Close()
	if !firstReceipt["received"] || !firstReceipt["queued"] {
		t.Fatalf("first webhook receipt = %#v; want received and queued", firstReceipt)
	}

	response = requestWebhook(signature)
	requireStatus(t, response, http.StatusOK)
	var duplicateReceipt map[string]bool
	decodeJSON(t, response.Body, &duplicateReceipt)
	_ = response.Body.Close()
	if !duplicateReceipt["received"] || duplicateReceipt["queued"] {
		t.Fatalf("duplicate webhook receipt = %#v; want received without duplicate queueing", duplicateReceipt)
	}
}
