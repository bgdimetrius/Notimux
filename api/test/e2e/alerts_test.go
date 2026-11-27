//go:build e2e

package e2e_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func runConnectionsAndAlerts(t *testing.T, environment *testEnvironment) {
	client := signUpUser(t, environment, "Alert Reader", "alert-reader@example.com")
	userID := currentUserID(t, environment, client)
	seedSubscription(t, environment, userID, 2, 2, 2, 1)

	streamURL := "ws" + strings.TrimPrefix(environment.baseURL, "http") + "/stream"
	dialer := &websocket.Dialer{HandshakeTimeout: 5 * time.Second, Proxy: nil}
	_, response, err := dialer.Dial(streamURL, http.Header{"Origin": []string{testOrigin}})
	if err == nil {
		t.Fatal("unauthenticated WebSocket connection unexpectedly succeeded")
	}
	if response == nil {
		t.Fatalf("unauthenticated WebSocket returned no HTTP response: %v", err)
	}
	requireStatus(t, response, http.StatusUnauthorized)
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()

	requestHeaders := websocketHeaders(t, client, environment.baseURL+"/stream")
	connection, response, err := dialer.Dial(streamURL, requestHeaders)
	if err != nil {
		if response != nil {
			body, _ := io.ReadAll(response.Body)
			_ = response.Body.Close()
			t.Fatalf("open authenticated WebSocket: %v, status %d, body %q", err, response.StatusCode, body)
		}
		t.Fatalf("open authenticated WebSocket: %v", err)
	}
	defer connection.Close()
	if response.Header.Get("X-Client-Id") == "" {
		t.Fatal("WebSocket upgrade response has no X-Client-Id header")
	}

	second, secondResponse, secondErr := dialer.Dial(streamURL, requestHeaders)
	if secondErr == nil {
		_ = second.Close()
		t.Fatal("second WebSocket connection unexpectedly exceeded the documented plan limit")
	}
	if secondResponse == nil {
		t.Fatalf("connection-limit rejection returned no HTTP response: %v", secondErr)
	}
	requireStatus(t, secondResponse, http.StatusConflict)
	_ = secondResponse.Body.Close()

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/auth/api/key", "application/json", `{"title":"Alert delivery"}`)
	requireStatus(t, response, http.StatusCreated)
	var apiKey struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	decodeJSON(t, response.Body, &apiKey)
	_ = response.Body.Close()

	sendAlert := func(token, body string) *http.Response {
		request, requestErr := http.NewRequest(http.MethodPost, environment.baseURL+"/api/v1/send-alert", strings.NewReader(body))
		if requestErr != nil {
			t.Fatalf("create alert request: %v", requestErr)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		result, requestErr := newAPIClient(t).Do(request)
		if requestErr != nil {
			t.Fatalf("send alert request: %v", requestErr)
		}
		return result
	}

	response = sendAlert("invalid", `{"message":"hello"}`)
	requireStatus(t, response, http.StatusUnauthorized)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = sendAlert(apiKey.Key, `{"message":`)
	requireStatus(t, response, http.StatusBadRequest)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = sendAlert(apiKey.Key, `{"message":"hello","roles":["missing"]}`)
	requireStatus(t, response, http.StatusUnprocessableEntity)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	for _, message := range []string{"hello from E2E", "second E2E alert"} {
		response = sendAlert(apiKey.Key, `{"type":"warning","roles":["all"],"message":"`+message+`"}`)
		requireStatus(t, response, http.StatusAccepted)
		requireEmptyBody(t, response.Body)
		_ = response.Body.Close()

		if err = connection.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatalf("set WebSocket read deadline: %v", err)
		}
		_, payload, readErr := connection.ReadMessage()
		if readErr != nil {
			t.Fatalf("read delivered alert: %v", readErr)
		}
		if !strings.Contains(string(payload), message) {
			t.Fatalf("delivered alert = %q; want message %q", payload, message)
		}
	}

	response = sendAlert(apiKey.Key, `{"message":"over quota"}`)
	requireStatus(t, response, http.StatusTooManyRequests)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodDelete, environment.baseURL+"/auth/api/key/"+apiKey.ID, "", "")
	requireStatus(t, response, http.StatusNoContent)
	_ = response.Body.Close()
	response = sendAlert(apiKey.Key, `{"message":"revoked key"}`)
	requireStatus(t, response, http.StatusUnauthorized)
	_ = response.Body.Close()
}

func websocketHeaders(t *testing.T, client *http.Client, target string) http.Header {
	t.Helper()
	parsed, err := url.Parse(target)
	if err != nil {
		t.Fatalf("parse WebSocket cookie URL: %v", err)
	}
	values := make([]string, 0)
	for _, cookie := range client.Jar.Cookies(parsed) {
		values = append(values, cookie.Name+"="+cookie.Value)
	}
	if len(values) == 0 {
		t.Fatal("authenticated client has no cookies for WebSocket route")
	}
	return http.Header{
		"Cookie": []string{strings.Join(values, "; ")},
		"Origin": []string{testOrigin},
	}
}
