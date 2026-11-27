//go:build e2e

package e2e_test

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func runAuthenticationAndUsers(t *testing.T, environment *testEnvironment) {
	response := doRequest(t, newAPIClient(t), http.MethodGet, environment.baseURL+"/health", "", "")
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, newAPIClient(t), http.MethodGet, environment.baseURL+"/user/", "", "")
	requireStatus(t, response, http.StatusUnauthorized)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	redirectClient := newNoRedirectClient(t)
	response = doRequest(t, redirectClient, http.MethodGet, environment.baseURL+"/auth/google/login", "", "")
	requireStatus(t, response, http.StatusTemporaryRedirect)
	providerURL, err := url.Parse(response.Header.Get("Location"))
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("parse OAuth redirect: %v", err)
	}
	if providerURL.Host != "accounts.google.com" || len(providerURL.Query().Get("state")) != 64 {
		t.Fatalf("OAuth redirect = %q; want Google URL with a 64-character state", providerURL.String())
	}

	response = doRequest(t, redirectClient, http.MethodGet, environment.baseURL+"/auth/google/callback?state=bad&code=e2e", "", "")
	requireStatus(t, response, http.StatusUnprocessableEntity)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	client := signUpUser(t, environment, "E2E Reader", "auth-reader@example.com")
	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/user/", "", "")
	requireStatus(t, response, http.StatusOK)
	var profile struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Email    string `json:"email"`
		Picture  string `json:"picture"`
		Provider string `json:"provider"`
	}
	decodeJSON(t, response.Body, &profile)
	_ = response.Body.Close()
	if profile.ID == "" || profile.Name != "E2E Reader" || profile.Email != "auth-reader@example.com" ||
		profile.Picture != "picutre1" || profile.Provider != "email" {
		t.Fatalf("profile = %#v; want confirmed email account", profile)
	}

	response = doRequest(t, client, http.MethodPatch, environment.baseURL+"/user/", "application/json", `{"name":"Updated Reader","picture":"picutre2"}`)
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodPatch, environment.baseURL+"/user/", "application/json", `{"email":"updated-reader@example.com"}`)
	requireStatus(t, response, http.StatusAccepted)
	var emailChangeStatus map[string]string
	decodeJSON(t, response.Body, &emailChangeStatus)
	_ = response.Body.Close()
	if emailChangeStatus["status"] != "email_confirmation_required" {
		t.Fatalf("email change status = %#v; want email_confirmation_required", emailChangeStatus)
	}
	emailChangeCode := environment.provider.emailFor(t, "updated-reader@example.com", "Confirm your new Notimux email")
	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/user/email/confirm", "application/json",
		fmt.Sprintf(`{"email":"updated-reader@example.com","code":%q}`, emailChangeCode))
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/auth/api/key", "application/json", `{"title":"E2E key"}`)
	requireStatus(t, response, http.StatusCreated)
	var apiKey struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	decodeJSON(t, response.Body, &apiKey)
	_ = response.Body.Close()
	if !strings.HasPrefix(apiKey.ID, "sk_") || !strings.HasPrefix(apiKey.Key, "sk_") {
		t.Fatalf("created API key = %#v; want sk_-prefixed ID and key", apiKey)
	}

	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/auth/api/key/"+apiKey.ID, "", "")
	requireStatus(t, response, http.StatusOK)
	var loadedKey map[string]string
	decodeJSON(t, response.Body, &loadedKey)
	_ = response.Body.Close()
	if loadedKey["key"] != apiKey.Key {
		t.Fatalf("retrieved API key = %q; want created key", loadedKey["key"])
	}

	previousCookies := requireAuthCookies(t, client, environment.baseURL)
	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/auth/refresh", "", "")
	requireStatus(t, response, http.StatusCreated)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()
	rotatedCookies := requireAuthCookies(t, client, environment.baseURL)
	if previousCookies["access_token"].Value == rotatedCookies["access_token"].Value ||
		previousCookies["refresh_token"].Value == rotatedCookies["refresh_token"].Value {
		t.Fatal("refresh did not rotate both authentication cookies")
	}

	response = doRequest(t, client, http.MethodDelete, environment.baseURL+"/auth/api/key/"+apiKey.ID, "", "")
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodDelete, environment.baseURL+"/auth/logout", "", "")
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/user/", "", "")
	requireStatus(t, response, http.StatusUnauthorized)
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/auth/email/login", "application/json",
		fmt.Sprintf(`{"email":"updated-reader@example.com","password":%q}`, testPassword))
	requireStatus(t, response, http.StatusOK)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()
	requireAuthCookies(t, client, environment.baseURL)

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/auth/reset-password/", "application/json", `{"email":"updated-reader@example.com"}`)
	requireStatus(t, response, http.StatusAccepted)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()
	resetCode := environment.provider.emailFor(t, "updated-reader@example.com", "Reset your Notimux password")
	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/auth/reset-password/confirm", "application/json",
		fmt.Sprintf(`{"email":"updated-reader@example.com","code":%s}`, resetCode))
	requireStatus(t, response, http.StatusAccepted)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodDelete, environment.baseURL+"/user/", "", "")
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/user/", "", "")
	requireStatus(t, response, http.StatusUnauthorized)
	_ = response.Body.Close()
}
