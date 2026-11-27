//go:build e2e

package e2e_test

import (
	"net/http"
	"testing"
)

func runApplicationsAndDevices(t *testing.T, environment *testEnvironment) {
	client := signUpUser(t, environment, "Resource Owner", "resource-owner@example.com")
	userID := currentUserID(t, environment, client)
	seedSubscription(t, environment, userID, 1, 1, 5, 1)

	response := doRequest(t, newAPIClient(t), http.MethodPost, environment.baseURL+"/app/new", "application/json",
		`{"app_name":"Unauthorized","avatar":"picutre1","description":"No session"}`)
	requireStatus(t, response, http.StatusUnauthorized)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/app/new", "application/json", "{")
	requireStatus(t, response, http.StatusBadRequest)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/app/new", "application/json",
		`{"app_name":"Status Dashboard","avatar":"picutre1","description":"Production alerts"}`)
	requireStatus(t, response, http.StatusCreated)
	var createdApp struct {
		ID string `json:"id"`
	}
	decodeJSON(t, response.Body, &createdApp)
	_ = response.Body.Close()
	if createdApp.ID == "" || response.Header.Get("Location") != "/app/"+createdApp.ID {
		t.Fatalf("application create response = %#v, Location %q; want matching resource URL", createdApp, response.Header.Get("Location"))
	}

	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/app/"+createdApp.ID, "", "")
	requireStatus(t, response, http.StatusOK)
	var application struct {
		AppName     string `json:"appname"`
		Avatar      string `json:"avatar"`
		Description string `json:"description"`
		OwnerID     string `json:"owner_id"`
	}
	decodeJSON(t, response.Body, &application)
	_ = response.Body.Close()
	if application.AppName != "Status Dashboard" || application.Avatar != "picutre1" ||
		application.Description != "Production alerts" || application.OwnerID != userID {
		t.Fatalf("application = %#v; want created resource owned by current user", application)
	}

	response = doRequest(t, client, http.MethodPatch, environment.baseURL+"/app/"+createdApp.ID, "application/json",
		`{"app_name":"Updated Dashboard","avatar":"picutre2"}`)
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/app/new", "application/json",
		`{"app_name":"Over Limit","avatar":"picutre1","description":"Must be rejected"}`)
	requireStatus(t, response, http.StatusConflict)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/device/new", "application/json",
		`{"name":"Workstation","description":"Build host","picture_id":"picutre1","os":"linux"}`)
	requireStatus(t, response, http.StatusCreated)
	var createdDevice struct {
		ID string `json:"device_id"`
	}
	decodeJSON(t, response.Body, &createdDevice)
	_ = response.Body.Close()
	if createdDevice.ID == "" {
		t.Fatal("device create response has an empty device ID")
	}

	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/device/"+createdDevice.ID, "", "")
	requireStatus(t, response, http.StatusOK)
	var device struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Picture     string `json:"picture_id"`
		OS          string `json:"os"`
	}
	decodeJSON(t, response.Body, &device)
	_ = response.Body.Close()
	if device.Name != "Workstation" || device.Description != "Build host" || device.Picture != "picutre1" || device.OS != "linux" {
		t.Fatalf("device = %#v; want created resource", device)
	}

	response = doRequest(t, client, http.MethodPatch, environment.baseURL+"/device/"+createdDevice.ID, "application/json",
		`{"name":"Updated Workstation","picture_id":"picutre2","os":"windows"}`)
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodPost, environment.baseURL+"/device/new", "application/json",
		`{"name":"Over Limit","description":"Must be rejected","picture_id":"picutre1","os":"linux"}`)
	requireStatus(t, response, http.StatusConflict)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	otherClient := signUpUser(t, environment, "Other Owner", "other-owner@example.com")
	otherUserID := currentUserID(t, environment, otherClient)
	seedSubscription(t, environment, otherUserID, 1, 1, 5, 1)

	response = doRequest(t, otherClient, http.MethodGet, environment.baseURL+"/app/"+createdApp.ID, "", "")
	requireStatus(t, response, http.StatusUnprocessableEntity)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = doRequest(t, otherClient, http.MethodGet, environment.baseURL+"/device/"+createdDevice.ID, "", "")
	requireStatus(t, response, http.StatusUnprocessableEntity)
	requireJSONResponse(t, response)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodDelete, environment.baseURL+"/app/"+createdApp.ID, "", "")
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodDelete, environment.baseURL+"/device/"+createdDevice.ID, "", "")
	requireStatus(t, response, http.StatusNoContent)
	requireEmptyBody(t, response.Body)
	_ = response.Body.Close()

	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/app/"+createdApp.ID, "", "")
	requireStatus(t, response, http.StatusUnprocessableEntity)
	_ = response.Body.Close()
	response = doRequest(t, client, http.MethodGet, environment.baseURL+"/device/"+createdDevice.ID, "", "")
	requireStatus(t, response, http.StatusUnprocessableEntity)
	_ = response.Body.Close()
}
