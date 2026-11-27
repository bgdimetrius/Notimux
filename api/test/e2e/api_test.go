//go:build e2e

package e2e_test

import "testing"

// TestNotimuxAPIEndToEnd verifies the documented public API, authentication boundaries, resource lifecycles, billing ingress, and alert delivery against a real Notimux process and PostgreSQL.
func TestNotimuxAPIEndToEnd(t *testing.T) {
	environment := startTestEnvironment(t)

	t.Run("health and authentication", func(t *testing.T) {
		runAuthenticationAndUsers(t, environment)
	})
	t.Run("applications and devices", func(t *testing.T) {
		runApplicationsAndDevices(t, environment)
	})
	t.Run("billing", func(t *testing.T) {
		runBilling(t, environment)
	})
	t.Run("connections and alerts", func(t *testing.T) {
		runConnectionsAndAlerts(t, environment)
	})
}
