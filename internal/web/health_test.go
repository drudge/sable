package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/drudge/sable/internal/auth"
	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/dnsserver"
)

// The health endpoint is public so containers and restarts can poll it, but
// the build and traffic figures go only to a caller allowed to read metrics.
func TestHealthShowsDetailOnlyToMetricsReaders(t *testing.T) {
	t.Parallel()
	server, err := New(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		testStats{snapshot: dnsserver.Stats{StartedAt: time.Now()}},
		testConfiguration{snapshot: config.Snapshot{Config: config.Defaults(), Revision: 7}},
		testZones{}, "sqlite", testQueryLog{}, testQueryLog{},
		func(context.Context) error { return nil }, nil, false, false, false,
	)
	if err != nil {
		t.Fatal(err)
	}
	server.securityEnabled = true
	server.auth = mcpTestAuthenticator{tokens: map[string]auth.Principal{
		"sable_pat_metrics": {Permissions: []string{auth.PermissionMetricsRead}},
		"sable_pat_zones":   {Permissions: []string{auth.PermissionZonesRead}},
	}}
	health := func(token string) string {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		server.httpServer.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("health with %q = %d %s", token, response.Code, response.Body.String())
		}
		return response.Body.String()
	}
	for _, token := range []string{"", "sable_pat_zones", "sable_pat_wrong"} {
		body := health(token)
		if !strings.Contains(body, `"instance_id":"`+server.instanceID+`"`) {
			t.Errorf("health with %q lacks the instance ID: %s", token, body)
		}
		for _, detail := range []string{`"version"`, `"config_revision"`, `"stats"`, `"query_log"`} {
			if strings.Contains(body, detail) {
				t.Errorf("health with %q shows %s: %s", token, detail, body)
			}
		}
	}
	body := health("sable_pat_metrics")
	for _, detail := range []string{`"version"`, `"config_revision":7`, `"stats"`, `"query_log"`} {
		if !strings.Contains(body, detail) {
			t.Errorf("metrics reader's health lacks %s: %s", detail, body)
		}
	}
}
