package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestParseCacheAcceptsZeroStaleWait(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		wait  string
		valid bool
	}{{"0", true}, {"1800", true}, {"60000", true}, {"-1", false}, {"60001", false}} {
		form := url.Values{
			"cache_minimum_ttl": {"10"}, "cache_maximum_ttl": {"604800"}, "cache_negative_ttl": {"300"}, "cache_failure_ttl": {"10"},
			"cache_stale_ttl": {"259200"}, "cache_stale_answer_ttl": {"30"}, "cache_stale_reset_ttl": {"30"},
			"cache_stale_max_wait_ms": {test.wait}, "cache_prefetch_minimum_ttl": {"2"}, "cache_prefetch_trigger_ttl": {"9"},
			"cache_prefetch_sample_interval": {"5m"}, "cache_prefetch_hits_per_hour": {"30"},
		}
		request := httptest.NewRequest(http.MethodPost, "/ui/settings", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		var parsed settingsForm
		if err := parsed.parseCache(request); (err == nil) != test.valid {
			t.Errorf("stale max wait %s ms: error = %v, want valid = %v", test.wait, err, test.valid)
		}
	}
}
