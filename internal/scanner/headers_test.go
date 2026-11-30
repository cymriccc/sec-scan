package scanner

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuditHeaders_AllPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "geolocation=()")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	results, err := AuditHeaders(srv.URL, "sec-scan-test/1.0", 5*time.Second)
	if err != nil {
		t.Fatalf("unexpected error auditing headers: %v", err)
	}
	if len(results) == 0 {
		t.Fatalf("expected non-empty header check results")
	}
	for _, res := range results {
		if !res.Found {
			t.Errorf("expected header %q to be marked Found=true", res.Header)
		}
	}
}

func TestAuditHeaders_MissingHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	results, err := AuditHeaders(srv.URL, "sec-scan-test/1.0", 5*time.Second)
	if err != nil {
		t.Fatalf("unexpected error auditing headers: %v", err)
	}
	for _, res := range results {
		if res.Found {
			t.Errorf("expected header %q to be marked Found=false on bare response", res.Header)
		}
	}
}