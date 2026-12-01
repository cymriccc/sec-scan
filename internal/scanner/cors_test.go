package scanner

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckCORS_WildcardOrigin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := CheckCORS(srv.URL, nil)
	if !res.IsVulnerable {
		t.Fatalf("expected IsVulnerable=true for wildcard Access-Control-Allow-Origin")
	}
}

func TestCheckCORS_ReflectedOriginWithCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := CheckCORS(srv.URL, nil)
	if !res.IsVulnerable {
		t.Fatalf("expected IsVulnerable=true when arbitrary Origin is reflected with credentials")
	}
	if res.RiskLevel != "HIGH" {
		t.Fatalf("expected RiskLevel='HIGH' for credentialed origin reflection, got %q", res.RiskLevel)
	}
}

func TestCheckCORS_RestrictiveOriginSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://trusted.example.com")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := CheckCORS(srv.URL, nil)
	if res.IsVulnerable {
		t.Fatalf("expected IsVulnerable=false for strictly pinned origin, got details: %q", res.Details)
	}
}
