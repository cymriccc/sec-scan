package scanner

import "testing"

func TestEvaluateRisk_CleanBaseline(t *testing.T) {
	headers := []HeaderCheckResult{
		{Header: "Strict-Transport-Security", Found: true},
		{Header: "Content-Security-Policy", Found: true},
		{Header: "X-Frame-Options", Found: true},
		{Header: "X-Content-Type-Options", Found: true},
		{Header: "Referrer-Policy", Found: true},
		{Header: "Permissions-Policy", Found: true},
	}
	tls := &TLSCheckResult{IsExpired: false, ExpiresSoon: false}
	cors := CORSResult{IsVulnerable: false}
	dns := &DNSCheckResult{Domain: "example.com", HasSPF: true, HasDMARC: true}

	risk := EvaluateRisk(headers, tls, nil, nil, cors, nil, dns)

	if risk.TotalScore != 100 {
		t.Fatalf("expected score 100 for hardened target, got %d", risk.TotalScore)
	}
	if risk.Grade != "A" {
		t.Fatalf("expected grade 'A', got %q", risk.Grade)
	}
	if risk.IsCritical {
		t.Fatalf("expected IsCritical to be false for hardened target")
	}
}

func TestEvaluateRisk_CriticalFindingsAndGrades(t *testing.T) {
	headers := []HeaderCheckResult{
		{Header: "Content-Security-Policy", Found: false},
	}
	tls := &TLSCheckResult{IsExpired: true}
	endpoints := []EndpointCheckResult{
		{Path: "/.env", Exposed: true, Severity: "CRITICAL"},
	}
	cors := CORSResult{IsVulnerable: true, RiskLevel: "HIGH", Details: "Arbitrary origin reflected"}
	cookies := []CookieFinding{
		{CookieName: "session_id", Severity: "HIGH", Issue: "Missing HttpOnly flag"},
	}
	dns := &DNSCheckResult{Domain: "example.com", HasSPF: false, HasDMARC: false}

	risk := EvaluateRisk(headers, tls, nil, endpoints, cors, cookies, dns)

	if !risk.IsCritical {
		t.Fatalf("expected IsCritical to be true for expired TLS and critical endpoint")
	}
	if risk.Grade != "F" {
		t.Fatalf("expected grade 'F', got %q", risk.Grade)
	}
	if risk.TotalScore != 0 {
		t.Fatalf("expected floor score 0, got %d", risk.TotalScore)
	}
}

func TestEvaluateRisk_GradeBoundaries(t *testing.T) {
	dns := &DNSCheckResult{Domain: "example.com", HasSPF: true, HasDMARC: true}

	// 100 - 15 (ExpiresSoon) = 85 -> Grade B
	resB := EvaluateRisk(nil, &TLSCheckResult{ExpiresSoon: true}, nil, nil, CORSResult{}, nil, dns)
	if resB.TotalScore != 85 || resB.Grade != "B" {
		t.Fatalf("expected 85 (B), got %d (%s)", resB.TotalScore, resB.Grade)
	}

	// 100 - 15 (ExpiresSoon) - 10 (SPF + DMARC missing) = 75 -> Grade C
	resC := EvaluateRisk(nil, &TLSCheckResult{ExpiresSoon: true}, nil, nil, CORSResult{}, nil, &DNSCheckResult{})
	if resC.TotalScore != 75 || resC.Grade != "C" {
		t.Fatalf("expected 75 (C), got %d (%s)", resC.TotalScore, resC.Grade)
	}
}
