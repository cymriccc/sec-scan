package scanner

import "testing"

func TestEvaluateDNSRecords_ValidSPFAndDMARC(t *testing.T) {
rootTXT := []string{
"google-site-verification=abc123xyz",
"v=spf1 include:_spf.google.com ~all",
}
dmarcTXT := []string{
"v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
}

res := EvaluateDNSRecords("example.com", rootTXT, dmarcTXT)

if res.Domain != "example.com" {
t.Fatalf("expected domain 'example.com', got %q", res.Domain)
}
if !res.HasSPF {
t.Fatalf("expected HasSPF to be true")
}
if res.SPFRecord != "v=spf1 include:_spf.google.com ~all" {
t.Fatalf("unexpected SPFRecord: %q", res.SPFRecord)
}
if !res.HasDMARC {
t.Fatalf("expected HasDMARC to be true")
}
if res.DMARCRecord != "v=DMARC1; p=reject; rua=mailto:dmarc@example.com" {
t.Fatalf("unexpected DMARCRecord: %q", res.DMARCRecord)
}
}

func TestEvaluateDNSRecords_MissingRecords(t *testing.T) {
res := EvaluateDNSRecords("example.com", []string{"unrelated-txt"}, nil)

if res.HasSPF {
t.Fatalf("expected HasSPF to be false when no v=spf1 record exists")
}
if res.HasDMARC {
t.Fatalf("expected HasDMARC to be false when no v=DMARC1 record exists")
}
}

func TestEvaluateDNSRecords_CaseInsensitiveAndWhitespace(t *testing.T) {
rootTXT := []string{"  V=SPF1 -all  "}
dmarcTXT := []string{"  v=dmarc1; p=none  "}

res := EvaluateDNSRecords("example.com", rootTXT, dmarcTXT)

if !res.HasSPF || !res.HasDMARC {
t.Fatalf("expected case-insensitive and trimmed SPF/DMARC detection to succeed, got %+v", res)
}
}
