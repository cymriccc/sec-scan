package scanner

import (
	"net"
	"net/url"
	"strings"
)

type DNSCheckResult struct {
	Domain           string `json:"domain"`
	HasSPF           bool   `json:"has_spf"`
	SPFRecord        string `json:"spf_record,omitempty"`
	HasDMARC         bool   `json:"has_dmarc"`
	DMARCRecord      string `json:"dmarc_record,omitempty"`
	CNAMERecord      string `json:"cname_record,omitempty"`
	DanglingCNAME    bool   `json:"dangling_cname"`
	TakeoverProvider string `json:"takeover_provider,omitempty"`
}

// knownTakeoverSuffixes maps CNAME target suffixes to cloud/SaaS providers
// commonly vulnerable to dangling CNAME subdomain takeover when unresolvable.
var knownTakeoverSuffixes = map[string]string{
	".github.io":          "GitHub Pages",
	".herokuapp.com":      "Heroku",
	".herokudns.com":      "Heroku",
	".vercel.app":         "Vercel",
	".netlify.app":        "Netlify",
	".s3.amazonaws.com":   "AWS S3",
	".azurewebsites.net":  "Azure App Service",
	".cloudapp.net":       "Microsoft Azure",
	".shopify.com":        "Shopify",
	".myshopify.com":      "Shopify",
	".surge.sh":           "Surge.sh",
	".bitbucket.io":       "Bitbucket",
	".ghost.io":           "Ghost",
	".zendesk.com":        "Zendesk",
	".fastly.net":         "Fastly",
	".pantheonsite.io":    "Pantheon",
	".readme.io":          "ReadMe",
	".fly.dev":            "Fly.io",
}

// EvaluateDNSRecords evaluates TXT records for SPF and DMARC configurations.
func EvaluateDNSRecords(domain string, rootTXT []string, dmarcTXT []string) *DNSCheckResult {
	res := &DNSCheckResult{Domain: domain}

	for _, txt := range rootTXT {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=spf1") {
			res.HasSPF = true
			res.SPFRecord = txt
			break
		}
	}

	for _, txt := range dmarcTXT {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dmarc1") {
			res.HasDMARC = true
			res.DMARCRecord = txt
			break
		}
	}

	return res
}

// EvaluateCNAME evaluates whether a CNAME target points to a known cloud provider
// and lacks active address resolution (NXDOMAIN / no A/AAAA records).
func EvaluateCNAME(res *DNSCheckResult, cname string, targetHasAddrs bool) {
	cleaned := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cname)), ".")
	if cleaned == "" {
		return
	}
	res.CNAMERecord = cleaned

	for suffix, provider := range knownTakeoverSuffixes {
		if strings.HasSuffix(cleaned, suffix) {
			res.TakeoverProvider = provider
			if !targetHasAddrs {
				res.DanglingCNAME = true
			}
			return
		}
	}
}

// AuditDNS checks the target domain for SPF, DMARC, and dangling CNAME records.
func AuditDNS(targetURL string) (*DNSCheckResult, error) {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	host := parsed.Hostname()
	if host == "" {
		host = targetURL
	}

	// 1. Check SPF record on root domain
	txtRecords, _ := net.LookupTXT(host)

	// 2. Check DMARC record on _dmarc.<domain>
	dmarcRecords, _ := net.LookupTXT("_dmarc." + host)

	res := EvaluateDNSRecords(host, txtRecords, dmarcRecords)

	// 3. Check CNAME record for potential dangling cloud targets
	cname, err := net.LookupCNAME(host)
	if err == nil {
		cleanHost := strings.TrimSuffix(strings.ToLower(host), ".")
		cleanCNAME := strings.TrimSuffix(strings.ToLower(cname), ".")
		if cleanCNAME != "" && cleanCNAME != cleanHost {
			addrs, lookupErr := net.LookupHost(cleanCNAME)
			EvaluateCNAME(res, cleanCNAME, lookupErr == nil && len(addrs) > 0)
		}
	}

	return res, nil
}