package dns

import (
	"context"
	"strings"
)

// RunAll executes every M1 check against domain and returns the results in
// stable order. It is the single entry point used by the CLI; tests can
// invoke individual `Check*` functions directly.
//
// BIMI's grading depends on DMARC's policy, so we compute DMARC first and
// pass the policy through.
func RunAll(ctx context.Context, r Resolver, h HTTPClient, domain string) []CheckResult {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))

	spf := CheckSPF(ctx, r, domain)
	dkim := CheckDKIM(ctx, r, domain, nil)
	dmarc := CheckDMARC(ctx, r, domain)
	mtasts := CheckMTASTS(ctx, r, h, domain)
	tlsrpt := CheckTLSRPT(ctx, r, h, domain)
	bimi := CheckBIMI(ctx, r, h, domain, dmarcPolicyFrom(dmarc))

	return []CheckResult{spf, dkim, dmarc, mtasts, tlsrpt, bimi}
}

func dmarcPolicyFrom(res CheckResult) string {
	// The DMARC details line starts with "p=<policy>, …" when the record
	// is parseable. Extract the value so BIMI can branch on it without
	// re-fetching the record.
	if !strings.HasPrefix(res.Details, "p=") {
		return ""
	}
	rest := res.Details[2:]
	if comma := strings.Index(rest, ","); comma >= 0 {
		return strings.TrimSpace(rest[:comma])
	}
	return strings.TrimSpace(rest)
}
