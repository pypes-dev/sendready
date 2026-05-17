package dns

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunAllAgainstGoldenFixture is the end-to-end smoke that every check
// can run against a single fixture file and produce sensible results.
func TestRunAllAgainstGoldenFixture(t *testing.T) {
	r, err := LoadFixtureFile(filepath.Join("testdata", "gethiringfunnel_good.json"))
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	h := NewStubHTTPClient()
	h.Gets["https://mta-sts.gethiringfunnel.com/.well-known/mta-sts.txt"] = StubGetResponse{
		Status: 200,
		Body:   "version: STSv1\nmode: enforce\nmx: aspmx.l.google.com\nmax_age: 604800\n",
	}
	h.Heads["https://gethiringfunnel.com/logo.svg"] = StubHeadResponse{Status: 200}

	results := RunAll(context.Background(), r, h, "gethiringfunnel.com")
	if len(results) != 6 {
		t.Fatalf("expected 6 results, got %d", len(results))
	}
	wantNames := []string{"spf", "dkim", "dmarc", "mta_sts", "tls_rpt", "bimi"}
	for i, n := range wantNames {
		if results[i].Name != n {
			t.Fatalf("position %d: name %q, want %q", i, results[i].Name, n)
		}
	}
	// On the "good" fixture every check should be pass (BIMI included
	// because the fixture pairs DMARC=reject with a working logo).
	for _, res := range results {
		if res.Grade != GradePass {
			t.Errorf("check %q: grade %q (details=%q)", res.Name, res.Grade, res.Details)
		}
	}
}

func TestRunAllAgainstBrokenFixture(t *testing.T) {
	r, err := LoadFixtureFile(filepath.Join("testdata", "broken_domain.json"))
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	h := NewStubHTTPClient()

	results := RunAll(context.Background(), r, h, "broken.example")
	// Primary checks should all flag the missing/broken records. BIMI is
	// intentionally a pass-when-not-applicable (DMARC is `p=none`) and is
	// excluded from this assertion — see TestCheckBIMINotApplicableWeakDMARC.
	for _, res := range results {
		if res.Name == "bimi" {
			continue
		}
		if res.Grade == GradePass {
			t.Errorf("check %q unexpectedly passed (details=%q)", res.Name, res.Details)
		}
	}
}

func TestDMARCPolicyFrom(t *testing.T) {
	cases := []struct {
		details string
		want    string
	}{
		{"p=reject, strict alignment", "reject"},
		{"p=none, no `rua=`", "none"},
		{"DMARC parsed", ""},
		{"p=quarantine", "quarantine"},
	}
	for _, tc := range cases {
		got := dmarcPolicyFrom(CheckResult{Details: tc.details})
		if got != tc.want {
			t.Errorf("dmarcPolicyFrom(%q) = %q, want %q", tc.details, got, tc.want)
		}
	}
}

func TestRunAllLowercasesDomain(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["example.com"] = []string{"v=spf1 -all"}
	h := NewStubHTTPClient()
	results := RunAll(context.Background(), r, h, "EXAMPLE.COM.")
	// We don't care about every grade — just that the SPF lookup actually
	// hit the lowercase key.
	if results[0].Name != "spf" {
		t.Fatalf("unexpected first result: %#v", results[0])
	}
	if strings.HasPrefix(results[0].Details, "SPF lookup failed") {
		t.Fatalf("expected SPF to resolve, got %q", results[0].Details)
	}
}
