package dns

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCheckTLSRPTMissing(t *testing.T) {
	r := NewFixtureResolver()
	got := CheckTLSRPT(context.Background(), r, NewStubHTTPClient(), "example.com")
	if got.Grade != GradeFail {
		t.Fatalf("expected fail, got %q", got.Grade)
	}
}

func TestCheckTLSRPTMailtoPasses(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_smtp._tls.example.com"] = []string{"v=TLSRPTv1; rua=mailto:tlsrpt@example.com"}
	got := CheckTLSRPT(context.Background(), r, NewStubHTTPClient(), "example.com")
	if got.Grade != GradePass {
		t.Fatalf("expected pass on mailto rua, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckTLSRPTHttpsReachable(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_smtp._tls.example.com"] = []string{"v=TLSRPTv1; rua=https://reports.example.com/tlsrpt"}
	h := NewStubHTTPClient()
	h.Heads["https://reports.example.com/tlsrpt"] = StubHeadResponse{Status: 200}
	got := CheckTLSRPT(context.Background(), r, h, "example.com")
	if got.Grade != GradePass {
		t.Fatalf("expected pass on reachable https rua, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckTLSRPTHttpsUnreachable(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_smtp._tls.example.com"] = []string{"v=TLSRPTv1; rua=https://reports.example.com/tlsrpt"}
	h := NewStubHTTPClient()
	h.Heads["https://reports.example.com/tlsrpt"] = StubHeadResponse{Err: errors.New("dial timeout")}
	got := CheckTLSRPT(context.Background(), r, h, "example.com")
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn on unreachable https rua, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckTLSRPTHttps500Warns(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_smtp._tls.example.com"] = []string{"v=TLSRPTv1; rua=https://reports.example.com/tlsrpt"}
	h := NewStubHTTPClient()
	h.Heads["https://reports.example.com/tlsrpt"] = StubHeadResponse{Status: 500}
	got := CheckTLSRPT(context.Background(), r, h, "example.com")
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn on 5xx, got %q", got.Grade)
	}
}

func TestCheckTLSRPTMissingRUA(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_smtp._tls.example.com"] = []string{"v=TLSRPTv1"}
	got := CheckTLSRPT(context.Background(), r, NewStubHTTPClient(), "example.com")
	if got.Grade != GradeFail || !strings.Contains(got.Details, "missing required `rua=`") {
		t.Fatalf("expected fail on missing rua, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckTLSRPTUnknownScheme(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_smtp._tls.example.com"] = []string{"v=TLSRPTv1; rua=ftp://reports.example.com/tlsrpt"}
	got := CheckTLSRPT(context.Background(), r, NewStubHTTPClient(), "example.com")
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn on unknown scheme, got %q", got.Grade)
	}
}

func TestCheckTLSRPTMultipleRecords(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_smtp._tls.example.com"] = []string{
		"v=TLSRPTv1; rua=mailto:a@example.com",
		"v=TLSRPTv1; rua=mailto:b@example.com",
	}
	got := CheckTLSRPT(context.Background(), r, NewStubHTTPClient(), "example.com")
	if got.Grade != GradeFail {
		t.Fatalf("expected fail on multiple records, got %q", got.Grade)
	}
}

func TestCheckTLSRPTMultipleRUAs(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_smtp._tls.example.com"] = []string{"v=TLSRPTv1; rua=mailto:a@example.com,https://reports.example.com/tlsrpt"}
	h := NewStubHTTPClient()
	h.Heads["https://reports.example.com/tlsrpt"] = StubHeadResponse{Status: 200}
	got := CheckTLSRPT(context.Background(), r, h, "example.com")
	if got.Grade != GradePass {
		t.Fatalf("expected pass with mixed rua list, got %q: %s", got.Grade, got.Details)
	}
}
