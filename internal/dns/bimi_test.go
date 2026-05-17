package dns

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCheckBIMINotApplicableWeakDMARC(t *testing.T) {
	r := NewFixtureResolver()
	got := CheckBIMI(context.Background(), r, NewStubHTTPClient(), "example.com", "none")
	if got.Grade != GradePass {
		t.Fatalf("expected pass (n/a) when DMARC weak and no BIMI, got %q: %s", got.Grade, got.Details)
	}
	if !strings.Contains(got.Details, "not applicable") {
		t.Fatalf("unexpected details: %q", got.Details)
	}
}

func TestCheckBIMIMissingWithStrictDMARCWarns(t *testing.T) {
	r := NewFixtureResolver()
	got := CheckBIMI(context.Background(), r, NewStubHTTPClient(), "example.com", "reject")
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn (missing BIMI w/ strict DMARC), got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckBIMIReachableLogoPasses(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["default._bimi.example.com"] = []string{"v=BIMI1; l=https://example.com/logo.svg"}
	h := NewStubHTTPClient()
	h.Heads["https://example.com/logo.svg"] = StubHeadResponse{Status: 200}
	got := CheckBIMI(context.Background(), r, h, "example.com", "reject")
	if got.Grade != GradePass {
		t.Fatalf("expected pass on reachable logo + strict DMARC, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckBIMIUnreachableLogoWarns(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["default._bimi.example.com"] = []string{"v=BIMI1; l=https://example.com/logo.svg"}
	h := NewStubHTTPClient()
	h.Heads["https://example.com/logo.svg"] = StubHeadResponse{Err: errors.New("dial timeout")}
	got := CheckBIMI(context.Background(), r, h, "example.com", "reject")
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn on unreachable logo, got %q", got.Grade)
	}
}

func TestCheckBIMILogo404Warns(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["default._bimi.example.com"] = []string{"v=BIMI1; l=https://example.com/logo.svg"}
	h := NewStubHTTPClient()
	h.Heads["https://example.com/logo.svg"] = StubHeadResponse{Status: 404}
	got := CheckBIMI(context.Background(), r, h, "example.com", "quarantine")
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn on 404 logo, got %q", got.Grade)
	}
}

func TestCheckBIMIPresentButDMARCWeak(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["default._bimi.example.com"] = []string{"v=BIMI1; l=https://example.com/logo.svg"}
	h := NewStubHTTPClient()
	h.Heads["https://example.com/logo.svg"] = StubHeadResponse{Status: 200}
	got := CheckBIMI(context.Background(), r, h, "example.com", "none")
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn (BIMI present but DMARC weak), got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckBIMIMissingLogoFails(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["default._bimi.example.com"] = []string{"v=BIMI1"}
	got := CheckBIMI(context.Background(), r, NewStubHTTPClient(), "example.com", "reject")
	if got.Grade != GradeFail {
		t.Fatalf("expected fail on missing l=, got %q", got.Grade)
	}
}

func TestCheckBIMINoVersionTagFails(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["default._bimi.example.com"] = []string{"l=https://example.com/logo.svg"}
	got := CheckBIMI(context.Background(), r, NewStubHTTPClient(), "example.com", "reject")
	if got.Grade != GradeFail {
		t.Fatalf("expected fail (missing v=BIMI1), got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckBIMIWithVMC(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["default._bimi.example.com"] = []string{"v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem"}
	h := NewStubHTTPClient()
	h.Heads["https://example.com/logo.svg"] = StubHeadResponse{Status: 200}
	got := CheckBIMI(context.Background(), r, h, "example.com", "reject")
	if got.Grade != GradePass || !strings.Contains(got.Details, "vmc=") {
		t.Fatalf("expected pass with vmc detail, got %q: %s", got.Grade, got.Details)
	}
}
