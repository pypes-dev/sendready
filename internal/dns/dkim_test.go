package dns

import (
	"context"
	"strings"
	"testing"
)

// 400 chars of "A" decode to 300 zero-bytes — wider than the 270 threshold
// we use as a 2048-bit RSA heuristic.
var fake2048 = strings.Repeat("A", 400)

// 200 chars of "A" decode to 150 zero-bytes — below the threshold.
var fake1024 = strings.Repeat("A", 200)

func TestCheckDKIMMissing(t *testing.T) {
	r := NewFixtureResolver()
	got := CheckDKIM(context.Background(), r, "example.com", []string{"google", "selector1"})
	if got.Grade != GradeFail {
		t.Fatalf("expected fail when no selectors resolve, got %q", got.Grade)
	}
	if !strings.Contains(got.Details, "no DKIM records") {
		t.Fatalf("unexpected details: %q", got.Details)
	}
}

func TestCheckDKIMValidStrongKey(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["google._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=" + fake2048}

	got := CheckDKIM(context.Background(), r, "example.com", []string{"google"})
	if got.Grade != GradePass {
		t.Fatalf("expected pass on 2048-bit key, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckDKIMShortKey(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["google._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=" + fake1024}

	got := CheckDKIM(context.Background(), r, "example.com", []string{"google"})
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn on short key, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckDKIMRevokedKey(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["google._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p="}

	got := CheckDKIM(context.Background(), r, "example.com", []string{"google"})
	if got.Grade != GradeFail {
		t.Fatalf("expected fail on revoked key (p empty), got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckDKIMMalformedKey(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["google._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=!!!not-base64!!!"}

	got := CheckDKIM(context.Background(), r, "example.com", []string{"google"})
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn on bad base64, got %q", got.Grade)
	}
}

func TestCheckDKIMUnknownKeyType(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["google._domainkey.example.com"] = []string{"v=DKIM1; k=foo; p=" + fake2048}

	got := CheckDKIM(context.Background(), r, "example.com", []string{"google"})
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn on unknown key type, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckDKIMEd25519(t *testing.T) {
	r := NewFixtureResolver()
	// Ed25519 SPKI is small (~44 bytes) — we should not flag it.
	r.TXT["mail._domainkey.example.com"] = []string{"v=DKIM1; k=ed25519; p=" + strings.Repeat("B", 44)}

	got := CheckDKIM(context.Background(), r, "example.com", []string{"mail"})
	if got.Grade != GradePass {
		t.Fatalf("expected pass on ed25519, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckDKIMWorstGradeWins(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["google._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=" + fake2048} // pass
	r.TXT["selector1._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p="}         // fail

	got := CheckDKIM(context.Background(), r, "example.com", []string{"google", "selector1"})
	if got.Grade != GradeFail {
		t.Fatalf("expected worst-grade fail, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckDKIMDefaultSelectors(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["default._domainkey.example.com"] = []string{"v=DKIM1; k=rsa; p=" + fake2048}

	got := CheckDKIM(context.Background(), r, "example.com", nil)
	if got.Grade != GradePass {
		t.Fatalf("expected pass via default selector list, got %q: %s", got.Grade, got.Details)
	}
}
