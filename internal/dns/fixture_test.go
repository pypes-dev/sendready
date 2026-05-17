package dns

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestFixtureResolverLookupTXT(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["example.com"] = []string{"v=spf1 -all"}

	ctx := context.Background()

	got, err := r.LookupTXT(ctx, "example.com")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(got) != 1 || got[0] != "v=spf1 -all" {
		t.Fatalf("unexpected records: %#v", got)
	}

	// Lookup is case-insensitive and trailing-dot insensitive.
	got2, err := r.LookupTXT(ctx, "Example.com.")
	if err != nil {
		t.Fatalf("unexpected err on normalized lookup: %v", err)
	}
	if len(got2) != 1 {
		t.Fatalf("normalized lookup mismatch: %#v", got2)
	}

	if _, err := r.LookupTXT(ctx, "missing.example.com"); err != ErrNoRecord {
		t.Fatalf("expected ErrNoRecord, got %v", err)
	}
}

func TestFixtureResolverInjectsErrors(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["example.com"] = []string{"v=spf1 -all"}
	want := errors.New("simulated network failure")
	r.Errors["txt:example.com"] = want

	if _, err := r.LookupTXT(context.Background(), "example.com"); err != want {
		t.Fatalf("expected injected error, got %v", err)
	}
}

func TestLoadFixtureFile(t *testing.T) {
	path := filepath.Join("testdata", "gethiringfunnel_good.json")
	r, err := LoadFixtureFile(path)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	if _, err := r.LookupTXT(context.Background(), "gethiringfunnel.com"); err != nil {
		t.Fatalf("expected SPF record in fixture, got %v", err)
	}
}

func TestParseTagList(t *testing.T) {
	tags := parseTagList("v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100")
	for k, want := range map[string]string{
		"v":   "DMARC1",
		"p":   "reject",
		"rua": "mailto:dmarc@example.com",
		"pct": "100",
	} {
		if got := tags[k]; got != want {
			t.Errorf("tag %q: got %q, want %q", k, got, want)
		}
	}
}

func TestGradeRankOrdering(t *testing.T) {
	if !(gradeRank(GradePass) < gradeRank(GradeWarn) &&
		gradeRank(GradeWarn) < gradeRank(GradeFail) &&
		gradeRank(GradeFail) < gradeRank(GradeError)) {
		t.Fatalf("grade ranks out of order")
	}
}
