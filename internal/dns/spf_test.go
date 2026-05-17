package dns

import (
	"context"
	"strings"
	"testing"
)

func TestCheckSPF(t *testing.T) {
	tests := []struct {
		name      string
		txt       map[string][]string
		wantGrade Grade
		wantSub   string // substring required in details
	}{
		{
			name:      "missing",
			txt:       nil,
			wantGrade: GradeFail,
			wantSub:   "no SPF",
		},
		{
			name:      "minus-all is pass",
			txt:       map[string][]string{"example.com": {"v=spf1 include:_spf.google.com -all"}},
			wantGrade: GradePass,
			wantSub:   "-all",
		},
		{
			name:      "tilde-all is pass",
			txt:       map[string][]string{"example.com": {"v=spf1 ~all"}},
			wantGrade: GradePass,
			wantSub:   "~all",
		},
		{
			name:      "question-all warns",
			txt:       map[string][]string{"example.com": {"v=spf1 ?all"}},
			wantGrade: GradeWarn,
			wantSub:   "?all",
		},
		{
			name:      "plus-all fails",
			txt:       map[string][]string{"example.com": {"v=spf1 +all"}},
			wantGrade: GradeFail,
			wantSub:   "+all",
		},
		{
			name:      "no all warns",
			txt:       map[string][]string{"example.com": {"v=spf1 ip4:1.2.3.4"}},
			wantGrade: GradeWarn,
			wantSub:   "no terminal",
		},
		{
			name: "multiple SPF records is permerror",
			txt: map[string][]string{
				"example.com": {"v=spf1 -all", "v=spf1 ip4:1.2.3.4 -all"},
			},
			wantGrade: GradeFail,
			wantSub:   "2 SPF",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := NewFixtureResolver()
			for k, v := range tc.txt {
				r.TXT[k] = v
			}
			got := CheckSPF(context.Background(), r, "example.com")
			if got.Grade != tc.wantGrade {
				t.Fatalf("grade: got %q, want %q (details=%q)", got.Grade, tc.wantGrade, got.Details)
			}
			if tc.wantSub != "" && !strings.Contains(got.Details, tc.wantSub) {
				t.Fatalf("details %q missing substring %q", got.Details, tc.wantSub)
			}
		})
	}
}

func TestCheckSPFLookupLimit(t *testing.T) {
	r := NewFixtureResolver()
	// Apex has 11 include: mechanisms, each pointing to a TXT with no
	// further includes. Should exceed the 10-lookup cap.
	includes := []string{}
	for i := 0; i < 11; i++ {
		includes = append(includes, "include:inc"+string(rune('a'+i))+".example.com")
		r.TXT["inc"+string(rune('a'+i))+".example.com"] = []string{"v=spf1 -all"}
	}
	r.TXT["example.com"] = []string{"v=spf1 " + strings.Join(includes, " ") + " -all"}

	got := CheckSPF(context.Background(), r, "example.com")
	if got.Grade != GradeFail {
		t.Fatalf("expected fail (too many lookups), got %q: %s", got.Grade, got.Details)
	}
	if !strings.Contains(got.Details, "DNS lookups") {
		t.Fatalf("expected lookups-count detail, got %q", got.Details)
	}
}

func TestCheckSPFRecursiveIncludes(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["example.com"] = []string{"v=spf1 include:wrap.example.com -all"}
	r.TXT["wrap.example.com"] = []string{"v=spf1 include:inner.example.com -all"}
	r.TXT["inner.example.com"] = []string{"v=spf1 ip4:1.2.3.4 -all"}

	got := CheckSPF(context.Background(), r, "example.com")
	if got.Grade != GradePass {
		t.Fatalf("expected pass on nested includes, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckSPFLookupError(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["example.com"] = nil // present but empty triggers ErrNoRecord
	got := CheckSPF(context.Background(), r, "example.com")
	if got.Grade != GradeFail {
		t.Fatalf("expected fail on no record, got %q", got.Grade)
	}
}

func TestFinalAllQualifierMissing(t *testing.T) {
	if q, ok := finalAllQualifier("v=spf1 ip4:1.2.3.4"); ok {
		t.Fatalf("expected no qualifier, got %q", q)
	}
}
