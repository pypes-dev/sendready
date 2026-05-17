package dns

import (
	"context"
	"strings"
	"testing"
)

func TestCheckDMARC(t *testing.T) {
	tests := []struct {
		name      string
		txt       map[string][]string
		wantGrade Grade
		wantSub   string
	}{
		{
			name:      "missing",
			txt:       nil,
			wantGrade: GradeFail,
			wantSub:   "no DMARC",
		},
		{
			name:      "p=none warns",
			txt:       map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=none; rua=mailto:dmarc@example.com"}},
			wantGrade: GradeWarn,
			wantSub:   "p=none",
		},
		{
			name:      "p=quarantine passes",
			txt:       map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"}},
			wantGrade: GradePass,
			wantSub:   "p=quarantine",
		},
		{
			name:      "p=reject passes",
			txt:       map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"}},
			wantGrade: GradePass,
			wantSub:   "p=reject",
		},
		{
			name:      "p=reject with no rua warns",
			txt:       map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject"}},
			wantGrade: GradeWarn,
			wantSub:   "no `rua=`",
		},
		{
			name:      "p=quarantine with pct<100 warns",
			txt:       map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com; pct=50"}},
			wantGrade: GradeWarn,
			wantSub:   "pct=50",
		},
		{
			name: "two DMARC records is fail",
			txt: map[string][]string{"_dmarc.example.com": {
				"v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
				"v=DMARC1; p=none",
			}},
			wantGrade: GradeFail,
			wantSub:   "2 DMARC",
		},
		{
			name:      "missing p tag fails",
			txt:       map[string][]string{"_dmarc.example.com": {"v=DMARC1; rua=mailto:dmarc@example.com"}},
			wantGrade: GradeFail,
			wantSub:   "missing required `p=`",
		},
		{
			name:      "unknown p value fails",
			txt:       map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=allowall"}},
			wantGrade: GradeFail,
			wantSub:   "not one of",
		},
		{
			name:      "non-DMARC TXT at _dmarc fails",
			txt:       map[string][]string{"_dmarc.example.com": {"this is not dmarc"}},
			wantGrade: GradeFail,
			wantSub:   "none start with",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := NewFixtureResolver()
			for k, v := range tc.txt {
				r.TXT[k] = v
			}
			got := CheckDMARC(context.Background(), r, "example.com")
			if got.Grade != tc.wantGrade {
				t.Fatalf("grade: got %q, want %q (details=%q)", got.Grade, tc.wantGrade, got.Details)
			}
			if tc.wantSub != "" && !strings.Contains(got.Details, tc.wantSub) {
				t.Fatalf("details %q missing substring %q", got.Details, tc.wantSub)
			}
		})
	}
}

func TestCheckDMARCStrictAlignmentNoted(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_dmarc.example.com"] = []string{"v=DMARC1; p=reject; rua=mailto:dmarc@example.com; adkim=s; aspf=s"}
	got := CheckDMARC(context.Background(), r, "example.com")
	if got.Grade != GradePass {
		t.Fatalf("expected pass, got %q", got.Grade)
	}
	if !strings.Contains(got.Details, "strict alignment") {
		t.Fatalf("expected strict-alignment note, got %q", got.Details)
	}
}
