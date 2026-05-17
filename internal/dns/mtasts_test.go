package dns

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCheckMTASTSMissingTXT(t *testing.T) {
	r := NewFixtureResolver()
	h := NewStubHTTPClient()
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradeFail {
		t.Fatalf("expected fail when TXT missing, got %q", got.Grade)
	}
}

func TestCheckMTASTSTXTMissingID(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_mta-sts.example.com"] = []string{"v=STSv1"}
	h := NewStubHTTPClient()
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradeFail || !strings.Contains(got.Details, "missing `id=`") {
		t.Fatalf("expected fail w/ missing id, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckMTASTSMultipleRecords(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_mta-sts.example.com"] = []string{"v=STSv1; id=20260101", "v=STSv1; id=20260102"}
	h := NewStubHTTPClient()
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradeFail || !strings.Contains(got.Details, "exactly one") {
		t.Fatalf("expected fail on duplicate records, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckMTASTSPolicyFetchFails(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_mta-sts.example.com"] = []string{"v=STSv1; id=20260101"}
	h := NewStubHTTPClient()
	h.Gets["https://mta-sts.example.com/.well-known/mta-sts.txt"] = StubGetResponse{Err: errors.New("dial timeout")}
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradeFail || !strings.Contains(got.Details, "policy file fetch failed") {
		t.Fatalf("expected fail on fetch error, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckMTASTSEnforcePasses(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_mta-sts.example.com"] = []string{"v=STSv1; id=20260101"}
	h := NewStubHTTPClient()
	h.Gets["https://mta-sts.example.com/.well-known/mta-sts.txt"] = StubGetResponse{
		Status: 200,
		Body: "version: STSv1\n" +
			"mode: enforce\n" +
			"mx: aspmx.l.google.com\n" +
			"max_age: 604800\n",
	}
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradePass {
		t.Fatalf("expected pass, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckMTASTSTestingWarns(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_mta-sts.example.com"] = []string{"v=STSv1; id=20260101"}
	h := NewStubHTTPClient()
	h.Gets["https://mta-sts.example.com/.well-known/mta-sts.txt"] = StubGetResponse{
		Status: 200,
		Body:   "version: STSv1\nmode: testing\nmx: aspmx.l.google.com\nmax_age: 604800\n",
	}
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn for testing mode, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckMTASTSNoneFails(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_mta-sts.example.com"] = []string{"v=STSv1; id=20260101"}
	h := NewStubHTTPClient()
	h.Gets["https://mta-sts.example.com/.well-known/mta-sts.txt"] = StubGetResponse{
		Status: 200,
		Body:   "version: STSv1\nmode: none\nmax_age: 604800\n",
	}
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradeFail {
		t.Fatalf("expected fail for mode=none, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckMTASTSPolicy404(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_mta-sts.example.com"] = []string{"v=STSv1; id=20260101"}
	h := NewStubHTTPClient()
	h.Gets["https://mta-sts.example.com/.well-known/mta-sts.txt"] = StubGetResponse{Status: 404, Body: "not found"}
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradeFail || !strings.Contains(got.Details, "HTTP 404") {
		t.Fatalf("expected fail on 404, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckMTASTSPolicyMissingMode(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_mta-sts.example.com"] = []string{"v=STSv1; id=20260101"}
	h := NewStubHTTPClient()
	h.Gets["https://mta-sts.example.com/.well-known/mta-sts.txt"] = StubGetResponse{
		Status: 200,
		Body:   "version: STSv1\nmx: a.example.com\nmax_age: 604800\n",
	}
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradeFail || !strings.Contains(got.Details, "`mode:`") {
		t.Fatalf("expected fail on missing mode, got %q: %s", got.Grade, got.Details)
	}
}

func TestCheckMTASTSPolicyMissingMaxAgeWarns(t *testing.T) {
	r := NewFixtureResolver()
	r.TXT["_mta-sts.example.com"] = []string{"v=STSv1; id=20260101"}
	h := NewStubHTTPClient()
	h.Gets["https://mta-sts.example.com/.well-known/mta-sts.txt"] = StubGetResponse{
		Status: 200,
		Body:   "version: STSv1\nmode: enforce\nmx: a.example.com\n",
	}
	got := CheckMTASTS(context.Background(), r, h, "example.com")
	if got.Grade != GradeWarn {
		t.Fatalf("expected warn on missing max_age, got %q: %s", got.Grade, got.Details)
	}
}

func TestParseMTASTSPolicyIgnoresComments(t *testing.T) {
	got := parseMTASTSPolicy("# comment\n\nmode: enforce\nmx: a.example.com\n")
	if got["mode"] != "enforce" {
		t.Fatalf("unexpected: %#v", got)
	}
}
