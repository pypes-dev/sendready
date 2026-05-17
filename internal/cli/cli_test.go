package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	sendreadydns "github.com/pypes-dev/sendready/internal/dns"
)

func TestRenderResultsJSON(t *testing.T) {
	results := []sendreadydns.CheckResult{
		{Name: "spf", Grade: sendreadydns.GradePass, Details: "-all"},
		{Name: "dmarc", Grade: sendreadydns.GradeFail, Details: "missing", Remediation: []string{"add a record"}},
	}
	var buf bytes.Buffer
	if err := RenderResults(&buf, results, true); err != nil {
		t.Fatalf("render json: %v", err)
	}
	var decoded []sendreadydns.CheckResult
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("decode emitted json: %v\n%s", err, buf.String())
	}
	if len(decoded) != 2 || decoded[0].Name != "spf" || decoded[1].Grade != sendreadydns.GradeFail {
		t.Fatalf("unexpected decoded results: %#v", decoded)
	}
}

func TestRenderResultsText(t *testing.T) {
	results := []sendreadydns.CheckResult{
		{Name: "spf", Grade: sendreadydns.GradePass, Details: "-all"},
		{Name: "dmarc", Grade: sendreadydns.GradeFail, Details: "missing", Remediation: []string{"add a record"}},
	}
	var buf bytes.Buffer
	if err := RenderResults(&buf, results, false); err != nil {
		t.Fatalf("render text: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"spf", "pass", "-all", "dmarc", "fail", "missing", "add a record"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func TestCheckCmdRequiresDomain(t *testing.T) {
	cmd := NewRootCmd()
	cmd.SetArgs([]string{"check"})
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	if err := cmd.Execute(); err == nil {
		t.Fatalf("expected error when domain is missing")
	}
}

func TestRootCmdHasCheckSubcommand(t *testing.T) {
	root := NewRootCmd()
	var found bool
	for _, c := range root.Commands() {
		if c.Name() == "check" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("root command is missing `check` subcommand")
	}
}
