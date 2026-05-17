package dns

import (
	"context"
	"fmt"
	"strings"
)

const checkNameMTASTS = "mta_sts"

// CheckMTASTS evaluates the MTA-STS posture for domain. Two artifacts are
// required by RFC 8461:
//  1. TXT at `_mta-sts.<domain>` advertising a policy id
//  2. Policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`
//     with `mode`, `mx`, `max_age`
//
// Grading: enforce → pass, testing → warn, none → fail, missing → fail.
func CheckMTASTS(ctx context.Context, r Resolver, h HTTPClient, domain string) CheckResult {
	res := CheckResult{Name: checkNameMTASTS}

	records, err := r.LookupTXT(ctx, "_mta-sts."+domain)
	if err != nil {
		if err == ErrNoRecord {
			res.Grade = GradeFail
			res.Details = "no MTA-STS TXT record at `_mta-sts." + domain + "`"
			res.Remediation = []string{
				"Publish TXT at `_mta-sts." + domain + "` with `v=STSv1; id=<unique id>`",
				"Serve a policy file at `https://mta-sts." + domain + "/.well-known/mta-sts.txt`",
			}
			return res
		}
		res.Grade = GradeError
		res.Details = fmt.Sprintf("MTA-STS TXT lookup failed: %s", err)
		return res
	}

	var stsRecords []string
	for _, rec := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec)), "v=stsv1") {
			stsRecords = append(stsRecords, rec)
		}
	}
	if len(stsRecords) == 0 {
		res.Grade = GradeFail
		res.Details = "TXT at `_mta-sts." + domain + "` is missing `v=STSv1`"
		return res
	}
	if len(stsRecords) > 1 {
		res.Grade = GradeFail
		res.Details = fmt.Sprintf("%d MTA-STS records present (must be exactly one per RFC 8461 §3.1)", len(stsRecords))
		return res
	}
	tags := parseTagList(stsRecords[0])
	if tags["id"] == "" {
		res.Grade = GradeFail
		res.Details = "MTA-STS TXT missing `id=` tag"
		return res
	}

	url := "https://mta-sts." + domain + "/.well-known/mta-sts.txt"
	status, body, err := h.Get(ctx, url)
	if err != nil {
		res.Grade = GradeFail
		res.Details = fmt.Sprintf("policy file fetch failed (%s): %s", url, err)
		res.Remediation = []string{"Ensure `" + url + "` is reachable over HTTPS with a valid certificate"}
		return res
	}
	if status != 200 {
		res.Grade = GradeFail
		res.Details = fmt.Sprintf("policy file at %s returned HTTP %d", url, status)
		return res
	}

	policy := parseMTASTSPolicy(string(body))
	mode := strings.ToLower(policy["mode"])
	if mode == "" {
		res.Grade = GradeFail
		res.Details = "policy file missing `mode:` directive"
		return res
	}
	if policy["max_age"] == "" {
		res.Grade = GradeWarn
		res.Details = "policy file missing `max_age:` directive; defaulting clients will refresh frequently"
		return res
	}

	switch mode {
	case "enforce":
		res.Grade = GradePass
		res.Details = "mode=enforce, id=" + tags["id"]
	case "testing":
		res.Grade = GradeWarn
		res.Details = "mode=testing — failures are reported but not blocked"
		res.Remediation = []string{"Promote `mode: testing` → `mode: enforce` once TLS-RPT reports show no surprises"}
	case "none":
		res.Grade = GradeFail
		res.Details = "mode=none — MTA-STS is effectively disabled while the record exists"
		res.Remediation = []string{"Set `mode: enforce` or remove the MTA-STS record entirely"}
	default:
		res.Grade = GradeFail
		res.Details = "unknown MTA-STS mode `" + mode + "`"
	}
	return res
}

// parseMTASTSPolicy parses a `key: value` line-delimited policy file
// (RFC 8461 §3.2). Keys are lowercased; multi-value `mx:` entries collapse
// into the last seen — the M2 infra checks will need every entry, but for
// M1 we only care about `mode` and `max_age`.
func parseMTASTSPolicy(body string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		colon := strings.Index(line, ":")
		if colon < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:colon]))
		v := strings.TrimSpace(line[colon+1:])
		out[k] = v
	}
	return out
}
