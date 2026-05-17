package dns

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

const checkNameDMARC = "dmarc"

// CheckDMARC evaluates the DMARC record at _dmarc.<domain>.
//
// Grading:
//   - missing                    → fail
//   - p=none                     → warn (monitor-only)
//   - p=quarantine               → pass
//   - p=reject                   → pass
//   - missing rua= or pct<100    → warn
//   - syntactically broken       → fail
func CheckDMARC(ctx context.Context, r Resolver, domain string) CheckResult {
	res := CheckResult{Name: checkNameDMARC}

	records, err := r.LookupTXT(ctx, "_dmarc."+domain)
	if err != nil {
		if err == ErrNoRecord {
			res.Grade = GradeFail
			res.Details = "no DMARC record at `_dmarc." + domain + "`"
			res.Remediation = []string{
				"Publish a TXT record at `_dmarc." + domain + "` with `v=DMARC1; p=none; rua=mailto:dmarc@" + domain + "`",
				"Once aggregate reports look clean, escalate p= to `quarantine` then `reject`",
			}
			return res
		}
		res.Grade = GradeError
		res.Details = fmt.Sprintf("DMARC lookup failed: %s", err)
		return res
	}

	var dmarcs []string
	for _, rec := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec)), "v=dmarc1") {
			dmarcs = append(dmarcs, rec)
		}
	}
	if len(dmarcs) == 0 {
		res.Grade = GradeFail
		res.Details = "TXT records at `_dmarc." + domain + "` exist but none start with `v=DMARC1`"
		return res
	}
	if len(dmarcs) > 1 {
		res.Grade = GradeFail
		res.Details = fmt.Sprintf("%d DMARC records present (receivers will ignore all per RFC 7489 §6.6.3)", len(dmarcs))
		res.Remediation = []string{"Collapse into a single DMARC record"}
		return res
	}

	tags := parseTagList(dmarcs[0])
	policy := strings.ToLower(tags["p"])
	if policy == "" {
		res.Grade = GradeFail
		res.Details = "DMARC record missing required `p=` tag"
		return res
	}

	rua := tags["rua"]
	pct := tags["pct"]
	adkim := strings.ToLower(tags["adkim"])
	aspf := strings.ToLower(tags["aspf"])

	var notes []string
	notes = append(notes, "p="+policy)
	if adkim == "s" || aspf == "s" {
		notes = append(notes, "strict alignment")
	}
	if rua == "" {
		notes = append(notes, "no `rua=` (aggregate reports disabled)")
	}
	if pct != "" {
		if n, err := strconv.Atoi(pct); err == nil && n < 100 {
			notes = append(notes, fmt.Sprintf("pct=%d (policy applied to fraction of mail)", n))
		}
	}

	grade := GradePass
	var remediation []string
	switch policy {
	case "reject":
		// best case
	case "quarantine":
		// pass
	case "none":
		grade = GradeWarn
		remediation = append(remediation, "Escalate `p=none` → `p=quarantine` → `p=reject` once reports look clean")
	default:
		res.Grade = GradeFail
		res.Details = "DMARC `p=" + policy + "` is not one of none/quarantine/reject"
		return res
	}

	if rua == "" && grade == GradePass {
		grade = GradeWarn
		remediation = append(remediation, "Add `rua=mailto:dmarc@"+domain+"` to receive aggregate reports")
	}
	if pct != "" {
		if n, err := strconv.Atoi(pct); err == nil && n < 100 && grade == GradePass {
			grade = GradeWarn
			remediation = append(remediation, "Raise `pct=` to 100 once you trust the policy")
		}
	}

	res.Grade = grade
	res.Details = strings.Join(notes, ", ")
	res.Remediation = remediation
	return res
}
