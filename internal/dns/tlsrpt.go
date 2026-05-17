package dns

import (
	"context"
	"fmt"
	"strings"
)

const checkNameTLSRPT = "tls_rpt"

// CheckTLSRPT evaluates the TLS-RPT record at `_smtp._tls.<domain>`
// (RFC 8460). The record advertises where TLS negotiation failure reports
// should be sent.
//
// Grading:
//   - missing                         → fail
//   - present, mailto: rua            → pass
//   - present, https: rua, reachable  → pass
//   - present, https: rua, unreachable → warn
//   - syntactically broken            → fail
func CheckTLSRPT(ctx context.Context, r Resolver, h HTTPClient, domain string) CheckResult {
	res := CheckResult{Name: checkNameTLSRPT}

	records, err := r.LookupTXT(ctx, "_smtp._tls."+domain)
	if err != nil {
		if err == ErrNoRecord {
			res.Grade = GradeFail
			res.Details = "no TLS-RPT record at `_smtp._tls." + domain + "`"
			res.Remediation = []string{
				"Publish TXT at `_smtp._tls." + domain + "` with `v=TLSRPTv1; rua=mailto:tlsrpt@" + domain + "`",
			}
			return res
		}
		res.Grade = GradeError
		res.Details = fmt.Sprintf("TLS-RPT lookup failed: %s", err)
		return res
	}

	var tlsrpt []string
	for _, rec := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec)), "v=tlsrptv1") {
			tlsrpt = append(tlsrpt, rec)
		}
	}
	if len(tlsrpt) == 0 {
		res.Grade = GradeFail
		res.Details = "TXT at `_smtp._tls." + domain + "` missing `v=TLSRPTv1`"
		return res
	}
	if len(tlsrpt) > 1 {
		res.Grade = GradeFail
		res.Details = fmt.Sprintf("%d TLS-RPT records present (must be exactly one)", len(tlsrpt))
		return res
	}

	tags := parseTagList(tlsrpt[0])
	rua := tags["rua"]
	if rua == "" {
		res.Grade = GradeFail
		res.Details = "TLS-RPT record missing required `rua=` tag"
		return res
	}

	// rua may contain multiple URIs separated by `,`
	uris := strings.Split(rua, ",")
	var notes []string
	worst := GradePass
	for _, u := range uris {
		u = strings.TrimSpace(u)
		switch {
		case strings.HasPrefix(strings.ToLower(u), "mailto:"):
			notes = append(notes, u+" (mailto)")
		case strings.HasPrefix(strings.ToLower(u), "https://"):
			status, err := h.Head(ctx, u)
			if err != nil {
				notes = append(notes, u+" (https: unreachable — "+err.Error()+")")
				if gradeRank(GradeWarn) > gradeRank(worst) {
					worst = GradeWarn
				}
				continue
			}
			if status >= 200 && status < 400 {
				notes = append(notes, fmt.Sprintf("%s (https: %d)", u, status))
			} else {
				notes = append(notes, fmt.Sprintf("%s (https: %d)", u, status))
				if gradeRank(GradeWarn) > gradeRank(worst) {
					worst = GradeWarn
				}
			}
		default:
			notes = append(notes, u+" (unknown scheme)")
			if gradeRank(GradeWarn) > gradeRank(worst) {
				worst = GradeWarn
			}
		}
	}

	res.Grade = worst
	res.Details = strings.Join(notes, "; ")
	if worst != GradePass {
		res.Remediation = []string{"Ensure every `rua=` endpoint is reachable; prefer `mailto:` for simplicity"}
	}
	return res
}
