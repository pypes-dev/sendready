package dns

import (
	"context"
	"fmt"
	"strings"
)

const checkNameBIMI = "bimi"

// CheckBIMI evaluates the BIMI record at `default._bimi.<domain>`.
//
// Important contextual rule (per spec): BIMI only delivers brand visibility
// in inboxes when the domain's DMARC policy is `quarantine` or `reject`.
// If DMARC is weaker, missing BIMI is *not* a fail — it is "not yet
// applicable". The caller passes the DMARC policy in dmarcPolicy ("none",
// "quarantine", "reject", or "" if unknown).
//
// Grading:
//   - DMARC weak (none/missing) + no BIMI → pass (n/a)
//   - DMARC strict + no BIMI              → warn (missing brand-visibility win)
//   - present + logo reachable            → pass
//   - present + logo unreachable          → warn
//   - syntactically broken                → fail
func CheckBIMI(ctx context.Context, r Resolver, h HTTPClient, domain, dmarcPolicy string) CheckResult {
	res := CheckResult{Name: checkNameBIMI}
	strict := dmarcPolicy == "quarantine" || dmarcPolicy == "reject"

	records, err := r.LookupTXT(ctx, "default._bimi."+domain)
	if err != nil {
		if err == ErrNoRecord {
			if strict {
				res.Grade = GradeWarn
				res.Details = "no BIMI record — DMARC is strict, so you're leaving a brand-visibility win on the table"
				res.Remediation = []string{
					"Publish TXT at `default._bimi." + domain + "` with `v=BIMI1; l=https://.../logo.svg`",
					"Optionally pair with a VMC (`a=`) for Apple Mail, Gmail tick-mark, etc.",
				}
				return res
			}
			res.Grade = GradePass
			res.Details = "no BIMI record — not applicable until DMARC is at `quarantine` or `reject`"
			return res
		}
		res.Grade = GradeError
		res.Details = fmt.Sprintf("BIMI lookup failed: %s", err)
		return res
	}

	var bimi []string
	for _, rec := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec)), "v=bimi1") {
			bimi = append(bimi, rec)
		}
	}
	if len(bimi) == 0 {
		res.Grade = GradeFail
		res.Details = "TXT at `default._bimi." + domain + "` exists but is missing `v=BIMI1`"
		return res
	}
	tags := parseTagList(bimi[0])
	logo := tags["l"]
	if logo == "" {
		res.Grade = GradeFail
		res.Details = "BIMI record missing required `l=` (logo URL)"
		return res
	}

	status, err := h.Head(ctx, logo)
	switch {
	case err != nil:
		res.Grade = GradeWarn
		res.Details = "logo URL unreachable: " + err.Error()
		res.Remediation = []string{"Make sure `" + logo + "` is publicly fetchable as an SVG"}
	case status < 200 || status >= 400:
		res.Grade = GradeWarn
		res.Details = fmt.Sprintf("logo URL returned HTTP %d", status)
	default:
		if !strict {
			res.Grade = GradeWarn
			res.Details = "BIMI configured but DMARC is `" + dmarcPolicy + "` — receivers will ignore the logo until DMARC is `quarantine` or `reject`"
			res.Remediation = []string{"Escalate DMARC `p=` to `quarantine` or `reject` to unlock BIMI"}
			return res
		}
		res.Grade = GradePass
		notes := []string{"logo=" + logo}
		if tags["a"] != "" {
			notes = append(notes, "vmc="+tags["a"])
		}
		res.Details = strings.Join(notes, ", ")
	}
	return res
}
