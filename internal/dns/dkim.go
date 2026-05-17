package dns

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
)

const checkNameDKIM = "dkim"

// DefaultDKIMSelectors is the selector list probed when the caller does not
// supply one. It covers the common providers (Google, Office365, Mailchimp,
// SendGrid, generic) without being so broad that we balloon DNS traffic.
var DefaultDKIMSelectors = []string{
	"google",
	"selector1",
	"selector2",
	"mail",
	"default",
	"k1",
	"key1",
	"dkim",
}

// CheckDKIM probes the given selectors at <selector>._domainkey.<domain>.
// If selectors is nil, DefaultDKIMSelectors is used.
//
// Grading:
//   - No selectors resolve              → fail
//   - At least one resolves, all valid, ≥2048-bit RSA → pass
//   - Resolves but key < 2048 bits OR malformed       → warn
func CheckDKIM(ctx context.Context, r Resolver, domain string, selectors []string) CheckResult {
	if len(selectors) == 0 {
		selectors = DefaultDKIMSelectors
	}
	res := CheckResult{Name: checkNameDKIM}

	type finding struct {
		selector string
		grade    Grade
		detail   string
	}
	var found []finding

	for _, sel := range selectors {
		records, err := r.LookupTXT(ctx, sel+"._domainkey."+domain)
		if err != nil {
			continue
		}
		joined := strings.Join(records, "")
		g, d := evaluateDKIMRecord(joined)
		found = append(found, finding{selector: sel, grade: g, detail: d})
	}

	if len(found) == 0 {
		res.Grade = GradeFail
		res.Details = fmt.Sprintf("no DKIM records found for selectors: %s", strings.Join(selectors, ", "))
		res.Remediation = []string{
			"Publish a DKIM key at `<selector>._domainkey." + domain + "` for each sending service",
			"If your selector is non-standard, re-run with `--dkim-selectors=<list>` (M2)",
		}
		return res
	}

	worst := GradePass
	var details []string
	for _, f := range found {
		details = append(details, fmt.Sprintf("%s: %s (%s)", f.selector, f.grade, f.detail))
		if gradeRank(f.grade) > gradeRank(worst) {
			worst = f.grade
		}
	}
	res.Grade = worst
	res.Details = strings.Join(details, "; ")
	if worst != GradePass {
		res.Remediation = []string{
			"Rotate any RSA keys shorter than 2048 bits",
			"Drop selectors whose records are syntactically invalid",
		}
	}
	return res
}

// evaluateDKIMRecord returns a grade and human-readable detail for a single
// DKIM TXT record body. The interesting tags per RFC 6376 are:
//
//	v=DKIM1   (optional, default is DKIM1)
//	k=rsa     (key type; ed25519 is also legal)
//	p=<base64> (public key; empty means revoked)
func evaluateDKIMRecord(rec string) (Grade, string) {
	rec = strings.TrimSpace(rec)
	if rec == "" {
		return GradeWarn, "empty record"
	}
	tags := parseTagList(rec)
	if v, ok := tags["v"]; ok && !strings.EqualFold(v, "DKIM1") {
		return GradeWarn, "unexpected v= value `" + v + "`"
	}
	kind := strings.ToLower(tags["k"])
	if kind == "" {
		kind = "rsa"
	}
	if kind != "rsa" && kind != "ed25519" {
		return GradeWarn, "unknown key type `" + kind + "`"
	}
	p, ok := tags["p"]
	if !ok || strings.TrimSpace(p) == "" {
		return GradeFail, "revoked or missing public key (`p=`)"
	}
	keyBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p))
	if err != nil {
		return GradeWarn, "public key is not valid base64"
	}
	if kind == "rsa" {
		// A DER-encoded RSA SubjectPublicKeyInfo for a 1024-bit key is
		// typically ~162 bytes; for 2048-bit it is ~294 bytes. Use 270 as
		// the threshold — anything smaller is definitely sub-2048.
		if len(keyBytes) < 270 {
			return GradeWarn, fmt.Sprintf("RSA key looks shorter than 2048 bits (%d-byte SPKI)", len(keyBytes))
		}
	}
	return GradePass, kind + " key, " + fmt.Sprintf("%d-byte SPKI", len(keyBytes))
}

// parseTagList parses the "k=v; k=v" tag list common to DKIM, DMARC, BIMI,
// MTA-STS, TLS-RPT records. Whitespace around keys and values is trimmed;
// keys are lowercased.
func parseTagList(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.Index(part, "=")
		if eq < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(part[:eq]))
		v := strings.TrimSpace(part[eq+1:])
		out[k] = v
	}
	return out
}

func gradeRank(g Grade) int {
	switch g {
	case GradePass:
		return 0
	case GradeWarn:
		return 1
	case GradeFail:
		return 2
	case GradeError:
		return 3
	}
	return 0
}
