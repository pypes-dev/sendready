package dns

import (
	"context"
	"fmt"
	"strings"
)

const (
	checkNameSPF = "spf"
	// spfLookupLimit is the cap from RFC 7208 §4.6.4. SPF "MUST limit the
	// number of mechanisms and modifiers that do DNS Lookups to at most 10
	// per SPF check"; exceeding it yields a permerror at receiver side.
	spfLookupLimit = 10
)

// CheckSPF evaluates the SPF record at the apex of domain.
func CheckSPF(ctx context.Context, r Resolver, domain string) CheckResult {
	res := CheckResult{Name: checkNameSPF}

	records, err := r.LookupTXT(ctx, domain)
	if err != nil {
		if err == ErrNoRecord {
			res.Grade = GradeFail
			res.Details = "no SPF record published at the domain apex"
			res.Remediation = []string{
				"Publish a TXT record at " + domain + " starting with `v=spf1`",
				"At a minimum: `v=spf1 -all` (rejects everything) or include your sender, e.g. `v=spf1 include:_spf.google.com -all`",
			}
			return res
		}
		res.Grade = GradeError
		res.Details = fmt.Sprintf("SPF lookup failed: %s", err)
		return res
	}

	var spfRecords []string
	for _, rec := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec)), "v=spf1") {
			spfRecords = append(spfRecords, rec)
		}
	}

	switch len(spfRecords) {
	case 0:
		res.Grade = GradeFail
		res.Details = "no `v=spf1` record found among the TXT records at the apex"
		res.Remediation = []string{"Add a TXT record starting with `v=spf1`"}
		return res
	case 1:
		// fall through
	default:
		res.Grade = GradeFail
		res.Details = fmt.Sprintf("%d SPF records present — receivers will reject with permerror (RFC 7208 §3.2)", len(spfRecords))
		res.Remediation = []string{"Merge into a single SPF record at the apex"}
		return res
	}

	rec := strings.TrimSpace(spfRecords[0])
	all, allFound := finalAllQualifier(rec)

	// DNS lookup count (recursive).
	lookups, lookupErr := countSPFLookups(ctx, r, rec, 0, map[string]bool{})

	switch {
	case lookupErr != nil:
		res.Grade = GradeWarn
		res.Details = fmt.Sprintf("SPF parsed, but lookup-count probe failed: %s", lookupErr)
	case lookups > spfLookupLimit:
		res.Grade = GradeFail
		res.Details = fmt.Sprintf("SPF requires %d DNS lookups; RFC 7208 caps at %d (permerror at receivers)", lookups, spfLookupLimit)
		res.Remediation = []string{
			"Flatten or remove unused `include:` mechanisms",
			"Move `a`/`mx`/`ptr` mechanisms to explicit IPs where possible",
		}
		return res
	}

	switch {
	case !allFound:
		res.Grade = GradeWarn
		res.Details = "SPF record has no terminal `all` mechanism — behaviour at receivers is undefined"
		res.Remediation = []string{"Append `-all` (strict) or `~all` (soft-fail) to the record"}
	case all == "-":
		if res.Grade == "" {
			res.Grade = GradePass
			res.Details = fmt.Sprintf("`-all` (strict), %d DNS lookups", lookups)
		}
	case all == "~":
		if res.Grade == "" {
			res.Grade = GradePass
			res.Details = fmt.Sprintf("`~all` (soft-fail), %d DNS lookups — acceptable; `-all` is stricter", lookups)
		}
	case all == "?":
		res.Grade = GradeWarn
		res.Details = "`?all` (neutral) provides no anti-spoof protection"
		res.Remediation = []string{"Change `?all` to `~all` while you monitor, then `-all` once confident"}
	case all == "+":
		res.Grade = GradeFail
		res.Details = "`+all` allows the entire internet to send as your domain"
		res.Remediation = []string{"Replace `+all` with `-all` immediately"}
	}
	return res
}

// finalAllQualifier extracts the qualifier (`+`, `-`, `~`, `?`) on the final
// `all` mechanism of an SPF record. Returns ("", false) if no `all` is
// present.
func finalAllQualifier(record string) (string, bool) {
	fields := strings.Fields(record)
	for i := len(fields) - 1; i >= 0; i-- {
		f := strings.ToLower(fields[i])
		switch f {
		case "all", "+all":
			return "+", true
		case "-all":
			return "-", true
		case "~all":
			return "~", true
		case "?all":
			return "?", true
		}
	}
	return "", false
}

// countSPFLookups walks the SPF record (and recursively any `include:` /
// `redirect=` targets) counting DNS-querying mechanisms. Per RFC 7208 §4.6.4
// the mechanisms that count are: include, a, mx, ptr, exists, plus the
// redirect modifier. `ip4`/`ip6`/`all`/`exp` do not count.
func countSPFLookups(ctx context.Context, r Resolver, record string, depth int, seen map[string]bool) (int, error) {
	// Bound recursion as a hard safety net — RFC limit is 10 but pathological
	// records can loop or fan out. 20 is generous.
	if depth > 20 {
		return spfLookupLimit + 1, nil
	}
	total := 0
	for _, raw := range strings.Fields(record) {
		f := strings.ToLower(raw)
		// strip leading qualifier
		switch {
		case strings.HasPrefix(f, "+"), strings.HasPrefix(f, "-"),
			strings.HasPrefix(f, "~"), strings.HasPrefix(f, "?"):
			f = f[1:]
		}
		switch {
		case strings.HasPrefix(f, "include:"):
			total++
			target := raw[strings.Index(raw, ":")+1:]
			if seen[strings.ToLower(target)] {
				continue
			}
			seen[strings.ToLower(target)] = true
			sub, err := r.LookupTXT(ctx, target)
			if err != nil {
				// Treat unresolvable include as 1 lookup and move on; the
				// SPF check itself isn't responsible for the cascade error.
				continue
			}
			for _, s := range sub {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "v=spf1") {
					child, err := countSPFLookups(ctx, r, s, depth+1, seen)
					if err != nil {
						return total, err
					}
					total += child
					break
				}
			}
		case strings.HasPrefix(f, "redirect="):
			total++
			target := raw[strings.Index(raw, "=")+1:]
			if seen[strings.ToLower(target)] {
				continue
			}
			seen[strings.ToLower(target)] = true
			sub, err := r.LookupTXT(ctx, target)
			if err != nil {
				continue
			}
			for _, s := range sub {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "v=spf1") {
					child, err := countSPFLookups(ctx, r, s, depth+1, seen)
					if err != nil {
						return total, err
					}
					total += child
					break
				}
			}
		case f == "a", strings.HasPrefix(f, "a:"), strings.HasPrefix(f, "a/"):
			total++
		case f == "mx", strings.HasPrefix(f, "mx:"), strings.HasPrefix(f, "mx/"):
			total++
		case f == "ptr", strings.HasPrefix(f, "ptr:"):
			total++
		case strings.HasPrefix(f, "exists:"):
			total++
		}
	}
	return total, nil
}
