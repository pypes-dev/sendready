// Package dns implements DNS-based email-authentication checks for the
// sendready CLI. Each check fetches one or more records (or the matching
// well-known HTTP resource) and grades the result.
package dns

// Grade is the per-check outcome. We keep the surface intentionally narrow
// in M1 — the report-card mapping to A–F happens in M2.
type Grade string

const (
	// GradePass — fully conformant with current best practice.
	GradePass Grade = "pass"
	// GradeWarn — record exists but is misconfigured or suboptimal.
	GradeWarn Grade = "warn"
	// GradeFail — record is missing, broken, or actively harmful.
	GradeFail Grade = "fail"
	// GradeError — the check could not be evaluated (timeout, network, etc.).
	// Per spec, DNS failures are pass-through, not retried, and surface as
	// "needs investigation" to the user.
	GradeError Grade = "error"
)

// CheckResult is the contract every check returns.
type CheckResult struct {
	Name        string   `json:"name"`
	Grade       Grade    `json:"grade"`
	Details     string   `json:"details"`
	Remediation []string `json:"remediation,omitempty"`
}
