package dns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	miekg "github.com/miekg/dns"
)

// Resolver abstracts the DNS lookups the check modules need. The default
// production implementation uses github.com/miekg/dns so that SERVFAIL and
// NXDOMAIN can be distinguished (the stdlib net.Resolver collapses both into
// a generic *net.DNSError, which loses useful signal for remediation hints).
//
// Tests use FixtureResolver to avoid network I/O.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]string, error)
	LookupA(ctx context.Context, name string) ([]string, error)
}

// ErrNoRecord is returned when the authoritative server responds with
// NXDOMAIN or NOERROR + empty answer for the requested type. Check modules
// treat this as "record absent" rather than "lookup failed".
var ErrNoRecord = errors.New("dns: no record")

// MiekgResolver is the default Resolver implementation, backed by
// github.com/miekg/dns.
type MiekgResolver struct {
	// Servers is the list of "host:port" recursive resolvers to try in
	// order. If empty, DefaultServers is used.
	Servers []string
	// Timeout per query. Zero falls back to 5s.
	Timeout time.Duration
}

// DefaultServers is the resolver list used when MiekgResolver.Servers is
// empty. We default to Cloudflare and Google for predictable behaviour
// across operator environments; sendready is a diagnostic, not a delivery
// path, so we deliberately do not respect /etc/resolv.conf.
var DefaultServers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// NewMiekgResolver returns a MiekgResolver with sensible defaults.
func NewMiekgResolver() *MiekgResolver {
	return &MiekgResolver{
		Servers: append([]string{}, DefaultServers...),
		Timeout: 5 * time.Second,
	}
}

// LookupTXT implements Resolver.
func (r *MiekgResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	msg, err := r.exchange(ctx, name, miekg.TypeTXT)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range msg.Answer {
		if t, ok := rr.(*miekg.TXT); ok {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	if len(out) == 0 {
		return nil, ErrNoRecord
	}
	return out, nil
}

// LookupMX implements Resolver. Returns mailserver hostnames (no priority
// for M1; M2's infra checks will need the full record).
func (r *MiekgResolver) LookupMX(ctx context.Context, name string) ([]string, error) {
	msg, err := r.exchange(ctx, name, miekg.TypeMX)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range msg.Answer {
		if mx, ok := rr.(*miekg.MX); ok {
			out = append(out, strings.TrimSuffix(mx.Mx, "."))
		}
	}
	if len(out) == 0 {
		return nil, ErrNoRecord
	}
	return out, nil
}

// LookupA implements Resolver.
func (r *MiekgResolver) LookupA(ctx context.Context, name string) ([]string, error) {
	msg, err := r.exchange(ctx, name, miekg.TypeA)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range msg.Answer {
		if a, ok := rr.(*miekg.A); ok {
			out = append(out, a.A.String())
		}
	}
	if len(out) == 0 {
		return nil, ErrNoRecord
	}
	return out, nil
}

func (r *MiekgResolver) exchange(ctx context.Context, name string, qtype uint16) (*miekg.Msg, error) {
	servers := r.Servers
	if len(servers) == 0 {
		servers = DefaultServers
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	c := &miekg.Client{Net: "udp", Timeout: timeout}
	m := new(miekg.Msg)
	m.SetQuestion(miekg.Fqdn(name), qtype)
	m.RecursionDesired = true

	var lastErr error
	for _, srv := range servers {
		callCtx, cancel := context.WithTimeout(ctx, timeout)
		in, _, err := c.ExchangeContext(callCtx, m, srv)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		switch in.Rcode {
		case miekg.RcodeSuccess:
			if len(in.Answer) == 0 {
				return nil, ErrNoRecord
			}
			return in, nil
		case miekg.RcodeNameError:
			return nil, ErrNoRecord
		default:
			lastErr = fmt.Errorf("dns: rcode %s for %s", miekg.RcodeToString[in.Rcode], name)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("dns: no servers reachable")
	}
	return nil, lastErr
}
