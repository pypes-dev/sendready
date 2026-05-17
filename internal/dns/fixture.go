package dns

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// FixtureResolver is a Resolver backed by an in-memory map. It is the
// testing seam used by every check's unit tests.
//
// Keys are FQDNs *with* trailing dot stripped, lowercased. Values are the
// records that should be returned for the matching query type. A nil slice
// means "explicit no record" (ErrNoRecord); a missing key falls through to
// ErrNoRecord as well — the distinction only matters when a fixture needs
// to assert "we queried but got nothing" vs "we never queried".
type FixtureResolver struct {
	TXT map[string][]string
	MX  map[string][]string
	A   map[string][]string
	// Errors lets a fixture force a transport-level error for a given
	// "type:name" key (e.g. "txt:_dmarc.example.com"). Useful for the
	// "graceful timeout" path the spec calls out.
	Errors map[string]error
}

// NewFixtureResolver returns an empty FixtureResolver.
func NewFixtureResolver() *FixtureResolver {
	return &FixtureResolver{
		TXT:    map[string][]string{},
		MX:     map[string][]string{},
		A:      map[string][]string{},
		Errors: map[string]error{},
	}
}

// LoadFixtureFile reads a JSON fixture from disk. The format is intentionally
// permissive — see internal/dns/testdata/*.json for examples.
func LoadFixtureFile(path string) (*FixtureResolver, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load fixture %s: %w", path, err)
	}
	var raw struct {
		TXT map[string][]string `json:"txt"`
		MX  map[string][]string `json:"mx"`
		A   map[string][]string `json:"a"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("parse fixture %s: %w", path, err)
	}
	r := NewFixtureResolver()
	for k, v := range raw.TXT {
		r.TXT[strings.ToLower(k)] = v
	}
	for k, v := range raw.MX {
		r.MX[strings.ToLower(k)] = v
	}
	for k, v := range raw.A {
		r.A[strings.ToLower(k)] = v
	}
	return r, nil
}

// LookupTXT implements Resolver.
func (r *FixtureResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	key := normalizeName(name)
	if err, ok := r.Errors["txt:"+key]; ok {
		return nil, err
	}
	v, ok := r.TXT[key]
	if !ok || len(v) == 0 {
		return nil, ErrNoRecord
	}
	return v, nil
}

// LookupMX implements Resolver.
func (r *FixtureResolver) LookupMX(_ context.Context, name string) ([]string, error) {
	key := normalizeName(name)
	if err, ok := r.Errors["mx:"+key]; ok {
		return nil, err
	}
	v, ok := r.MX[key]
	if !ok || len(v) == 0 {
		return nil, ErrNoRecord
	}
	return v, nil
}

// LookupA implements Resolver.
func (r *FixtureResolver) LookupA(_ context.Context, name string) ([]string, error) {
	key := normalizeName(name)
	if err, ok := r.Errors["a:"+key]; ok {
		return nil, err
	}
	v, ok := r.A[key]
	if !ok || len(v) == 0 {
		return nil, ErrNoRecord
	}
	return v, nil
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
