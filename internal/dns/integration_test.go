//go:build integration
// +build integration

package dns

import (
	"context"
	"testing"
	"time"
)

// These tests hit live DNS and the public internet. They are excluded from
// CI; run manually with `go test -tags=integration ./internal/dns/...`.

func TestLiveRunAllGoogle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	r := NewMiekgResolver()
	h := DefaultHTTPClient()
	results := RunAll(ctx, r, h, "google.com")
	for _, res := range results {
		t.Logf("%s\t%s\t%s", res.Name, res.Grade, res.Details)
	}
}

func TestLiveRunAllGetHiringFunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	r := NewMiekgResolver()
	h := DefaultHTTPClient()
	results := RunAll(ctx, r, h, "gethiringfunnel.com")
	for _, res := range results {
		t.Logf("%s\t%s\t%s", res.Name, res.Grade, res.Details)
	}
}

func TestLiveRunAllOutlook(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	r := NewMiekgResolver()
	h := DefaultHTTPClient()
	results := RunAll(ctx, r, h, "outlook.com")
	for _, res := range results {
		t.Logf("%s\t%s\t%s", res.Name, res.Grade, res.Details)
	}
}
