package dns

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDefaultHTTPClientGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	c := DefaultHTTPClient()
	status, body, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if status != 200 {
		t.Errorf("status: %d", status)
	}
	if string(body) != "hello" {
		t.Errorf("body: %q", body)
	}
}

func TestDefaultHTTPClientHead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("expected HEAD, got %s", r.Method)
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()

	c := DefaultHTTPClient()
	status, err := c.Head(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("head: %v", err)
	}
	if status != 204 {
		t.Errorf("status: %d", status)
	}
}

func TestDefaultHTTPClientGetTimesOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c := DefaultHTTPClient()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	if _, _, err := c.Get(ctx, srv.URL); err == nil {
		t.Fatalf("expected context-timeout error")
	}
}

func TestDefaultHTTPClientGetBadURL(t *testing.T) {
	c := DefaultHTTPClient()
	if _, _, err := c.Get(context.Background(), "http://[::1"); err == nil {
		t.Fatalf("expected error from malformed URL")
	}
}

func TestDefaultHTTPClientHeadBadURL(t *testing.T) {
	c := DefaultHTTPClient()
	if _, err := c.Head(context.Background(), "http://[::1"); err == nil {
		t.Fatalf("expected error from malformed URL")
	}
}

func TestDefaultHTTPClientRedirectLimit(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always redirect back to ourselves; the client should bail at 5.
		http.Redirect(w, r, srv.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()

	c := DefaultHTTPClient()
	if _, _, err := c.Get(context.Background(), srv.URL); err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("expected redirect-limit error, got %v", err)
	}
}
