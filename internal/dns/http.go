package dns

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"time"
)

// HTTPClient is the interface used by the checks that go beyond DNS
// (MTA-STS policy fetch, TLS-RPT rua probe, BIMI logo probe). Wrapping the
// stdlib client behind an interface keeps the production code free of
// stubs while letting tests inject deterministic responses.
type HTTPClient interface {
	Get(ctx context.Context, url string) (status int, body []byte, err error)
	Head(ctx context.Context, url string) (status int, err error)
}

// DefaultHTTPClient returns a production HTTPClient with a short timeout
// and bounded redirects. The MTA-STS policy is fetched over HTTPS only
// (RFC 8461 §3.3) so we do not need to lock the scheme here.
func DefaultHTTPClient() HTTPClient {
	return &stdHTTPClient{
		client: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
			CheckRedirect: func(_ *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("too many redirects")
				}
				return nil
			},
		},
	}
}

type stdHTTPClient struct {
	client *http.Client
}

func (c *stdHTTPClient) Get(ctx context.Context, url string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	// MTA-STS policies are spec-bounded to small (<64KB realistic); cap
	// generously to avoid runaway downloads if a server lies.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func (c *stdHTTPClient) Head(ctx context.Context, url string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// StubHTTPClient is a deterministic HTTPClient for tests.
type StubHTTPClient struct {
	Gets  map[string]StubGetResponse
	Heads map[string]StubHeadResponse
}

// StubGetResponse describes a canned response for HTTPClient.Get.
type StubGetResponse struct {
	Status int
	Body   string
	Err    error
}

// StubHeadResponse describes a canned response for HTTPClient.Head.
type StubHeadResponse struct {
	Status int
	Err    error
}

// NewStubHTTPClient returns an empty StubHTTPClient.
func NewStubHTTPClient() *StubHTTPClient {
	return &StubHTTPClient{
		Gets:  map[string]StubGetResponse{},
		Heads: map[string]StubHeadResponse{},
	}
}

// Get implements HTTPClient.
func (s *StubHTTPClient) Get(_ context.Context, url string) (int, []byte, error) {
	r, ok := s.Gets[url]
	if !ok {
		return 0, nil, fmt.Errorf("stub: no Get response for %s", url)
	}
	if r.Err != nil {
		return r.Status, nil, r.Err
	}
	return r.Status, []byte(r.Body), nil
}

// Head implements HTTPClient.
func (s *StubHTTPClient) Head(_ context.Context, url string) (int, error) {
	r, ok := s.Heads[url]
	if !ok {
		return 0, fmt.Errorf("stub: no Head response for %s", url)
	}
	return r.Status, r.Err
}
