package dns

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	miekg "github.com/miekg/dns"
)

// startTestDNSServer spins up a UDP miekg/dns server on a random localhost
// port and returns its "host:port" address plus a teardown closure.
func startTestDNSServer(t *testing.T, handler miekg.HandlerFunc) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &miekg.Server{PacketConn: pc, Handler: handler}
	done := make(chan struct{})
	go func() {
		_ = srv.ActivateAndServe()
		close(done)
	}()
	return pc.LocalAddr().String(), func() {
		_ = srv.Shutdown()
		<-done
	}
}

func TestMiekgResolverLookupTXT(t *testing.T) {
	addr, stop := startTestDNSServer(t, func(w miekg.ResponseWriter, req *miekg.Msg) {
		m := new(miekg.Msg)
		m.SetReply(req)
		switch req.Question[0].Qtype {
		case miekg.TypeTXT:
			rr := &miekg.TXT{
				Hdr: miekg.RR_Header{Name: req.Question[0].Name, Rrtype: miekg.TypeTXT, Class: miekg.ClassINET, Ttl: 60},
				Txt: []string{"v=spf1 -all"},
			}
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	defer stop()

	r := &MiekgResolver{Servers: []string{addr}, Timeout: 2 * time.Second}
	got, err := r.LookupTXT(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if len(got) != 1 || got[0] != "v=spf1 -all" {
		t.Fatalf("unexpected: %#v", got)
	}
}

func TestMiekgResolverLookupMX(t *testing.T) {
	addr, stop := startTestDNSServer(t, func(w miekg.ResponseWriter, req *miekg.Msg) {
		m := new(miekg.Msg)
		m.SetReply(req)
		if req.Question[0].Qtype == miekg.TypeMX {
			rr := &miekg.MX{
				Hdr:        miekg.RR_Header{Name: req.Question[0].Name, Rrtype: miekg.TypeMX, Class: miekg.ClassINET, Ttl: 60},
				Preference: 10, Mx: "mail.example.com.",
			}
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	defer stop()

	r := &MiekgResolver{Servers: []string{addr}, Timeout: 2 * time.Second}
	got, err := r.LookupMX(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if len(got) != 1 || got[0] != "mail.example.com" {
		t.Fatalf("unexpected: %#v", got)
	}
}

func TestMiekgResolverLookupA(t *testing.T) {
	addr, stop := startTestDNSServer(t, func(w miekg.ResponseWriter, req *miekg.Msg) {
		m := new(miekg.Msg)
		m.SetReply(req)
		if req.Question[0].Qtype == miekg.TypeA {
			rr := &miekg.A{
				Hdr: miekg.RR_Header{Name: req.Question[0].Name, Rrtype: miekg.TypeA, Class: miekg.ClassINET, Ttl: 60},
				A:   net.ParseIP("1.2.3.4"),
			}
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	defer stop()

	r := &MiekgResolver{Servers: []string{addr}, Timeout: 2 * time.Second}
	got, err := r.LookupA(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if len(got) != 1 || got[0] != "1.2.3.4" {
		t.Fatalf("unexpected: %#v", got)
	}
}

func TestMiekgResolverNXDOMAIN(t *testing.T) {
	addr, stop := startTestDNSServer(t, func(w miekg.ResponseWriter, req *miekg.Msg) {
		m := new(miekg.Msg)
		m.SetReply(req)
		m.Rcode = miekg.RcodeNameError
		_ = w.WriteMsg(m)
	})
	defer stop()

	r := &MiekgResolver{Servers: []string{addr}, Timeout: 2 * time.Second}
	if _, err := r.LookupTXT(context.Background(), "missing.example"); err != ErrNoRecord {
		t.Fatalf("expected ErrNoRecord, got %v", err)
	}
}

func TestMiekgResolverEmptyAnswer(t *testing.T) {
	addr, stop := startTestDNSServer(t, func(w miekg.ResponseWriter, req *miekg.Msg) {
		m := new(miekg.Msg)
		m.SetReply(req)
		_ = w.WriteMsg(m)
	})
	defer stop()

	r := &MiekgResolver{Servers: []string{addr}, Timeout: 2 * time.Second}
	if _, err := r.LookupMX(context.Background(), "no-mx.example"); err != ErrNoRecord {
		t.Fatalf("expected ErrNoRecord, got %v", err)
	}
}

func TestMiekgResolverServerError(t *testing.T) {
	addr, stop := startTestDNSServer(t, func(w miekg.ResponseWriter, req *miekg.Msg) {
		m := new(miekg.Msg)
		m.SetReply(req)
		m.Rcode = miekg.RcodeServerFailure
		_ = w.WriteMsg(m)
	})
	defer stop()

	r := &MiekgResolver{Servers: []string{addr}, Timeout: 2 * time.Second}
	if _, err := r.LookupTXT(context.Background(), "broken.example"); err == nil ||
		!strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("expected SERVFAIL error, got %v", err)
	}
}

func TestMiekgResolverNoServers(t *testing.T) {
	r := &MiekgResolver{Servers: []string{"127.0.0.1:1"}, Timeout: 100 * time.Millisecond}
	if _, err := r.LookupTXT(context.Background(), "example.com"); err == nil {
		t.Fatalf("expected unreachable-server error")
	}
}

func TestNewMiekgResolverDefaults(t *testing.T) {
	r := NewMiekgResolver()
	if len(r.Servers) == 0 {
		t.Fatalf("expected default servers")
	}
	if r.Timeout <= 0 {
		t.Fatalf("expected default timeout")
	}
}

func TestFixtureResolverLookupMXandA(t *testing.T) {
	r := NewFixtureResolver()
	r.MX["example.com"] = []string{"mx1.example.com"}
	r.A["example.com"] = []string{"1.2.3.4"}

	got, err := r.LookupMX(context.Background(), "example.com")
	if err != nil || len(got) != 1 {
		t.Fatalf("MX lookup: %v %#v", err, got)
	}

	gotA, err := r.LookupA(context.Background(), "example.com")
	if err != nil || len(gotA) != 1 {
		t.Fatalf("A lookup: %v %#v", err, gotA)
	}

	if _, err := r.LookupMX(context.Background(), "absent"); err != ErrNoRecord {
		t.Fatalf("expected ErrNoRecord on MX, got %v", err)
	}
	if _, err := r.LookupA(context.Background(), "absent"); err != ErrNoRecord {
		t.Fatalf("expected ErrNoRecord on A, got %v", err)
	}
}

func TestLoadFixtureFileMissing(t *testing.T) {
	if _, err := LoadFixtureFile("testdata/does-not-exist.json"); err == nil {
		t.Fatalf("expected error from missing fixture file")
	}
}

func TestLoadFixtureFileMalformed(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/bad.json"
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadFixtureFile(path); err == nil {
		t.Fatalf("expected json parse error")
	}
}
