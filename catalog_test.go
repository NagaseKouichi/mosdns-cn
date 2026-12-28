package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v3/dispatcher/pkg/utils"
	"github.com/lucas-clemente/quic-go"
	"github.com/miekg/dns"
)

func TestCatalogUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.json")
	body := `{"source_url":"https://unexpected.example/","servers":[{"name":"Test","ipv4":["1.2.3.4","127.0.0.1","192.168.0.1","1.2.3.4"],"ipv6":["2606:4700:4700::1111","::1"],"dot":"dns.example","doh":"https://dns.example/dns-query","doq":"quic://dns.example:853"}]}`
	if loadDirectory(path).Source != catalogURL {
		t.Fatal("missing default URL")
	}
	for _, src := range []string{"http://example.org/list", "file:///etc/passwd", "https://", "https://user:pass@host/a", "https://example.org/list，", "https://example.org/#bad"} {
		if validCatalogSource(src) {
			t.Errorf("accepted %q", src)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			io.WriteString(w, body)
		} else {
			io.WriteString(w, "invalid")
		}
	}))
	defer srv.Close()
	source := srv.URL + "/ok?v=2&format=json"
	if err := updateCatalog(srv.Client(), source, path); err != nil {
		t.Fatal(err)
	}
	if err := updateCatalog(srv.Client(), srv.URL+"/bad", path); err == nil {
		t.Fatal("invalid update accepted")
	}
	d := loadDirectory(path)
	if d.Source != source || d.DefaultSource != catalogURL {
		t.Fatalf("source changed after failed update: %s", d.Source)
	}
	if len(d.Servers) != 6 || d.Updated == 0 {
		t.Fatalf("unexpected directory %d", len(d.Servers))
	}
	if _, err := parseCatalog(make([]byte, catalogLimit+1)); err == nil {
		t.Fatal("oversized list")
	}
	for _, s := range []string{"http://a.example", "https://localhost:8080", "https://user@host.example", "https://host.example/x?socks5=1", "https://example.org/$(id)"} {
		if _, err := parseEndpoint(s, "https", "1.2.3.4"); err == nil {
			t.Error(s)
		}
	}
	for _, arg := range []string{"no", d.Servers[0].ID + "," + d.Servers[0].ID, "1,2,3,4,5"} {
		if catalogCommand(d, arg, io.Discard) == nil {
			t.Error(arg)
		}
	}
}

func TestCatalogSnapshot(t *testing.T) {
	path := os.Getenv("MOSDNS_TEST_DIRECTORY")
	if path == "" {
		t.Skip("optional downloaded JSON fixture")
	}
	d := loadDirectory(path)
	if d.Warning != "" || d.Updated == 0 || d.Source != catalogURL {
		t.Fatal("invalid downloaded directory")
	}
	counts := map[string]int{}
	for _, s := range d.Servers {
		counts[s.Protocol]++
		if _, err := parseFastUpstream(s.Address); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d endpoints: %v", len(d.Servers), counts)
}

func TestCatalogBatch(t *testing.T) {
	cert, err := utils.GenerateCertificate("dns.example")
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	old := opt
	opt = &Opt{CA: []string{ca}}
	defer func() { opt = old }()
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	reply := func(q *dns.Msg) *dns.Msg {
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 3)}}
		return r
	}
	h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		q := new(dns.Msg)
		if q.Unpack(wire) != nil {
			w.WriteHeader(400)
			return
		}
		b, _ := reply(q).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(b)
	}))
	h.TLS = cfg.Clone()
	h.StartTLS()
	defer h.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg.Clone())
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(reply(q)) })}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	qc := cfg.Clone()
	qc.NextProtos = []string{"doq"}
	listener, err := quic.ListenAddr("127.0.0.1:0", qc, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		conn, e := listener.Accept(ctx)
		if e != nil {
			return
		}
		for i := 0; i < 3; i++ {
			s, e := conn.AcceptStream(ctx)
			if e != nil {
				return
			}
			b, e := io.ReadAll(s)
			q := new(dns.Msg)
			if e != nil || len(b) < 14 || q.Unpack(b[2:]) != nil {
				return
			}
			wire, _ := reply(q).Pack()
			binary.BigEndian.PutUint16(b, uint16(len(wire)))
			s.Write(append(b[:2], wire...))
			s.Close()
		}
	}()
	d := directory{Servers: []endpoint{
		{ID: "1", Address: "https://dns.example/dns-query?netaddr=" + h.Listener.Addr().String()},
		{ID: "2", Address: "tls://dns.example?netaddr=" + l.Addr().String()},
		{ID: "3", Address: "quic://dns.example?netaddr=" + listener.Addr().String()},
		{ID: "4", Address: "https://wrong.example/dns-query?netaddr=" + h.Listener.Addr().String()},
	}}
	for i, entry := range d.Servers {
		e, err := parseEndpoint(entry.Address, "", "")
		if err != nil {
			t.Fatal(err)
		}
		e.ID = entry.ID
		d.Servers[i] = e
	}
	var buf bytes.Buffer
	if err := catalogCommand(d, "1,2,3,4", &buf); err != nil {
		t.Fatal(err)
	}
	var results []measurement
	if err := json.Unmarshal(buf.Bytes(), &results); err != nil || len(results) != 4 {
		t.Fatal(buf.String())
	}
	for i, r := range results {
		if i < 3 && (r.Success != 3 || r.Error != "") {
			t.Errorf("probe %+v", r)
		}
		if i == 3 && (r.Success != 0 || !strings.Contains(r.Error, "x509")) {
			t.Errorf("bad certificate %+v", r)
		}
	}
}

func TestManualDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "servers.json")
	file := manualPath(path)
	if d := loadDirectory(path); d.Servers == nil || len(d.Servers) != 0 {
		t.Fatal("expected empty directory")
	}
	add := "tls://dns.example:8853?netaddr=9.9.9.9\r\nquic://a.example?netaddr=[2606:4700:4700::1111]:784\nhttps://dns.example:8443/custom?netaddr=1.1.1.1\nquic://dns.example:8853\ntls://dns.example?netaddr=9.9.9.9:8853"
	if err := changeManual(file, "manual", add); err != nil {
		t.Fatal(err)
	}
	if err := changeManual(file, "manual", add); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"tls://dns.example:65536", "quic://dns.example:0", "tls://dns.example:443?netaddr=9.9.9.9:853", "https://example.org/dns-query?socks5=x", "tls://dns.example?netaddr=foo", "bad"} {
		if err := changeManual(file, "manual", "tls://test.example\n"+bad); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Fatal(bad, err)
		}
	}
	d := loadDirectory(path)
	if len(d.Servers) != 4 || d.ManualCount != 4 || d.ManualWarning != "" {
		t.Fatal(d)
	}
	for i, want := range []string{"tls://dns.example?netaddr=9.9.9.9:8853", "quic://a.example?netaddr=[2606:4700:4700::1111]:784", "https://dns.example:8443/custom?netaddr=1.1.1.1:8443", "quic://dns.example:8853"} {
		if d.Servers[i].Address != want {
			t.Fatal(d.Servers[i])
		}
	}
	if err := os.WriteFile(path, []byte(`{"servers":[{"name":"online","ipv4":["9.9.9.9"],"dot":"dns.example:8853","doq":"quic://a.example:784","doh":"https://dns.example:8443/custom"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	d = loadDirectory(path)
	if len(d.Servers) != 6 || !d.Servers[0].Manual || d.Servers[4].Port != 8443 || d.Servers[5].Port != 784 {
		t.Fatal(d)
	}
	if err := changeManual(file, "remove", d.Servers[0].ID); err != nil {
		t.Fatal(err)
	}
	if d = loadDirectory(path); len(d.Servers) != 6 || d.ManualCount != 3 || d.Servers[4].Manual || d.Servers[4].Port != 8853 {
		t.Fatal(d)
	}
}

func TestCatalogRegions(t *testing.T) {
	d := directory{Servers: []endpoint{{IP: "223.5.5.5"}, {IP: "9.9.9.9"}, {IP: "2400:3200::1"}, {IP: "2606:4700:4700::1111"}, {IP: "192.168.1.1"}, {IP: "fd00::1"}, {IP: "127.0.0.1"}, {}}}
	check := func(warning bool, want ...string) {
		t.Helper()
		if d.RegionWarning != warning {
			t.Fatalf("RegionWarning=%v", d.RegionWarning)
		}
		for i, expected := range want {
			if s := d.Servers[i]; s.Region != expected {
				t.Errorf("%s: region %s, expected %s", s.IP, s.Region, expected)
			}
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "missing.dat")
	d.setRegions(path)
	check(true, "unknown", "unknown", "unknown", "unknown", "local", "local", "local", "unknown")
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	d.setRegions(path)
	check(true, "unknown", "unknown", "unknown", "unknown", "local", "local", "local", "unknown")
	// GeoIPList with a single CN IPv4 network 223.5.5.0/24.
	path = filepath.Join(dir, "v4.dat")
	if err := os.WriteFile(path, []byte{10, 14, 10, 2, 'C', 'N', 18, 8, 10, 4, 223, 5, 5, 0, 16, 24}, 0600); err != nil {
		t.Fatal(err)
	}
	d.setRegions(path)
	check(false, "cn", "noncn", "unknown", "unknown", "local", "local", "local", "unknown")
	if path := os.Getenv("MOSDNS_TEST_CN"); path != "" {
		d.setRegions(path)
		check(false, "cn", "noncn", "cn", "noncn", "local", "local", "local", "unknown")
	}
}
