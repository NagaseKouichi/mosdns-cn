package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v3/dispatcher/handler"
	"github.com/miekg/dns"
)

func testMonitor(t *testing.T, n int) *monitor {
	t.Helper()
	m, err := newMonitor(n, "client,upstream,duration,answers")
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func snapshot(t *testing.T, m *monitor, action string) monitorPage {
	t.Helper()
	p, err := m.page(monitorRequest{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func TestMonitorRing(t *testing.T) {
	m := testMonitor(t, 1000)
	if _, err := newMonitor(10001, ""); err == nil {
		t.Fatal("oversize ring")
	}
	for i := 0; i < 1100; i++ {
		q := handler.NewContext(new(dns.Msg).SetQuestion(fmt.Sprintf("q%d.test.", i), dns.TypeA), nil)
		m.finish(&queryTrace{}, q, context.DeadlineExceeded)
	}
	p := snapshot(t, m, "list")
	if p.Count != 1000 || p.Rows[0].ID != 1100 || p.Rows[0].Status != "TIMEOUT" || !p.More || len(p.Rows) != 50 {
		t.Fatal("ring order")
	}
	p, _ = m.page(monitorRequest{Action: "list", Before: 103})
	if len(p.Rows) != 2 || p.Rows[1].ID != 101 || p.More {
		t.Fatal("oldest entries")
	}
	p, _ = m.page(monitorRequest{Action: "list", Search: "Q1099."})
	if len(p.Rows) != 1 || p.Rows[0].ID != 1100 {
		t.Fatal("search")
	}
	if snapshot(t, m, "clear").Count != 0 || m.ring[0].Name != "" {
		t.Fatal("clear")
	}
	if _, err := m.page(monitorRequest{Action: "invalid"}); err == nil {
		t.Fatal("action validation")
	}
}

func monitorDNS(t *testing.T, answer string, ttl uint32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP(answer)}}
		w.WriteMsg(r)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown(); pc.Close() })
	return "udp://" + pc.LocalAddr().String()
}

func TestMonitorRouting(t *testing.T) {
	local, remote := monitorDNS(t, "203.0.113.1", 60), monitorDNS(t, "198.51.100.2", 60)
	old := opt
	defer func() { opt = old }()
	dir, err := os.MkdirTemp(".", "test-monitor-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	file := func(name, data string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	opt = &Opt{CacheSize: 64, LocalUpstream: []string{local}, RemoteUpstream: []string{remote}, LocalDomain: []string{file("local.txt", "local.test")}, RemoteDomain: []string{file("remote.txt", "remote.test")}, LocalIP: []string{file("net.txt", "192.0.2.0/24")}, LocalLatency: 500}
	m := testMonitor(t, 5)
	entry, err := initEntry(m)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name, route, server, answer string) {
		t.Helper()
		q := handler.NewContext(new(dns.Msg).SetQuestion(name+".", dns.TypeA), &handler.RequestMeta{ClientIP: net.IPv4(192, 168, 1, 23)})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := handler.ExecChainNode(ctx, q, entry); err != nil {
			t.Fatal(err)
		}
		p := snapshot(t, m, "list")
		r := p.Rows[0]
		if r.Route != route || r.Upstream != server || r.Answer != answer || r.Client != "192.168.1.23" || r.Type != "A" || r.Status != "NOERROR" {
			t.Fatalf("%+v", r)
		}
	}
	check("other.test", "fallback", remote, "198.51.100.2")
	check("other.test", "cache", "", "198.51.100.2")
	check("local.test", "local_domain", local, "203.0.113.1")
	check("remote.test", "remote_domain", remote, "198.51.100.2")
	p := snapshot(t, m, "list")
	if len(p.Stats) != 2 || p.Stats[0].Attempts != 2 || p.Stats[0].Selected != 1 || p.Stats[1].Attempts != 2 || p.Stats[1].Selected != 2 {
		t.Fatalf("%+v", p.Stats)
	}
	if snapshot(t, m, "reset").Count != 4 || snapshot(t, m, "list").Stats[1].Attempts != 0 {
		t.Fatal("independent reset")
	}
}

func TestMonitorCounters(t *testing.T) {
	m := testMonitor(t, 0)
	m.stats = []upstreamStats{{Group: "test"}}
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, err := range []error{context.Canceled, context.DeadlineExceeded, errors.New("failure")} {
				m.exchange(context.Background(), 0, time.Now(), nil, err)
			}
			m.exchange(context.Background(), 0, time.Now(), &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}}, nil)
			m.page(monitorRequest{Action: "list"})
		}()
	}
	wg.Wait()
	p := snapshot(t, m, "list")
	s := p.Stats[0]
	if p.Count != 0 || s.Attempts != 160 || s.Success != 40 || s.Timeouts != 40 || s.Failures != 40 || s.Canceled != 40 || s.Selected != 0 {
		t.Fatal(s)
	}
}

func TestMonitorSocket(t *testing.T) {
	m := testMonitor(t, 7)
	c, s := net.Pipe()
	defer c.Close()
	go m.handle(s)
	if err := json.NewEncoder(c).Encode(monitorRequest{Action: "list"}); err != nil {
		t.Fatal(err)
	}
	var p monitorPage
	if err := json.NewDecoder(c).Decode(&p); err != nil || p.Capacity != 7 {
		t.Fatal(p, err)
	}
}

func TestMonitorLazyRefresh(t *testing.T) {
	old := opt
	defer func() { opt = old }()
	opt = &Opt{CacheSize: 20, LazyCacheTTL: 60, LazyCacheReplyTTL: 5, Upstream: []string{monitorDNS(t, "203.0.113.6", 1)}}
	m, err := newMonitor(3, "none")
	if err != nil {
		t.Fatal(err)
	}
	entry, err := initEntry(m)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if i == 1 {
			time.Sleep(1100 * time.Millisecond)
		}
		q := handler.NewContext(new(dns.Msg).SetQuestion("lazy.test.", dns.TypeA), &handler.RequestMeta{ClientIP: net.IPv4(1, 2, 3, 4)})
		if err := handler.ExecChainNode(context.Background(), q, entry); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		p := snapshot(t, m, "list")
		if p.Stats[0].Attempts == 2 {
			r := p.Rows[0]
			if r.Route != "cache" || p.Count != 2 || p.Stats[0].Selected != 1 || r.Client != "" || r.Answer != "" || r.Micros != -1 || p.Rows[1].Upstream != "" {
				t.Fatal(p)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("missing refresh: %+v", p)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMonitorParallelAttribution(t *testing.T) {
	old := opt
	defer func() { opt = old }()
	a, b := monitorDNS(t, "203.0.113.5", 60), monitorDNS(t, "198.51.100.2", 60)
	opt = &Opt{Upstream: []string{a, b}}
	m := testMonitor(t, 30)
	entry, err := initEntry(m)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			q := handler.NewContext(new(dns.Msg).SetQuestion("parallel.test.", dns.TypeA), nil)
			if err := handler.ExecChainNode(ctx, q, entry); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	p := snapshot(t, m, "list")
	if len(p.Rows) != 30 || p.Stats[0].Selected+p.Stats[1].Selected != 30 {
		t.Fatal(p.Stats)
	}
	for _, row := range p.Rows {
		if (row.Answer != "203.0.113.5" || row.Upstream != a) && (row.Answer != "198.51.100.2" || row.Upstream != b) {
			t.Fatal(row)
		}
	}
}

func TestMonitorUnix(t *testing.T) {
	dir, err := os.MkdirTemp(".", "test-sock-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "monitor.sock")
	m := testMonitor(t, 10)
	l, err := m.listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal(info, err)
		}
	}
	if other, err := m.listen(path); err == nil {
		other.Close()
		t.Fatal("replaced live socket")
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := json.NewEncoder(conn).Encode(monitorRequest{Action: "list"}); err != nil {
		t.Fatal(err)
	}
	var p monitorPage
	if err := json.NewDecoder(conn).Decode(&p); err != nil || p.Capacity != 10 {
		t.Fatal(p, err)
	}
}
