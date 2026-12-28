package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v3/dispatcher/handler"
	"github.com/IrineSistiana/mosdns/v3/dispatcher/pkg/utils"
	"github.com/lucas-clemente/quic-go"
	"github.com/miekg/dns"
)

func TestDoQAddresses(t *testing.T) {
	for raw, want := range map[string]string{
		"quic://dns.example":                        "dns.example:853",
		"doq://[::1]:8853":                          "[::1]:8853",
		"quic://dns.example:8853?netaddr=192.0.2.1": "192.0.2.1:8853",
		"quic://dns.example?netaddr=[::1]:443":      "[::1]:443",
		"quic://":                                   "",
		"quic://dns.example/dns-query":              "",
		"quic://dns.example:65536":                  "",
		"quic://dns.example?socks5=localhost:1080":  "",
		"quic://dns.example?keepalive=-1":           "",
		"quic://dns.example?netaddr=bad":            "",
	} {
		c, err := parseFastUpstream(raw)
		if err != nil {
			t.Fatal(err)
		}
		u, err := newDoQ(c, nil)
		if want == "" {
			if err == nil {
				t.Errorf("accepted %s", raw)
			}
			continue
		}
		if err != nil || u.addr != want {
			t.Errorf("%s: got %v, %v", raw, u, err)
		}
	}
}

func TestDoQInvalidResponse(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.", dns.TypeA)
	q.Id = 0
	r := new(dns.Msg).SetReply(q)
	frame := func() []byte {
		b, err := r.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte{byte(len(b) >> 8), byte(len(b))}, b...)
	}
	valid := frame()
	r.Id = 1
	wrongID := frame()
	r.Id = 0
	r.Question[0].Name = "other."
	for _, b := range [][]byte{valid[:1], valid[:len(valid)-1], append(valid, 0), wrongID, frame()} {
		if _, err := readDoQResponse(bytes.NewReader(b), q); err == nil {
			t.Errorf("accepted invalid frame %x", b)
		}
	}
}

func TestDoQParallel(t *testing.T) {
	cert, err := utils.GenerateCertificate("dns.example")
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	args, err := initFastForwardArgs([]string{"quic://dns.example?netaddr=" + l.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	args.CA = []string{ca}
	f, err := newForwarder("test", args)
	if err != nil {
		t.Fatal(err)
	}
	const count = 4
	results := make(chan error, count)
	for i := 1; i <= count; i++ {
		go func(id uint16) {
			q := new(dns.Msg).SetQuestion(fmt.Sprintf("q%d.example.", id), dns.TypeA)
			q.Id = id
			qc := handler.NewContext(q, nil)
			err := f.Exec(ctx, qc, nil)
			if err == nil && (qc.R().Id != id || q.Id != id || qc.R().Question[0] != q.Question[0]) {
				err = fmt.Errorf("wrong response for %d", id)
			}
			results <- err
		}(uint16(i))
	}
	// Accept only one connection and reply in reverse stream order.
	conn, err := l.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	var streams []quic.Stream
	var replies [][]byte
	for i := 0; i < count; i++ {
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		deadline, _ := ctx.Deadline()
		s.SetDeadline(deadline)
		frame, err := io.ReadAll(s)
		if err != nil || len(frame) < 14 || int(binary.BigEndian.Uint16(frame)) != len(frame)-2 {
			t.Fatalf("bad frame %x: %v", frame, err)
		}
		q := new(dns.Msg)
		if err = q.Unpack(frame[2:]); err != nil || q.Id != 0 {
			t.Fatalf("bad query %v: %v", q, err)
		}
		body, err := new(dns.Msg).SetReply(q).Pack()
		if err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint16(frame, uint16(len(body)))
		streams = append(streams, s)
		replies = append(replies, append(frame[:2], body...))
	}
	for i := count - 1; i >= 0; i-- {
		if _, err = streams[i].Write(replies[i]); err != nil {
			t.Fatal(err)
		}
		if err = streams[i].Close(); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < count; i++ {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
}

func TestMixedUpstreams(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		w.WriteMsg(new(dns.Msg).SetReply(q))
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	args, err := initFastForwardArgs([]string{"doq://127.0.0.1:1", pc.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	f, err := newForwarder("mixed", args)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	q := new(dns.Msg).SetQuestion("example.", dns.TypeA)
	qc := handler.NewContext(q, nil)
	if err = f.Exec(ctx, qc, nil); err != nil {
		t.Fatal(err)
	}
	if qc.R().Id != q.Id {
		t.Fatal("wrong response ID")
	}
}
