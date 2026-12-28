package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	fastforward "github.com/IrineSistiana/mosdns/v3/dispatcher/plugin/executable/fast_forward"
	"github.com/lucas-clemente/quic-go"
	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

type doqUpstream struct {
	addr      string
	tlsConfig *tls.Config
	config    *quic.Config
	dial      singleflight.Group
	conn      quic.Connection // accessed only inside dial.DoChan
}

func newDoQ(c *fastforward.UpstreamConfig, roots *x509.CertPool) (*doqUpstream, error) {
	u, err := url.Parse(c.Addr)
	if err != nil {
		return nil, err
	}
	host, port := u.Hostname(), u.Port()
	if host == "" || u.User != nil || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		strings.HasSuffix(u.Host, ":") || (strings.Contains(host, ":") && (!strings.HasPrefix(u.Host, "[") || net.ParseIP(host) == nil)) {
		return nil, errors.New("expected quic://host[:port]")
	}
	if c.Socks5 != "" || c.EnableHTTP3 || c.EnablePipeline {
		return nil, errors.New("socks5, enable_http3 and enable_pipeline are unsupported for DoQ")
	}
	if port == "" {
		port = "853"
	}
	if c.DialAddr != "" {
		host = c.DialAddr
		if h, p, e := net.SplitHostPort(host); e == nil {
			host, port = h, p
		} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
		if net.ParseIP(host) == nil {
			return nil, errors.New("netaddr must be an IP address with optional port")
		}
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil, fmt.Errorf("invalid port %q", port)
	}
	if c.IdleTimeout < 0 || int64(c.IdleTimeout) > int64((1<<63-1)/time.Second) {
		return nil, errors.New("invalid keepalive")
	}
	return &doqUpstream{
		addr: net.JoinHostPort(host, port),
		tlsConfig: &tls.Config{
			ServerName:         u.Hostname(),
			RootCAs:            roots,
			InsecureSkipVerify: c.InsecureSkipVerify,
			NextProtos:         []string{"doq"},
			MinVersion:         tls.VersionTLS13,
		},
		config: &quic.Config{
			MaxIdleTimeout:        time.Duration(c.IdleTimeout) * time.Second,
			MaxIncomingStreams:    -1,
			MaxIncomingUniStreams: -1,
		},
	}, nil
}

func (u *doqUpstream) connection(ctx context.Context) (quic.Connection, error) {
	// A cancelled query must not abort a handshake shared by other queries.
	result := u.dial.DoChan(u.addr, func() (interface{}, error) {
		if u.conn != nil && u.conn.Context().Err() == nil {
			return u.conn, nil
		}
		dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddrContext(dialCtx, u.addr, u.tlsConfig, u.config)
		if err != nil {
			return nil, err
		}
		u.conn = conn
		return conn, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(quic.Connection), nil
	}
}

func (u *doqUpstream) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// RFC 9250 section 4.2. Never mutate the query shared with other upstreams.
	query := q.Copy()
	query.Id = 0
	if opt := query.IsEdns0(); opt != nil {
		options := opt.Option[:0]
		for _, o := range opt.Option {
			if o.Option() != dns.EDNS0TCPKEEPALIVE {
				options = append(options, o)
			}
		}
		opt.Option = options
	}
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	if len(wire) > 65535 {
		return nil, errors.New("DoQ query too large")
	}
	conn, err := u.connection(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			stream.SetDeadline(time.Now())
		case <-done:
		}
	}()
	const requestCancelled = 3
	defer stream.CancelRead(requestCancelled)
	frame := make([]byte, len(wire)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err = stream.Write(frame); err != nil {
		stream.CancelWrite(requestCancelled)
		return nil, err
	}
	// Send FIN while keeping the response direction open.
	if err = stream.Close(); err != nil {
		return nil, err
	}
	r, err := readDoQResponse(stream, q)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, errDoQProtocol) {
		conn.CloseWithError(2, err.Error())
	}
	return r, err
}

var errDoQProtocol = errors.New("invalid DoQ response")

func readDoQResponse(stream io.Reader, q *dns.Msg) (*dns.Msg, error) {
	var size uint16
	if err := binary.Read(stream, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(stream, payload); err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	if err := r.Unpack(payload); err != nil {
		return nil, fmt.Errorf("%w: %v", errDoQProtocol, err)
	}
	if !r.Response || r.Id != 0 || r.Opcode != q.Opcode || len(r.Question) != len(q.Question) {
		return nil, errDoQProtocol
	}
	if opt := r.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if o.Option() == dns.EDNS0TCPKEEPALIVE {
				return nil, fmt.Errorf("%w: EDNS TCP keepalive", errDoQProtocol)
			}
		}
	}
	for i, want := range q.Question {
		got := r.Question[i]
		if got.Qtype != want.Qtype || got.Qclass != want.Qclass || !strings.EqualFold(got.Name, want.Name) {
			return nil, fmt.Errorf("%w: question mismatch", errDoQProtocol)
		}
	}
	// mosdns-cn handles single-response queries. Require FIN after the frame.
	var extra [1]byte
	if n, err := io.ReadFull(stream, extra[:]); n != 0 {
		return nil, fmt.Errorf("%w: trailing data", errDoQProtocol)
	} else if err != io.EOF {
		return nil, err
	}
	r.Id = q.Id
	return r, nil
}
