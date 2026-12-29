package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/IrineSistiana/mosdns/v3/dispatcher/handler"
	"github.com/IrineSistiana/mosdns/v3/dispatcher/pkg/bundled_upstream"
	"github.com/IrineSistiana/mosdns/v3/dispatcher/pkg/utils"
	fastforward "github.com/IrineSistiana/mosdns/v3/dispatcher/plugin/executable/fast_forward"
	"github.com/miekg/dns"
)

func isDoQ(addr string) bool {
	return strings.HasPrefix(addr, "quic://") || strings.HasPrefix(addr, "doq://")
}

// Keep the original fast_forward path for groups without DoQ.
func newForwarder(name string, args *fastforward.Args) (handler.Executable, error) {
	bp := handler.NewBP(name, fastforward.PluginType)
	for _, c := range args.Upstream {
		if isDoQ(c.Addr) {
			return newGroup(bp, args, nil, name)
		}
	}
	return legacyForwarder(bp, args)
}

func legacyForwarder(bp *handler.BP, args *fastforward.Args) (handler.Executable, error) {
	p, err := fastforward.Init(bp, args)
	if err != nil {
		return nil, err
	}
	return p.(handler.Executable), nil
}

func (m *monitor) forwarder(name string, args *fastforward.Args) (handler.Executable, error) {
	if m == nil {
		return newForwarder(name, args)
	}
	return newGroup(handler.NewBP(name, fastforward.PluginType), args, m, name)
}

// Use the v3 parallel selector across all protocols, preserving order and trust.
func newGroup(bp *handler.BP, args *fastforward.Args, m *monitor, name string) (handler.Executable, error) {
	var roots *x509.CertPool
	var err error
	if len(args.CA) > 0 {
		roots, err = utils.LoadCertPool(args.CA)
		if err != nil {
			return nil, fmt.Errorf("load DoQ CA: %w", err)
		}
	}
	var servers []bundled_upstream.Upstream
	for _, c := range args.Upstream {
		s := &groupServer{config: c, monitor: m}
		if m != nil {
			s.slot = m.register(name, c)
		}
		if isDoQ(c.Addr) {
			u, err := newDoQ(c, roots)
			if err != nil {
				return nil, fmt.Errorf("DoQ upstream %q: %w", c.Addr, err)
			}
			s.exchange = u.exchange
		} else {
			p, err := legacyForwarder(bp, &fastforward.Args{Upstream: []*fastforward.UpstreamConfig{c}, CA: args.CA})
			if err != nil {
				return nil, err
			}
			s.exchange = func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
				qc := handler.NewContext(q, nil)
				if err := p.Exec(ctx, qc, nil); err != nil {
					return nil, err
				}
				return qc.R(), nil
			}
		}
		servers = append(servers, s)
	}
	return &forwardGroup{bundled_upstream.NewBundledUpstream(servers, bp.L())}, nil
}

type groupServer struct {
	monitor  *monitor
	slot     int
	config   *fastforward.UpstreamConfig
	exchange func(context.Context, *dns.Msg) (*dns.Msg, error)
}

func (s *groupServer) Address() string { return s.config.Addr }
func (s *groupServer) Trusted() bool   { return s.config.Trusted }
func (s *groupServer) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if s.monitor == nil {
		return s.exchange(ctx, q)
	}
	start := time.Now()
	r, err := s.exchange(ctx, q)
	s.monitor.exchange(ctx, s.slot, start, r, err)
	return r, err
}

type forwardGroup struct {
	*bundled_upstream.BundledUpstream
}

func (g *forwardGroup) Exec(ctx context.Context, q *handler.Context, next handler.ExecutableChainNode) error {
	r, err := g.ExchangeParallel(ctx, q)
	if err != nil {
		q.SetResponse(nil, handler.ContextStatusServerFailed)
		return err
	}
	q.SetResponse(r, handler.ContextStatusResponded)
	return handler.ExecChainNode(ctx, q, next)
}
