package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/IrineSistiana/mosdns/v3/dispatcher/handler"
	fastforward "github.com/IrineSistiana/mosdns/v3/dispatcher/plugin/executable/fast_forward"
	"github.com/miekg/dns"
)

const pageSize = 50

type queryRecord struct {
	ID                                                  uint64
	Time                                                int64
	Client, Name, Type, Route, Upstream, Answer, Status string
	Micros                                              int64
	Slot                                                int
}

type upstreamStats struct {
	Group, Address string
	totals
	history *windowHistory
}

type monitor struct {
	mu                                  sync.Mutex
	ring                                []queryRecord
	count                               int
	seq, epoch                          uint64
	stats                               []upstreamStats
	since                               int64
	client, upstream, duration, answers bool
}

func newMonitor(limit int, fields string) (*monitor, error) {
	if limit < 0 || limit > 10000 {
		return nil, errors.New("query log capacity must be 0-10000")
	}
	m := &monitor{ring: make([]queryRecord, limit), since: time.Now().Unix()}
	for _, f := range strings.Split(fields, ",") {
		switch f {
		case "client":
			m.client = true
		case "upstream":
			m.upstream = true
		case "duration":
			m.duration = true
		case "answers":
			m.answers = true
		case "", "none":
		default:
			return nil, fmt.Errorf("unknown query log field %q", f)
		}
	}
	return m, nil
}

// Each configured slot is distinct, even when local and remote use the same IP.
// Do not expose URL credentials, private DoH paths, or proxy parameters.
func (m *monitor) register(group string, c *fastforward.UpstreamConfig) int {
	address := "upstream"
	if u, err := url.Parse(c.Addr); err == nil {
		address = u.Scheme + "://" + u.Host
		if c.DialAddr != "" {
			address += "?netaddr=" + c.DialAddr
		}
	}
	id := len(m.stats)
	m.stats = append(m.stats, upstreamStats{Group: group, Address: address})
	return id
}

type traceKey struct{}

type replySource struct {
	slot   int
	minute uint32
}

// Only the exact reply retained by the outer routing chain counts as selected.
// Parallel results and late completions share the monitor lock. No message
// pointer is retained in the history, and cache refreshes run without a trace.
type queryTrace struct {
	sources map[*dns.Msg]replySource
	epoch   uint64
}

func (m *monitor) exchange(ctx context.Context, id int, start time.Time, r *dns.Msg, err error) {
	now := time.Now()
	elapsed := now.Sub(start)
	minute := uint32(now.Unix() / 60)
	tr, _ := ctx.Value(traceKey{}).(*queryTrace)
	m.mu.Lock()
	defer m.mu.Unlock()
	if tr != nil && err == nil && r != nil {
		tr.sources[r] = replySource{id, minute}
	}
	if tr != nil && tr.epoch != m.epoch {
		return
	}
	s := &m.stats[id]
	delta := timeBucket{attempts: 1}
	if err != nil || r == nil {
		var ne net.Error
		switch {
		case errors.Is(err, context.Canceled):
			delta.canceled = 1
		case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
			delta.timeouts = 1
		default:
			delta.failures = 1
		}
		s.record(minute, delta)
		return
	}
	delta.replies = 1
	delta.micros = uint64(elapsed.Microseconds())
	if r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError {
		delta.success = 1
	} else {
		delta.failures = 1
	}
	s.record(minute, delta)
}

type observedEntry struct {
	m     *monitor
	entry handler.ExecutableChainNode
}

func (e *observedEntry) Exec(ctx context.Context, q *handler.Context, next handler.ExecutableChainNode) error {
	e.m.mu.Lock()
	t := &queryTrace{sources: make(map[*dns.Msg]replySource), epoch: e.m.epoch}
	e.m.mu.Unlock()
	err := handler.ExecChainNode(context.WithValue(ctx, traceKey{}, t), q, e.entry)
	e.m.finish(t, q, err)
	return err
}

const (
	cacheMark uint = 1 + iota
	localDomainMark
	remoteDomainMark
	nonAddressMark
	localIPMark
	fallbackMark
)

type markedStep struct {
	step handler.Executable
	mark uint
}

func (s markedStep) Exec(ctx context.Context, q *handler.Context, next handler.ExecutableChainNode) error {
	q.AddMark(s.mark)
	return s.step.Exec(ctx, q, next)
}

func routeFor(q *handler.Context) string {
	switch {
	case q.Status() == handler.ContextStatusRejected:
		return "blocked"
	case q.HasMark(localDomainMark):
		return "local_domain"
	case q.HasMark(remoteDomainMark):
		return "remote_domain"
	case q.HasMark(nonAddressMark):
		return "non_address"
	case q.HasMark(localIPMark):
		return "local_ip"
	case q.HasMark(fallbackMark):
		return "fallback"
	}
	return ""
}

func summarize(r *dns.Msg) string {
	var b strings.Builder
	for _, rr := range r.Answer {
		var value string
		switch a := rr.(type) {
		case *dns.A:
			value = a.A.String()
		case *dns.AAAA:
			value = a.AAAA.String()
		case *dns.CNAME:
			value = a.Target
		case *dns.PTR:
			value = a.Ptr
		case *dns.MX:
			value = a.Mx
		case *dns.NS:
			value = a.Ns
		default:
			continue
		}
		if b.Len()+len(value) > 256 {
			b.WriteString("…")
			break
		}
		if b.Len() > 0 {
			b.WriteString(", ")
		}
		b.WriteString(value)
	}
	return b.String()
}

func (m *monitor) finish(t *queryTrace, q *handler.Context, err error) {
	r := q.R()
	if err != nil || q.Status() == handler.ContextStatusServerFailed {
		r = nil
	}
	var row queryRecord
	if len(m.ring) > 0 {
		row.Time = q.StartTime().UnixMilli()
		row.Route = routeFor(q)
		if len(q.Q().Question) > 0 {
			question := q.Q().Question[0]
			row.Name = question.Name
			row.Type = dns.Type(question.Qtype).String()
		}
		if m.client && q.ReqMeta().ClientIP != nil {
			row.Client = q.ReqMeta().ClientIP.String()
		}
		if m.duration {
			row.Micros = time.Since(q.StartTime()).Microseconds()
		} else {
			row.Micros = -1
		}
		if r == nil {
			row.Status = "SERVFAIL"
			if errors.Is(err, context.DeadlineExceeded) {
				row.Status = "TIMEOUT"
			}
			if row.Route == "" {
				row.Route = "failed"
			}
		} else {
			row.Status = dns.RcodeToString[r.Rcode]
			if row.Status == "" {
				row.Status = fmt.Sprint(r.Rcode)
			}
			if m.answers {
				row.Answer = summarize(r)
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if source, ok := t.sources[r]; ok {
		id := source.slot
		s := &m.stats[id]
		if t.epoch == m.epoch {
			// Attribute selection to the reply interval, even when fallback crosses a boundary.
			s.record(source.minute, timeBucket{selected: 1})
		}
		if row.Route == "" {
			row.Route = s.Group
		}
		if m.upstream {
			row.Upstream = s.Address
			row.Slot = id + 1
		}
	} else if row.Route == "" {
		if q.HasMark(cacheMark) {
			row.Route = "cache"
		} else {
			row.Route = "hosts"
		}
	}
	if len(m.ring) == 0 {
		return
	}
	m.seq++
	row.ID = m.seq
	m.ring[(m.seq-1)%uint64(len(m.ring))] = row
	if m.count < len(m.ring) {
		m.count++
	}
}

type monitorRequest struct {
	Window, Slot int
	Action       string
	Before       uint64
	Search       string
}
type monitorPage struct {
	Capacity, Count int
	Since           int64
	Stats           []upstreamStats
	Rows            []queryRecord
	More            bool
}

func (m *monitor) page(req monitorRequest) (monitorPage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch req.Action {
	case "clear":
		for i := range m.ring {
			m.ring[i] = queryRecord{}
		}
		m.count = 0
	case "reset":
		m.resetLocked(time.Now().Unix())
	case "list":
	default:
		return monitorPage{}, errors.New("unknown action")
	}
	p := monitorPage{Capacity: len(m.ring), Count: m.count, Since: m.since, Stats: append([]upstreamStats{}, m.stats...), Rows: []queryRecord{}}
	search := strings.ToLower(req.Search)
	for i := m.seq; i > m.seq-uint64(m.count); i-- {
		if req.Before > 0 && i >= req.Before {
			continue
		}
		row := m.ring[(i-1)%uint64(len(m.ring))]
		if search != "" && !strings.Contains(strings.ToLower(row.Name), search) && !strings.Contains(row.Client, search) && !strings.Contains(strings.ToLower(row.Upstream), search) && !strings.Contains(strings.ToLower(row.Status), search) && !strings.Contains(strings.ToLower(row.Answer), search) {
			continue
		}
		if len(p.Rows) == pageSize {
			p.More = true
			break
		}
		p.Rows = append(p.Rows, row)
	}
	return p, nil
}

func (m *monitor) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	var req monitorRequest
	if json.NewDecoder(io.LimitReader(conn, 2048)).Decode(&req) != nil {
		return
	}
	if req.Action == "stats" || req.Action == "reset" {
		page, err := m.statistics(req, time.Now())
		if err == nil {
			json.NewEncoder(conn).Encode(page)
		}
		return
	}
	page, err := m.page(req)
	if err == nil {
		json.NewEncoder(conn).Encode(page)
	}
}

// The parent directory is owned by root on OpenWrt. Never unlink a regular
// file or a socket belonging to a running service.
func (m *monitor) listen(path string) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("monitor path exists and is not a socket")
		}
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil, errors.New("monitor socket is active")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, err
	}
	go func() {
		slots := make(chan struct{}, 4)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() { defer func() { <-slots }(); m.handle(c) }()
			default:
				c.Close()
			}
		}
	}()
	return l, nil
}
