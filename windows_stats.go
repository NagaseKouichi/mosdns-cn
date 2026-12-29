package main

import (
	"errors"
	"time"
)

// A single record represents one aligned time interval, not an individual
// request. The tag distinguishes old slots even after a long idle period.
type timeBucket struct {
	tick                                                               uint32
	attempts, success, failures, timeouts, canceled, selected, replies uint32
	micros                                                             uint64
}

type windowHistory struct {
	minute   [10]timeBucket
	five     [12]timeBucket
	halfHour [48]timeBucket
}

type totals struct {
	Attempts, Success, Failures, Timeouts, Canceled, Selected, Replies, TotalMicros uint64
}

func (t *totals) add(b timeBucket) {
	t.Attempts += uint64(b.attempts)
	t.Success += uint64(b.success)
	t.Failures += uint64(b.failures)
	t.Timeouts += uint64(b.timeouts)
	t.Canceled += uint64(b.canceled)
	t.Selected += uint64(b.selected)
	t.Replies += uint64(b.replies)
	t.TotalMicros += b.micros
}

func recordBucket(ring []timeBucket, tick uint32, d timeBucket) {
	b := &ring[tick%uint32(len(ring))]
	if b.tick != tick {
		*b = timeBucket{tick: tick}
	}
	b.attempts += d.attempts
	b.success += d.success
	b.failures += d.failures
	b.timeouts += d.timeouts
	b.canceled += d.canceled
	b.selected += d.selected
	b.replies += d.replies
	b.micros += d.micros
}

func (s *upstreamStats) record(minute uint32, d timeBucket) {
	s.totals.add(d)
	if s.history == nil {
		s.history = new(windowHistory)
	}
	h := s.history
	recordBucket(h.minute[:], minute, d)
	recordBucket(h.five[:], minute/5, d)
	recordBucket(h.halfHour[:], minute/30, d)
}

func (s *upstreamStats) bucket(tick, step uint32) timeBucket {
	if s.history == nil {
		return timeBucket{}
	}
	var ring []timeBucket
	switch step {
	case 1:
		ring = s.history.minute[:]
	case 5:
		ring = s.history.five[:]
	case 30:
		ring = s.history.halfHour[:]
	}
	b := ring[tick%uint32(len(ring))]
	if b.tick != tick {
		return timeBucket{}
	}
	return b
}

func windowSpec(minutes int) (step uint32, count int, err error) {
	switch minutes {
	case 5, 10:
		return 1, minutes, nil
	case 15, 30, 60:
		return 5, minutes / 5, nil
	case 360, 720, 1440:
		return 30, minutes / 30, nil
	case 0:
		return 30, 48, nil // cumulative table + last 24h chart
	default:
		return 0, 0, errors.New("unsupported statistics window")
	}
}

type serverSummary struct {
	Group, Address string
	totals
	Recent totals
}
type statisticsPage struct {
	Since, Now, Start  int64
	Step, Window, Slot int
	Stats              []serverSummary
	Series             []totals
}

func (m *monitor) resetLocked(now int64) {
	m.epoch++
	for i, s := range m.stats {
		m.stats[i] = upstreamStats{Group: s.Group, Address: s.Address}
	}
	m.since = now
}

// Only send one time series per request. Slot zero combines all configured
// upstreams by adding their counts, so rates and means are weighted.
func (m *monitor) statistics(req monitorRequest, now time.Time) (statisticsPage, error) {
	step, count, err := windowSpec(req.Window)
	if err != nil {
		return statisticsPage{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if req.Slot < 0 || req.Slot > len(m.stats) {
		return statisticsPage{}, errors.New("invalid upstream slot")
	}
	if req.Action == "reset" {
		m.resetLocked(now.Unix())
	}
	minute := uint32(now.Unix() / 60)
	first := minute/step - uint32(count-1)
	p := statisticsPage{Since: m.since, Now: now.Unix(), Start: int64(first) * int64(step) * 60, Step: int(step) * 60, Window: req.Window, Slot: req.Slot, Stats: make([]serverSummary, len(m.stats)), Series: make([]totals, count)}
	for i := range m.stats {
		s := &m.stats[i]
		row := &p.Stats[i]
		row.Group, row.Address = s.Group, s.Address
		for j := uint32(0); j < 5; j++ {
			row.Recent.add(s.bucket(minute-j, 1))
		}
		if req.Window == 0 {
			row.totals = s.totals
		}
		for j := range p.Series {
			b := s.bucket(first+uint32(j), step)
			if req.Window != 0 {
				row.totals.add(b)
			}
			if req.Slot == 0 || req.Slot == i+1 {
				p.Series[j].add(b)
			}
		}
	}
	return p, nil
}
