package main

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestWindowHistory(t *testing.T) {
	m := testMonitor(t, 0)
	m.stats = []upstreamStats{{Group: "local"}, {Group: "remote"}}
	const end = 30000000 + 59
	now := time.Unix(end*60+27, 0)
	m.since = now.Unix() - 90000
	for i := uint32(end - 1500); i <= end; i++ {
		m.stats[0].record(i, timeBucket{attempts: 2, success: 1, timeouts: 1, replies: 1, micros: 900})
		m.stats[1].record(i, timeBucket{attempts: 1, success: 1, replies: 1, selected: 1, micros: 30})
	}
	for _, n := range []int{5, 10, 15, 30, 60, 360, 720, 1440, 0} {
		p, err := m.statistics(monitorRequest{Window: n}, now)
		if err != nil {
			t.Fatal(err)
		}
		points := map[int]int{5: 5, 10: 10, 15: 3, 30: 6, 60: 12, 360: 12, 720: 24, 1440: 48, 0: 48}
		if len(p.Series) != points[n] || p.Start+int64(p.Step*len(p.Series)) != int64((end+1)*60) {
			t.Fatal(n, p.Start, len(p.Series))
		}
		expected := uint64(n)
		if n == 0 {
			expected = 1501
		}
		if p.Stats[0].Attempts != expected*2 || p.Stats[0].Timeouts != expected || p.Stats[1].Selected != expected || p.Stats[0].Recent.Attempts != 10 {
			t.Fatal(n, p.Stats)
		}
		for _, b := range p.Series {
			k := uint64(p.Step / 60)
			if b.Attempts != 3*k || b.Replies != 2*k || b.TotalMicros != 930*k {
				t.Fatal(n, b)
			}
		}
	}
	p, _ := m.statistics(monitorRequest{Window: 10, Slot: 2}, now.Add(60*time.Second))
	if p.Series[0].Attempts != 1 || p.Series[9].Attempts != 0 || p.Stats[1].Attempts != 9 {
		t.Fatal(p)
	}
	for _, req := range []monitorRequest{{Window: 11}, {Slot: 3}, {Window: -1}, {Slot: -1}} {
		if _, err := m.statistics(req, now); err == nil {
			t.Fatal(req)
		}
	}
	for _, n := range []int{5, 10, 60, 1440} {
		p, _ := m.statistics(monitorRequest{Window: n}, now.Add(24*time.Hour))
		if p.Stats[0].Attempts != 0 || p.Stats[1].Recent.Success != 0 {
			t.Fatal("stale bucket", n)
		}
	}
	m.stats[0].record(end+1440, timeBucket{attempts: 1, canceled: 1})
	p, _ = m.statistics(monitorRequest{Window: 1440}, now.Add(24*time.Hour))
	if p.Stats[0].Attempts != 1 || p.Series[47].Canceled != 1 {
		t.Fatal(p.Stats)
	}
}

func TestStatsWireAndReset(t *testing.T) {
	m := testMonitor(t, 1)
	m.stats = []upstreamStats{{Group: "test", Address: "tls://test"}}
	m.count, m.seq = 1, 1
	m.ring[0] = queryRecord{ID: 1, Name: "private.test"}
	m.stats[0].record(uint32(time.Now().Unix()/60), timeBucket{attempts: 2, success: 1, canceled: 1})
	for _, action := range []string{"stats", "reset"} {
		c, s := net.Pipe()
		go m.handle(s)
		if err := json.NewEncoder(c).Encode(monitorRequest{Action: action, Window: 60}); err != nil {
			t.Fatal(err)
		}
		var d struct {
			Stats []struct {
				Attempts int
				Recent   struct{ Success int }
			}
			Series []struct{ Canceled int }
			Rows   json.RawMessage
		}
		if err := json.NewDecoder(c).Decode(&d); err != nil {
			t.Fatal(err)
		}
		c.Close()
		if d.Rows != nil || len(d.Stats) != 1 || len(d.Series) != 12 {
			t.Fatal(d)
		}
		if action == "stats" && (d.Stats[0].Attempts != 2 || d.Stats[0].Recent.Success != 1 || d.Series[11].Canceled != 1) {
			t.Fatal(d)
		}
		if action == "reset" && (d.Stats[0].Attempts != 0 || d.Stats[0].Recent.Success != 0 || d.Series[11].Canceled != 0 || m.count != 1) {
			t.Fatal(d)
		}
	}
}
