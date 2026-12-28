package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/IrineSistiana/mosdns/v3/dispatcher/handler"
	"github.com/IrineSistiana/mosdns/v3/dispatcher/pkg/matcher/netlist"
	"github.com/miekg/dns"
)

const (
	catalogURL   = "https://raw.githubusercontent.com/network-infrastructure/public-dns-servers/main/dns_servers.json"
	catalogFile  = "/etc/mosdns-cn/servers.json"
	catalogLimit = 512 << 10
	batchSize    = 4
)

type provider struct {
	Name          string
	IPv4, IPv6    []string
	DoH, DoT, DoQ string
}

type endpoint struct {
	ID, Name, Protocol, IP, Address string
	Port                            int
	Manual                          bool
	Region                          string
}
type directory struct {
	Servers       []endpoint
	RegionWarning bool
	ManualWarning string
	ManualCount   int
	Updated       int64
	Warning       string
	Source        string
	DefaultSource string
}

type catalogDocument struct {
	Servers []provider `json:"servers"`
	Source  string     `json:"source_url,omitempty"`
}

var safeHost = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$")
var safePath = regexp.MustCompile("^[/a-zA-Z0-9._~-]*$")
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func loadCNRanges(path string) (*netlist.List, map[int]bool) {
	list := netlist.NewList()
	covered := make(map[int]bool)
	geo, err := netlist.LoadGeoIPFromDAT(path, "cn")
	valid := err == nil && len(geo.GetCidr()) > 0
	if valid {
		for _, block := range geo.GetCidr() {
			bits := len(block.GetIp()) * 8
			if (bits != 32 && bits != 128) || block.GetPrefix() == 0 || int(block.GetPrefix()) > bits {
				valid = false
				break
			}
			covered[bits] = true
		}
	}
	valid = valid && netlist.LoadFromV2CIDR(list, geo.GetCidr()) == nil
	if valid {
		list.Sort()
	}
	if !valid {
		return nil, nil
	}
	return list, covered
}

// Use the same CN ranges as the default OpenWrt routing rule. Only classify
// pinned addresses: resolving a hostname here could recurse through mosdns.
func (d *directory) setRegions(path string) {
	if len(d.Servers) == 0 {
		return
	}
	list, covered := loadCNRanges(path)
	valid := list != nil
	d.RegionWarning = !valid
	for i := range d.Servers {
		s := &d.Servers[i]
		s.Region = "unknown"
		ip, err := netip.ParseAddr(s.IP)
		if err != nil {
			continue
		}
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || carrierNAT.Contains(ip) {
			s.Region = "local"
			continue
		}
		if !valid || !ip.IsGlobalUnicast() || !covered[ip.BitLen()] {
			continue
		}
		if match, err := list.Match(net.IP(ip.AsSlice())); err == nil {
			s.Region = "noncn"
			if match {
				s.Region = "cn"
			}
		}
	}
}

func catalogEntries(providers []provider) []endpoint {
	seen := make(map[string]bool)
	entries := []endpoint{}
	for _, s := range providers {
		if len(s.Name) > 120 || strings.TrimSpace(s.Name) == "" || len(s.IPv4)+len(s.IPv6) > 32 {
			continue
		}
		for _, raw := range append(append([]string(nil), s.IPv4...), s.IPv6...) {
			ip, err := netip.ParseAddr(raw)
			if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() || carrierNAT.Contains(ip) {
				continue
			}
			for _, service := range []struct{ scheme, addr string }{{"https", s.DoH}, {"tls", s.DoT}, {"quic", s.DoQ}} {
				if service.addr == "" {
					continue
				}
				e, err := parseEndpoint(service.addr, service.scheme, ip.String())
				if err != nil || seen[e.Address] {
					continue
				}
				seen[e.Address] = true
				e.Name = s.Name
				entries = append(entries, e)
			}
		}
	}
	return entries
}

func parseCatalog(data []byte) (catalogDocument, error) {
	var doc catalogDocument
	if len(data) > catalogLimit || json.Unmarshal(data, &doc) != nil || len(doc.Servers) > 128 {
		return catalogDocument{}, errors.New("invalid DNS directory or size limit exceeded")
	}
	if n := len(catalogEntries(doc.Servers)); n == 0 || n > 512 {
		return catalogDocument{}, errors.New("invalid endpoint count")
	}
	return doc, nil
}

func validCatalogSource(src string) bool {
	u, err := url.Parse(src)
	return err == nil && len(src) <= 2048 && u.Scheme == "https" && u.Hostname() != "" &&
		u.User == nil && !strings.ContainsAny(src, "#\\ \t\r\n") && !strings.HasSuffix(src, "，")
}

func catalogClient() *http.Client {
	// Check the actual destination after name resolution, including IPv6.
	dialer := net.Dialer{Control: func(_, addr string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || !ap.Addr().Unmap().IsGlobalUnicast() {
			return errors.New("invalid catalog destination")
		}
		return nil
	}}
	return &http.Client{
		Transport:     &http.Transport{DialContext: dialer.DialContext},
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func updateCatalog(client *http.Client, src, path string) error {
	if !validCatalogSource(src) {
		return errors.New("expected a direct HTTPS JSON URL without credentials or fragments")
	}
	resp, err := client.Get(src)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return urlErr.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, catalogLimit+1))
	if err != nil {
		return err
	}
	doc, err := parseCatalog(data)
	if err != nil {
		return err
	}
	// The downloaded file must never choose the source for the next update.
	// Commit the URL and its validated entries in one atomic rename.
	doc.Source = src
	data, err = json.Marshal(doc)
	if err != nil || len(data) > catalogLimit {
		return errors.New("catalog too large to save")
	}
	return saveDirectoryFile(path, data)
}

func saveDirectoryFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dns-list-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

func loadDirectory(path string) directory {
	d := directory{Source: catalogURL, DefaultSource: catalogURL}
	var providers []provider
	f, err := os.Open(path)
	if err == nil {
		defer f.Close()
		data, readErr := io.ReadAll(io.LimitReader(f, catalogLimit+1))
		online, parseErr := parseCatalog(data)
		if readErr != nil || parseErr != nil {
			d.Warning = "invalid"
		} else {
			providers = online.Servers
			if validCatalogSource(online.Source) {
				d.Source = online.Source
			}
			if info, e := f.Stat(); e == nil {
				d.Updated = info.ModTime().Unix()
			}
		}
	} else if !os.IsNotExist(err) {
		d.Warning = "invalid"
	}
	d.Servers = []endpoint{}
	manual, err := readManual(manualPath(path))
	if err != nil {
		d.ManualWarning = err.Error()
	}
	seen := map[string]bool{}
	for _, e := range manual {
		seen[e.ID] = true
		d.Servers = append(d.Servers, e)
	}
	d.ManualCount = len(manual)
	for _, e := range catalogEntries(providers) {
		if !seen[e.ID] {
			d.Servers = append(d.Servers, e)
		}
	}
	return d
}

type measurement struct {
	ID                   string
	First, Mean, Success int
	Error                string
}

func measure(id string, forward handler.Executable) measurement {
	m := measurement{ID: id}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	elapsed := time.Duration(0)
	for i := 0; i < 3; i++ {
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		qc := handler.NewContext(q, nil)
		attempt, stop := context.WithTimeout(ctx, 5*time.Second)
		start := time.Now()
		err := forward.Exec(attempt, qc, nil)
		duration := time.Since(start)
		stop()
		if err != nil {
			m.Error = err.Error()
			if errors.Is(err, context.DeadlineExceeded) {
				m.Error = "timeout"
			}
			if len(m.Error) > 180 {
				m.Error = m.Error[:180]
			}
			break
		}
		r := qc.R()
		if r == nil || !r.Response || r.Truncated || r.Id != q.Id || len(r.Question) != 1 ||
			!strings.EqualFold(r.Question[0].Name, q.Question[0].Name) || r.Question[0].Qtype != dns.TypeA {
			m.Error = "invalid response"
			break
		}
		if r.Rcode != dns.RcodeSuccess {
			m.Error = dns.RcodeToString[r.Rcode]
			if m.Error == "" {
				m.Error = "DNS error"
			}
			break
		}
		found := false
		for _, rr := range r.Answer {
			if a, ok := rr.(*dns.A); ok && !a.A.IsUnspecified() && !a.A.IsLoopback() {
				found = true
				break
			}
		}
		if !found {
			m.Error = "no A record"
			break
		}
		m.Success++
		if i == 0 {
			m.First = int(duration.Milliseconds())
		} else {
			elapsed += duration
			m.Mean = int((elapsed / time.Duration(i)).Milliseconds())
		}
	}
	return m
}

// Each invocation is a short-lived process. Accept only IDs in the validated
// directory, never an arbitrary resolver URL supplied by the browser.
func runCatalog(action string) error {
	if action == "manual" || action == "remove" {
		if err := changeManual(manualPath(catalogFile), action, opt.CatalogEntries); err != nil {
			return err
		}
		action = "list"
	}
	if action == "update" {
		src := strings.TrimSpace(opt.CatalogSource)
		if src == "" {
			src = loadDirectory(catalogFile).Source
		}
		if err := updateCatalog(catalogClient(), src, catalogFile); err != nil {
			return err
		}
		action = "list"
	}
	d := loadDirectory(catalogFile)
	if action == "list" {
		d.setRegions(filepath.Join(filepath.Dir(catalogFile), "cn.dat"))
	}
	return catalogCommand(d, action, os.Stdout)
}

func catalogCommand(d directory, action string, out io.Writer) error {
	if action == "list" {
		return json.NewEncoder(out).Encode(d)
	}
	ids := strings.Split(action, ",")
	if len(ids) > batchSize {
		return errors.New("batch too large")
	}
	allowed := make(map[string]string)
	for _, e := range d.Servers {
		allowed[e.ID] = e.Address
	}
	forwards := make([]handler.Executable, len(ids))
	for i, id := range ids {
		address, ok := allowed[id]
		if !ok {
			return errors.New("unknown or duplicate endpoint ID")
		}
		delete(allowed, id)
		args, err := initFastForwardArgs([]string{address})
		if err != nil {
			return err
		}
		forwards[i], err = newForwarder("probe", args)
		if err != nil {
			return err
		}
	}
	results := make([]measurement, len(ids))
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func(i int) { defer wg.Done(); results[i] = measure(ids[i], forwards[i]) }(i)
	}
	wg.Wait()
	return json.NewEncoder(out).Encode(results)
}
