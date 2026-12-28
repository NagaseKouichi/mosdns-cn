package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const manualLimit = 256

func validHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) > 63 || !safeHost.MatchString(label) {
			return false
		}
	}
	return true
}

// Online providers supply the fixed IP separately. Only a local administrator
// may add an unpinned hostname or explicitly select a LAN resolver.
func parseEndpoint(raw, scheme, ip string) (endpoint, error) {
	manual := scheme == ""
	if scheme == "tls" && !strings.Contains(raw, "://") {
		raw = "tls://" + raw
	}
	bad := errors.New("invalid DNS URL or hostname")
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 1024 || strings.ContainsAny(raw, "#% \t\r\n") || u.User != nil || u.ForceQuery || strings.HasSuffix(u.Host, ":") || !safePath.MatchString(u.Path) {
		return endpoint{}, bad
	}
	if u.Scheme == "doq" {
		u.Scheme = "quic"
	}
	if !manual && (u.Scheme != scheme || u.RawQuery != "") {
		return endpoint{}, bad
	}
	host := strings.ToLower(u.Hostname())
	literal, litErr := netip.ParseAddr(host)
	if litErr == nil {
		if !manual || !literal.IsGlobalUnicast() || literal.Zone() != "" || literal.Is4In6() {
			return endpoint{}, bad
		}
		host = literal.String()
	} else if !validHost(host) || strings.ContainsAny(u.Host, "[]") {
		return endpoint{}, bad
	}
	proto, def := "", "853"
	switch u.Scheme {
	case "https":
		proto, def = "DoH", "443"
		if u.Path == "" {
			u.Path = "/dns-query"
		}
	case "tls":
		proto = "DoT"
	case "quic":
		proto = "DoQ"
	default:
		return endpoint{}, errors.New("use https://, tls:// or quic://")
	}
	if u.Scheme != "https" {
		if u.Path != "" && u.Path != "/" {
			return endpoint{}, bad
		}
		u.Path = ""
	}
	port := u.Port()
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return endpoint{}, bad
	}
	for k, v := range q {
		if (k != "netaddr" && k != "keepalive") || len(v) != 1 || v[0] == "" {
			return endpoint{}, errors.New("only netaddr and keepalive are supported")
		}
	}
	if manual {
		ip = q.Get("netaddr")
	}
	if ip != "" {
		if h, p, err := net.SplitHostPort(ip); err == nil {
			if p == "" || (port != "" && port != p) {
				return endpoint{}, errors.New("missing or conflicting port")
			}
			ip, port = h, p
		} else if strings.HasPrefix(ip, "[") && strings.HasSuffix(ip, "]") {
			ip = ip[1 : len(ip)-1]
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" || addr.Is4In6() || !(addr.IsGlobalUnicast() || (manual && addr.IsLoopback())) {
			return endpoint{}, errors.New("invalid IP address")
		}
		ip = addr.String()
	}
	if port == "" {
		port = def
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return endpoint{}, errors.New("port must be 1-65535")
	}
	port = strconv.Itoa(int(n))
	u.Host = host
	if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	}
	u.RawQuery = ""
	if port != def && (ip == "" || u.Scheme == "https") {
		u.Host = net.JoinHostPort(host, port)
	}
	if ip != "" {
		// mosdns v3 gives DialAddr precedence over the URL, including its port.
		dial := ip
		if port != def {
			dial = net.JoinHostPort(ip, port)
		}
		u.RawQuery = "netaddr=" + dial
	} else if litErr == nil {
		ip = host
	}
	if value := q.Get("keepalive"); value != "" {
		seconds, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return endpoint{}, errors.New("invalid keepalive")
		}
		if u.RawQuery != "" {
			u.RawQuery += "&"
		}
		u.RawQuery += "keepalive=" + strconv.FormatUint(seconds, 10)
	}
	address := u.String()
	if len(address) > 1024 {
		return endpoint{}, bad
	}
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(address)))[:16]
	return endpoint{ID: id, Name: host, Protocol: proto, IP: ip, Address: address, Port: int(n), Manual: manual}, nil
}

func manualPath(path string) string { return filepath.Join(filepath.Dir(path), "manual-servers.txt") }

func parseManual(data string) ([]endpoint, error) {
	var entries []endpoint
	seen := map[string]bool{}
	for i, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		e, err := parseEndpoint(line, "", "")
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if !seen[e.ID] {
			entries = append(entries, e)
			seen[e.ID] = true
		}
		if len(entries) > manualLimit {
			return nil, fmt.Errorf("maximum %d manual servers", manualLimit)
		}
	}
	return entries, nil
}

func readManual(path string) ([]endpoint, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, catalogLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > catalogLimit {
		return nil, errors.New("manual list too large")
	}
	return parseManual(string(data))
}

func changeManual(path, action, input string) error {
	if strings.TrimSpace(input) == "" || len(input) > 32768 {
		return errors.New("expected 1-32768 bytes")
	}
	entries, err := readManual(path)
	if err != nil {
		return err
	}
	if action == "manual" {
		added, err := parseManual(input)
		if err != nil {
			return err
		}
		entries = append(entries, added...)
	}
	seen := map[string]bool{}
	var out strings.Builder
	for _, e := range entries {
		if seen[e.ID] || (action == "remove" && e.ID == input) {
			continue
		}
		seen[e.ID] = true
		fmt.Fprintln(&out, e.Address)
	}
	if len(seen) > manualLimit {
		return fmt.Errorf("maximum %d manual servers", manualLimit)
	}
	return saveDirectoryFile(path, []byte(out.String()))
}
