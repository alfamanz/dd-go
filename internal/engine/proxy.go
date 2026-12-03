package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Proxy is one parsed proxy endpoint.
type Proxy struct {
	Scheme string
	Host   string
	Port   string
	User   string
	Pass   string
}

func (p *Proxy) Addr() string {
	return net.JoinHostPort(p.Host, p.Port)
}

func (p *Proxy) URL() *url.URL {
	u := &url.URL{Scheme: p.Scheme, Host: p.Addr()}
	if p.User != "" {
		u.User = url.UserPassword(p.User, p.Pass)
	}
	return u
}

func (p *Proxy) key() string {
	return p.Scheme + "|" + p.Addr() + "|" + p.User + ":" + p.Pass
}

// ParseProxy accepts scheme://[user:pass@]host:port (http, https, socks5)
// or bare host:port, which defaults to http.
func ParseProxy(line string) (*Proxy, error) {
	s := strings.TrimSpace(line)
	if s == "" {
		return nil, fmt.Errorf("empty")
	}
	scheme := "http"
	rest := s
	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme = strings.ToLower(s[:idx])
		rest = s[idx+3:]
	}
	switch scheme {
	case "http", "https", "socks5":
	default:
		return nil, fmt.Errorf("unsupported scheme %q", scheme)
	}
	if strings.ContainsAny(rest, "/?#") {
		return nil, fmt.Errorf("path/query not allowed")
	}

	var user, pass string
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		cred := rest[:at]
		rest = rest[at+1:]
		if u, p, ok := strings.Cut(cred, ":"); ok {
			user, _ = url.PathUnescape(u)
			pass, _ = url.PathUnescape(p)
		} else {
			user, _ = url.PathUnescape(cred)
		}
		if user == "" {
			return nil, fmt.Errorf("empty user")
		}
	}

	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, fmt.Errorf("empty host")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("invalid port %q", port)
	}
	return &Proxy{Scheme: scheme, Host: host, Port: port, User: user, Pass: pass}, nil
}

// ProxyPool is a deduped, round-robin proxy list safe for live replacement.
type ProxyPool struct {
	mu   sync.RWMutex
	list []*Proxy
	seen map[string]struct{}
	next atomic.Uint64
}

func NewProxyPool() *ProxyPool {
	return &ProxyPool{seen: make(map[string]struct{})}
}

// SetText replaces the pool from a line-per-proxy document.
func (p *ProxyPool) SetText(text string) (valid, invalid int) {
	list := make([]*Proxy, 0, 64)
	seen := make(map[string]struct{})
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pr, err := ParseProxy(line)
		if err != nil {
			invalid++
			continue
		}
		k := pr.key()
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		list = append(list, pr)
	}
	p.mu.Lock()
	p.list = list
	p.seen = seen
	p.next.Store(0)
	p.mu.Unlock()
	return len(list), invalid
}

func (p *ProxyPool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.list)
}

func (p *ProxyPool) Next() *Proxy {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.list) == 0 {
		return nil
	}
	idx := p.next.Add(1) % uint64(len(p.list))
	return p.list[idx]
}

// proxyProvider builds the Transport.Proxy callback used by the http method.
// It returns nil when the pool is empty, which disables proxying.
func proxyProvider(pool *ProxyPool) func(*http.Request) (*url.URL, error) {
	return func(*http.Request) (*url.URL, error) {
		if pool == nil {
			return nil, nil
		}
		if p := pool.Next(); p != nil {
			return p.URL(), nil
		}
		return nil, nil
	}
}

// ProbeResult is the liveness outcome for one proxy line.
type ProbeResult struct {
	Line  string `json:"line"`
	Alive bool   `json:"alive"`
	Error string `json:"error,omitempty"`
}

// ProbeProxies parses text and probes every proxy concurrently by opening a
// tunnel to target. Alive entries keep the caller's original line. Invalid
// lines are counted, not probed. Duplicates are probed once.
func ProbeProxies(parent context.Context, text, target string, timeout time.Duration, workers int) ([]ProbeResult, int) {
	if target == "" {
		target = "1.1.1.1:443"
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	type job struct {
		idx  int
		p    *Proxy
		line string
	}
	var jobs []job
	seen := make(map[string]struct{})
	invalid := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := ParseProxy(line)
		if err != nil {
			invalid++
			continue
		}
		k := p.key()
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		jobs = append(jobs, job{idx: len(jobs), p: p, line: line})
	}
	results := make([]ProbeResult, len(jobs))
	if len(jobs) == 0 {
		return results, invalid
	}
	if workers < 1 {
		workers = 16
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(parent, timeout)
			defer cancel()
			conn, err := dialViaProxy(ctx, j.p, target)
			if err != nil {
				results[j.idx] = ProbeResult{Line: j.line, Error: err.Error()}
				return
			}
			conn.Close()
			results[j.idx] = ProbeResult{Line: j.line, Alive: true}
		}(j)
	}
	wg.Wait()
	return results, invalid
}

// dialViaProxy opens a TCP stream to target through p. For socks5 the SOCKS5
// CONNECT command is used; for http/https an HTTP CONNECT tunnel is built.
func dialViaProxy(ctx context.Context, p *Proxy, target string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var (
		conn net.Conn
		err  error
	)
	if p.Scheme == "https" {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: p.Host},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", p.Addr())
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", p.Addr())
	}
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	conn.SetDeadline(deadline)
	tunnel := conn
	if p.Scheme == "socks5" {
		err = socks5Handshake(conn, p, target)
	} else {
		tunnel, err = httpConnectHandshake(conn, p, target)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	tunnel.SetDeadline(time.Time{})
	return tunnel, nil
}

func socks5Handshake(conn net.Conn, p *Proxy, target string) error {
	methods := []byte{0x00}
	if p.User != "" {
		methods = []byte{0x00, 0x02}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5: bad version %d", resp[0])
	}
	switch resp[1] {
	case 0x00:
	case 0x02:
		if p.User == "" {
			return fmt.Errorf("socks5: server requires user/pass")
		}
		u := []byte(p.User)
		pw := []byte(p.Pass)
		if len(u) > 255 || len(pw) > 255 {
			return fmt.Errorf("socks5: credentials too long")
		}
		auth := []byte{0x01, byte(len(u))}
		auth = append(auth, u...)
		auth = append(auth, byte(len(pw)))
		auth = append(auth, pw...)
		if _, err := conn.Write(auth); err != nil {
			return err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil {
			return err
		}
		if ar[1] != 0x00 {
			return fmt.Errorf("socks5: authentication failed")
		}
	case 0xff:
		return fmt.Errorf("socks5: no acceptable auth method")
	default:
		return fmt.Errorf("socks5: unsupported auth method %d", resp[1])
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("socks5: bad target port %q", portStr)
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("socks5: target host too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fmt.Errorf("socks5: connect failed (code %d)", head[1])
	}
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return err
		}
		addrLen = int(lb[0])
	default:
		return fmt.Errorf("socks5: bad address type %d", head[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, addrLen+2)); err != nil {
		return err
	}
	return nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

func httpConnectHandshake(conn net.Conn, p *Proxy, target string) (net.Conn, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\n", target)
	fmt.Fprintf(&b, "Host: %s\r\n", target)
	if p.User != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(p.User + ":" + p.Pass))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, err
	}

	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(status)
	if len(fields) < 2 || fields[1] != "200" {
		return nil, fmt.Errorf("proxy CONNECT failed: %s", strings.TrimSpace(status))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}
