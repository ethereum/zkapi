// Package shadenet routes destination HTTPS through the local ShadeNet proxy
// (github.com/dmarzzz/shade-tree-node, `shadenet proxy`) instead of a Tor
// SOCKS port. The proxy speaks HTTP CONNECT authenticated with
// `Proxy-Authorization: Basic shadenet:<token>`, opens one proof-gated tunnel
// per connection, and never falls back to a direct route. TLS stays end to
// end between the daemon and the destination; the proxy and the Shade Tree
// node see neither plaintext nor the provider's TLS session.
package shadenet

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/tls"
)

// connectTimeout bounds the whole CONNECT handshake. The proxy may hold the
// request while its budget queue (shade-tree-node ADR 0013) waits, so this is
// generous; a caller's context still cancels earlier.
const connectTimeout = 3 * time.Minute

const maxResponseHead = 16 << 10

// IsShadenet reports whether relayURL selects the local ShadeNet proxy.
func IsShadenet(relayURL string) bool {
	return strings.HasPrefix(strings.ToLower(relayURL), "shadenet://")
}

// Endpoint validates a shadenet:// relay URL and returns the proxy address.
// The rules mirror the SOCKS5/Tor transports: a numeric loopback address and
// explicit port without credentials, path, query, or fragment.
func Endpoint(relayURL string) (string, error) {
	u, err := url.Parse(relayURL)
	if err != nil || !strings.EqualFold(u.Scheme, "shadenet") || u.User != nil || u.Fragment != "" ||
		u.Opaque != "" || u.RawQuery != "" || u.Path != "" || u.Hostname() == "" {
		return "", errors.New("ShadeNet transport must use shadenet://IP:PORT without credentials, path, or query")
	}
	ip := net.ParseIP(u.Hostname())
	port, portErr := strconv.ParseUint(u.Port(), 10, 16)
	if ip == nil || !ip.IsLoopback() || portErr != nil || port == 0 {
		return "", errors.New("ShadeNet proxy must be a numeric loopback address and port")
	}
	return u.Host, nil
}

// ValidateToken checks the saved local proxy credential: non-empty, printable
// ASCII without spaces, bounded, and safe in an HTTP header.
func ValidateToken(token string) error {
	if token == "" {
		return errors.New("ShadeNet transport requires shadenet_token (the local shadenet proxy's token); set it with config --shadenet-token")
	}
	if len(token) > 512 || strings.ContainsAny(token, "\r\n") {
		return errors.New("shadenet_token must be 1 to 512 characters without newlines")
	}
	if strings.TrimSpace(token) != token {
		return errors.New("shadenet_token must not start or end with whitespace")
	}
	for _, r := range token {
		if r <= 0x20 || r >= 0x7f {
			return errors.New("shadenet_token must be printable ASCII without spaces")
		}
	}
	return nil
}

// proxyAuthorization builds the value the Rust proxy accepts for CONNECT:
// Basic base64("shadenet:" + token). A bearer token is only for the proxy's
// local GET endpoints, never for tunnels.
func proxyAuthorization(token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("shadenet:"+token))
}

// Dial returns an http.Transport dialer that opens every address as an
// authenticated CONNECT tunnel on the local proxy. It refuses to run without
// a token; there is no unauthenticated fallback.
func Dial(relayURL, token string) (func(context.Context, string, string) (net.Conn, error), error) {
	proxy, err := Endpoint(relayURL)
	if err != nil {
		return nil, err
	}
	if err := ValidateToken(token); err != nil {
		return nil, err
	}
	authorization := proxyAuthorization(token)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		const attempts = 3
		delay := 500 * time.Millisecond
		var last error
		for attempt := 0; attempt < attempts; attempt++ {
			started := time.Now()
			conn, err := connect(ctx, proxy, authorization, address)
			if err == nil {
				return conn, nil
			}
			last = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var retryable retryableConnectError
			// A long wait was the proxy's budget queue, not a transient
			// refusal; re-queueing would only put the request at the back.
			if !errors.As(err, &retryable) || time.Since(started) > 45*time.Second || attempt == attempts-1 {
				return nil, err
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return nil, ctx.Err()
			case <-timer.C:
			}
			delay *= 2
		}
		return nil, last
	}, nil
}

// retryableConnectError marks a failed CONNECT that may succeed on another
// attempt (a different gateway/circuit, or a transient proxy/RPC failure).
// Authentication and destination-policy refusals are not retryable.
type retryableConnectError struct{ err error }

func (e retryableConnectError) Error() string { return e.err.Error() }
func (e retryableConnectError) Unwrap() error { return e.err }

// connect performs the CONNECT handshake and returns the established tunnel.
func connect(ctx context.Context, proxy, authorization, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" || len(host) == 0 || len(host) > 253 || strings.ContainsAny(host, "/?#@ \\%\r\n") {
		return nil, errors.New("invalid ShadeNet destination")
	}
	var dialer net.Dialer
	dialer.Timeout = 20 * time.Second
	conn, err := dialer.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, retryableConnectError{fmt.Errorf("ShadeNet proxy unavailable: %w", err)}
	}
	deadline := time.Now().Add(connectTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	request := "CONNECT " + address + " HTTP/1.1\r\nHost: " + address + "\r\nProxy-Authorization: " + authorization + "\r\n\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		conn.Close()
		return nil, retryableConnectError{fmt.Errorf("ShadeNet CONNECT failed: %w", err)}
	}
	buffered := bufio.NewReader(conn)
	line, err := readHead(buffered)
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, retryableConnectError{errors.New("ShadeNet proxy CONNECT response failed (destination details withheld)")}
	}
	status, ok := parseStatusLine(line)
	if !ok || status < 200 || status > 299 {
		conn.Close()
		err := fmt.Errorf("ShadeNet proxy refused the tunnel%s", responseCause(line, buffered))
		if status >= 500 {
			return nil, retryableConnectError{err}
		}
		return nil, err
	}
	// The tunnel is established: clear the handshake deadline and hand the
	// caller any bytes that arrived behind the response head.
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Reader: buffered, Conn: conn}, nil
}

// readHead reads the response head bounded by maxResponseHead.
func readHead(buffered *bufio.Reader) (string, error) {
	var head strings.Builder
	for {
		line, err := buffered.ReadString('\n')
		if err != nil {
			return "", err
		}
		head.WriteString(line)
		if head.Len() > maxResponseHead {
			return "", errors.New("ShadeNet proxy response head exceeded the size limit")
		}
		if line == "\r\n" || line == "\n" {
			return head.String(), nil
		}
	}
}

// bufferedConn keeps bytes that arrived behind the response head on the
// tunnel. Only Read is overridden: bufio.Reader and net.Conn both define one.
type bufferedConn struct {
	*bufio.Reader
	net.Conn
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.Reader.Read(p) }

// parseStatusLine reads the request line `HTTP/1.x <status> <reason>`.
func parseStatusLine(line string) (int, bool) {
	parts := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") {
		return 0, false
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, false
	}
	return status, true
}

// responseCause names the proxy's fixed error code, if it sent one. The
// X-ShadeNet-Error value is a bounded ASCII code; anything unexpected is
// dropped rather than surfaced.
func responseCause(line string, buffered *bufio.Reader) string {
	for {
		header, err := buffered.ReadString('\n')
		if err != nil || header == "\r\n" {
			break
		}
		if name, value, found := strings.Cut(header, ":"); found && strings.EqualFold(strings.TrimSpace(name), "X-ShadeNet-Error") {
			code := strings.TrimSpace(value)
			if code == "" || len(code) > 64 || strings.ContainsFunc(code, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) {
				break
			}
			return fmt.Sprintf(" (%s)", code)
		}
	}
	return fmt.Sprintf(" (HTTP %s)", strings.TrimSpace(line))
}

// NewClient mirrors relay.NewClient's HTTPS-only, cookie-free posture with
// every connection opened through the ShadeNet proxy. Tunnels are reused only
// for requests carrying the same provider credential (the Authorization
// header), which the daemon scopes to one conversation/key. Different
// conversations therefore do not share a tunnel, while sequential requests in
// one conversation avoid a fresh proof-gated CONNECT each time.
func NewClient(relayURL, token string) (*http.Client, error) {
	return newClient(relayURL, token, keyedIdleTimeout)
}

// NewMetadataClient is the policy/catalog transport. Metadata reads happen
// in bursts before a lease, so their connections are released quickly to
// free ShadeNet session streams for the verifier and inference legs. The
// inference transport keeps the longer conversation idle window.
func NewMetadataClient(relayURL, token string) (*http.Client, error) {
	return newClient(relayURL, token, 5*time.Second)
}

func newClient(relayURL, token string, idle time.Duration) (*http.Client, error) {
	dialContext, err := Dial(relayURL, token)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport:     httpsOnly{newKeyedTransportWithIdle(dialContext, idle)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type conversationKey struct{}

// WithConversation marks a request context with the daemon's conversation
// identity. The transport uses it to keep one tunnel for all requests in a
// conversation, including public policy/catalog reads that carry no provider
// credential.
func WithConversation(ctx context.Context, identity string) context.Context {
	if identity == "" {
		return ctx
	}
	return context.WithValue(ctx, conversationKey{}, identity)
}

func conversationFrom(ctx context.Context) string {
	identity, _ := ctx.Value(conversationKey{}).(string)
	return identity
}

// keyedTransport keeps one HTTP connection pool per conversation. The daemon
// gives each conversation a distinct identity and provider key, so a pool is
// also a conversation boundary: keep-alive never links two conversations
// through the same tunnel. Requests without a conversation identity share a
// pool per provider credential (or one public pool).
type keyedTransport struct {
	dial func(context.Context, string, string) (net.Conn, error)
	idle time.Duration

	mu      sync.Mutex
	entries map[string]*keyedEntry
}

type keyedEntry struct {
	transport *http.Transport
	timer     *time.Timer
}

const (
	maxKeyedTransports = 128
	keyedTransportTTL  = 10 * time.Minute
	keyedIdleTimeout   = 45 * time.Second
)

func newKeyedTransport(dial func(context.Context, string, string) (net.Conn, error)) *keyedTransport {
	return newKeyedTransportWithIdle(dial, keyedIdleTimeout)
}

func newKeyedTransportWithIdle(dial func(context.Context, string, string) (net.Conn, error), idle time.Duration) *keyedTransport {
	return &keyedTransport{dial: dial, idle: idle, entries: make(map[string]*keyedEntry)}
}

func (k *keyedTransport) transportFor(key string) *http.Transport {
	k.mu.Lock()
	defer k.mu.Unlock()
	if entry, ok := k.entries[key]; ok {
		entry.timer.Reset(keyedTransportTTL)
		return entry.transport
	}
	transport := &http.Transport{
		Proxy:           nil,
		DialContext:     k.dial,
		TLSClientConfig: tlsConfig,
		// A custom dialer/TLS config disables Go's automatic HTTP/2
		// setup. Force it so concurrent policy/catalog/inference requests
		// to one origin share a single CONNECT tunnel instead of opening
		// one per request.
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    20 * time.Second,
		ResponseHeaderTimeout:  5 * time.Minute,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 1 << 20,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    1,
		MaxConnsPerHost:        4,
		IdleConnTimeout:        k.idle,
	}
	entry := &keyedEntry{transport: transport}
	entry.timer = time.AfterFunc(keyedTransportTTL, func() { k.evict(key, entry) })
	k.entries[key] = entry
	if len(k.entries) > maxKeyedTransports {
		// Evict an arbitrary idle pool; CloseIdleConnections is safe even if
		// another request is using the transport.
		for oldKey, old := range k.entries {
			if oldKey == key {
				continue
			}
			old.timer.Stop()
			old.transport.CloseIdleConnections()
			delete(k.entries, oldKey)
			break
		}
	}
	return transport
}

func (k *keyedTransport) evict(key string, entry *keyedEntry) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if current, ok := k.entries[key]; ok && current == entry {
		entry.transport.CloseIdleConnections()
		delete(k.entries, key)
	}
}

func (k *keyedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	key := ""
	if identity := conversationFrom(req.Context()); identity != "" {
		key = "conversation:" + identity
	} else if auth := req.Header.Get("Authorization"); auth != "" {
		digest := sha256.Sum256([]byte(auth))
		key = "credential:" + string(digest[:])
	}
	return k.transportFor(key).RoundTrip(req)
}

func (k *keyedTransport) CloseIdleConnections() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for key, entry := range k.entries {
		entry.timer.Stop()
		entry.transport.CloseIdleConnections()
		delete(k.entries, key)
	}
}

var tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}

type httpsOnly struct{ base http.RoundTripper }

func (t httpsOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.User != nil {
		return nil, errors.New("upstream transport requires destination HTTPS")
	}
	return t.base.RoundTrip(r)
}

func (t httpsOnly) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// ConnectProxy gives the Rust prover the same ShadeNet route as Go while
// enforcing HTTPS-only access. It accepts authenticated CONNECT only, and
// neither sees nor terminates the destination's TLS session.
type ConnectProxy struct {
	URL    string // contains a process-local credential; do not log
	server *http.Server
	cancel context.CancelFunc
}

// StartConnectProxy binds a loopback CONNECT proxy that forwards through the
// ShadeNet proxy, mirroring relay.StartConnectProxy for the companion.
func StartConnectProxy(ctx context.Context, relayURL, token string) (*ConnectProxy, error) {
	dialContext, err := Dial(relayURL, token)
	if err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	password := hex.EncodeToString(secret)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("oa:"+password))
	server := &http.Server{Handler: connectHandler(life, auth, func(ctx context.Context, target string) (net.Conn, error) { return dialContext(ctx, "tcp", target) }), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	proxy := &ConnectProxy{URL: "http://oa:" + password + "@" + listener.Addr().String(), server: server, cancel: cancel}
	go func() { _ = server.Serve(listener) }()
	return proxy, nil
}

func (p *ConnectProxy) Close() error { p.cancel(); return p.server.Close() }

func connectHandler(life context.Context, authorization string, dialer func(context.Context, string) (net.Conn, error)) http.Handler {
	expected := sha256.Sum256([]byte(authorization))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actual := sha256.Sum256([]byte(r.Header.Get("Proxy-Authorization")))
		if subtle.ConstantTimeCompare(actual[:], expected[:]) != 1 || r.Header.Get("Origin") != "" {
			w.Header().Set("Proxy-Authenticate", `Basic realm="OA local prover"`)
			http.Error(w, "Proxy authentication required", 407)
			return
		}
		if r.Method != "CONNECT" {
			http.Error(w, "HTTPS CONNECT required", 405)
			return
		}
		host, port, err := net.SplitHostPort(r.Host)
		if err != nil || port != "443" || len(host) == 0 || len(host) > 253 || strings.ContainsAny(host, "/?#@ \\%\r\n") {
			http.Error(w, "HTTPS destination required", 400)
			return
		}
		if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()) {
			http.Error(w, "Public destination required", 403)
			return
		}
		if host == "localhost" {
			http.Error(w, "Public destination required", 403)
			return
		}
		upstream, err := dialer(r.Context(), r.Host)
		if err != nil {
			http.Error(w, "Upstream connection unavailable", 502)
			return
		}
		defer upstream.Close()
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "CONNECT unavailable", 500)
			return
		}
		downstream, buffer, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer downstream.Close()
		stop := context.AfterFunc(life, func() { downstream.Close(); upstream.Close() })
		defer stop()
		_, err = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		if err != nil {
			return
		}
		if buffer.Flush() != nil {
			return
		}
		done := make(chan struct{})
		go func() { _, _ = io.Copy(upstream, buffer); upstream.Close(); downstream.Close(); close(done) }()
		_, _ = io.Copy(downstream, upstream)
		downstream.Close()
		upstream.Close()
		<-done
	})
}
