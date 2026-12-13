package shadenet

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEndpoint(t *testing.T) {
	cases := []struct {
		url   string
		want  string
		valid bool
	}{
		{"shadenet://127.0.0.1:8080", "127.0.0.1:8080", true},
		{"shadenet://[::1]:8080", "[::1]:8080", true},
		{"SHADENET://127.0.0.1:8080", "127.0.0.1:8080", true},
		{"shadenet://10.0.0.1:8080", "", false},
		{"shadenet://localhost:8080", "", false},
		{"shadenet://example.com:8080", "", false},
		{"shadenet://127.0.0.1", "", false},
		{"shadenet://127.0.0.1:0", "", false},
		{"shadenet://127.0.0.1:99999", "", false},
		{"shadenet://user:pass@127.0.0.1:8080", "", false},
		{"shadenet://127.0.0.1:8080/path", "", false},
		{"shadenet://127.0.0.1:8080?x=1", "", false},
		{"socks5://127.0.0.1:9050", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, err := Endpoint(tc.url)
		if tc.valid && (err != nil || got != tc.want) {
			t.Errorf("Endpoint(%q) = %q, %v; want %q", tc.url, got, err, tc.want)
		}
		if !tc.valid && err == nil {
			t.Errorf("Endpoint(%q) accepted an invalid proxy URL", tc.url)
		}
	}
}

func TestValidateToken(t *testing.T) {
	if err := ValidateToken(""); err == nil {
		t.Error("empty token accepted")
	}
	if err := ValidateToken(" leading"); err == nil {
		t.Error("leading whitespace accepted")
	}
	if err := ValidateToken("with space"); err == nil {
		t.Error("embedded space accepted")
	}
	if err := ValidateToken(strings.Repeat("x", 513)); err == nil {
		t.Error("overlong token accepted")
	}
	if err := ValidateToken("tok\u00e9n"); err == nil {
		t.Error("non-ASCII token accepted")
	}
	if err := ValidateToken("abc123_ABC-~.!"); err != nil {
		t.Errorf("reasonable token rejected: %v", err)
	}
}

// fakeShadenetProxy stands in for `shadenet proxy`: it requires the Basic
// credential, answers CONNECT with the given status, and for success splices
// the tunnel to the real destination.
type fakeShadenetProxy struct {
	listener  net.Listener
	token     string
	status    string // full response head; empty means success
	sawAuth   string
	sawTarget string
}

func startFakeProxy(t *testing.T, token string) *fakeShadenetProxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &fakeShadenetProxy{listener: listener, token: token}
	go proxy.serve()
	t.Cleanup(func() { listener.Close() })
	return proxy
}

func (p *fakeShadenetProxy) addr() string { return p.listener.Addr().String() }

func (p *fakeShadenetProxy) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		go p.handle(conn)
	}
}

func (p *fakeShadenetProxy) handle(conn net.Conn) {
	defer conn.Close()
	buffered := bufio.NewReader(conn)
	line, err := buffered.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) != 3 || parts[0] != "CONNECT" {
		return
	}
	p.sawTarget = parts[1]
	for {
		header, err := buffered.ReadString('\n')
		if err != nil || header == "\r\n" {
			break
		}
		if name, value, found := strings.Cut(header, ":"); found && strings.EqualFold(name, "Proxy-Authorization") {
			p.sawAuth = strings.TrimSpace(value)
		}
	}
	expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("shadenet:"+p.token))
	if p.status == "" {
		if subtle.ConstantTimeCompare([]byte(p.sawAuth), []byte(expected)) != 1 {
			conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nX-ShadeNet-Error: proxy_auth_required\r\n\r\n"))
			return
		}
		upstream, err := net.Dial("tcp", p.sawTarget)
		if err != nil {
			conn.Write([]byte("HTTP/1.1 502 Upstream unavailable\r\n\r\n"))
			return
		}
		defer upstream.Close()
		conn.Write([]byte("HTTP/1.1 200 Connection Established\r\nProxy-Agent: fake\r\n\r\n"))
		done := make(chan struct{})
		go func() { _, _ = io.Copy(upstream, buffered); upstream.Close(); close(done) }()
		_, _ = io.Copy(conn, upstream)
		<-done
		return
	}
	conn.Write([]byte(p.status))
}

func TestConnectOpensAuthenticatedTunnel(t *testing.T) {
	destination, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer destination.Close()
	go func() {
		for {
			conn, err := destination.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _, _ = io.Copy(c, c); c.Close() }(conn)
		}
	}()

	proxy := startFakeProxy(t, "sekret")
	dial, err := Dial("shadenet://"+proxy.addr(), "sekret")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(context.Background(), "tcp", destination.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if proxy.sawTarget != destination.Addr().String() {
		t.Fatalf("proxy saw target %q, want %q", proxy.sawTarget, destination.Addr().String())
	}
	expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("shadenet:sekret"))
	if proxy.sawAuth != expected {
		t.Fatalf("proxy saw auth %q, want %q", proxy.sawAuth, expected)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("tunnel echo failed: %q, %v", reply, err)
	}
}

func TestConnectSurfacesProxyError(t *testing.T) {
	proxy := startFakeProxy(t, "sekret")
	proxy.status = "HTTP/1.1 429 Too Many Requests\r\nX-ShadeNet-Error: budget_exhausted\r\nRetry-After: 30\r\n\r\n"
	dial, err := Dial("shadenet://"+proxy.addr(), "sekret")
	if err != nil {
		t.Fatal(err)
	}
	_, err = dial(context.Background(), "tcp", "example.com:443")
	if err == nil || !strings.Contains(err.Error(), "budget_exhausted") {
		t.Fatalf("dial error did not carry the proxy's error code: %v", err)
	}
}

func TestConnectRejectsWrongToken(t *testing.T) {
	proxy := startFakeProxy(t, "sekret")
	dial, err := Dial("shadenet://"+proxy.addr(), "wrong")
	if err != nil {
		t.Fatal(err)
	}
	_, err = dial(context.Background(), "tcp", "example.com:443")
	if err == nil || !strings.Contains(err.Error(), "proxy_auth_required") {
		t.Fatalf("wrong token was not refused with the proxy's code: %v", err)
	}
}

func TestConnectMissingTokenFailsFast(t *testing.T) {
	if _, err := Dial("shadenet://127.0.0.1:8080", ""); err == nil {
		t.Fatal("dialing without a token succeeded")
	}
}

// TestNewClientEndToEnd runs a full HTTPS request through the CONNECT dialer
// against a fake proxy and a real TLS server, with a self-signed server
// certificate trusted through SSL_CERT_FILE.
func TestNewClientEndToEnd(t *testing.T) {
	certPEM, keyPEM := selfSigned(t, "127.0.0.1")
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("through shadenet"))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	defer server.Close()
	certFile := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", certFile)

	destination := strings.TrimPrefix(server.URL, "https://")
	proxy := startFakeProxy(t, "sekret")
	proxyTarget := "shadenet://" + proxy.addr()
	client, err := NewClient(proxyTarget, "sekret")
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Get("https://" + destination + "/path")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || string(body) != "through shadenet" {
		t.Fatalf("unexpected response through the tunnel: %q, %v", body, err)
	}
	if proxy.sawTarget != destination {
		t.Fatalf("proxy tunneled to %q, want %q", proxy.sawTarget, destination)
	}

	if _, err := client.Get("http://" + destination + "/"); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("plain HTTP destination accepted: %v", err)
	}
	if proxy.sawTarget == destination+":80" {
		t.Fatal("plain HTTP request reached the proxy")
	}
}

// selfSigned returns a self-signed PEM certificate and key for host.
func selfSigned(t *testing.T, host string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP(host)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestStartConnectProxyForwardsThrough(t *testing.T) {
	proxy := startFakeProxy(t, "sekret")
	local, err := StartConnectProxy(context.Background(), "shadenet://"+proxy.addr(), "sekret")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()

	u, err := net.ResolveTCPAddr("tcp", hostOnly(local.URL))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(connectRequest(t, local.URL))); err != nil {
		t.Fatal(err)
	}
	buffered := bufio.NewReader(conn)
	line, err := buffered.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("local proxy did not establish the tunnel: %q, %v", line, err)
	}
	// The inner proxy must have received the CONNECT with its Basic
	// "shadenet:" credential, even though the companion authenticated as
	// "oa:".
	if proxy.sawTarget != "example.com:443" {
		t.Fatalf("inner proxy saw target %q", proxy.sawTarget)
	}
	expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("shadenet:sekret"))
	if proxy.sawAuth != expected {
		t.Fatalf("inner proxy saw auth %q, want %q", proxy.sawAuth, expected)
	}
}

func connectRequest(t *testing.T, proxyURL string) string {
	t.Helper()
	// proxyURL: http://oa:<password>@127.0.0.1:port
	rest := strings.TrimPrefix(proxyURL, "http://")
	creds, _, _ := strings.Cut(rest, "@")
	_, password, _ := strings.Cut(creds, ":")
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("oa:"+password))
	return "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: " + auth + "\r\n\r\n"
}

func hostOnly(proxyURL string) string {
	_, hostport, _ := strings.Cut(strings.TrimPrefix(proxyURL, "http://"), "@")
	return hostport
}

func TestConnectProxyRejectsForeignAuth(t *testing.T) {
	proxy := startFakeProxy(t, "sekret")
	local, err := StartConnectProxy(context.Background(), "shadenet://"+proxy.addr(), "sekret")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	conn, err := net.Dial("tcp", hostOnly(local.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("oa:wrong"))
	conn.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: " + auth + "\r\n\r\n"))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if !strings.Contains(line, "407") {
		t.Fatalf("local proxy accepted a foreign credential: %q", line)
	}
	if proxy.sawTarget != "" {
		t.Fatal("refused request still reached the inner proxy")
	}
}

func TestProxyAuthorizationShape(t *testing.T) {
	got := proxyAuthorization("tok")
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("shadenet:tok"))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		t.Fatalf("authorization %q, want %q", got, want)
	}
	// The companion's credential must use a different userinfo so the two
	// proxies cannot be confused.
	if strings.Contains(got, "oa:") {
		t.Fatal("inner credential reuses the companion's userinfo")
	}
}

func TestConnectRetriesTransientProxyFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var attempts int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buffered := bufio.NewReader(c)
				_, _ = buffered.ReadString('\n')
				for {
					line, err := buffered.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				if atomic.AddInt32(&attempts, 1) == 1 {
					_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nX-ShadeNet-Error: transport\r\n\r\n"))
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			}(conn)
		}
	}()
	dial, err := Dial("shadenet://"+listener.Addr().String(), "sekret")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("transient 502 was not retried: %v", err)
	}
	conn.Close()
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
}
