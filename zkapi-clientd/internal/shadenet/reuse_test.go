package shadenet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A conversation's provider credential scopes its tunnel pool: sequential
// requests with the same key reuse one CONNECT, while a different key gets a
// different tunnel. Public requests share a separate pool.
func TestKeyedTransportReusesTunnelPerCredential(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	oldTLS := tlsConfig
	tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	defer func() { tlsConfig = oldTLS }()

	proxy := startFakeProxy(t, "sekret")
	baseDial, err := Dial("shadenet://"+proxy.addr(), "sekret")
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return baseDial(ctx, network, addr)
	}
	client := &http.Client{Transport: httpsOnly{newKeyedTransport(dial)}}
	defer client.CloseIdleConnections()

	get := func(key string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, server.URL, nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	get("conversation-a")
	get("conversation-a")
	if got := dials.Load(); got != 1 {
		t.Fatalf("same credential opened %d tunnels, want 1", got)
	}
	get("conversation-b")
	if got := dials.Load(); got != 2 {
		t.Fatalf("different credential reused a tunnel: %d", got)
	}
	get("conversation-a")
	if got := dials.Load(); got != 2 {
		t.Fatalf("returning credential did not reuse its tunnel: %d", got)
	}
	get("")
	get("")
	if got := dials.Load(); got != 3 {
		t.Fatalf("public requests should share one separate tunnel: %d", got)
	}

	// A conversation's public policy reads and credentialed inference share
	// one tunnel; another conversation gets its own.
	getCtx := func(identity, key string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, server.URL, nil)
		req = req.WithContext(WithConversation(context.Background(), identity))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	getCtx("conv-a", "")
	getCtx("conv-a", "key-a")
	if got := dials.Load(); got != 4 {
		t.Fatalf("conversation policy/inference did not share a tunnel: %d", got)
	}
	getCtx("conv-b", "key-a")
	if got := dials.Load(); got != 5 {
		t.Fatalf("different conversation reused a tunnel: %d", got)
	}
}
