package main

import (
	"context"
	"net/http"

	"github.com/OpenAnonymity/oa-chat/oa-clientd/pkg/relay"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/config"
	"github.com/ethereum/zkapi/zkapi-clientd/internal/shadenet"
)

// newRelayClient builds the saved transport: direct, Wisp, SOCKS5, Tor, or
// the local ShadeNet proxy. Every transport client comes from here so no
// call site can fall back to direct access by accident.
func newRelayClient(c config.Config) (*http.Client, error) {
	if shadenet.IsShadenet(c.RelayURL) {
		return shadenet.NewClient(c.RelayURL, c.ShadenetToken)
	}
	return relay.NewClient(c.RelayURL)
}

// companionProxy is the local CONNECT bridge the managed prover dials. It
// wraps the relay and ShadeNet implementations behind one shape.
type companionProxy struct {
	url   string
	close func() error
}

func (p companionProxy) URL() string { return p.url }

func (p companionProxy) Close() error { return p.close() }

// startCompanionProxy gives the companion's CONNECT requests the saved route,
// including ShadeNet mode.
func startCompanionProxy(ctx context.Context, c config.Config) (companionProxy, error) {
	if shadenet.IsShadenet(c.RelayURL) {
		proxy, err := shadenet.StartConnectProxy(ctx, c.RelayURL, c.ShadenetToken)
		if err != nil {
			return companionProxy{}, err
		}
		return companionProxy{url: proxy.URL, close: proxy.Close}, nil
	}
	proxy, err := relay.StartConnectProxy(ctx, c.RelayURL)
	if err != nil {
		return companionProxy{}, err
	}
	return companionProxy{url: proxy.URL, close: proxy.Close}, nil
}
