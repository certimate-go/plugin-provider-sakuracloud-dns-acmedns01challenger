package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/go-acme/lego/v5/platform/env"
	upstream "github.com/go-acme/lego/v5/providers/dns/sakuracloud"
)

const (
	providerType = "sakuracloud-dns"
	accessType   = "sakuracloud-dns"
)

type accessConfig struct {
	AccessToken       setting `json:"accessToken"`
	AccessTokenSecret setting `json:"accessTokenSecret"`
}

func (c accessConfig) validate() error {
	if c.AccessToken == "" {
		return fmt.Errorf("DNS access config requires %s", "accessToken")
	}
	if c.AccessTokenSecret == "" {
		return fmt.Errorf("DNS access config requires %s", "accessTokenSecret")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	config := upstream.NewDefaultConfig()
	config.Token = string(access.AccessToken)
	config.Secret = string(access.AccessTokenSecret)
	config.HTTPClient.Timeout = 10 * time.Second
	if timeout, err := env.ParseSecond(string(opts.HttpTimeout)); err == nil {
		config.HTTPClient.Timeout = timeout
	}
	if opts.TTL > 0 {
		config.TTL = opts.TTL
	}
	return upstream.NewDNSProviderConfig(config)
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
