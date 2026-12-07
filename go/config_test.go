package operon

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type staticTokenProvider struct{}

func (staticTokenProvider) Token(context.Context) (Token, error) {
	return Token{AccessToken: "injected-token", ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func TestConfigValidateFillsDefaults(t *testing.T) {
	cfg := Config{
		ClientID:     "client",
		ClientSecret: "secret",
	}

	require.NoError(t, cfg.Validate())
	require.Equal(t, DefaultBaseURL, cfg.BaseURL)
	require.Equal(t, DefaultTokenURL, cfg.TokenURL)
	require.Equal(t, defaultTokenLeeway, cfg.TokenLeeway)
	require.Equal(t, AlgorithmEd25519, cfg.SigningAlgorithm)
	require.Zero(t, cfg.SessionHeartbeatInterval)
	require.Zero(t, cfg.SessionHeartbeatTimeout)
	require.Empty(t, cfg.SessionHeartbeatURL)
}

func TestConfigValidateRejectsMissingCredentials(t *testing.T) {
	cfg := Config{ClientID: ""}
	err := cfg.Validate()
	require.Error(t, err)

	cfg = Config{ClientID: "client"}
	err = cfg.Validate()
	require.Error(t, err)
}

func TestConfigValidateAcceptsInjectedTokenProviderMode(t *testing.T) {
	cfg := Config{
		BaseURL:       "https://example.test/client-api",
		TokenProvider: staticTokenProvider{},
	}

	require.NoError(t, cfg.Validate())
	require.Equal(t, "https://example.test/client-api", cfg.BaseURL)
	require.Empty(t, cfg.TokenURL)
	require.Equal(t, defaultTokenLeeway, cfg.TokenLeeway)
	require.Equal(t, AlgorithmEd25519, cfg.SigningAlgorithm)
}

func TestConfigValidateRejectsAllMixedInjectedAuthSettings(t *testing.T) {
	tests := map[string]func(*Config){
		"client id":     func(c *Config) { c.ClientID = "client" },
		"client secret": func(c *Config) { c.ClientSecret = "secret" },
		"token url":     func(c *Config) { c.TokenURL = "https://auth.example/token" },
		"scope":         func(c *Config) { c.Scope = "transactions:write" },
		"audience":      func(c *Config) { c.Audience = []string{"client-api"} },
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := Config{TokenProvider: staticTokenProvider{}}
			mutate(&cfg)
			require.ErrorContains(t, cfg.Validate(), "TokenProvider cannot be used")
		})
	}
}

func TestConfigValidateRespectsCustomValues(t *testing.T) {
	cfg := Config{
		BaseURL:                  "https://example/api",
		TokenURL:                 "https://example/token",
		ClientID:                 "client",
		ClientSecret:             "secret",
		TokenLeeway:              10 * time.Second,
		SigningAlgorithm:         AlgorithmES256,
		SessionHeartbeatInterval: 30 * time.Second,
		SessionHeartbeatTimeout:  2 * time.Second,
		SessionHeartbeatURL:      "https://heartbeat.example/custom",
	}

	require.NoError(t, cfg.Validate())
	require.Equal(t, "https://example/api", cfg.BaseURL)
	require.Equal(t, "https://example/token", cfg.TokenURL)
	require.Equal(t, 10*time.Second, cfg.TokenLeeway)
	require.Equal(t, AlgorithmES256, cfg.SigningAlgorithm)
	require.Equal(t, 30*time.Second, cfg.SessionHeartbeatInterval)
	require.Equal(t, 2*time.Second, cfg.SessionHeartbeatTimeout)
	require.Equal(t, "https://heartbeat.example/custom", cfg.SessionHeartbeatURL)
}

func TestConfigValidateRejectsUnsupportedAlgorithm(t *testing.T) {
	cfg := Config{
		ClientID:         "client",
		ClientSecret:     "secret",
		SigningAlgorithm: "unsupported",
	}

	err := cfg.Validate()
	require.Error(t, err)
}

func TestConfigValidateHeartbeatDefaults(t *testing.T) {
	cfg := Config{
		ClientID:                 "client",
		ClientSecret:             "secret",
		SessionHeartbeatInterval: time.Minute,
		SessionHeartbeatURL:      "",
		SessionHeartbeatTimeout:  0,
	}

	require.NoError(t, cfg.Validate())
	require.Equal(t, time.Minute, cfg.SessionHeartbeatInterval)
	require.Equal(t, defaultHeartbeatTimeout, cfg.SessionHeartbeatTimeout)
	require.Equal(t, DefaultBaseURL+"/v2/session/heartbeat", cfg.SessionHeartbeatURL)
}

func TestConfigValidateRejectsNegativeHeartbeatInterval(t *testing.T) {
	cfg := Config{
		ClientID:                 "client",
		ClientSecret:             "secret",
		SessionHeartbeatInterval: -time.Second,
	}

	err := cfg.Validate()
	require.Error(t, err)
}
