/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package connection_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/Chaguar/common/common/crypto/tlsgen"
	"github.com/Chaguar/common/utils/connection"
)

const (
	// invalidTLSMode is not one of the supported TLS modes.
	invalidTLSMode = "bogus"
	// invalidTLSModeMsg is the error every constructor reports for invalidTLSMode.
	invalidTLSModeMsg = "unknown TLS mode"
)

type (
	testPaths struct {
		cert, key, ca string
	}

	expect struct {
		cert, key, ca bool
	}
)

// TestNewServerAndClientTLSCredentials verifies that TLSConfig can be loaded into TLSCredentials and converted
// to tls.Config with the correct certificates for each mode.
func TestNewServerAndClientTLSCredentials(t *testing.T) {
	t.Parallel()
	p := setupTestFiles(t)

	t.Run("server credentials", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name       string
			mode       string
			setupCfg   func(mode string) connection.TLSConfig
			expectKeys expect
		}{
			{
				name:       "none-TLS",
				mode:       connection.NoneTLSMode,
				setupCfg:   func(mode string) connection.TLSConfig { return connection.TLSConfig{Mode: mode} },
				expectKeys: expect{cert: false, key: false, ca: false},
			},
			{
				name: "server-side-TLS",
				mode: connection.OneSideTLSMode,
				setupCfg: func(mode string) connection.TLSConfig {
					return connection.TLSConfig{Mode: mode, CertPath: p.cert, KeyPath: p.key}
				},
				expectKeys: expect{cert: true, key: true, ca: false},
			},
			{
				name: "mutual-TLS",
				mode: connection.MutualTLSMode,
				setupCfg: func(mode string) connection.TLSConfig {
					return connection.TLSConfig{
						Mode: mode, CertPath: p.cert, KeyPath: p.key, CACertPaths: []string{p.ca},
					}
				},
				expectKeys: expect{cert: true, key: true, ca: true},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cfg := tc.setupCfg(tc.mode)

				m, err := connection.NewServerTLSCredentials(cfg)
				require.NoError(t, err, "error while creating TLS credentials")
				requireCredentials(t, m, tc.expectKeys)

				_, err = m.CreateServerTLSConfig()
				require.NoError(t, err)
			})
		}
	})

	t.Run("client credentials", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name       string
			mode       string
			setupCfg   func(mode string) connection.TLSConfig
			expectKeys expect
		}{
			{
				name:       "none-TLS",
				mode:       connection.NoneTLSMode,
				setupCfg:   func(mode string) connection.TLSConfig { return connection.TLSConfig{Mode: mode} },
				expectKeys: expect{cert: false, key: false, ca: false},
			},
			{
				name: "server-side-TLS",
				mode: connection.OneSideTLSMode,
				setupCfg: func(mode string) connection.TLSConfig {
					return connection.TLSConfig{Mode: mode, CACertPaths: []string{p.ca}}
				},
				expectKeys: expect{cert: false, key: false, ca: true},
			},
			{
				name: "mutual-TLS",
				mode: connection.MutualTLSMode,
				setupCfg: func(mode string) connection.TLSConfig {
					return connection.TLSConfig{
						Mode: mode, CertPath: p.cert, KeyPath: p.key, CACertPaths: []string{p.ca},
					}
				},
				expectKeys: expect{cert: true, key: true, ca: true},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cfg := tc.setupCfg(tc.mode)

				m, err := connection.NewClientTLSCredentials(cfg)
				require.NoError(t, err, "error while creating TLS credentials")
				requireCredentials(t, m, tc.expectKeys)

				_, err = m.CreateClientTLSConfig()
				require.NoError(t, err)
			})
		}
	})
}

// TestTLSConfigCredentialsErrors verifies that a TLSConfig whose mode or files cannot be loaded fails to
// produce both server and client credentials.
func TestTLSConfigCredentialsErrors(t *testing.T) {
	t.Parallel()
	p := setupTestFiles(t)
	missing := filepath.Join(t.TempDir(), "missing.pem")

	for _, tc := range []struct {
		name      string
		cfg       connection.TLSConfig
		serverErr string
		clientErr string
	}{
		{
			name:      "unknown mode",
			cfg:       connection.TLSConfig{Mode: invalidTLSMode},
			serverErr: invalidTLSModeMsg,
			clientErr: invalidTLSModeMsg,
		},
		{
			name: "missing certificate",
			cfg: connection.TLSConfig{
				Mode: connection.MutualTLSMode, CertPath: missing, KeyPath: p.key, CACertPaths: []string{p.ca},
			},
			serverErr: "failed to load certificate",
			clientErr: "failed to load client certificate",
		},
		{
			name: "missing private key",
			cfg: connection.TLSConfig{
				Mode: connection.MutualTLSMode, CertPath: p.cert, KeyPath: missing, CACertPaths: []string{p.ca},
			},
			serverErr: "failed to load private key",
			clientErr: "failed to load client private key",
		},
		{
			name: "missing CA certificate",
			cfg: connection.TLSConfig{
				Mode: connection.MutualTLSMode, CertPath: p.cert, KeyPath: p.key, CACertPaths: []string{missing},
			},
			serverErr: "failed to load root CA cert",
			clientErr: "failed to load root CA cert",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := tc.cfg.ServerCredentials()
			require.ErrorContains(t, err, tc.serverErr)
			_, err = tc.cfg.ClientCredentials()
			require.ErrorContains(t, err, tc.clientErr)
		})
	}
}

// TestGRPCTransportCredentialsErrors verifies that TLSCredentials whose mode or certificate material is
// unusable fail to produce both server and client transport credentials.
func TestGRPCTransportCredentialsErrors(t *testing.T) {
	t.Parallel()
	ca, err := tlsgen.NewCA()
	require.NoError(t, err)
	keyPair, err := ca.NewServerCertKeyPair(localHost)
	require.NoError(t, err)

	for _, tc := range []struct {
		name      string
		creds     connection.TLSCredentials
		serverErr string
		clientErr string
	}{
		{
			name:      "unknown mode",
			creds:     connection.TLSCredentials{Mode: invalidTLSMode},
			serverErr: invalidTLSModeMsg,
			clientErr: invalidTLSModeMsg,
		},
		{
			name: "invalid key pair",
			creds: connection.TLSCredentials{
				Mode:    connection.MutualTLSMode,
				Cert:    []byte("bad"),
				Key:     []byte("bad"),
				CACerts: [][]byte{ca.CertBytes()},
			},
			serverErr: "failed to load server certificates",
			clientErr: "failed to load client certificates",
		},
		{
			name:      "no CA certificates",
			creds:     connection.TLSCredentials{Mode: connection.MutualTLSMode, Cert: keyPair.Cert, Key: keyPair.Key},
			serverErr: "no CA certificates provided",
			clientErr: "no CA certificates provided",
		},
		{
			name: "unparsable CA certificate",
			creds: connection.TLSCredentials{
				Mode: connection.MutualTLSMode, Cert: keyPair.Cert, Key: keyPair.Key, CACerts: [][]byte{[]byte("bad")},
			},
			serverErr: "unable to parse CA cert",
			clientErr: "unable to parse CA cert",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := connection.NewServerGRPCTransportCredentials(&tc.creds)
			require.ErrorContains(t, err, tc.serverErr)
			_, err = connection.NewClientGRPCTransportCredentials(&tc.creds)
			require.ErrorContains(t, err, tc.clientErr)
		})
	}
}

// TestTLSRoundTrip verifies that a server and a client built from matching TLSConfigs pass a health
// check in every TLS mode.
func TestTLSRoundTrip(t *testing.T) {
	t.Parallel()
	p := setupTestFiles(t)

	for _, tc := range []struct {
		name   string
		server connection.TLSConfig
		client connection.TLSConfig
	}{
		{
			name:   connection.NoneTLSMode,
			server: connection.TLSConfig{Mode: connection.NoneTLSMode},
			client: connection.TLSConfig{Mode: connection.NoneTLSMode},
		},
		{
			name:   connection.OneSideTLSMode,
			server: connection.TLSConfig{Mode: connection.OneSideTLSMode, CertPath: p.cert, KeyPath: p.key},
			client: connection.TLSConfig{Mode: connection.OneSideTLSMode, CACertPaths: []string{p.ca}},
		},
		{
			name: connection.MutualTLSMode,
			server: connection.TLSConfig{
				Mode: connection.MutualTLSMode, CertPath: p.cert, KeyPath: p.key, CACertPaths: []string{p.ca},
			},
			// The tlsgen server certificate also carries the client-auth usage, so it doubles as the
			// client certificate.
			client: connection.TLSConfig{
				Mode: connection.MutualTLSMode, CertPath: p.cert, KeyPath: p.key, CACertPaths: []string{p.ca},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			serverCreds, err := tc.server.ServerCredentials()
			require.NoError(t, err)
			l, ep := listen(t, 0)
			startServer(t, l, grpc.NewServer(grpc.Creds(serverCreds)))

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			t.Cleanup(cancel)
			require.NoError(t, connection.RunHealthCheck(ctx, *ep, tc.client))
		})
	}
}

func setupTestFiles(t *testing.T) testPaths {
	t.Helper()
	ca, err := tlsgen.NewCA()
	require.NoError(t, err)

	keyPair, err := ca.NewServerCertKeyPair(localHost)
	require.NoError(t, err)

	tmpDir := t.TempDir()
	paths := testPaths{
		cert: filepath.Join(tmpDir, "cert.pem"),
		key:  filepath.Join(tmpDir, "key.pem"),
		ca:   filepath.Join(tmpDir, "ca.pem"),
	}

	require.NoError(t, os.WriteFile(paths.cert, keyPair.Cert, 0o600))
	require.NoError(t, os.WriteFile(paths.key, keyPair.Key, 0o600))
	require.NoError(t, os.WriteFile(paths.ca, ca.CertBytes(), 0o600))

	return paths
}

func requireCredentials(t *testing.T, m *connection.TLSCredentials, e expect) {
	t.Helper()
	require.Equal(t, e.cert, m.Cert != nil, "cert presence mismatch")
	require.Equal(t, e.key, m.Key != nil, "key presence mismatch")
	require.Equal(t, e.ca, m.CACerts != nil, "CA presence mismatch")
}
