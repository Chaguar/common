/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package testcrypto

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/common/utils/certificate"
)

func TestMLDSAFixtureWithCachedClient(t *testing.T) {
	t.Parallel()
	const org = "peer-org-0"
	const domain = org + ".com"
	root := t.TempDir()
	block, err := CreateOrExtendConfigBlockWithCrypto(root, &ConfigBlock{
		PeerOrganizationCount: 1,
		EnableNodeOUs:         true,
		PublicKeyAlgorithm:    cryptogen.MLDSA44,
	})
	require.NoError(t, err)

	dir := filepath.Join(root, cryptogen.PeerOrganizationsDir, domain)
	const userName = "client@" + domain
	requireCachedFixtureSigner(t, block, dir, userName)

	requireFixtureMutualTLS(t, dir, userName)
}

func TestMLDSAFixtureAddsNamedUsers(t *testing.T) {
	t.Parallel()
	const org = "peer-org-0"
	root := t.TempDir()
	conf := &ConfigBlock{
		PeerOrganizationCount: 1,
		EnableNodeOUs:         true,
		PublicKeyAlgorithm:    cryptogen.MLDSA44,
		OrgUsers:              map[string][]string{org: {"alice"}},
	}
	block, err := CreateOrExtendConfigBlockWithCrypto(root, conf)
	require.NoError(t, err)
	dir := filepath.Join(root, cryptogen.PeerOrganizationsDir, org+".com")
	requireCachedFixtureSigner(t, block, dir, "alice@peer-org-0.com")
	require.DirExists(t, filepath.Join(dir, cryptogen.UsersDir, "client@peer-org-0.com"))

	// Existing named users remain even when omitted from the extension request.
	conf.OrgUsers[org] = []string{"bob"}
	block, err = CreateOrExtendConfigBlockWithCrypto(root, conf)
	require.NoError(t, err)
	requireCachedFixtureSigner(t, block, dir, "alice@peer-org-0.com")
	requireCachedFixtureSigner(t, block, dir, "bob@peer-org-0.com")
	requireFixtureMutualTLS(t, dir, "bob@peer-org-0.com")
}

func TestFixtureRejectsUnknownUserOrganization(t *testing.T) {
	t.Parallel()
	_, err := CreateOrExtendConfigBlockWithCrypto(t.TempDir(), &ConfigBlock{
		PeerOrganizationCount: 1,
		OrgUsers:              map[string][]string{"peer-org-1": {"alice"}},
	})
	require.ErrorContains(t, err, `unknown fixture organization "peer-org-1"`)
}

func requireCachedFixtureSigner(t *testing.T, block *cb.Block, dir, user string) {
	t.Helper()
	const org = "peer-org-0"
	material, err := channelconfig.LoadConfigBlockMaterial(block)
	require.NoError(t, err)
	application, ok := material.Bundle.ApplicationConfig()
	require.True(t, ok)
	require.Contains(t, application.Organizations(), org)
	verifier := application.Organizations()[org].MSP()

	signers, err := GetSigningIdentities(&msp.DirLoadParameters{
		MspName: org, MspDir: filepath.Join(dir, cryptogen.UsersDir, user, cryptogen.MSPDir),
	})
	require.NoError(t, err)
	require.Len(t, signers, 1)
	certPEM, err := signers[0].GetCertificatePEM()
	require.NoError(t, err)
	cert, err := certificate.GetCertFromBytes(certPEM)
	require.NoError(t, err)
	require.Equal(t, x509.MLDSA, cert.PublicKeyAlgorithm)

	msg := []byte("verify config-cached signer")
	sig, err := signers[0].Sign(msg)
	require.NoError(t, err)
	idOnly := msppb.NewIdentityWithIDOfCert(org, signers[0].GetIdentifier().Id)
	resolved, err := verifier.DeserializeIdentity(idOnly)
	require.NoError(t, err)
	require.NoError(t, resolved.Verify(msg, sig))
}

func requireFixtureMutualTLS(t *testing.T, peerDir, user string) {
	t.Helper()
	const serverName = "verifier"
	serverDir := filepath.Join(peerDir, cryptogen.PeerNodesDir, serverName, cryptogen.TLSDir)
	clientDir := filepath.Join(peerDir, cryptogen.UsersDir, user, cryptogen.TLSDir)

	trust, err := os.ReadFile(filepath.Join(serverDir, cryptogen.CaCertFile))
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(trust))

	serverSide, clientSide := net.Pipe()
	t.Cleanup(func() { _ = serverSide.Close(); _ = clientSide.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	server := tls.Server(serverSide, &tls.Config{
		MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		Certificates: fixtureTLSKeypair(t, serverDir, "server"),
	})
	client := tls.Client(clientSide, &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: serverName, RootCAs: roots,
		Certificates: fixtureTLSKeypair(t, clientDir, "client"),
	})

	serverErr := make(chan error, 1)
	go func() { serverErr <- server.HandshakeContext(ctx) }()
	clientErr := client.HandshakeContext(ctx)
	require.NoError(t, <-serverErr)
	require.NoError(t, clientErr)

	for _, state := range []tls.ConnectionState{client.ConnectionState(), server.ConnectionState()} {
		require.Equal(t, uint16(tls.VersionTLS13), state.Version)
		require.NotEmpty(t, state.VerifiedChains)
		chain := state.VerifiedChains[0]
		require.Len(t, chain, 2)
		for _, cert := range chain {
			require.Equal(t, x509.MLDSA, cert.PublicKeyAlgorithm)
			key, ok := cert.PublicKey.(*mldsa.PublicKey)
			require.True(t, ok)
			require.Equal(t, mldsa.MLDSA44(), key.Parameters())
		}
	}
}

func fixtureTLSKeypair(t *testing.T, dir, prefix string) []tls.Certificate {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, prefix+".crt"), filepath.Join(dir, prefix+".key"))
	require.NoError(t, err)
	return []tls.Certificate{pair}
}
