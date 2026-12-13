/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package client

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"

	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/common/tools/fxadmin/core/client/test"
	"github.com/Chaguar/common/tools/fxadmin/core/ordererconn"
	"github.com/Chaguar/common/tools/fxadmin/core/seek"
	"github.com/Chaguar/common/tools/fxadmin/core/user"
	"github.com/Chaguar/common/tools/pkg/comm"
	"github.com/Chaguar/common/utils/certificate"
)

const (
	schemeChannelID = "arma"
	// The client's organization, which the orderer stub trusts.
	clientOrgMSPID  = "org1"
	clientOrgDomain = "org1.com"
	// Another organization of the same scheme, which the orderer stub does not trust.
	otherOrgMSPID  = "org2"
	otherOrgDomain = "org2.com"
	// The block number the client seeks.
	soughtBlock = uint64(7)
	// How long a client waits on a connection that cannot be established.
	failedDialTimeout = time.Second
)

// tlsMode is how the client and the orderer stub secure their connection.
type tlsMode int

const (
	plaintext tlsMode = iota
	serverTLS
	mutualTLS
)

// TestClientAgainstOrdererForEachScheme runs the client against an orderer stub serving Broadcast and Deliver,
// with the user identity and all TLS material generated for each supported key algorithm. The stub accepts an
// envelope only when the client's organization MSP verifies its signature and, under mutual TLS, when a seek
// envelope binds the client TLS certificate.
func TestClientAgainstOrdererForEachScheme(t *testing.T) {
	t.Parallel()

	for _, scheme := range []struct {
		keyAlg  string
		x509Alg x509.PublicKeyAlgorithm
	}{
		{keyAlg: cryptogen.ECDSA, x509Alg: x509.ECDSA},
		{keyAlg: cryptogen.ED25519, x509Alg: x509.Ed25519},
		{keyAlg: cryptogen.MLDSA44, x509Alg: x509.MLDSA},
		{keyAlg: cryptogen.MLDSA65, x509Alg: x509.MLDSA},
		{keyAlg: cryptogen.MLDSA87, x509Alg: x509.MLDSA},
	} {
		t.Run(scheme.keyAlg, func(t *testing.T) {
			t.Parallel()
			root := generateSchemeOrgs(t, scheme.keyAlg)
			clientOrg := filepath.Join(root, cryptogen.OrdererOrganizationsDir, clientOrgDomain)
			otherOrg := filepath.Join(root, cryptogen.OrdererOrganizationsDir, otherOrgDomain)

			// The identity and the TLS material are of the scheme under test.
			userDir := clientUserDir(clientOrg)
			requireCertAlgorithm(t, scheme.x509Alg, filepath.Join(userDir, cryptogen.MSPDir,
				cryptogen.SignCertsDir, "client@"+clientOrgDomain+"-cert.pem"))
			requireCertAlgorithm(t, scheme.x509Alg, filepath.Join(userDir, cryptogen.TLSDir, "client.crt"))
			requireCertAlgorithm(t, scheme.x509Alg,
				filepath.Join(ordererDir(clientOrg), cryptogen.TLSDir, "server.crt"))

			// success cases
			for _, tc := range []struct {
				name string
				mode tlsMode
			}{
				{name: "plaintext", mode: plaintext},
				{name: "server TLS", mode: serverTLS},
				{name: "mutual TLS", mode: mutualTLS},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					endpoint := test.StartOrdererServer(t, test.OrdererConfig{
						Verifier: loadVerifyingMSP(t, clientOrg, clientOrgMSPID),
						SecOpts:  serverSecOpts(t, clientOrg, tc.mode),
					})
					c := loadSchemeClient(t, clientOrg, tc.mode, connInfo(endpoint, tlsCACert(t, clientOrg)))
					require.Equal(t, tc.mode == mutualTLS, c.tlsCertHash != nil)

					block, err := c.FetchBlock(seek.ByNumber(soughtBlock))
					require.NoError(t, err)
					require.Equal(t, soughtBlock, block.GetHeader().GetNumber())

					statuses, err := c.BroadcastToAllRouters(signedConfigUpdate(t, c))
					require.NoError(t, err)
					require.Len(t, statuses, 1)
					require.NoError(t, statuses[0].Err)
				})
			}

			// failure cases
			for _, tc := range []struct {
				name         string
				verifierDir  string
				verifierID   string
				serverMode   tlsMode
				clientMode   tlsMode
				trustedCADir string
				expectedErr  string
			}{
				{
					name:        "orderer does not trust the signer",
					verifierDir: otherOrg, verifierID: otherOrgMSPID,
					serverMode: plaintext, clientMode: plaintext, trustedCADir: clientOrg,
					expectedErr: cb.Status_FORBIDDEN.String(),
				},
				{
					name:        "client does not trust the orderer TLS certificate",
					verifierDir: clientOrg, verifierID: clientOrgMSPID,
					serverMode: serverTLS, clientMode: serverTLS, trustedCADir: otherOrg,
					expectedErr: "failed to dial",
				},
				{
					name:        "client without a TLS certificate under mutual TLS",
					verifierDir: clientOrg, verifierID: clientOrgMSPID,
					serverMode: mutualTLS, clientMode: serverTLS, trustedCADir: clientOrg,
					expectedErr: "failed to dial",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					endpoint := test.StartOrdererServer(t, test.OrdererConfig{
						Verifier: loadVerifyingMSP(t, tc.verifierDir, tc.verifierID),
						SecOpts:  serverSecOpts(t, clientOrg, tc.serverMode),
					})
					info := connInfo(endpoint, tlsCACert(t, tc.trustedCADir))
					c := loadSchemeClient(t, clientOrg, tc.clientMode, info)
					// A failed TLS handshake surfaces only when the dial times out.
					c.clientConfig.DialTimeout = failedDialTimeout

					_, err := c.FetchBlock(seek.ByNumber(soughtBlock))
					require.ErrorContains(t, err, tc.expectedErr)

					statuses, err := c.BroadcastToAllRouters(signedConfigUpdate(t, c))
					require.NoError(t, err)
					require.Len(t, statuses, 1)
					require.ErrorContains(t, statuses[0].Err, tc.expectedErr)
				})
			}
		})
	}
}

// generateSchemeOrgs generates the client's and the other orderer organization, each with an orderer node and a
// "client" user, with every key of keyAlg, and returns the crypto root directory.
func generateSchemeOrgs(t *testing.T, keyAlg string) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, cryptogen.Generate(root, &cryptogen.Config{
		OrdererOrgs: []cryptogen.OrgSpec{
			schemeOrgSpec(t, clientOrgMSPID, clientOrgDomain, keyAlg),
			schemeOrgSpec(t, otherOrgMSPID, otherOrgDomain, keyAlg),
		},
	}))
	return root
}

// schemeOrgSpec returns the spec of an orderer organization whose CAs, orderer node and "client" user all use
// keyAlg. The orderer node's TLS certificate is valid for 127.0.0.1, where the orderer stub listens.
func schemeOrgSpec(t *testing.T, mspID, domain, keyAlg string) cryptogen.OrgSpec {
	t.Helper()
	return cryptogen.OrgSpec{
		Name:          mspID,
		Domain:        domain,
		EnableNodeOUs: true,
		CA:            cryptogen.NodeSpec{Hostname: "ca", CommonName: mspID + "-CA", PublicKeyAlgorithm: keyAlg},
		Specs: []cryptogen.NodeSpec{{
			Hostname: "orderer", SANS: []string{"127.0.0.1"}, PublicKeyAlgorithm: keyAlg,
		}},
		Users: cryptogen.UsersSpec{PublicKeyAlgorithm: keyAlg, Specs: []cryptogen.UserSpec{{Name: "client"}}},
	}
}

// loadSchemeClient builds a client that signs with the client user of orgDir, secures its connection per mode,
// and targets the orderer described by info.
func loadSchemeClient(t *testing.T, orgDir string, mode tlsMode, info *ordererconn.Info) *Client {
	t.Helper()
	userDir := clientUserDir(orgDir)
	config := &user.Config{MSP: user.MSPConfig{
		LocalMspID:  clientOrgMSPID,
		LocalMspDir: filepath.Join(userDir, cryptogen.MSPDir),
	}}
	if mode != plaintext {
		config.TLS.Enabled = enabled()
	}
	if mode == mutualTLS {
		config.TLS.ClientCert = filepath.Join(userDir, cryptogen.TLSDir, "client.crt")
		config.TLS.ClientKey = filepath.Join(userDir, cryptogen.TLSDir, "client.key")
	}
	c, err := LoadWithConnInfo(config, info)
	require.NoError(t, err)
	return c
}

// connInfo describes an orderer whose single router and assembler listen on endpoint and whose TLS certificates
// are issued by tlsCA.
func connInfo(endpoint string, tlsCA []byte) *ordererconn.Info {
	return &ordererconn.Info{
		ChannelID:          schemeChannelID,
		RouterEndpoints:    []string{endpoint},
		AssemblerEndpoints: []string{endpoint},
		TLSCACerts:         [][]byte{tlsCA},
	}
}

// serverSecOpts returns the orderer stub's TLS options for mode, serving the TLS certificate of the orderer node
// of orgDir and, under mutual TLS, requiring a client certificate issued by the TLS CA of orgDir.
func serverSecOpts(t *testing.T, orgDir string, mode tlsMode) comm.SecureOptions {
	t.Helper()
	if mode == plaintext {
		return comm.SecureOptions{}
	}
	tlsDir := filepath.Join(ordererDir(orgDir), cryptogen.TLSDir)
	opts := comm.SecureOptions{
		UseTLS:      true,
		Certificate: readTestFile(t, filepath.Join(tlsDir, "server.crt")),
		Key:         readTestFile(t, filepath.Join(tlsDir, "server.key")),
	}
	if mode == mutualTLS {
		opts.RequireClientCert = true
		opts.ClientRootCAs = [][]byte{tlsCACert(t, orgDir)}
	}
	return opts
}

// signedConfigUpdate returns a CONFIG_UPDATE envelope signed by the client's identity, as the callers of
// BroadcastToAllRouters prepare it.
func signedConfigUpdate(t *testing.T, c *Client) *cb.Envelope {
	t.Helper()
	envelope, err := protoutil.CreateSignedEnvelope(
		cb.HeaderType_CONFIG_UPDATE, c.ChannelID(), c.signer, &cb.ConfigUpdateEnvelope{}, 0, 0,
	)
	require.NoError(t, err)
	return envelope
}

// loadVerifyingMSP loads the verifying MSP of the organization in orgDir.
//
//nolint:ireturn // msp.MSP is the interface the MSP loader returns.
func loadVerifyingMSP(t *testing.T, orgDir, mspID string) msp.MSP {
	t.Helper()
	verifier, err := msp.LoadVerifyingMspDir(msp.DirLoadParameters{
		MspName: mspID,
		MspDir:  filepath.Join(orgDir, cryptogen.MSPDir),
	})
	require.NoError(t, err)
	return verifier
}

// tlsCACert returns the TLS CA certificate PEM of the organization in orgDir.
func tlsCACert(t *testing.T, orgDir string) []byte {
	t.Helper()
	return readTestFile(t, filepath.Join(ordererDir(orgDir), cryptogen.TLSDir, cryptogen.CaCertFile))
}

// requireCertAlgorithm asserts the certificate PEM at path carries a public key of alg.
func requireCertAlgorithm(t *testing.T, alg x509.PublicKeyAlgorithm, path string) {
	t.Helper()
	cert, err := certificate.GetCertFromBytes(readTestFile(t, path))
	require.NoError(t, err)
	require.Equal(t, alg, cert.PublicKeyAlgorithm, path)
}

// readTestFile returns the content of the file at path.
func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return content
}

// clientUserDir returns the directory of the "client" user of the organization in orgDir.
func clientUserDir(orgDir string) string {
	return filepath.Join(orgDir, cryptogen.UsersDir, "client@"+filepath.Base(orgDir))
}

// ordererDir returns the directory of the orderer node of the organization in orgDir.
func ordererDir(orgDir string) string {
	return filepath.Join(orgDir, cryptogen.OrdererNodesDir, "orderer."+filepath.Base(orgDir))
}
