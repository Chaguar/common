/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package signer_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Chaguar/common/common/policydsl"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/common/tools/fxadmin/core/signer"
	"github.com/Chaguar/common/utils/certificate"
)

const (
	orgMSPID  = "org1"
	orgDomain = "org1.com"
)

func TestNewRejectsMissingArguments(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		mspID  string
		mspDir string
	}{
		{name: "empty MSP ID", mspID: "", mspDir: "/crypto/org1/msp"},
		{name: "empty MSP dir", mspID: "org1", mspDir: ""},
		{name: "both empty", mspID: "", mspDir: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := signer.New(tc.mspID, tc.mspDir)
			require.ErrorContains(t, err, "MSP ID and directory are required")
		})
	}
}

// keyScheme describes a cryptogen key algorithm and the certificate key it must produce.
type keyScheme struct {
	keyAlg      string
	x509Alg     x509.PublicKeyAlgorithm
	ecdsaCurve  elliptic.Curve
	mldsaParams mldsa.Parameters
}

// TestNewLoadsSignerForEachScheme verifies that New loads an MSP generated with each supported key
// algorithm, that the loaded signer is an admin carrying a key of that algorithm, and that its
// signatures verify against its identity as the organization's verifying MSP deserializes it.
func TestNewLoadsSignerForEachScheme(t *testing.T) {
	t.Parallel()

	for _, tc := range []keyScheme{
		{keyAlg: cryptogen.ECDSA, x509Alg: x509.ECDSA, ecdsaCurve: elliptic.P256()},
		{keyAlg: cryptogen.ED25519, x509Alg: x509.Ed25519},
		{keyAlg: cryptogen.MLDSA44, x509Alg: x509.MLDSA, mldsaParams: mldsa.MLDSA44()},
		{keyAlg: cryptogen.MLDSA65, x509Alg: x509.MLDSA, mldsaParams: mldsa.MLDSA65()},
		{keyAlg: cryptogen.MLDSA87, x509Alg: x509.MLDSA, mldsaParams: mldsa.MLDSA87()},
	} {
		t.Run(tc.keyAlg, func(t *testing.T) {
			t.Parallel()
			// Generate an org with the scheme.
			orgDir := generateOrg(t, tc.keyAlg)
			adminMSPDir := filepath.Join(orgDir, cryptogen.UsersDir, "Admin@"+orgDomain, cryptogen.MSPDir)

			// Load the signer from the Admin's MSP.
			id, err := signer.New(orgMSPID, adminMSPDir)
			require.NoError(t, err)
			require.Equal(t, orgMSPID, id.GetMSPIdentifier())

			// Check the Admin's key and its CA's key match the scheme.
			certPEM, err := id.GetCertificatePEM()
			require.NoError(t, err)
			requireCertKey(t, certPEM, tc)
			requireCertKey(t, readCACert(t, orgDir), tc)

			// Sign a message.
			msg := []byte("fxadmin envelope payload")
			sig, err := id.Sign(msg)
			require.NoError(t, err)

			// Verify via the org's verifying MSP; a tampered message must fail.
			verified := deserializeWithOrgMSP(t, orgDir, id)
			require.NoError(t, verified.Validate())
			require.NoError(t, verified.SatisfiesPrincipal(policydsl.SignedByMspAdmin(orgMSPID).Identities[0]))
			require.Error(t, verified.SatisfiesPrincipal(policydsl.SignedByMspPeer(orgMSPID).Identities[0]))
			require.NoError(t, verified.Verify(msg, sig))
			require.Error(t, verified.Verify([]byte("tampered payload"), sig))
		})
	}
}

// requireCertKey checks that the PEM certificate carries a public key of the given scheme.
func requireCertKey(t *testing.T, certPEM []byte, want keyScheme) {
	t.Helper()
	cert, err := certificate.GetCertFromBytes(certPEM)
	require.NoError(t, err)
	require.Equal(t, want.x509Alg, cert.PublicKeyAlgorithm)
	switch want.x509Alg {
	case x509.ECDSA:
		key, ok := cert.PublicKey.(*ecdsa.PublicKey)
		require.True(t, ok)
		require.Equal(t, want.ecdsaCurve, key.Curve)
	case x509.Ed25519:
		require.IsType(t, ed25519.PublicKey{}, cert.PublicKey)
	case x509.MLDSA:
		key, ok := cert.PublicKey.(*mldsa.PublicKey)
		require.True(t, ok)
		require.Equal(t, want.mldsaParams, key.Parameters())
	default:
		require.Failf(t, "unexpected algorithm", "%v", want.x509Alg)
	}
}

// readCACert returns the PEM signing CA certificate from the organization's MSP.
func readCACert(t *testing.T, orgDir string) []byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(orgDir, cryptogen.MSPDir, cryptogen.CACertsDir, "*.pem"))
	require.NoError(t, err)
	require.Len(t, paths, 1)
	certPEM, err := os.ReadFile(paths[0])
	require.NoError(t, err)
	return certPEM
}

// generateOrg generates a single organization whose CAs and users, including its Admin, all use keyAlg,
// and returns the organization's directory.
func generateOrg(t *testing.T, keyAlg string) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, cryptogen.Generate(root, &cryptogen.Config{
		PeerOrgs: []cryptogen.OrgSpec{{
			Name:          orgMSPID,
			Domain:        orgDomain,
			EnableNodeOUs: true,
			CA:            cryptogen.NodeSpec{Hostname: "ca", CommonName: "org1-CA", PublicKeyAlgorithm: keyAlg},
			Users:         cryptogen.UsersSpec{PublicKeyAlgorithm: keyAlg},
		}},
	}))
	return filepath.Join(root, cryptogen.PeerOrganizationsDir, orgDomain)
}

// deserializeWithOrgMSP deserializes the identity the signer puts in an envelope, using the
// organization's verifying MSP rather than the signer's own local MSP.
//
//nolint:ireturn // msp.Identity is the interface the MSP deserializer returns.
func deserializeWithOrgMSP(t *testing.T, orgDir string, id msp.SigningIdentity) msp.Identity {
	t.Helper()
	verifier, err := msp.LoadVerifyingMspDir(msp.DirLoadParameters{
		MspName: orgMSPID,
		MspDir:  filepath.Join(orgDir, cryptogen.MSPDir),
	})
	require.NoError(t, err)

	serialized, err := id.Serialize()
	require.NoError(t, err)
	creator, err := protoutil.UnmarshalIdentity(serialized)
	require.NoError(t, err)
	verified, err := verifier.DeserializeIdentity(creator)
	require.NoError(t, err)
	return verified
}
