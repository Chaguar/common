/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package msp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/bccsp/sw"
	m "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/Chaguar/common/api/msppb"
)

const (
	testECDSA = "ecdsa"
	testMLDSA = "mldsa"
	testMSPID = "MLDSAMSP"

	pemTypeCertificate = "CERTIFICATE"
)

func TestMLDSASigningIdentity(t *testing.T) {
	t.Parallel()
	for _, caAlg := range []string{testECDSA, testMLDSA} {
		t.Run(caAlg+" CA", func(t *testing.T) {
			t.Parallel()
			pki := newTestPKI(t, caAlg, testMLDSA)
			mspInst := newTestMSP(t, MSPv3_0)
			// The private key comes from the KeyMaterial field.
			conf := pki.fabricConfig()
			conf.SigningIdentity = pki.signingIdentity(t)
			require.NoError(t, mspInst.Setup(toMSPConfig(t, conf)))

			signer, err := mspInst.GetDefaultSigningIdentity()
			require.NoError(t, err)
			msg := []byte("hello world")
			sig, err := signer.Sign(msg)
			require.NoError(t, err)

			// ML-DSA signs the full message, not its digest.
			pub, ok := pki.leafKey.Public().(*mldsa.PublicKey)
			require.True(t, ok)
			require.NoError(t, mldsa.Verify(pub, msg, sig, nil))

			id, err := mspInst.DeserializeIdentity(msppb.NewIdentity(testMSPID, pki.leafPEM))
			require.NoError(t, err)
			require.NoError(t, mspInst.Validate(id))
			require.NoError(t, id.Verify(msg, sig))
			require.ErrorContains(t, id.Verify([]byte("tampered"), sig), "The signature is invalid")
		})
	}
}

type testPKI struct {
	caPEM    []byte
	adminPEM []byte
	leafPEM  []byte
	leafKey  crypto.Signer
}

type testIssuer struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// newTestPKI creates a root CA, an ECDSA admin, and a leaf identity.
func newTestPKI(t *testing.T, caAlg, leafAlg string) *testPKI {
	t.Helper()
	caKey := newTestKey(t, caAlg)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ca", Organization: []string{testMSPID}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	issuer := &testIssuer{cert: caCert, key: caKey}
	leafKey := newTestKey(t, leafAlg)
	return &testPKI{
		caPEM:    pemCert(caDER),
		adminPEM: newTestLeaf(t, issuer, newTestKey(t, testECDSA), "admin"),
		leafPEM:  newTestLeaf(t, issuer, leafKey, "leaf"),
		leafKey:  leafKey,
	}
}

func (p *testPKI) fabricConfig() *msppb.FabricMSPConfig {
	return &msppb.FabricMSPConfig{
		Name:      testMSPID,
		RootCerts: [][]byte{p.caPEM},
		Admins:    [][]byte{p.adminPEM},
	}
}

func (p *testPKI) signingIdentity(t *testing.T) *m.SigningIdentityInfo {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(p.leafKey)
	require.NoError(t, err)
	return &m.SigningIdentityInfo{
		PublicSigner: p.leafPEM,
		PrivateSigner: &m.KeyInfo{
			KeyIdentifier: "leaf",
			KeyMaterial:   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		},
	}
}

func toMSPConfig(t *testing.T, conf *msppb.FabricMSPConfig) *m.MSPConfig {
	t.Helper()
	raw, err := proto.Marshal(conf)
	require.NoError(t, err)
	return &m.MSPConfig{Type: int32(FABRIC), Config: raw}
}

func newTestMSP(t *testing.T, version MSPVersion) MSP { //nolint:ireturn // the MSP constructor returns the interface.
	t.Helper()
	csp, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)
	mspInst, err := New(&BCCSPNewOpts{NewBaseOpts{Version: version}}, csp)
	require.NoError(t, err)
	return mspInst
}

func newTestKey(t *testing.T, alg string) crypto.Signer {
	t.Helper()
	if alg == testMLDSA {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		return key
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func newTestLeaf(t *testing.T, issuer *testIssuer, key crypto.Signer, cn string) []byte {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{testMSPID}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer.cert, key.Public(), issuer.key)
	require.NoError(t, err)
	return pemCert(der)
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: der})
}
