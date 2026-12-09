/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cli_test

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/api/types"
	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/configtxgen"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/common/tools/fxadmin/core/cli"
	"github.com/Chaguar/common/tools/fxadmin/core/client"
	clienttest "github.com/Chaguar/common/tools/fxadmin/core/client/test"
	"github.com/Chaguar/common/tools/fxadmin/core/decode"
	"github.com/Chaguar/common/tools/fxadmin/core/follow"
	"github.com/Chaguar/common/tools/fxadmin/core/helpers"
	"github.com/Chaguar/common/tools/fxadmin/core/ledger"
	"github.com/Chaguar/common/tools/fxadmin/core/modify"
	"github.com/Chaguar/common/tools/fxadmin/core/signer"
	"github.com/Chaguar/common/tools/fxadmin/core/tx"
	"github.com/Chaguar/common/tools/fxadmin/core/update"
	"github.com/Chaguar/common/tools/fxadmin/core/user"
	"github.com/Chaguar/common/tools/pkg/comm"
)

// Command names, flags and values of the ML-DSA reconfiguration.
const (
	cmdTx       = "tx"
	cmdDecode   = "decode"
	subConfig   = "config"
	subEndorse  = "endorse"
	subMerge    = "merge"
	subPrepare  = "prepare"
	subSubmit   = "submit"
	subSend     = "send"
	flagTimeout = "--timeout"

	mldsaChannelID = "mldsa-channel"
	followTimeout  = "30s"
	// stubHost is the host of every orderer stub endpoint, which the nodes' TLS
	// certificates are valid for.
	stubHost      = "localhost"
	nodeAssembler = "assembler"
	// nodeRenewedRouter is a node whose certificates the org's CAs issue next to
	// the router's, to renew the router's certificates with.
	nodeRenewedRouter = "renewed-router"

	// mldsaParties is the number of parties of the network, each run by its own
	// orderer org: f = 1, so a submission needs 3 router acknowledgements and the
	// orderer org admins' majority is 3 of 4.
	mldsaParties uint32 = 4
	// renewedParty is the party whose router gets new certificates.
	renewedParty uint32 = 1
)

// TestReconfigurationWithMLDSA replaces the certificates of a party's router
// with the fxadmin CLI, on an ARMA network whose keys are all ML-DSA: the
// signing and TLS CAs, the nodes and the admins. fxadmin pulls the config
// block from the assemblers, sets the router's new TLS and signing
// certificates, which the org's CAs issued, has a majority of the orderer org
// admins endorse the update, submits it to the routers, and follows the
// assemblers until it is committed. Then the router is redeployed with its new
// TLS certificate, and fxadmin reaches it.
//
// Each step that signs or connects does so with ML-DSA: the admins sign the
// seeks, the endorsements and the configuration transaction, and every
// connection is mutual TLS with ML-DSA certificates on both sides. The orderer
// stub checks every signature against the channel policies, and the config
// update against the modification policies, so the test fails unless each
// signature is a valid ML-DSA signature of an authorized identity. A single
// endorsement is refused, which shows the checks hold.
func TestReconfigurationWithMLDSA(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		keyAlgorithm string
		parameters   mldsa.Parameters
	}{
		{name: "ML-DSA-44", keyAlgorithm: "mldsa44", parameters: mldsa.MLDSA44()},
		{name: "ML-DSA-65", keyAlgorithm: "mldsa65", parameters: mldsa.MLDSA65()},
		{name: "ML-DSA-87", keyAlgorithm: "mldsa87", parameters: mldsa.MLDSA87()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			network := newMLDSANetwork(t, tc.keyAlgorithm)
			network.requireMLDSACrypto(t, tc.parameters)

			current := network.path("current.pb")
			require.NoError(t, runFxadmin(t, cmdLedger, subConfig, refLatest,
				flagConfig, network.submitter().configPath, flagCurrentBlock, network.genesisPath, flagOutput, current))
			configUpdate := network.computeUpdate(t, current,
				subParty, subNode, flagParty, strconv.FormatUint(uint64(renewedParty), 10), flagRole, roleRouter,
				flagTLSCert, network.renewedRouter.tlsCert, flagSignCert, network.renewedRouter.signCert)

			network.requireLoneEndorsementRefused(t, current, configUpdate)
			next := network.reconfigure(t, current, configUpdate)
			network.requireRouterCerts(t, current, next)
			network.requireRedeployedRouterReachable(t, next)
			network.requireMLDSAConnections(t, tc.parameters)
		})
	}
}

// mldsaNetwork is an ARMA network of mldsaParties parties whose keys are all of
// one ML-DSA parameter set. Each party is run by its own orderer org, and its
// router and its assembler are each an orderer stub endpoint, served behind
// mutual TLS with the node's TLS certificate. All the endpoints share the
// stub's ledger.
type mldsaNetwork struct {
	dir         string
	genesisPath string
	admins      []networkAdmin
	// renewedRouter is the crypto material renewedParty's org issued to renew
	// the certificates of the party's router with.
	renewedRouter nodeCrypto
	orderer       *ordererStub
	// routers are the servers of the parties' routers, in party order.
	routers []*comm.GRPCServer
}

// networkAdmin is the admin of an orderer org: its MSP ID, the fxadmin
// configuration YAML that names its MSP and its client TLS material, and the
// paths of its signing and client TLS certificates.
type networkAdmin struct {
	mspID      string
	configPath string
	signCert   string
	tlsCert    string
}

// nodeCrypto holds the paths of a node's TLS certificate and key, and of its
// signing certificate.
type nodeCrypto struct {
	tlsCert  string
	tlsKey   string
	signCert string
}

// newMLDSANetwork generates the crypto material and the genesis block of the
// network with the given key algorithm, and serves its routers and assemblers.
func newMLDSANetwork(t *testing.T, keyAlgorithm string) *mldsaNetwork {
	t.Helper()
	routers, assemblers := listenAll(t), listenAll(t)
	cryptoDir := t.TempDir()
	params := cryptogen.ConfigBlockParameters{
		TargetPath:         cryptoDir,
		BaseProfile:        configtxgen.SampleChaguar,
		ChannelID:          mldsaChannelID,
		PublicKeyAlgorithm: keyAlgorithm,
	}
	for i := range mldsaParties {
		params.Organizations = append(params.Organizations,
			networkOrg(i+1, listenerPort(t, routers[i]), listenerPort(t, assemblers[i])))
	}
	// The first run generates the crypto material. The second one keeps it and
	// builds the genesis block, whose ARMA shared config lists the parties' CAs
	// and their nodes' certificates.
	_, err := cryptogen.CreateOrExtendConfigBlockWithCrypto(params)
	require.NoError(t, err)
	params.ArmaMetaBytes = marshalSharedConfig(t, cryptoDir, routers, assemblers)
	genesis, err := cryptogen.CreateOrExtendConfigBlockWithCrypto(params)
	require.NoError(t, err)

	network := &mldsaNetwork{
		dir:           t.TempDir(),
		renewedRouter: nodeCryptoOf(t, cryptoDir, renewedParty, nodeRenewedRouter),
	}
	network.genesisPath = network.path("genesis.pb")
	require.NoError(t, helpers.WriteBlock(genesis, network.genesisPath))
	consenter, err := signer.New(orgName(1), filepath.Join(orgDir(cryptoDir, 1), "orderers", "consenter", "msp"))
	require.NoError(t, err)
	network.orderer = newOrdererStub(t, genesis, consenter)

	clientRootCAs := make([][]byte, 0, mldsaParties)
	for i := range mldsaParties {
		tlsCA := readOnlyFile(t, filepath.Join(orgDir(cryptoDir, i+1), "msp", "tlscacerts"))
		clientRootCAs = append(clientRootCAs, tlsCA)
	}
	for i := range mldsaParties {
		router := nodeCryptoOf(t, cryptoDir, i+1, roleRouter)
		network.routers = append(network.routers,
			network.orderer.serve(t, routers[i], router.serverTLS(t, clientRootCAs)))
		assembler := nodeCryptoOf(t, cryptoDir, i+1, nodeAssembler)
		network.orderer.serve(t, assemblers[i], assembler.serverTLS(t, clientRootCAs))
		network.admins = append(network.admins, newNetworkAdmin(t, cryptoDir, i+1))
	}
	return network
}

// requireMLDSACrypto asserts that the admins' certificates and the renewed
// router certificates have ML-DSA keys of the given parameter set.
func (n *mldsaNetwork) requireMLDSACrypto(t *testing.T, parameters mldsa.Parameters) {
	t.Helper()
	for _, admin := range n.admins {
		requireMLDSACertificate(t, admin.signCert, parameters)
		requireMLDSACertificate(t, admin.tlsCert, parameters)
	}
	requireMLDSACertificate(t, n.renewedRouter.tlsCert, parameters)
	requireMLDSACertificate(t, n.renewedRouter.signCert, parameters)
}

// computeUpdate applies the modify command given by modifyArgs to a copy of the
// config block at current, and returns the path of the config update from the
// current config to the copy's. It computes the update from the decoded
// configs of the two blocks.
func (n *mldsaNetwork) computeUpdate(t *testing.T, current string, modifyArgs ...string) string {
	t.Helper()
	next := n.path(fileNextConfig)
	require.NoError(t, os.WriteFile(next, readFile(t, current), 0o600))
	require.NoError(t, runFxadmin(t, slices.Concat([]string{cmdModify}, modifyArgs, []string{flagBlock, next})...))

	currentConfig := n.path("current_config.json")
	require.NoError(t, runFxadmin(t, cmdDecode, current, flagOutput, currentConfig))
	nextConfig := n.path("next_config.json")
	require.NoError(t, runFxadmin(t, cmdDecode, next, flagOutput, nextConfig))
	configUpdate := n.path(fileConfigUpdate)
	require.NoError(t, runFxadmin(t, cmdComputeUpdate, currentConfig, nextConfig,
		flagCurrentBlock, current, flagOutput, configUpdate))
	return configUpdate
}

// requireLoneEndorsementRefused asserts that the routers refuse the config
// update when only one org admin endorsed it, as the orderer org admins'
// majority is 3 of 4, and that the ledger does not change. The lone endorsement
// is a valid ML-DSA signature of an org admin, so the refusal must be that it
// satisfies one of the 'Admins' sub-policies, but not the majority.
func (n *mldsaNetwork) requireLoneEndorsementRefused(t *testing.T, current, configUpdate string) {
	t.Helper()
	height := n.orderer.ledgerHeight()
	lone := n.endorse(t, "lone", configUpdate, n.admins[:1])
	err := runFxadmin(t, cmdTx, subSend, lone, flagConfig, n.submitter().configPath,
		flagCurrentBlock, current, flagOutput, n.path("lone_"+fileConfigTx))
	require.ErrorContains(t, err, "below the quorum of 3")
	require.Equal(t, height, n.orderer.ledgerHeight())
	refusals := n.orderer.refusedTransactions()
	require.Len(t, refusals, int(mldsaParties))
	for _, reason := range refusals {
		require.Contains(t, reason, "1 sub-policies were satisfied, "+
			"but this policy requires 3 of the 'Admins' sub-policies to be satisfied")
	}
}

// reconfigure has a majority of the orderer org admins endorse the config
// update, prepares and submits it, and follows the assemblers until it is
// committed. It returns the path of the config block that fxadmin follow
// wrote, which must hold the next config after the one at current.
func (n *mldsaNetwork) reconfigure(t *testing.T, current, configUpdate string) string {
	t.Helper()
	height := n.orderer.ledgerHeight()
	endorsed := n.endorse(t, "majority", configUpdate, n.admins[:3])
	configTx := n.path(fileConfigTx)
	require.NoError(t, runFxadmin(t, cmdTx, subPrepare, endorsed,
		flagConfig, n.submitter().configPath, flagOutput, configTx))
	require.NoError(t, runFxadmin(t, cmdTx, subSubmit, configTx,
		flagConfig, n.submitter().configPath, flagCurrentBlock, current))
	require.Equal(t, height+1, n.orderer.ledgerHeight())

	next := n.path("committed.pb")
	require.NoError(t, runFxadmin(t, cmdFollow, flagConfig, n.submitter().configPath,
		flagCurrentBlock, current, flagTimeout, followTimeout, flagOutput, next))
	nextBlock, err := helpers.ReadConfigBlock(next)
	require.NoError(t, err)
	sequence, err := client.SequenceFromBlock(nextBlock)
	require.NoError(t, err)
	require.Equal(t, bundleOfBlockFile(t, current).ConfigtxValidator().Sequence()+1, sequence)
	return next
}

// endorse has each of the admins endorse the config update, merges their
// endorsements, and returns the path of the endorsed config update. name
// names the files it writes.
func (n *mldsaNetwork) endorse(t *testing.T, name, configUpdate string, admins []networkAdmin) string {
	t.Helper()
	args := make([]string, 0, len(admins)+4)
	args = append(args, cmdTx, subMerge)
	for _, admin := range admins {
		endorsement := n.path(fmt.Sprintf("%s_endorsement_%s.pb", name, admin.mspID))
		require.NoError(t, runFxadmin(t, cmdTx, subEndorse, configUpdate,
			flagConfig, admin.configPath, flagOutput, endorsement))
		args = append(args, endorsement)
	}
	endorsed := n.path(name + "_" + fileEndorsed)
	require.NoError(t, runFxadmin(t, append(args, flagOutput, endorsed)...))
	return endorsed
}

// requireRouterCerts asserts that the router of renewedParty has the renewed
// certificates in the config block at next, in place of the ones it has in the
// config block at current: the TLS certificate as both its client and its
// server TLS certificate, and the signing certificate.
func (n *mldsaNetwork) requireRouterCerts(t *testing.T, current, next string) {
	t.Helper()
	tlsCert := certificateDER(t, readFile(t, n.renewedRouter.tlsCert))
	signCert := certificateDER(t, readFile(t, n.renewedRouter.signCert))
	before := renewedPartyConfig(t, current).GetRouterConfig().GetNodeConfig()
	require.NotEqual(t, tlsCert, certificateDER(t, before.GetServerTlsCert()))
	require.NotEqual(t, signCert, certificateDER(t, before.GetSignCert()))

	after := renewedPartyConfig(t, next).GetRouterConfig().GetNodeConfig()
	require.Equal(t, tlsCert, certificateDER(t, after.GetClientTlsCert()))
	require.Equal(t, tlsCert, certificateDER(t, after.GetServerTlsCert()))
	require.Equal(t, signCert, certificateDER(t, after.GetSignCert()))
}

// requireRedeployedRouterReachable redeploys the router of renewedParty with its
// renewed TLS certificate, and asserts that fxadmin, reading the orderer from
// the config block at next, reaches every router over mutual TLS. It sends the
// configuration transaction that is already ordered, so the routers acknowledge
// it and the ledger does not change.
func (n *mldsaNetwork) requireRedeployedRouterReachable(t *testing.T, next string) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(n.renewedRouter.tlsCert, n.renewedRouter.tlsKey)
	require.NoError(t, err)
	router := n.routers[renewedParty-1]
	router.SetServerCertificate(cert)
	require.Equal(t, certificateDER(t, readFile(t, n.renewedRouter.tlsCert)), router.ServerCertificate().Certificate[0])

	envelope, err := protoutil.UnmarshalEnvelope(readFile(t, n.path(fileConfigTx)))
	require.NoError(t, err)
	height := n.orderer.ledgerHeight()
	cl, err := client.LoadFromFiles(n.submitter().configPath, next, factory.GetDefault())
	require.NoError(t, err)
	statuses, err := cl.BroadcastToAllRouters(envelope)
	require.NoError(t, err)
	require.Len(t, statuses, int(mldsaParties))
	for _, status := range statuses {
		require.NoError(t, status.Err, status.Endpoint)
	}
	require.Equal(t, height, n.orderer.ledgerHeight())
}

// requireMLDSAConnections asserts that fxadmin both pulled blocks from and
// submitted to the orderer, and that every request came on a TLS 1.3
// connection whose client certificate has an ML-DSA key of the given
// parameter set.
func (n *mldsaNetwork) requireMLDSAConnections(t *testing.T, parameters mldsa.Parameters) {
	t.Helper()
	rpcs := make(map[string]int)
	for _, request := range n.orderer.clientRequests() {
		rpcs[request.rpc]++
		require.Equal(t, "TLS 1.3", tls.VersionName(request.tlsVersion))
		require.NotNil(t, request.clientCert)
		requireMLDSAKey(t, request.clientCert, parameters)
	}
	require.Positive(t, rpcs[rpcDeliver])
	require.Positive(t, rpcs[rpcBroadcast])
}

// submitter returns the admin that pulls, prepares and submits.
func (n *mldsaNetwork) submitter() networkAdmin {
	return n.admins[0]
}

// path returns the path of a file in the network's working directory.
func (n *mldsaNetwork) path(name string) string {
	return filepath.Join(n.dir, name)
}

// runFxadmin runs the fxadmin CLI on args, with the command handlers of the
// fxadmin binary.
func runFxadmin(t *testing.T, args ...string) error {
	t.Helper()
	return cli.New(cli.Handlers{
		Ledger: ledger.New(),
		Decode: decode.New(),
		Update: update.New(),
		Tx:     tx.New(),
		Follow: follow.New(),
		Modify: modify.New(),
	}, "test").Run(args)
}

// networkOrg returns the parameters of the orderer org that runs the party: a
// consenter, a router and an assembler, which listen on the given ports, and
// the renewed router, whose certificates renew the router's. The TLS
// certificates of the router, the renewed router and the assembler are valid
// for stubHost.
func networkOrg(party uint32, routerPort, assemblerPort int) cryptogen.OrganizationParameters {
	return cryptogen.OrganizationParameters{
		Name:   orgName(party),
		Domain: orgDomain(party),
		OrdererEndpoints: []*types.OrdererEndpoint{
			{ID: party, Host: stubHost, Port: routerPort, API: []string{types.Broadcast}},
			{ID: party, Host: stubHost, Port: assemblerPort, API: []string{types.Deliver}},
		},
		ConsenterNodes: []cryptogen.Node{{CommonName: "consenter", Hostname: "consenter"}},
		OrdererNodes: []cryptogen.Node{
			{CommonName: roleRouter, Hostname: roleRouter, SANS: []string{stubHost}},
			{CommonName: nodeRenewedRouter, Hostname: nodeRenewedRouter, SANS: []string{stubHost}},
			{CommonName: nodeAssembler, Hostname: nodeAssembler, SANS: []string{stubHost}},
		},
	}
}

// marshalSharedConfig returns the marshaled ARMA shared config of the network:
// each party's router and assembler are at their listeners' endpoints, with
// their certificates, and the party's CA lists are its org's signing and TLS
// CAs.
func marshalSharedConfig(t *testing.T, cryptoDir string, routers, assemblers []net.Listener) []byte {
	t.Helper()
	shared := &ordererpb.SharedConfig{MaxPartyID: mldsaParties}
	for i := range mldsaParties {
		party := clienttest.ArmaParty(t, i+1, stubEndpoint(t, routers[i]), stubEndpoint(t, assemblers[i]))
		nodeCryptoOf(t, cryptoDir, i+1, roleRouter).setCerts(t, party.GetRouterConfig().GetNodeConfig())
		nodeCryptoOf(t, cryptoDir, i+1, nodeAssembler).setCerts(t, party.GetAssemblerConfig().GetNodeConfig())
		org := orgDir(cryptoDir, i+1)
		party.CACerts = [][]byte{readOnlyFile(t, filepath.Join(org, "msp", "cacerts"))}
		party.TLSCACerts = [][]byte{readOnlyFile(t, filepath.Join(org, "msp", "tlscacerts"))}
		shared.PartiesConfig = append(shared.PartiesConfig, party)
	}
	raw, err := proto.Marshal(shared)
	require.NoError(t, err)
	return raw
}

// newNetworkAdmin writes the fxadmin configuration YAML of the admin of the
// party's org: its MSP, and its client TLS certificate and key for mutual TLS.
func newNetworkAdmin(t *testing.T, cryptoDir string, party uint32) networkAdmin {
	t.Helper()
	admin := adminDir(cryptoDir, party)
	tlsDir := filepath.Join(admin, "tls")
	enabled := true
	content, err := yaml.Marshal(user.Config{
		MSP: user.MSPConfig{LocalMspID: orgName(party), LocalMspDir: filepath.Join(admin, "msp")},
		TLS: user.TLSConfig{
			Enabled:    &enabled,
			ClientCert: filepath.Join(tlsDir, "client.crt"),
			ClientKey:  filepath.Join(tlsDir, "client.key"),
		},
	})
	require.NoError(t, err)
	configPath := filepath.Join(t.TempDir(), "admin.yaml")
	require.NoError(t, os.WriteFile(configPath, content, 0o600))
	return networkAdmin{
		mspID:      orgName(party),
		configPath: configPath,
		signCert:   onlyFilePath(t, filepath.Join(admin, "msp", "signcerts")),
		tlsCert:    filepath.Join(tlsDir, "client.crt"),
	}
}

// nodeCryptoOf returns the crypto material of the node of the party's org.
func nodeCryptoOf(t *testing.T, cryptoDir string, party uint32, node string) nodeCrypto {
	t.Helper()
	nodeDir := filepath.Join(orgDir(cryptoDir, party), "orderers", node)
	return nodeCrypto{
		tlsCert:  filepath.Join(nodeDir, "tls", "server.crt"),
		tlsKey:   filepath.Join(nodeDir, "tls", "server.key"),
		signCert: onlyFilePath(t, filepath.Join(nodeDir, "msp", "signcerts")),
	}
}

// setCerts sets the node's certificates in its shared config entry: its TLS
// certificate as both its client and its server TLS certificate, and its
// signing certificate.
func (c nodeCrypto) setCerts(t *testing.T, node *ordererpb.NodeConfig) {
	t.Helper()
	tlsCert := readFile(t, c.tlsCert)
	node.ClientTlsCert, node.ServerTlsCert = tlsCert, tlsCert
	node.SignCert = readFile(t, c.signCert)
}

// serverTLS returns the TLS material of an orderer stub endpoint that serves
// the node, accepting client certificates of the given CAs.
func (c nodeCrypto) serverTLS(t *testing.T, clientRootCAs [][]byte) serverTLS {
	t.Helper()
	return serverTLS{cert: readFile(t, c.tlsCert), key: readFile(t, c.tlsKey), clientRootCAs: clientRootCAs}
}

// renewedPartyConfig returns the ARMA shared config entry of renewedParty in
// the config block at path.
func renewedPartyConfig(t *testing.T, path string) *ordererpb.PartyConfig {
	t.Helper()
	ordererConfig, exists := bundleOfBlockFile(t, path).OrdererConfig()
	require.True(t, exists)
	shared, err := helpers.UnmarshalArmaSharedConfig(ordererConfig.ConsensusType(), ordererConfig.ConsensusMetadata())
	require.NoError(t, err)
	party := shared.GetPartiesConfig()[renewedParty-1]
	require.Equal(t, renewedParty, party.GetPartyID())
	return party
}

// bundleOfBlockFile returns the config bundle of the config block at path.
func bundleOfBlockFile(t *testing.T, path string) *channelconfig.Bundle {
	t.Helper()
	block, err := helpers.ReadConfigBlock(path)
	require.NoError(t, err)
	envelope, err := protoutil.ExtractEnvelope(block, 0)
	require.NoError(t, err)
	bundle, err := channelconfig.NewBundleFromEnvelope(envelope, factory.GetDefault())
	require.NoError(t, err)
	return bundle
}

// requireMLDSACertificate asserts that the certificate at path has an ML-DSA
// key of the given parameter set.
func requireMLDSACertificate(t *testing.T, path string, parameters mldsa.Parameters) {
	t.Helper()
	cert, err := x509.ParseCertificate(certificateDER(t, readFile(t, path)))
	require.NoError(t, err)
	requireMLDSAKey(t, cert, parameters)
}

// requireMLDSAKey asserts that the certificate has an ML-DSA key of the given
// parameter set.
func requireMLDSAKey(t *testing.T, cert *x509.Certificate, parameters mldsa.Parameters) {
	t.Helper()
	require.Equal(t, x509.MLDSA, cert.PublicKeyAlgorithm)
	key, isMLDSA := cert.PublicKey.(*mldsa.PublicKey)
	require.True(t, isMLDSA)
	require.Equal(t, parameters, key.Parameters())
}

// certificateDER returns the DER encoding of a PEM-encoded certificate.
func certificateDER(t *testing.T, cert []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(cert)
	require.NotNil(t, block)
	require.Equal(t, "CERTIFICATE", block.Type)
	return block.Bytes
}

// listenAll returns a listener on a free local port for each party. The
// listeners are closed when the test ends.
func listenAll(t *testing.T) []net.Listener {
	t.Helper()
	listeners := make([]net.Listener, mldsaParties)
	for i := range listeners {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })
		listeners[i] = lis
	}
	return listeners
}

// stubEndpoint returns the endpoint of the orderer stub that listens on lis, at
// stubHost.
func stubEndpoint(t *testing.T, lis net.Listener) string {
	t.Helper()
	return net.JoinHostPort(stubHost, strconv.Itoa(listenerPort(t, lis)))
}

// listenerPort returns the port a listener listens on.
func listenerPort(t *testing.T, lis net.Listener) int {
	t.Helper()
	_, port, err := net.SplitHostPort(lis.Addr().String())
	require.NoError(t, err)
	number, err := strconv.Atoi(port)
	require.NoError(t, err)
	return number
}

// orgName returns the name, and MSP ID, of the orderer org that runs the party.
func orgName(party uint32) string {
	return fmt.Sprintf("orderer-org-%d", party)
}

// orgDomain returns the domain of the orderer org that runs the party.
func orgDomain(party uint32) string {
	return orgName(party) + ".com"
}

// orgDir returns the crypto material directory of the orderer org that runs
// the party.
func orgDir(cryptoDir string, party uint32) string {
	return filepath.Join(cryptoDir, cryptogen.OrdererOrganizationsDir, orgDomain(party))
}

// adminDir returns the crypto material directory of the admin of the orderer
// org that runs the party.
func adminDir(cryptoDir string, party uint32) string {
	return filepath.Join(orgDir(cryptoDir, party), "users", "Admin@"+orgDomain(party))
}

// onlyFilePath returns the path of the only file in dir.
func onlyFilePath(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	return filepath.Join(dir, entries[0].Name())
}

// readOnlyFile returns the content of the only file in dir.
func readOnlyFile(t *testing.T, dir string) []byte {
	t.Helper()
	return readFile(t, onlyFilePath(t, dir))
}

// readFile returns the content of the file at path.
func readFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return content
}
