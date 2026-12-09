/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cli_test

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"slices"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"

	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/common/deliver"
	"github.com/Chaguar/common/common/policies"
	"github.com/Chaguar/common/common/util"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/pkg/comm"
)

// The RPCs a clientRequest records.
const (
	rpcDeliver   = "Deliver"
	rpcBroadcast = "Broadcast"
)

// ordererStub emulates the client-facing side of an ARMA orderer: the
// assemblers' Deliver and the routers' Broadcast, behind mutual TLS. It checks
// each request against the channel config as the orderer does. A seek must
// carry the hash of its client's TLS certificate and satisfy /Channel/Readers.
// A configuration transaction must satisfy /Channel/Writers and be a valid
// config update of the current config, which checks its endorsements against
// the modification policies of the config it changes. All parties share one
// ledger, so a transaction that reaches several routers is ordered once.
type ordererStub struct {
	ab.UnimplementedAtomicBroadcastServer
	channelID string
	// signer signs the config envelopes the stub commits, as a consenter does.
	signer  msp.SigningIdentity
	binding deliver.BindingInspector

	lock    sync.Mutex
	bundle  *channelconfig.Bundle
	blocks  map[uint64]*cb.Block
	height  uint64
	ordered map[string]struct{}
	// requests records every request the stub received, in arrival order.
	requests []clientRequest
	// refusals records why the stub refused each configuration transaction it
	// refused, in arrival order.
	refusals []string
}

// clientRequest is a request the stub received: its RPC, and the TLS version
// and client TLS certificate of the connection it came on.
type clientRequest struct {
	rpc        string
	tlsVersion uint16
	clientCert *x509.Certificate
}

// serverTLS is the TLS material of an orderer stub endpoint: its PEM-encoded
// server certificate and key, and the CAs it accepts client certificates of.
type serverTLS struct {
	cert, key     []byte
	clientRootCAs [][]byte
}

// newOrdererStub returns an orderer stub whose ledger holds the genesis block.
func newOrdererStub(t *testing.T, genesis *cb.Block, signer msp.SigningIdentity) *ordererStub {
	t.Helper()
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	require.NoError(t, err)
	bundle, err := channelconfig.NewBundleFromEnvelope(envelope, factory.GetDefault())
	require.NoError(t, err)
	return &ordererStub{
		channelID: bundle.ConfigtxValidator().ChannelID(),
		signer:    signer,
		binding:   deliver.NewBindingInspector(true, envelopeTLSCertHash),
		bundle:    bundle,
		blocks:    map[uint64]*cb.Block{0: genesis},
		height:    1,
		ordered:   make(map[string]struct{}),
	}
}

// serve serves the stub on lis behind mutual TLS until the test ends, and
// returns the server, whose certificate a test can replace.
func (s *ordererStub) serve(t *testing.T, lis net.Listener, creds serverTLS) *comm.GRPCServer {
	t.Helper()
	srv, err := comm.NewGRPCServerFromListener(lis, comm.ServerConfig{SecOpts: comm.SecureOptions{
		UseTLS:            true,
		RequireClientCert: true,
		Certificate:       creds.cert,
		Key:               creds.key,
		ClientRootCAs:     creds.clientRootCAs,
	}})
	require.NoError(t, err)
	ab.RegisterAtomicBroadcastServer(srv.Server(), s)
	go func() { _ = srv.Start() }()
	t.Cleanup(srv.Stop)
	return srv
}

// Deliver answers each seek with the block it seeks, the newest block or the
// block of a given number, or with the status that refuses the seek.
func (s *ordererStub) Deliver(stream ab.AtomicBroadcast_DeliverServer) error {
	for {
		envelope, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = stream.Send(s.seek(stream.Context(), envelope)); err != nil {
			return err
		}
	}
}

// Broadcast orders each configuration transaction and answers with SUCCESS, or
// with BAD_REQUEST and the reason the transaction was refused.
func (s *ordererStub) Broadcast(stream ab.AtomicBroadcast_BroadcastServer) error {
	for {
		envelope, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		s.record(stream.Context(), rpcBroadcast)
		response := &ab.BroadcastResponse{Status: cb.Status_SUCCESS}
		if err = s.order(envelope); err != nil {
			s.refuse(err)
			response = &ab.BroadcastResponse{Status: cb.Status_BAD_REQUEST, Info: err.Error()}
		}
		if err = stream.Send(response); err != nil {
			return err
		}
	}
}

// seek checks a seek as an assembler does, and returns the block it seeks. The
// seek must be bound to the client's TLS certificate and satisfy
// /Channel/Readers.
func (s *ordererStub) seek(ctx context.Context, envelope *cb.Envelope) *ab.DeliverResponse {
	s.record(ctx, rpcDeliver)
	if err := s.binding(ctx, envelope); err != nil {
		return deliverStatus(cb.Status_FORBIDDEN)
	}
	if err := s.authorize(envelope, policies.ChannelReaders); err != nil {
		return deliverStatus(cb.Status_FORBIDDEN)
	}
	seekInfo := &ab.SeekInfo{}
	if _, err := protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_DELIVER_SEEK_INFO, seekInfo); err != nil {
		return deliverStatus(cb.Status_BAD_REQUEST)
	}

	s.lock.Lock()
	defer s.lock.Unlock()
	number := s.height - 1
	if specified := seekInfo.GetStart().GetSpecified(); specified != nil {
		number = specified.GetNumber()
	}
	block, found := s.blocks[number]
	if !found {
		return deliverStatus(cb.Status_NOT_FOUND)
	}
	return &ab.DeliverResponse{Type: &ab.DeliverResponse_Block{Block: block}}
}

// order authorizes a configuration transaction under /Channel/Writers, as a
// router does, then validates it against the current config and commits the
// config it produces, as consensus does. A transaction already ordered
// through another router is acknowledged and not ordered again.
func (s *ordererStub) order(envelope *cb.Envelope) error {
	if err := s.authorize(envelope, policies.ChannelWriters); err != nil {
		return err
	}
	channelHeader, err := protoutil.ChannelHeader(envelope)
	if err != nil {
		return err
	}

	s.lock.Lock()
	defer s.lock.Unlock()
	if _, found := s.ordered[channelHeader.GetTxId()]; found {
		return nil
	}
	configEnvelope, err := s.bundle.ConfigtxValidator().ProposeConfigUpdate(envelope)
	if err != nil {
		return errors.Wrap(err, "invalid config update")
	}
	if err = s.commitConfig(configEnvelope); err != nil {
		return err
	}
	s.ordered[channelHeader.GetTxId()] = struct{}{}
	return nil
}

// authorize evaluates the signature of the envelope against a policy of the
// current config.
func (s *ordererStub) authorize(envelope *cb.Envelope, policyName string) error {
	signedData, err := protoutil.EnvelopeAsSignedData(envelope)
	if err != nil {
		return err
	}
	s.lock.Lock()
	policy, found := s.bundle.PolicyManager().GetPolicy(policyName)
	s.lock.Unlock()
	if !found {
		return errors.Newf("the config has no policy %s", policyName)
	}
	return errors.Wrapf(policy.EvaluateSignedData(signedData), "the signature does not satisfy %s", policyName)
}

// commitConfig appends a config block that carries the config envelope to the
// ledger, and moves the stub to its config. It builds the bundle of the new
// config first, which validates the config, as the orderer does before it
// commits it. The caller holds the lock.
func (s *ordererStub) commitConfig(configEnvelope *cb.ConfigEnvelope) error {
	envelope, err := protoutil.CreateSignedEnvelope(cb.HeaderType_CONFIG, s.channelID, s.signer, configEnvelope, 0, 0)
	if err != nil {
		return err
	}
	bundle, err := channelconfig.NewBundleFromEnvelope(envelope, factory.GetDefault())
	if err != nil {
		return errors.Wrap(err, "invalid config")
	}
	rawEnvelope, err := proto.Marshal(envelope)
	if err != nil {
		return err
	}
	lastConfig, err := proto.Marshal(&cb.OrdererBlockMetadata{LastConfig: &cb.LastConfig{Index: s.height}})
	if err != nil {
		return err
	}
	signatures, err := proto.Marshal(&cb.Metadata{Value: lastConfig})
	if err != nil {
		return err
	}

	block := protoutil.NewBlock(s.height, protoutil.BlockHeaderHash(s.blocks[s.height-1].GetHeader()))
	block.Data = &cb.BlockData{Data: [][]byte{rawEnvelope}}
	block.Header.DataHash = protoutil.ComputeBlockDataHash(block.GetData())
	block.Metadata.Metadata[cb.BlockMetadataIndex_SIGNATURES] = signatures
	s.blocks[s.height] = block
	s.height++
	s.bundle = bundle
	return nil
}

// record records a request with the TLS state of the connection it came on.
func (s *ordererStub) record(ctx context.Context, rpc string) {
	request := clientRequest{rpc: rpc, clientCert: util.ExtractCertificateFromContext(ctx)}
	if p, found := peer.FromContext(ctx); found {
		if info, isTLS := p.AuthInfo.(credentials.TLSInfo); isTLS {
			request.tlsVersion = info.State.Version
		}
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	s.requests = append(s.requests, request)
}

// refuse records why the stub refused a configuration transaction.
func (s *ordererStub) refuse(reason error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.refusals = append(s.refusals, reason.Error())
}

// ledgerHeight returns the number of blocks in the ledger.
func (s *ordererStub) ledgerHeight() uint64 {
	s.lock.Lock()
	defer s.lock.Unlock()
	return s.height
}

// clientRequests returns the requests the stub received so far.
func (s *ordererStub) clientRequests() []clientRequest {
	s.lock.Lock()
	defer s.lock.Unlock()
	return slices.Clone(s.requests)
}

// refusedTransactions returns why the stub refused each configuration
// transaction it refused so far.
func (s *ordererStub) refusedTransactions() []string {
	s.lock.Lock()
	defer s.lock.Unlock()
	return slices.Clone(s.refusals)
}

// envelopeTLSCertHash returns the TLS certificate hash that the channel header
// of an envelope binds, as the deliver service reads it.
func envelopeTLSCertHash(msg proto.Message) []byte {
	envelope, isEnvelope := msg.(*cb.Envelope)
	if !isEnvelope {
		return nil
	}
	channelHeader, err := protoutil.ChannelHeader(envelope)
	if err != nil {
		return nil
	}
	return channelHeader.GetTlsCertHash()
}

// deliverStatus returns a deliver response that carries a status.
func deliverStatus(status cb.Status) *ab.DeliverResponse {
	return &ab.DeliverResponse{Type: &ab.DeliverResponse_Status{Status: status}}
}
