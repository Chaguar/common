/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package test

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/cockroachdb/errors"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/stretchr/testify/require"

	"github.com/Chaguar/common/common/deliver"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/pkg/comm"
)

// OrdererConfig describes an orderer stub. Verifier is the MSP that must
// validate the creator of every received envelope and verify its signature.
// SecOpts are the stub's server TLS options: with UseTLS unset the stub serves
// plaintext, and with RequireClientCert set it requires mutual TLS and requires
// every seek envelope to bind the client TLS certificate hash.
type OrdererConfig struct {
	Verifier msp.MSP
	SecOpts  comm.SecureOptions
}

// ordererStub is an in-process AtomicBroadcast server that acts as both a
// router and an assembler. It accepts an envelope only when its creator is
// valid under the verifier MSP and its signature verifies. A broadcast is
// acknowledged with SUCCESS, and a seek is answered with a block numbered as
// the seek requested. A rejected envelope is answered with FORBIDDEN.
type ordererStub struct {
	ab.UnimplementedAtomicBroadcastServer
	verifier msp.MSP
	binding  deliver.BindingInspector
}

// Broadcast acknowledges each correctly signed envelope with SUCCESS and
// rejects any other with FORBIDDEN, returning when the client closes the
// stream.
func (s *ordererStub) Broadcast(stream ab.AtomicBroadcast_BroadcastServer) error {
	for {
		envelope, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil // client closed the stream
		}
		if err != nil {
			return err
		}
		resp := &ab.BroadcastResponse{Status: cb.Status_SUCCESS}
		if err = s.verifySignature(envelope); err != nil {
			resp = &ab.BroadcastResponse{Status: cb.Status_FORBIDDEN, Info: err.Error()}
		}
		if err = stream.Send(resp); err != nil {
			return err
		}
	}
}

// Deliver answers each correctly signed and bound seek envelope with a block
// numbered as the seek's start position (0 for a newest seek), and rejects
// any other with FORBIDDEN. It returns when the client closes the stream.
func (s *ordererStub) Deliver(stream ab.AtomicBroadcast_DeliverServer) error {
	for {
		envelope, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil // client closed the stream
		}
		if err != nil {
			return err
		}
		resp, err := s.deliverResponse(stream.Context(), envelope)
		if err != nil {
			resp = &ab.DeliverResponse{Type: &ab.DeliverResponse_Status{Status: cb.Status_FORBIDDEN}}
		}
		if err = stream.Send(resp); err != nil {
			return err
		}
	}
}

// deliverResponse checks a seek envelope's signature and TLS binding and
// returns the block it seeks.
func (s *ordererStub) deliverResponse(ctx context.Context, envelope *cb.Envelope) (*ab.DeliverResponse, error) {
	if err := s.verifySignature(envelope); err != nil {
		return nil, err
	}
	seekInfo := &ab.SeekInfo{}
	channelHeader, err := protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_DELIVER_SEEK_INFO, seekInfo)
	if err != nil {
		return nil, err
	}
	if err = s.binding(ctx, channelHeader); err != nil {
		return nil, err
	}
	block := protoutil.NewBlock(seekInfo.GetStart().GetSpecified().GetNumber(), nil)
	block.Data = &cb.BlockData{Data: [][]byte{{0x01}}}
	return &ab.DeliverResponse{Type: &ab.DeliverResponse_Block{Block: block}}, nil
}

// verifySignature checks that the envelope's creator is a valid identity of
// the verifier MSP and that the envelope signature verifies against it.
func (s *ordererStub) verifySignature(envelope *cb.Envelope) error {
	signedData, err := protoutil.EnvelopeAsSignedData(envelope)
	if err != nil {
		return errors.Wrap(err, "failed to read the envelope signature")
	}
	creator, err := s.verifier.DeserializeIdentity(signedData[0].Identity)
	if err != nil {
		return errors.Wrap(err, "failed to deserialize the envelope creator")
	}
	if err = creator.Validate(); err != nil {
		return errors.Wrap(err, "envelope creator is not valid")
	}
	return errors.Wrap(creator.Verify(signedData[0].Data, signedData[0].Signature), "envelope signature is invalid")
}

// StartOrdererServer starts an orderer stub for config and returns its
// "host:port" address. The server is stopped when the test ends.
func StartOrdererServer(t *testing.T, config OrdererConfig) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv, err := comm.NewGRPCServerFromListener(lis, comm.ServerConfig{SecOpts: config.SecOpts})
	require.NoError(t, err)
	ab.RegisterAtomicBroadcastServer(srv.Server(), &ordererStub{
		verifier: config.Verifier,
		binding: deliver.NewBindingInspector(
			config.SecOpts.RequireClientCert, deliver.ExtractChannelHeaderCertHash,
		),
	})
	go func() { _ = srv.Start() }()
	t.Cleanup(srv.Stop)

	return lis.Addr().String()
}
