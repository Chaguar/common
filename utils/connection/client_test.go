/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package connection_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthgrpc "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"github.com/Chaguar/common/utils/connection"
	"github.com/Chaguar/common/utils/retry"
)

const (
	// serverDownDuration is how long each restart leaves the server down before bringing it back: long
	// enough for the low-budget client to exhaust its retries while the default client rides it out.
	serverDownDuration = 30 * time.Second

	// localHost is an IP literal rather than "localhost" so a client never resolves it to ::1, where
	// another process may hold the same port number.
	localHost = "127.0.0.1"
)

//nolint:paralleltest // modifies grpc logger.
func TestGRPCRetry(t *testing.T) {
	// We start GRPC logging for this test to allow visibility into the retry process.
	// This change prevents us from running this test in parallel to others.
	flogging.ActivateSpec("info:grpc=debug")
	t.Cleanup(func() {
		flogging.ActivateSpec("info:grpc=error")
	})

	t.Log("Starting service")
	l, ep := listen(t, 0)
	server := grpc.NewServer()
	startServer(t, l, server)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(cancel)

	t.Log("Connecting")
	client := healthgrpc.NewHealthClient(newConnection(t, &connection.ClientConfig{Endpoint: ep}))

	t.Log("Sanity check")
	_, err := client.Check(ctx, nil)
	require.NoError(t, err)

	t.Log("Stopping the grpc server")
	server = stopAndScheduleRestart(t, server, ep)

	t.Log("Attempting to connect with default GRPC config")
	_, err = client.Check(ctx, nil)
	require.NoError(t, err)

	client2 := healthgrpc.NewHealthClient(newConnection(t, &connection.ClientConfig{
		Endpoint: ep,
		Retry:    &retry.Profile{MaxElapsedTime: new(2 * time.Second)},
	}))

	t.Log("Sanity check with lower timeout")
	_, err = client2.Check(ctx, nil)
	require.NoError(t, err)

	t.Log("Stopping the grpc server")
	stopAndScheduleRestart(t, server, ep)

	t.Log("Attempting to connect again with lower timeout")
	_, err = client2.Check(ctx, nil)
	require.Error(t, err)
}

//nolint:paralleltest // modifies grpc logger.
func TestGRPCRetryMultiEndpoints(t *testing.T) {
	// We start GRPC logging for this test to allow visibility into the retry process.
	// This change prevents us from running this test in parallel to others.
	flogging.ActivateSpec("info:grpc=debug")
	t.Cleanup(func() {
		flogging.ActivateSpec("info:grpc=error")
	})

	t.Log("Starting service")
	l, ep := listen(t, 0)
	startServer(t, l, grpc.NewServer())

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)

	t.Log("Connecting")
	client := healthgrpc.NewHealthClient(newConnection(t, &connection.ClientConfig{Endpoint: ep}))

	t.Log("Sanity check")
	_, err := client.Check(ctx, nil)
	require.NoError(t, err)

	t.Log("Creating fake service address")
	// The fake endpoint is bound but never served: it accepts TCP connections but never answers gRPC.
	_, fakeEndpoint := listen(t, 0)

	t.Log("Connecting to multiple endpoints")
	multiConn, err := connection.NewLoadBalancedConnection(&connection.MultiClientConfig{
		// We put the fake one first to ensure we iterate over it.
		Endpoints: []*connection.Endpoint{fakeEndpoint, ep},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		connection.CloseConnectionsLog(multiConn)
	})
	require.Contains(t, multiConn.Target(), fakeEndpoint.Address())
	require.Contains(t, multiConn.Target(), ep.Address())

	multiClient := healthgrpc.NewHealthClient(multiConn)
	for i := range 100 {
		t.Logf("Fetch attempt: %d", i)
		_, err = multiClient.Check(ctx, nil)
		require.NoError(t, err)
	}
}

func TestNewConnectionPerEndpoint(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)

	endpoints := make([]*connection.Endpoint, 2)
	for i := range endpoints {
		var l net.Listener
		l, endpoints[i] = listen(t, 0)
		startServer(t, l, grpc.NewServer())
	}

	connections, err := connection.NewConnectionPerEndpoint(&connection.MultiClientConfig{
		Endpoints: endpoints,
		// Explicit windows take the flow-control dial options instead of gRPC's BDP-based tuning.
		FlowControl: connection.FlowControlConfig{InitialWindowSize: 1 << 20, InitialConnWindowSize: 1 << 21},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		connection.CloseConnectionsLog(connections...)
	})

	require.Len(t, connections, len(endpoints))
	for i, conn := range connections {
		require.Equal(t, endpoints[i].Address(), conn.Target())
		_, err = healthgrpc.NewHealthClient(conn).Check(ctx, nil)
		require.NoError(t, err)
	}

	_, err = connection.NewConnectionPerEndpoint(&connection.MultiClientConfig{
		Endpoints: endpoints,
		TLS:       connection.TLSConfig{Mode: invalidTLSMode},
	})
	require.ErrorContains(t, err, invalidTLSModeMsg)
}

type fakeBroadcastDeliver struct{}

func (fakeBroadcastDeliver) Deliver(stream peer.Deliver_DeliverServer) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return err
		}
		switch len(msg.Payload) {
		case 0:
			return errors.New("bad env")
		case 1:
			return nil
		}
		err = stream.Send(&peer.DeliverResponse{})
		if err != nil {
			return err
		}
	}
}

func (fakeBroadcastDeliver) DeliverFiltered(peer.Deliver_DeliverFilteredServer) error {
	panic("not implemented")
}

func (fakeBroadcastDeliver) DeliverWithPrivateData(peer.Deliver_DeliverWithPrivateDataServer) error {
	panic("not implemented")
}

var (
	badEnv = &common.Envelope{}
	endEnv = &common.Envelope{
		Payload: make([]byte, 1),
	}
	goodEnv = &common.Envelope{
		Payload: make([]byte, 2),
	}
)

type filterTestEnv struct {
	server       *grpc.Server
	client       peer.DeliverClient
	deliver      peer.Deliver_DeliverClient
	clientCancel context.CancelFunc
}

func newFilterTestEnv(t *testing.T) *filterTestEnv {
	t.Helper()
	env := &filterTestEnv{server: grpc.NewServer()}
	peer.RegisterDeliverServer(env.server, &fakeBroadcastDeliver{})
	l, ep := listen(t, 0)
	startServer(t, l, env.server)
	env.client = peer.NewDeliverClient(newConnection(t, &connection.ClientConfig{Endpoint: ep}))

	clientCtx, clientCancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(clientCancel)
	env.clientCancel = clientCancel
	var err error
	env.deliver, err = env.client.Deliver(clientCtx)
	require.NoError(t, err)

	// Sanity check.
	err = env.deliver.Send(goodEnv)
	require.NoError(t, err)
	_, err = env.deliver.Recv()
	require.NoError(t, err)
	requireNoWrappedError(t, err)

	return env
}

func TestFilterStreamRPCError(t *testing.T) {
	t.Parallel()

	t.Run("EOF", func(t *testing.T) {
		t.Parallel()
		env := newFilterTestEnv(t)
		err := env.deliver.Send(endEnv)
		require.NoError(t, err)
		_, err = env.deliver.Recv()
		require.ErrorIs(t, err, io.EOF)
		requireNoWrappedError(t, err)
	})

	t.Run("client ctx cancel", func(t *testing.T) {
		t.Parallel()
		env := newFilterTestEnv(t)
		env.clientCancel()
		_, err := env.deliver.Recv()
		require.Error(t, err)
		requireNoWrappedError(t, err)
		requireErrorIsRPC(t, err, codes.Canceled)
	})

	t.Run("client ctx timeout", func(t *testing.T) {
		t.Parallel()
		env := newFilterTestEnv(t)
		clientCtx, clientCancel := context.WithTimeout(t.Context(), time.Second)
		t.Cleanup(clientCancel)
		deliver, err := env.client.Deliver(clientCtx)
		require.NoError(t, err)
		time.Sleep(time.Second)
		_, err = deliver.Recv()
		require.Error(t, err)
		requireNoWrappedError(t, err)
		requireErrorIsRPC(t, err, codes.DeadlineExceeded)
	})

	t.Run("with error", func(t *testing.T) {
		t.Parallel()
		env := newFilterTestEnv(t)
		err := env.deliver.Send(badEnv)
		require.NoError(t, err)
		_, err = env.deliver.Recv()
		require.Error(t, err)
		require.Error(t, connection.FilterStreamRPCError(err))
		require.Error(t, connection.FilterStreamRPCError(errors.Join(err, errors.New("failed"))))
		require.Error(t, connection.FilterStreamRPCError(fmt.Errorf("failed: %w", err)))
	})

	t.Run("server stop", func(t *testing.T) {
		t.Parallel()
		env := newFilterTestEnv(t)
		go func() {
			time.Sleep(3 * time.Second)
			env.server.Stop()
		}()
		_, err := env.deliver.Recv()
		require.Error(t, err)
		// This returns either codes.Canceled or codes.Unavailable (EOF).
		requireNoWrappedError(t, err)
	})

	t.Run("connection reset by peer", func(t *testing.T) {
		t.Parallel()
		// Synthetic error matching the exact gRPC message observed when a server
		// sends a TCP RST before the client-side context cancellation propagates.
		err := status.Error(
			codes.Unavailable,
			"error reading from server: read tcp 127.0.0.1:56918->127.0.0.1:41275: read: connection reset by peer",
		)
		requireNoWrappedError(t, err)
	})
}

func requireNoWrappedError(t *testing.T, err error) {
	t.Helper()
	require.NoError(t, connection.FilterStreamRPCError(err))
	if err == nil {
		return
	}
	require.NoError(t, connection.FilterStreamRPCError(errors.Join(err, errors.New("failed"))))
	require.NoError(t, connection.FilterStreamRPCError(fmt.Errorf("failed: %w", err)))
}

func requireErrorIsRPC(t *testing.T, rpcErr error, code codes.Code) {
	t.Helper()
	errStatus, ok := status.FromError(rpcErr)
	require.True(t, ok)
	rpcErrCode := errStatus.Code()
	require.Equal(t, code, rpcErrCode)
}

type closer struct {
	err error
}

func (c *closer) Close() error {
	return c.err
}

func TestCloseConnections(t *testing.T) {
	t.Parallel()
	testErrors := []error{
		io.EOF, io.ErrUnexpectedEOF, io.ErrClosedPipe, net.ErrClosed, context.Canceled, context.DeadlineExceeded, nil,
	}

	for _, err := range testErrors {
		name := "<nil>"
		if err != nil {
			name = err.Error()
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, connection.CloseConnections(&closer{err: errors.Wrap(err, "failed")}))
		})
	}

	t.Run("all io.Closer type", func(t *testing.T) {
		t.Parallel()
		// We keep an extra nil element to test nil closer handling.
		closers := make([]io.Closer, len(testErrors)+2)
		var c *grpc.ClientConn
		closers[len(testErrors)] = c
		for i, err := range testErrors {
			closers[i] = &closer{err: errors.Wrap(err, "failed")}
		}
		require.NoError(t, connection.CloseConnections(closers...))
	})

	t.Run("all nil grpc.ClientConn", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, connection.CloseConnections(make([]*grpc.ClientConn, len(testErrors))...))
	})

	t.Run("all private type", func(t *testing.T) {
		t.Parallel()
		// We keep an extra nil element to test nil closer handling.
		closers := make([]*closer, len(testErrors)+1)
		for i, err := range testErrors {
			closers[i] = &closer{err: errors.Wrap(err, "failed")}
		}
		require.NoError(t, connection.CloseConnections(closers...))
	})
}

func TestGrpcRetryJSON(t *testing.T) {
	t.Parallel()
	templateExpectedJSON := `
	{
	  "loadBalancingConfig": [{"round_robin": {}}],
	  "methodConfig": [{
		"name": [{}],
		"retryPolicy": {
		  "maxAttempts": %d,
		  "backoffMultiplier": 1.5,
		  "initialBackoff": "0.5s",
		  "maxBackoff": "10s",
		  "retryableStatusCodes": ["UNAVAILABLE", "DEADLINE_EXCEEDED", "RESOURCE_EXHAUSTED"]
		}
	  }]
	}`
	for _, tt := range []struct {
		name             string
		maxElapsedTime   *time.Duration
		expectedAttempts int
	}{
		// A nil budget falls back to the 15m default.
		{name: "default", maxElapsedTime: nil, expectedAttempts: 96},
		// A zero budget requests unlimited retries; the gRPC layer is intentionally bounded,
		// so it is capped at the high defaultGrpcMaxAttempts rather than being truly unlimited.
		{name: "unlimited", maxElapsedTime: new(time.Duration(0)), expectedAttempts: 1024},
		{name: "finite", maxElapsedTime: new(15 * time.Second), expectedAttempts: 7},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			profile := retry.Profile{MaxElapsedTime: tt.maxElapsedTime}
			jsonRaw := connection.MakeGrpcRetryPolicyJSON(&profile)
			require.JSONEq(t, fmt.Sprintf(templateExpectedJSON, tt.expectedAttempts), jsonRaw)
		})
	}
}

func TestCalcMaxAttempts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		i, a, m, t float64
		n          int
	}{
		{i: 1, a: 3, m: 2, t: 3, n: 3},  // 0 + 1 + 2         = 3
		{i: 1, a: 3, m: 2, t: 6, n: 4},  // 0 + 1 + 2 + 3     = 6
		{i: 1, a: 3, m: 2, t: 9, n: 5},  // 0 + 1 + 2 + 3 + 3 = 9
		{i: 1, a: 16, m: 2, t: 7, n: 4}, // 0 + 1 + 2 + 4     = 7
	} {
		for _, e := range []float64{0, 1} {
			tc := tc
			tc.t += e
			t.Run(fmt.Sprintf("%+v", tc), func(t *testing.T) {
				t.Parallel()
				require.Equal(t, tc.n, connection.CalcMaxAttempts(tc.i, tc.a, tc.m, tc.t))
			})
		}
	}
}

// listen binds localHost on the given port (0 picks a free one) and returns the listener and its
// endpoint. The listener is closed when the test ends, unless a server took it over and closed it first.
func listen(t *testing.T, port int) (net.Listener, *connection.Endpoint) {
	t.Helper()
	ep := &connection.Endpoint{Host: localHost, Port: port}
	l, err := net.Listen("tcp", ep.Address())
	require.NoError(t, err)
	t.Cleanup(func() {
		connection.CloseConnectionsLog(l)
	})
	addr, ok := l.Addr().(*net.TCPAddr)
	require.True(t, ok)
	ep.Port = addr.Port
	return l, ep
}

// startServer registers a health service on s and serves s on l until the test ends.
func startServer(t *testing.T, l net.Listener, s *grpc.Server) *health.Server {
	t.Helper()
	healthServer := health.NewServer()
	healthgrpc.RegisterHealthServer(s, healthServer)

	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)
	t.Cleanup(s.Stop)
	wg.Go(func() {
		assert.NoError(t, s.Serve(l))
	})
	return healthServer
}

// newConnection dials config through NewSingleConnection and closes the connection when the test ends.
func newConnection(t *testing.T, config *connection.ClientConfig) *grpc.ClientConn {
	t.Helper()
	conn, err := connection.NewSingleConnection(config)
	require.NoError(t, err)
	t.Cleanup(func() {
		connection.CloseConnectionsLog(conn)
	})
	return conn
}

// stopAndScheduleRestart stops s and returns the server that replaces it on the same port after
// serverDownDuration. The port is re-reserved the moment s stops, so a parallel test cannot take it while
// the server is down; the reservation accepts TCP connections but never answers gRPC.
func stopAndScheduleRestart(t *testing.T, s *grpc.Server, ep *connection.Endpoint) *grpc.Server {
	t.Helper()
	s.Stop()
	l, _ := listen(t, ep.Port)

	restarted := grpc.NewServer()
	var wg sync.WaitGroup
	t.Cleanup(wg.Wait)
	wg.Go(func() {
		select {
		case <-time.After(serverDownDuration):
			startServer(t, l, restarted)
		case <-t.Context().Done():
			// Once the test ended, a server started here would race its own cleanup, which can stop
			// it before Serve runs.
		}
	})
	return restarted
}
