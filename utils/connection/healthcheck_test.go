/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package connection_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	healthgrpc "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/Chaguar/common/utils/connection"
)

func TestRunHealthCheck(t *testing.T) {
	t.Parallel()

	t.Run("returns nil when service is SERVING", func(t *testing.T) {
		t.Parallel()
		l, ep := listen(t, 0)
		startServer(t, l, grpc.NewServer())

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		t.Cleanup(cancel)

		err := connection.RunHealthCheck(ctx, *ep, connection.TLSConfig{})
		require.NoError(t, err)
	})

	t.Run("returns error when service is NOT_SERVING", func(t *testing.T) {
		t.Parallel()
		l, ep := listen(t, 0)
		healthServer := startServer(t, l, grpc.NewServer())
		healthServer.SetServingStatus("", healthgrpc.HealthCheckResponse_NOT_SERVING)

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		t.Cleanup(cancel)

		err := connection.RunHealthCheck(ctx, *ep, connection.TLSConfig{})
		require.ErrorContains(t, err, "service is NOT_SERVING")
	})

	t.Run("returns error when service is not reachable", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)

		unreachableEndpoint := connection.Endpoint{Host: "localhost", Port: 1}
		err := connection.RunHealthCheck(ctx, unreachableEndpoint, connection.TLSConfig{Mode: "none"})
		require.ErrorContains(t, err, "health check failed")
	})
}
