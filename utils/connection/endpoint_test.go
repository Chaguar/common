/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package connection_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Chaguar/common/utils/connection"
)

func TestEndpoint(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		endpoint connection.Endpoint
		address  string
		empty    bool
	}{
		{name: "host and port", endpoint: connection.Endpoint{Host: "peer0", Port: 7051}, address: "peer0:7051"},
		{name: "IPv6 host", endpoint: connection.Endpoint{Host: "::1", Port: 7051}, address: "[::1]:7051"},
		{name: "port only", endpoint: connection.Endpoint{Port: 7051}, address: ":7051"},
		{name: "empty", endpoint: connection.Endpoint{}, address: ":0", empty: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.address, tc.endpoint.Address())
			require.Equal(t, tc.address, tc.endpoint.String())
			require.Equal(t, tc.empty, tc.endpoint.Empty())
		})
	}
}
