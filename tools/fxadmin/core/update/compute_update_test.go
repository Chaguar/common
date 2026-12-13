/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package update_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/Chaguar/common/protolator"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/fxadmin/core/update"
	"github.com/Chaguar/common/utils/test"
)

// testChannelID is the channel the config block written by writeConfigBlock
// names, and the channel ID the computed update is expected to target.
const testChannelID = "arma"

// TestRunComputesConfigUpdate asserts `fxadmin compute-update` encodes both
// JSON configs to common.Config and writes the ConfigUpdate delta between them:
// the changed value lands in the write set with its version bumped, the read
// set retains the original version, and the update carries the channel ID read
// from the current config block.
func TestRunComputesConfigUpdate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentPath := writeConfigJSON(t, dir, "current.json", "SHA256")
	modifiedPath := writeConfigJSON(t, dir, "modified.json", "SHA384")
	blockPath := writeConfigBlock(t, dir)
	outputPath := filepath.Join(dir, "update.pb")

	require.NoError(t, update.New().Run(currentPath, modifiedPath, blockPath, outputPath))

	out, err := os.ReadFile(outputPath)
	require.NoError(t, err)

	configUpdate := &cb.ConfigUpdate{}
	require.NoError(t, proto.Unmarshal(out, configUpdate))

	require.Equal(t, testChannelID, configUpdate.GetChannelId(), "update must target the block's channel")

	writeValue := configUpdate.GetWriteSet().GetValues()["HashingAlgorithm"]
	require.NotNil(t, writeValue, "changed value must be in the write set")
	require.EqualValues(t, 1, writeValue.GetVersion(), "changed value version must be bumped")
	hashingAlgorithm := &cb.HashingAlgorithm{}
	require.NoError(t, proto.Unmarshal(writeValue.GetValue(), hashingAlgorithm))
	require.Equal(t, "SHA384", hashingAlgorithm.GetName(), "changed value must carry the new algorithm")

	require.NotContains(t, configUpdate.GetReadSet().GetValues(), "HashingAlgorithm")
	require.EqualValues(t, 0, configUpdate.GetReadSet().GetVersion())
	require.EqualValues(t, 0, configUpdate.GetWriteSet().GetVersion())
}

// TestRunNoDifferences asserts identical configs are rejected with the
// underlying "no differences" error and no output file is produced.
func TestRunNoDifferences(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentPath := writeConfigJSON(t, dir, "current.json", "SHA256")
	modifiedPath := writeConfigJSON(t, dir, "modified.json", "SHA256")
	blockPath := writeConfigBlock(t, dir)
	outputPath := filepath.Join(dir, "update.pb")

	err := update.New().Run(currentPath, modifiedPath, blockPath, outputPath)
	require.ErrorContains(t, err, "no differences detected")
	require.NoFileExists(t, outputPath)
}

// TestRunMissingInput asserts a missing input config is reported and no output
// file is created.
func TestRunMissingInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentPath := writeConfigJSON(t, dir, "current.json", "SHA256")
	blockPath := writeConfigBlock(t, dir)
	outputPath := filepath.Join(dir, "update.pb")

	err := update.New().Run(currentPath, filepath.Join(dir, "absent.json"), blockPath, outputPath)
	require.ErrorContains(t, err, "failed to open config")
	require.NoFileExists(t, outputPath)
}

// TestRunMalformedInput asserts non-JSON input is rejected with a decode error
// and leaves any pre-existing output untouched.
func TestRunMalformedInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentPath := writeConfigJSON(t, dir, "current.json", "SHA256")
	modifiedPath := filepath.Join(dir, "modified.json")
	require.NoError(t, os.WriteFile(modifiedPath, []byte("not valid json"), 0o600))
	blockPath := writeConfigBlock(t, dir)

	outputPath := filepath.Join(dir, "update.pb")
	const priorContent = "prior artifact"
	require.NoError(t, os.WriteFile(outputPath, []byte(priorContent), 0o600))

	err := update.New().Run(currentPath, modifiedPath, blockPath, outputPath)
	require.ErrorContains(t, err, "failed to decode config")

	preserved, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	require.Equal(t, priorContent, string(preserved), "failed compute must not affect the destination")
}

// TestRunMissingBlock asserts a missing current block is reported and no output
// file is produced.
func TestRunMissingBlock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentPath := writeConfigJSON(t, dir, "current.json", "SHA256")
	modifiedPath := writeConfigJSON(t, dir, "modified.json", "SHA384")
	outputPath := filepath.Join(dir, "update.pb")

	err := update.New().Run(currentPath, modifiedPath, filepath.Join(dir, "absent.pb"), outputPath)
	require.ErrorContains(t, err, "failed to read config block")
	require.NoFileExists(t, outputPath)
}

// TestRunMalformedBlock asserts a current block that is not a valid block is
// rejected and no output file is produced.
func TestRunMalformedBlock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentPath := writeConfigJSON(t, dir, "current.json", "SHA256")
	modifiedPath := writeConfigJSON(t, dir, "modified.json", "SHA384")
	blockPath := filepath.Join(dir, "current_block.pb")
	require.NoError(t, os.WriteFile(blockPath, []byte("not a block"), 0o600))
	outputPath := filepath.Join(dir, "update.pb")

	err := update.New().Run(currentPath, modifiedPath, blockPath, outputPath)
	require.ErrorContains(t, err, "failed to unmarshal config block")
	require.NoFileExists(t, outputPath)
}

// TestRunEmptyChannelID asserts a config block whose channel header carries an
// empty channel ID is rejected up front, rather than stamping the ConfigUpdate
// with an empty channel and deferring the failure to submission.
func TestRunEmptyChannelID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentPath := writeConfigJSON(t, dir, "current.json", "SHA256")
	modifiedPath := writeConfigJSON(t, dir, "modified.json", "SHA384")
	blockPath := writeConfigBlockWithChannelID(t, dir, "")
	outputPath := filepath.Join(dir, "update.pb")

	err := update.New().Run(currentPath, modifiedPath, blockPath, outputPath)
	require.ErrorContains(t, err, "empty channel id")
	require.NoFileExists(t, outputPath)
}

// TestRunRejectsNonConfigBlock asserts that a current block that is not a
// config block, such as a data block, is rejected rather than lending its
// channel ID to the ConfigUpdate.
func TestRunRejectsNonConfigBlock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentPath := writeConfigJSON(t, dir, "current.json", "SHA256")
	modifiedPath := writeConfigJSON(t, dir, "modified.json", "SHA384")
	blockPath := writeFile(t, dir, "current_block.pb",
		marshaledBlock(cb.HeaderType_ENDORSER_TRANSACTION, testChannelID, "SHA256"))
	outputPath := filepath.Join(dir, "update.pb")

	err := update.New().Run(currentPath, modifiedPath, blockPath, outputPath)
	require.ErrorContains(t, err, "block is not a config block")
	require.NoFileExists(t, outputPath)
}

// TestRunRejectsOutputCollidingWithInput asserts an output that resolves to one
// of the inputs is rejected before any work, so the command never overwrites
// its own source.
func TestRunRejectsOutputCollidingWithInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentPath := writeConfigJSON(t, dir, "current.json", "SHA256")
	modifiedPath := writeConfigJSON(t, dir, "modified.json", "SHA384")
	blockPath := writeConfigBlock(t, dir)
	modifiedContent, err := os.ReadFile(modifiedPath)
	require.NoError(t, err)

	// A distinct path string that resolves to the modified input.
	outputPath := filepath.Join(dir, ".", "modified.json")
	err = update.New().Run(currentPath, modifiedPath, blockPath, outputPath)
	require.ErrorContains(t, err, "must be a different file from input")

	// The input must be left byte-for-byte intact.
	preserved, err := os.ReadFile(modifiedPath)
	require.NoError(t, err)
	require.Equal(t, modifiedContent, preserved, "collision check must run before any write")
}

// TestRunFromBlocksComputesConfigUpdate asserts that block mode computes, from
// a current config block and its edited next block, the same ConfigUpdate that
// JSON mode computes from their configs, stamped with the blocks' channel ID.
func TestRunFromBlocksComputesConfigUpdate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentBlock := writeFile(t, dir, "current.pb", marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA256"))
	nextBlock := writeFile(t, dir, "next.pb", marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA384"))
	blockModeUpdate := filepath.Join(dir, "block_mode_update.pb")
	require.NoError(t, update.New().RunFromBlocks(currentBlock, nextBlock, blockModeUpdate))

	currentJSON := writeConfigJSON(t, dir, "current.json", "SHA256")
	nextJSON := writeConfigJSON(t, dir, "next.json", "SHA384")
	jsonModeUpdate := filepath.Join(dir, "json_mode_update.pb")
	require.NoError(t, update.New().Run(currentJSON, nextJSON, currentBlock, jsonModeUpdate))

	configUpdate := readConfigUpdate(t, blockModeUpdate)
	require.Equal(t, testChannelID, configUpdate.GetChannelId(), "update must target the blocks' channel")
	require.EqualValues(t, 1, configUpdate.GetWriteSet().GetValues()["HashingAlgorithm"].GetVersion(),
		"changed value version must be bumped")
	test.RequireProtoEqual(t, readConfigUpdate(t, jsonModeUpdate), configUpdate)
}

// TestRunFromBlocksRejectsInvalidBlocks asserts that block mode rejects a pair
// of blocks it cannot compute an update from, and produces no output file.
func TestRunFromBlocksRejectsInvalidBlocks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		current []byte
		next    []byte
		wantErr string
	}{
		{
			name:    "identical configs",
			current: marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA256"),
			next:    marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA256"),
			wantErr: "no differences detected",
		},
		{
			name:    "next block of another channel",
			current: marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA256"),
			next:    marshaledBlock(cb.HeaderType_CONFIG, "other", "SHA384"),
			wantErr: fmt.Sprintf("is of channel %q, not of channel %q", "other", testChannelID),
		},
		{
			name:    "next block edited from an older config block",
			current: marshaledBlockOfSequence(cb.HeaderType_CONFIG, testChannelID, "SHA256", 3),
			next:    marshaledBlockOfSequence(cb.HeaderType_CONFIG, testChannelID, "SHA384", 2),
			wantErr: "has config sequence 2, not sequence 3",
		},
		{
			name:    "empty channel id",
			current: marshaledBlock(cb.HeaderType_CONFIG, "", "SHA256"),
			next:    marshaledBlock(cb.HeaderType_CONFIG, "", "SHA384"),
			wantErr: "empty channel id",
		},
		{
			name:    "current is not a block",
			current: []byte("not a block"),
			next:    marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA384"),
			wantErr: "failed to unmarshal config block",
		},
		{
			name:    "next is not a config block",
			current: marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA256"),
			next:    marshaledBlock(cb.HeaderType_ENDORSER_TRANSACTION, testChannelID, "SHA384"),
			wantErr: "block is not a config block",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			currentBlock := writeFile(t, dir, "current.pb", tc.current)
			nextBlock := writeFile(t, dir, "next.pb", tc.next)
			outputPath := filepath.Join(dir, "update.pb")

			err := update.New().RunFromBlocks(currentBlock, nextBlock, outputPath)
			require.ErrorContains(t, err, tc.wantErr)
			require.NoFileExists(t, outputPath)
		})
	}
}

// TestRunFromBlocksMissingBlock asserts that a missing next block is reported,
// and no output file is produced.
func TestRunFromBlocksMissingBlock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	currentBlock := writeFile(t, dir, "current.pb", marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA256"))
	outputPath := filepath.Join(dir, "update.pb")

	err := update.New().RunFromBlocks(currentBlock, filepath.Join(dir, "absent.pb"), outputPath)
	require.ErrorContains(t, err, "failed to read config block")
	require.NoFileExists(t, outputPath)
}

// TestRunFromBlocksRejectsOutputCollidingWithInput asserts that an output that
// resolves to either block is rejected before any work, so the command never
// overwrites a block it reads.
func TestRunFromBlocksRejectsOutputCollidingWithInput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		output string
	}{
		{name: "output resolves to the current block", output: "current.pb"},
		{name: "output resolves to the next block", output: "next.pb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			currentContent := marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA256")
			nextContent := marshaledBlock(cb.HeaderType_CONFIG, testChannelID, "SHA384")
			currentBlock := writeFile(t, dir, "current.pb", currentContent)
			nextBlock := writeFile(t, dir, "next.pb", nextContent)

			// A distinct path string that resolves to the block.
			err := update.New().RunFromBlocks(currentBlock, nextBlock, filepath.Join(dir, ".", tc.output))
			require.ErrorContains(t, err, "must be a different file from input")

			for path, content := range map[string][]byte{currentBlock: currentContent, nextBlock: nextContent} {
				preserved, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, content, preserved, "collision check must run before any write")
			}
		})
	}
}

// writeConfigJSON writes the JSON of the config of newConfig, and returns its
// path.
func writeConfigJSON(t *testing.T, dir, name, algo string) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, protolator.DeepMarshalJSON(&buf, newConfig(algo)))

	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
	return path
}

// newConfig returns a minimal common.Config whose single HashingAlgorithm value
// carries algo.
func newConfig(algo string) *cb.Config {
	return &cb.Config{ChannelGroup: &cb.ConfigGroup{
		Version: 0,
		Values: map[string]*cb.ConfigValue{
			"HashingAlgorithm": {
				Version:   0,
				ModPolicy: "Admins",
				Value:     protoutil.MarshalOrPanic(&cb.HashingAlgorithm{Name: algo}),
			},
		},
		ModPolicy: "Admins",
	}}
}

// marshaledBlock returns the marshaled block of marshaledBlockOfSequence, with
// config sequence 0.
func marshaledBlock(headerType cb.HeaderType, channelID, algo string) []byte {
	return marshaledBlockOfSequence(headerType, channelID, algo, 0)
}

// marshaledBlockOfSequence returns a marshaled common.Block whose sole envelope
// carries a channel header of headerType naming channelID, and the config of
// newConfig, with the config sequence. With the CONFIG header type it is the
// shape of a config block, which block mode decodes.
func marshaledBlockOfSequence(headerType cb.HeaderType, channelID, algo string, sequence uint64) []byte {
	config := newConfig(algo)
	config.Sequence = sequence
	block := protoutil.NewBlock(0, []byte("previous-hash"))
	block.Data.Data = [][]byte{protoutil.MarshalOrPanic(&cb.Envelope{
		Payload: protoutil.MarshalOrPanic(&cb.Payload{
			Header: &cb.Header{
				ChannelHeader: protoutil.MarshalOrPanic(&cb.ChannelHeader{
					Type:      int32(headerType),
					ChannelId: channelID,
				}),
			},
			Data: protoutil.MarshalOrPanic(&cb.ConfigEnvelope{Config: config}),
		}),
	})}
	return protoutil.MarshalOrPanic(block)
}

// writeFile writes content to the file name in dir, and returns its path.
func writeFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

// readConfigUpdate reads the marshaled ConfigUpdate at path.
func readConfigUpdate(t *testing.T, path string) *cb.ConfigUpdate {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	configUpdate := &cb.ConfigUpdate{}
	require.NoError(t, proto.Unmarshal(content, configUpdate))
	return configUpdate
}

// writeConfigBlock writes a marshaled common.Block whose sole envelope carries a
// channel header naming testChannelID, and returns its path. This is the shape
// from which compute-update reads the channel ID the update targets.
func writeConfigBlock(t *testing.T, dir string) string {
	t.Helper()
	return writeConfigBlockWithChannelID(t, dir, testChannelID)
}

// writeConfigBlockWithChannelID writes the config block of marshaledBlock,
// whose channel header names channelID, and returns its path.
func writeConfigBlockWithChannelID(t *testing.T, dir, channelID string) string {
	t.Helper()
	return writeFile(t, dir, "current_block.pb", marshaledBlock(cb.HeaderType_CONFIG, channelID, "SHA256"))
}
