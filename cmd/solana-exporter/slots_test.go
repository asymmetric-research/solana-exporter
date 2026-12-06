package main

import (
	"context"
	"testing"
	"time"

	"github.com/asymmetric-research/solana-exporter/pkg/rpc"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type slotMetricValues struct {
	SlotHeight        float64
	TotalTransactions float64
	EpochNumber       float64
	EpochFirstSlot    float64
	EpochLastSlot     float64
	BlockHeight       float64
}

func getSlotMetricValues(watcher *SlotWatcher) slotMetricValues {
	return slotMetricValues{
		SlotHeight:        testutil.ToFloat64(watcher.SlotHeightMetric),
		TotalTransactions: testutil.ToFloat64(watcher.TotalTransactionsMetric),
		EpochNumber:       testutil.ToFloat64(watcher.EpochNumberMetric),
		EpochFirstSlot:    testutil.ToFloat64(watcher.EpochFirstSlotMetric),
		EpochLastSlot:     testutil.ToFloat64(watcher.EpochLastSlotMetric),
		BlockHeight:       testutil.ToFloat64(watcher.BlockHeightMetric),
	}
}

func assertSlotMetricsChangeCorrectly(t *testing.T, initial slotMetricValues, final slotMetricValues) {
	// make sure that things have increased
	assert.Greaterf(t,
		final.SlotHeight,
		initial.SlotHeight,
		"Slot has not increased! (%v -> %v)",
		initial.SlotHeight, final.SlotHeight,
	)
	assert.Greaterf(t,
		final.TotalTransactions,
		initial.TotalTransactions,
		"Total transactions have not increased! (%v -> %v)",
		initial.TotalTransactions, final.TotalTransactions,
	)
	assert.GreaterOrEqualf(t,
		final.EpochNumber,
		initial.EpochNumber,
		"Epoch number has decreased! (%v -> %v)",
		initial.EpochNumber, final.EpochNumber,
	)
	assert.GreaterOrEqualf(t,
		final.EpochFirstSlot,
		initial.EpochFirstSlot,
		"Epoch first slot has decreased! (%v -> %v)",
		initial.EpochFirstSlot, final.EpochFirstSlot,
	)
	assert.GreaterOrEqualf(t,
		final.EpochLastSlot,
		initial.EpochLastSlot,
		"Epoch last slot has decreased! (%v -> %v)",
		initial.EpochLastSlot, final.EpochLastSlot,
	)
	assert.Greaterf(t,
		final.BlockHeight,
		initial.BlockHeight,
		"Block height has decreased! (%v -> %v)",
		initial.BlockHeight, final.BlockHeight,
	)
}

func TestSlotWatcher_WatchSlots_Static(t *testing.T) {
	// TODO: is this test necessary? If not - remove, else, could definitely do with a clean.

	ctx := context.Background()

	simulator, client := NewSimulator(t, 35)
	watcher := NewSlotWatcher(client, newTestConfig(simulator, true))
	// reset metrics before running tests:
	watcher.LeaderSlotsMetric.Reset()
	watcher.LeaderSlotsByEpochMetric.Reset()

	go watcher.WatchSlots(ctx)

	// make sure inflation rewards are collected:
	epochInfo, err := client.GetEpochInfo(ctx, rpc.CommitmentFinalized)
	require.NoError(t, err)
	err = watcher.fetchAndEmitInflationRewards(ctx, epochInfo.Epoch)
	require.NoError(t, err)
	time.Sleep(1 * time.Second)

	type testCase struct {
		name          string
		expectedValue float64
		metric        prometheus.Collector
	}

	// epoch info tests:
	firstSlot, lastSlot := GetEpochBounds(epochInfo)
	tests := []testCase{
		{"slot_height", float64(epochInfo.AbsoluteSlot), watcher.SlotHeightMetric},
		{"total_transactions", float64(epochInfo.TransactionCount), watcher.TotalTransactionsMetric},
		{"epoch_number", float64(epochInfo.Epoch), watcher.EpochNumberMetric},
		{"epoch_first_slot", float64(firstSlot), watcher.EpochFirstSlotMetric},
		{"epoch_last_slot", float64(lastSlot), watcher.EpochLastSlotMetric},
	}

	// add inflation reward tests:
	inflationRewards, err := client.GetInflationReward(ctx, rpc.CommitmentFinalized, simulator.Votekeys, 2)
	require.NoError(t, err)
	for i, rewardInfo := range inflationRewards {
		tests = append(
			tests,
			testCase{
				"inflation_rewards_" + simulator.Votekeys[i],
				float64(rewardInfo.Amount) / float64(rpc.LamportsInSol),
				watcher.InflationRewardsMetric.WithLabelValues(simulator.Votekeys[i], toString(epochInfo.Epoch)),
			},
		)
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expectedValue, testutil.ToFloat64(test.metric))
		})
	}
}

func TestSlotWatcher_WatchSlots_Dynamic(t *testing.T) {
	// TODO: figure out how to get rid of the error logs that happen when this test closes.
	//  This is presumably due to the context cancelling mid-execution of a WatchSlots() iteration

	// create clients:
	simulator, client := NewSimulator(t, 23)
	watcher := NewSlotWatcher(client, newTestConfig(simulator, true))
	// reset metrics before running tests:
	watcher.LeaderSlotsMetric.Reset()
	watcher.LeaderSlotsByEpochMetric.Reset()

	// start client/collector and wait a bit:
	ctx := t.Context()
	go watcher.WatchSlots(ctx)
	time.Sleep(time.Second)

	go simulator.Run(ctx)
	time.Sleep(time.Second)

	initial := getSlotMetricValues(watcher)

	// wait a bit:
	var epochChanged bool
	for range 5 {
		// wait a bit then get new metrics
		time.Sleep(time.Second)
		final := getSlotMetricValues(watcher)

		// make sure things are changing correctly:
		assertSlotMetricsChangeCorrectly(t, initial, final)

		// sense check to make sure the exporter is not "ahead" of the client (due to double counting or whatever)
		assert.LessOrEqualf(t,
			int(final.SlotHeight),
			simulator.Slot,
			"Exporter slot (%v) ahead of simulator slot (%v)!",
			int(final.SlotHeight), simulator.Slot,
		)
		assert.LessOrEqualf(t,
			int(final.TotalTransactions),
			simulator.TransactionCount,
			"Exporter transaction count (%v) ahead of simulator transaction count (%v)!",
			int(final.TotalTransactions), simulator.TransactionCount,
		)
		assert.LessOrEqualf(t,
			int(final.EpochNumber),
			simulator.Epoch,
			"Exporter epoch (%v) ahead of simulator epoch (%v)!",
			int(final.EpochNumber), simulator.Epoch,
		)

		// check block sizes (should always be the same due to simulator design:
		for _, nodekey := range simulator.Nodekeys {
			assert.Equalf(t,
				float64(2),
				testutil.ToFloat64(watcher.BlockSizeMetric.WithLabelValues(nodekey, TransactionTypeNonVote)),
				"Incorrect %s block size for %s",
				TransactionTypeNonVote, nodekey,
			)
			assert.Equalf(t,
				float64(3),
				testutil.ToFloat64(watcher.BlockSizeMetric.WithLabelValues(nodekey, TransactionTypeVote)),
				"Incorrect %s block size for %s",
				TransactionTypeVote, nodekey,
			)
		}

		// check if epoch changed
		if final.EpochNumber > initial.EpochNumber {
			epochChanged = true

			// run some tests for the previous epoch, starting with cluster as a whole:
			epochStr := toString(initial.EpochNumber)
			assert.Equalf(t,
				float64(simulator.EpochSize*3/4),
				testutil.ToFloat64(watcher.ClusterSlotsByEpochMetric.WithLabelValues(epochStr, StatusValid)),
				"Incorrect %s cluster slots at epoch %s",
				StatusValid, epochStr,
			)
			assert.Equalf(t,
				float64(simulator.EpochSize*1/4),
				testutil.ToFloat64(watcher.ClusterSlotsByEpochMetric.WithLabelValues(epochStr, StatusSkipped)),
				"Incorrect %s cluster slots at epoch %s",
				StatusSkipped, epochStr,
			)

			// now test per validator:
			leaderSlotsPerEpoch := simulator.EpochSize / len(simulator.Nodekeys)
			for i, nodekey := range simulator.Nodekeys {
				// leader slots per epoch:
				assert.Equalf(t,
					float64(leaderSlotsPerEpoch*3/4),
					testutil.ToFloat64(
						watcher.LeaderSlotsByEpochMetric.WithLabelValues(nodekey, epochStr, StatusValid),
					),
					"Incorrect %s leader slots for %s at epoch %s",
					StatusValid, nodekey, epochStr,
				)
				assert.Equalf(t,
					float64(leaderSlotsPerEpoch*1/4),
					testutil.ToFloat64(
						watcher.LeaderSlotsByEpochMetric.WithLabelValues(nodekey, epochStr, StatusSkipped),
					),
					"Incorrect %s leader slots for %s at epoch %s",
					StatusSkipped, nodekey, epochStr,
				)

				// inflation rewards:
				votekey := simulator.Votekeys[i]
				assert.Equalf(t,
					float64(simulator.InflationRewardLamports)/rpc.LamportsInSol,
					testutil.ToFloat64(
						watcher.InflationRewardsMetric.WithLabelValues(votekey, epochStr),
					),
					"Incorrect inflation reward for %s at epoch %s",
					votekey, epochStr,
				)

				// fee rewards:
				assert.Equalf(t,
					float64(simulator.FeeRewardLamports*leaderSlotsPerEpoch*3/4)/rpc.LamportsInSol,
					testutil.ToFloat64(
						watcher.FeeRewardsMetric.WithLabelValues(nodekey, epochStr),
					),
					"Incorrect fee reward for %s at epoch %s",
					nodekey, epochStr,
				)
			}
		}

		// make current final the new initial (for next iteration)
		initial = final
	}

	// epoch should have changed somewhere
	assert.Truef(t, epochChanged, "Epoch has not changed!")
}

func TestSlotWatcher_cleanUpEpoch(t *testing.T) {
	// create clients:
	simulator, client := NewSimulator(t, 23)
	// set the cleanup time to 0 such that epochs are instantly cleaned up.
	config := newTestConfig(simulator, true)
	config.EpochCleanupTime = time.Duration(0)
	watcher := NewSlotWatcher(client, config)
	// reset metrics before running tests:
	watcher.LeaderSlotsMetric.Reset()
	watcher.LeaderSlotsByEpochMetric.Reset()

	// start client/collector and wait a bit:
	ctx := t.Context()
	go watcher.WatchSlots(ctx)
	time.Sleep(time.Second)

	go simulator.Run(ctx)
	time.Sleep(time.Second)

	var (
		initialEpoch = testutil.ToFloat64(watcher.EpochNumberMetric)
		currentEpoch float64
	)
	for {
		time.Sleep(10 * time.Millisecond)
		currentEpoch = testutil.ToFloat64(watcher.EpochNumberMetric)
		if currentEpoch > initialEpoch {
			break
		}
	}

	time.Sleep(time.Second)
	epochStr := toString(int(currentEpoch - 1))

	// essentially we want all the counters for the old epoch to now be nil:
	counters := []prometheus.Counter{
		// cluster slots:
		watcher.ClusterSlotsByEpochMetric.WithLabelValues(epochStr, StatusValid),
		watcher.ClusterSlotsByEpochMetric.WithLabelValues(epochStr, StatusSkipped),
	}
	for i, nodekey := range simulator.Nodekeys {
		// rewards:
		counters = append(counters, watcher.FeeRewardsMetric.WithLabelValues(nodekey, epochStr))
		counters = append(counters, watcher.InflationRewardsMetric.WithLabelValues(simulator.Votekeys[i], epochStr))
		// validator leader slots:
		counters = append(counters, watcher.LeaderSlotsByEpochMetric.WithLabelValues(nodekey, epochStr, StatusValid))
		counters = append(counters, watcher.LeaderSlotsByEpochMetric.WithLabelValues(nodekey, epochStr, StatusSkipped))
	}

	var expected float64
	for _, counter := range counters {
		assert.Equal(t, expected, testutil.ToFloat64(counter))
	}
}

func TestSlotWatcher_checkValidSlotRange(t *testing.T) {
	// watcher tracking epoch 5, spanning slots [100, 199].
	watcher := &SlotWatcher{currentEpoch: 5, firstSlot: 100, lastSlot: 199}
	tests := []struct {
		name     string
		from, to int64
		wantErr  bool
	}{
		{name: "whole epoch", from: 100, to: 199},
		{name: "sub-range", from: 120, to: 130},
		{name: "single slot at boundary", from: 199, to: 199},
		{name: "from before first slot", from: 99, to: 150, wantErr: true},
		{name: "to after last slot", from: 150, to: 200, wantErr: true},
		{name: "range entirely outside", from: 300, to: 400, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := watcher.checkValidSlotRange(tt.from, tt.to)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestSlotWatcher_fetchAndEmitSingleBlockInfo_FeeRecipient(t *testing.T) {
	tests := []struct {
		name         string
		feeRecipient string
		expected     float64
	}{
		{name: "paid to identity", feeRecipient: "aaa", expected: 10},
		{name: "paid to vote account", feeRecipient: "AAA", expected: 10},
		{name: "paid to another validator's vote account", feeRecipient: "BBB", expected: 0},
		{name: "paid to an unknown account", feeRecipient: "zzz", expected: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, client := rpc.NewMockClient(t, rpc.MockConfig{
				SlotInfos: map[int]rpc.MockSlotInfo{
					7: {Leader: "aaa", Block: &rpc.MockBlockInfo{Fee: 10 * rpc.LamportsInSol, FeeRecipient: tt.feeRecipient}},
				},
			})
			watcher := NewSlotWatcher(client, &ExporterConfig{
				Nodekeys: []string{"aaa", "bbb"},
				Votekeys: []string{"AAA", "BBB"},
			})

			err := watcher.fetchAndEmitSingleBlockInfo(t.Context(), "aaa", 1, 7)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, testutil.ToFloat64(watcher.FeeRewardsMetric.WithLabelValues("aaa", "1")))
		})
	}
}
