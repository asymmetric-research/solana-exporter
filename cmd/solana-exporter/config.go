package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/asymmetric-research/solana-exporter/pkg/rpc"
	"github.com/asymmetric-research/solana-exporter/pkg/slog"
)

type (
	arrayFlags []string

	ExporterConfig struct {
		HTTPTimeout                      time.Duration
		RPCURL                           string
		ListenAddress                    string
		Nodekeys                         []string
		Votekeys                         []string
		BalanceAddresses                 []string
		ComprehensiveSlotTracking        bool
		ComprehensiveVoteAccountTracking bool
		MonitorBlockSizes                bool
		LightMode                        bool
		SlotPace                         time.Duration
		ActiveIdentity                   string
		EpochCleanupTime                 time.Duration
	}
)

func (i *arrayFlags) String() string {
	return fmt.Sprint(*i)
}

func (i *arrayFlags) Set(value string) error {
	*i = append(*i, value)
	return nil
}

// validateUniqueKeys returns an error if the same value was passed more than once to '-nodekey' or '-votekey'.
// Every tracked key must map to exactly one Prometheus label set, and a duplicate would produce duplicate series.
func (c *ExporterConfig) validateUniqueKeys() error {
	for flagName, keys := range map[string][]string{"-nodekey": c.Nodekeys, "-votekey": c.Votekeys} {
		seen := make(map[string]struct{}, len(keys))
		for _, key := range keys {
			if _, ok := seen[key]; ok {
				return fmt.Errorf("'%s' was passed more than once with the value %q", flagName, key)
			}
			seen[key] = struct{}{}
		}
	}
	return nil
}

// validateLightModeFlags returns an error if any flag that is incompatible with light mode is set.
func (c *ExporterConfig) validateLightModeFlags() error {
	switch {
	case c.ComprehensiveSlotTracking:
		return errors.New("'-light-mode' is incompatible with '-comprehensive-slot-tracking'")
	case c.ComprehensiveVoteAccountTracking:
		return errors.New("'-light-mode' is incompatible with '-comprehensive-vote-account-tracking'")
	case c.MonitorBlockSizes:
		return errors.New("'-light-mode' is incompatible with '-monitor-block-sizes'")
	case len(c.Nodekeys) > 0:
		return errors.New("'-light-mode' is incompatible with '-nodekey'")
	case len(c.Votekeys) > 0:
		return errors.New("'-light-mode' is incompatible with '-votekey'")
	case len(c.BalanceAddresses) > 0:
		return errors.New("'-light-mode' is incompatible with '-balance-address'")
	default:
		return nil
	}
}

func NewExporterConfig(
	ctx context.Context,
	httpTimeout time.Duration,
	rpcURL string,
	listenAddress string,
	nodekeys []string,
	votekeys []string,
	balanceAddresses []string,
	comprehensiveSlotTracking bool,
	comprehensiveVoteAccountTracking bool,
	monitorBlockSizes bool,
	lightMode bool,
	slotPace time.Duration,
	activeIdentity string,
	epochCleanupTime time.Duration,
) (*ExporterConfig, error) {
	endpoint, err := url.Parse(rpcURL)
	if err != nil || endpoint.Hostname() == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") {
		return nil, errors.New("invalid RPC URL: expected an HTTP or HTTPS endpoint")
	}
	logger := slog.Get()
	logger.Infow(
		"Setting up export config with ",
		"httpTimeout", httpTimeout.Seconds(),
		"listenAddress", listenAddress,
		"nodekeys", nodekeys,
		"votekeys", votekeys,
		"balanceAddresses", balanceAddresses,
		"comprehensiveSlotTracking", comprehensiveSlotTracking,
		"comprehensiveVoteAccountTracking", comprehensiveVoteAccountTracking,
		"monitorBlockSizes", monitorBlockSizes,
		"lightMode", lightMode,
		"activeIdentity", activeIdentity,
		"slotPace", slotPace,
		"epochCleanupTime", epochCleanupTime,
	)
	config := ExporterConfig{
		HTTPTimeout:                      httpTimeout,
		RPCURL:                           rpcURL,
		ListenAddress:                    listenAddress,
		Nodekeys:                         nodekeys,
		Votekeys:                         votekeys,
		BalanceAddresses:                 balanceAddresses,
		ComprehensiveSlotTracking:        comprehensiveSlotTracking,
		ComprehensiveVoteAccountTracking: comprehensiveVoteAccountTracking,
		MonitorBlockSizes:                monitorBlockSizes,
		LightMode:                        lightMode,
		SlotPace:                         slotPace,
		ActiveIdentity:                   activeIdentity,
		EpochCleanupTime:                 epochCleanupTime,
	}
	if err := config.validateUniqueKeys(); err != nil {
		return nil, err
	}
	if lightMode {
		if err := config.validateLightModeFlags(); err != nil {
			return nil, err
		}
	}

	// get votekeys from rpc (skip in light mode since nodekeys/votekeys are empty):
	if !lightMode {
		ctx, cancel := context.WithTimeout(ctx, httpTimeout)
		defer cancel()
		client := rpc.NewRPCClient(rpcURL, httpTimeout)
		associatedNodekeys, associatedVotekeys, err := GetAssociatedValidatorAccounts(
			ctx, client, rpc.CommitmentFinalized, nodekeys, votekeys,
		)
		if err != nil {
			return nil, fmt.Errorf("error getting associated validator accounts: %w", err)
		}
		config.Nodekeys, config.Votekeys = associatedNodekeys, associatedVotekeys
	}

	return &config, nil
}

func readRPCURL(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read RPC URL file: %w", err)
	}
	endpoint := strings.TrimSpace(string(data))
	if endpoint == "" || strings.ContainsAny(endpoint, "\r\n") {
		return "", errors.New("RPC URL file must contain one URL")
	}
	return endpoint, nil
}

func NewExporterConfigFromCLI(ctx context.Context) (*ExporterConfig, error) {
	var (
		httpTimeout                      int
		rpcURL                           string
		listenAddress                    string
		nodekeys                         arrayFlags
		votekeys                         arrayFlags
		balanceAddresses                 arrayFlags
		comprehensiveSlotTracking        bool
		comprehensiveVoteAccountTracking bool
		monitorBlockSizes                bool
		lightMode                        bool
		slotPace                         int
		activeIdentity                   string
		epochCleanupTime                 int
	)
	flag.IntVar(
		&httpTimeout,
		"http-timeout",
		60,
		"HTTP timeout to use, in seconds.",
	)
	flag.StringVar(
		&rpcURL,
		"rpc-url",
		"http://localhost:8899",
		"Solana RPC URL (including protocol and path), "+
			"e.g., 'http://localhost:8899' or 'https://api.mainnet-beta.solana.com'",
	)
	flag.StringVar(
		&listenAddress,
		"listen-address",
		":8080",
		"Listen address",
	)
	flag.Var(
		&nodekeys,
		"nodekey",
		"Solana nodekey (identity account) representing validator to monitor - can set multiple times. "+
			"Can NOT be used to monitor unstaked validators.",
	)
	flag.Var(
		&votekeys,
		"votekey",
		"Solana votekey (vote account) representing validator to monitor - can set multiple times. "+
			"Can be used to monitor unstaked validators.",
	)
	flag.Var(
		&balanceAddresses,
		"balance-address",
		"Address to monitor SOL balances for, in addition to the identity and vote accounts of the "+
			"provided nodekeys - can be set multiple times.",
	)
	flag.BoolVar(
		&comprehensiveSlotTracking,
		"comprehensive-slot-tracking",
		false,
		"Set this flag to track solana_validator_leader_slots_by_epoch for all validators. "+
			"Warning: this will lead to potentially thousands of new Prometheus metrics being created every epoch.",
	)
	flag.BoolVar(
		&comprehensiveVoteAccountTracking,
		"comprehensive-vote-account-tracking",
		false,
		"Set this flag to track vote-account metrics such as solana_validator_active_stake for all validators. "+
			"Warning: this will lead to potentially thousands of Prometheus metrics.",
	)
	flag.BoolVar(
		&monitorBlockSizes,
		"monitor-block-sizes",
		false,
		"Set this flag to track block sizes (number of transactions) for the configured validators. "+
			"Warning: this might grind the RPC node.",
	)
	flag.BoolVar(
		&lightMode,
		"light-mode",
		false,
		"Set this flag to enable light-mode. In light mode, only metrics specific to the node being queried "+
			"are reported (i.e., metrics such as inflation rewards which are visible from any RPC node, "+
			"are not reported).",
	)
	flag.IntVar(
		&slotPace,
		"slot-pace",
		1,
		"This is the time (in seconds) between slot-watching metric collections, defaults to 1s.",
	)
	flag.IntVar(
		&epochCleanupTime,
		"epoch-cleanup-time",
		60,
		"The time (in seconds) to wait for end-of-epoch metrics to be scraped before cleaning, defaults to 60s",
	)
	flag.StringVar(
		&activeIdentity,
		"active-identity",
		"",
		"Validator identity public key that determines if the node is considered active in the "+
			"'solana_node_is_active' metric.",
	)
	rpcFile := flag.String("rpc-url-file", "", "Read the RPC URL from a file instead of -rpc-url.")
	flag.Parse()
	var explicitURL, explicitFile bool
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "rpc-url":
			explicitURL = true
		case "rpc-url-file":
			explicitFile = true
		}
	})
	source := "default"
	if explicitFile {
		if explicitURL {
			return nil, errors.New("use only one of -rpc-url and -rpc-url-file")
		}
		endpoint, err := readRPCURL(*rpcFile)
		if err != nil {
			return nil, err
		}
		rpcURL = endpoint
		source = "file"
	} else if explicitURL {
		source = "flag"
	}
	slog.Get().Infow("Configured RPC endpoint", "source", source)

	config, err := NewExporterConfig(
		ctx,
		time.Duration(httpTimeout)*time.Second,
		rpcURL,
		listenAddress,
		nodekeys,
		votekeys,
		balanceAddresses,
		comprehensiveSlotTracking,
		comprehensiveVoteAccountTracking,
		monitorBlockSizes,
		lightMode,
		time.Duration(slotPace)*time.Second,
		activeIdentity,
		time.Duration(epochCleanupTime)*time.Second,
	)
	if err != nil {
		return nil, err
	}
	return config, nil
}
