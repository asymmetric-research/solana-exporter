package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadRPCURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rpc")
	_, err := readRPCURL(path)
	require.Error(t, err)
	for _, invalid := range []string{" \n", "secret\nsecond"} {
		require.NoError(t, os.WriteFile(path, []byte(invalid), 0o600))
		_, err = readRPCURL(path)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret")
	}
	const endpoint = "https://example.org/path?key=secret"
	require.NoError(t, os.WriteFile(path, []byte(endpoint+"\r\n"), 0o600))
	got, err := readRPCURL(path)
	require.NoError(t, err)
	require.Equal(t, endpoint, got)
}

func TestRPCFlags(t *testing.T) {
	oldFlags, oldArgs := flag.CommandLine, os.Args
	t.Cleanup(func() { flag.CommandLine, os.Args = oldFlags, oldArgs })
	parse := func(args ...string) (*ExporterConfig, error) {
		flag.CommandLine = flag.NewFlagSet("exporter", flag.ContinueOnError)
		os.Args = append([]string{"exporter", "-light-mode"}, args...)
		return NewExporterConfigFromCLI(t.Context())
	}
	path := filepath.Join(t.TempDir(), "rpc")
	const endpoint = "https://example.org/path?key=secret"
	require.NoError(t, os.WriteFile(path, []byte(endpoint), 0o600))
	cfg, err := parse("-rpc-url-file", path)
	require.NoError(t, err)
	require.Equal(t, endpoint, cfg.RPCURL)
	cfg, err = parse("-rpc-url", endpoint)
	require.NoError(t, err)
	require.Equal(t, endpoint, cfg.RPCURL)
	_, err = parse("-rpc-url", endpoint, "-rpc-url-file", path)
	require.Error(t, err)
	for _, invalid := range []string{"http://%secret", "ftp://secret", "https:///secret"} {
		require.NoError(t, os.WriteFile(path, []byte(invalid), 0o600))
		for _, args := range [][]string{{"-rpc-url", invalid}, {"-rpc-url-file", path}} {
			_, err = parse(args...)
			require.ErrorContains(t, err, "invalid RPC URL")
			require.NotContains(t, err.Error(), "secret")
		}
	}
}
