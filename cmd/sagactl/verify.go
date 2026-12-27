package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	"github.com/spf13/cobra"
)

func newVerifyCmd() *cobra.Command {
	var (
		manifestPath     string
		inputPath        string
		targetURL        string
		postgresDSN      string
		stripeTestKeyEnv string
		driftHook        string
		mcpURL           string
		actionTool       string
		undoTool         string
		probeTool        string
		asJSON           bool
		asMarkdown       bool
	)

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Run the deterministic 6-phase fault-injection contract verifier",
		RunE: func(cmd *cobra.Command, _ []string) error {
			inputMap := map[string]any{}
			if inputPath != "" {
				clean := filepath.Clean(inputPath)
				root, err := os.OpenRoot(filepath.Dir(clean))
				if err != nil {
					return fmt.Errorf("open input dir: %w", err)
				}
				raw, readErr := root.ReadFile(filepath.Base(clean))
				_ = root.Close()
				if readErr != nil {
					return fmt.Errorf("read input file: %w", readErr)
				}
				if err := json.Unmarshal(raw, &inputMap); err != nil {
					return fmt.Errorf("parse input json: %w", err)
				}
			}

			opts := verify.Options{
				ManifestPath:     manifestPath,
				Input:            inputMap,
				TargetURL:        targetURL,
				PostgresDSN:      postgresDSN,
				StripeTestKeyEnv: stripeTestKeyEnv,
				DriftHook:        driftHook,
				MCPURL:           mcpURL,
				ActionTool:       actionTool,
				UndoTool:         undoTool,
				ProbeTool:        probeTool,
			}
			if mcpURL != "" {
				opts.Mode = verify.ModeMCP
			} else if manifestPath != "" {
				opts.Mode = verify.ModeManifest
			} else {
				return errors.New("specify either --manifest <path.yaml> or --mcp-url <url>")
			}

			report, err := verify.Run(cmd.Context(), opts)
			if err != nil {
				return err
			}

			switch {
			case asJSON:
				b, err := report.FormatJSON()
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(b))
			case asMarkdown:
				_, _ = fmt.Fprint(cmd.OutOrStdout(), report.FormatMarkdown())
			default:
				_, _ = fmt.Fprint(cmd.OutOrStdout(), report.FormatTable())
			}

			if !report.AllPassed {
				return &exitCodeError{
					code: 2,
					err:  fmt.Errorf("verify failed: %d phase(s) failed", report.Failed),
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&manifestPath, "manifest", "", "Path to OCS v0.1 YAML manifest (manifest mode)")
	cmd.Flags().StringVar(&inputPath, "input", "", "Path to JSON file containing sample tool arguments")
	cmd.Flags().StringVar(&targetURL, "target-url", "", "Override HTTP target base URL (e.g., local mock server)")
	cmd.Flags().StringVar(&postgresDSN, "postgres-dsn", "", "PostgreSQL DSN for postgres manifests")
	cmd.Flags().StringVar(&stripeTestKeyEnv, "stripe-test-key-env", "STRIPE_TEST_KEY", "Env var containing Stripe test-mode API key")
	cmd.Flags().StringVar(&driftHook, "drift-hook", "", "Optional command run out-of-band to simulate drift during CONCURRENT_DRIFT_CAS")
	cmd.Flags().StringVar(&mcpURL, "mcp-url", "", "Standalone upstream MCP endpoint URL (mcp mode)")
	cmd.Flags().StringVar(&actionTool, "action-tool", "", "Action tool name (mcp mode)")
	cmd.Flags().StringVar(&undoTool, "undo-tool", "", "Undo tool name (mcp mode)")
	cmd.Flags().StringVar(&probeTool, "probe-tool", "", "Optional read-only probe tool name (mcp mode)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit machine-readable JSON report")
	cmd.Flags().BoolVar(&asMarkdown, "markdown", false, "Emit GitHub PR comment / step summary markdown report")
	return cmd
}
