package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// App 保存一次调用解析出的路径、配置与 API 客户端。
type App struct {
	RepoRoot        string
	Config          Config
	HindsightHome   string
	ResultsBase     string
	RunID           string
	RunDir          string
	AssetsDir       string
	Client          *Client
	Now             time.Time
	Seed            int64
	Strict          bool
	WriteBaseline   string
	BaselineNameSet bool
	Limit           int
}

type commonFlags struct {
	repo          string
	hindsightHome string
	resultsDir    string
	runID         string
	seed          int64
	strict        bool
	writeBaseline string
	limit         int
}

func registerCommon(fs *flag.FlagSet, cf *commonFlags) {
	defaultHome := os.Getenv("HINDSIGHT_HOME")
	if defaultHome == "" {
		if home, err := os.UserHomeDir(); err == nil {
			defaultHome = filepath.Join(home, ".hindsight")
		}
	}
	fs.StringVar(&cf.repo, "repo", "", "repository root (default: locate .git from cwd)")
	fs.StringVar(&cf.hindsightHome, "hindsight-home", defaultHome, "Hindsight plugin state directory")
	fs.StringVar(&cf.resultsDir, "results-dir", "", "base directory for run artifacts")
	fs.StringVar(&cf.runID, "run-id", "", "run identifier (default: UTC timestamp)")
	fs.Int64Var(&cf.seed, "seed", 0, "reserved seed")
	fs.BoolVar(&cf.strict, "strict", false, "exit 1 when any check fails")
	fs.StringVar(&cf.writeBaseline, "write-baseline", "", "write snapshot to eval/memory/baselines/<name>.json")
	fs.IntVar(&cf.limit, "limit", -1, "sample: limit number of agent claims (default all)")
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func newApp(cf commonFlags, baselineSet bool, now time.Time) (*App, error) {
	repoRoot := cf.repo
	if repoRoot == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		repoRoot, err = findRepoRoot(cwd)
		if err != nil {
			return nil, err
		}
	} else {
		abs, err := filepath.Abs(repoRoot)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, fmt.Errorf("repo: %w", err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("repo is not a directory: %s", abs)
		}
		repoRoot = abs
	}
	cfg, err := loadConfig(repoRoot)
	if err != nil {
		return nil, err
	}
	hindsightHome, err := expandHome(cf.hindsightHome)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(hindsightHome) == "" {
		return nil, fmt.Errorf("--hindsight-home must not be empty")
	}

	var resultsBase string
	switch {
	case cf.resultsDir != "":
		expanded, err := expandHome(cf.resultsDir)
		if err != nil {
			return nil, err
		}
		abs, err := filepath.Abs(expanded)
		if err != nil {
			return nil, err
		}
		resultsBase = abs
	case cfg.ResultsDir != "":
		expanded, err := expandHome(cfg.ResultsDir)
		if err != nil {
			return nil, err
		}
		if !filepath.IsAbs(expanded) {
			expanded = filepath.Join(repoRoot, expanded)
		}
		resultsBase = expanded
	default:
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		resultsBase = filepath.Join(home, ".local", "state", "hng-memory-eval", "runs")
	}

	runID := cf.runID
	if runID == "" {
		runID = now.UTC().Format("20060102T150405Z")
	}
	if runID == "." || runID == ".." || strings.ContainsAny(runID, "/\\") {
		return nil, fmt.Errorf("invalid run id: %q", runID)
	}

	app := &App{
		RepoRoot:        repoRoot,
		Config:          cfg,
		HindsightHome:   hindsightHome,
		ResultsBase:     resultsBase,
		RunID:           runID,
		RunDir:          filepath.Join(resultsBase, runID),
		AssetsDir:       assetsDir(repoRoot),
		Client:          newClient(cfg.APIURL, cfg.Bank),
		Now:             now.UTC(),
		Seed:            cf.seed,
		Strict:          cf.strict,
		WriteBaseline:   cf.writeBaseline,
		BaselineNameSet: baselineSet,
		Limit:           cf.limit,
	}
	return app, nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage: run.sh <command> [flags]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  audit      collect repository, Hindsight API and local logs into audit.json")
	fmt.Fprintln(os.Stderr, "  retrieval  evaluate assets/queries.jsonl with knowledge-base search")
	fmt.Fprintln(os.Stderr, "  claims     evaluate literal claims in assets/claims.jsonl")
	fmt.Fprintln(os.Stderr, "  sample     write packets/claims-review.json for agent-review claims")
	fmt.Fprintln(os.Stderr, "  score      compute scorecard.json and report.md from existing run outputs")
	fmt.Fprintln(os.Stderr, "  pilot      write pilot.json offline from content-review.json and/or graded-retrieval.json")
	fmt.Fprintln(os.Stderr, "  evaluate   run audit, retrieval, claims and score in one run")
}

func parseFlags(fs *flag.FlagSet, args []string) (commonFlags, bool, error) {
	var cf commonFlags
	registerCommon(fs, &cf)
	fs.SetOutput(os.Stderr)
	fs.Usage = usage
	if err := fs.Parse(args); err != nil {
		return cf, false, err
	}
	if fs.NArg() > 0 {
		return cf, false, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	baselineSet := flagWasSet(fs, "write-baseline")
	return cf, baselineSet, nil
}

func runCommand(cmd string, args []string, now time.Time) (int, error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	cf, baselineSet, err := parseFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 2, nil
		}
		return 2, err
	}
	if cmd == "pilot" {
		if baselineSet {
			return 2, fmt.Errorf("pilot does not support --write-baseline")
		}
		if flagWasSet(fs, "strict") {
			return 2, fmt.Errorf("pilot does not support --strict")
		}
	}
	app, err := newApp(cf, baselineSet, now)
	if err != nil {
		return 1, err
	}
	fmt.Printf("run dir: %s\n", app.RunDir)
	ctx := context.Background()

	switch cmd {
	case "audit":
		report, err := runAudit(ctx, app)
		if err != nil {
			return 1, err
		}
		fmt.Printf("audit: %s\n", filepath.Join(app.RunDir, "audit.json"))
		if report != nil && report.Availability.Error != nil {
			fmt.Printf("availability_error: %s\n", *report.Availability.Error)
		}
		return 0, nil
	case "retrieval":
		report, err := runRetrieval(ctx, app)
		if err != nil {
			return 1, err
		}
		fmt.Printf("retrieval: n=%d top1_rate=%s recall5_rate=%s mrr=%s\n", report.Metrics.N, formatFloat(report.Metrics.Top1Rate), formatFloat(report.Metrics.Recall5Rate), formatFloat(report.Metrics.MRR))
		return 0, nil
	case "claims":
		report, err := runClaims(ctx, app)
		if err != nil {
			return 1, err
		}
		fmt.Printf("claims: coverage=%s items=%d\n", formatFloat(report.Coverage.Ratio), len(report.Items))
		return 0, nil
	case "sample":
		packet, err := runSample(ctx, app, app.Limit)
		if err != nil {
			return 1, err
		}
		fmt.Printf("sample: items=%d packet=%s\n", len(packet.Items), filepath.Join(app.RunDir, "packets", "claims-review.json"))
		return 0, nil
	case "score":
		result, err := runScore(app)
		if err != nil {
			return 1, err
		}
		printScoreSummary(result.Scorecard, result.ReportPath)
		if result.BaselinePath != "" {
			fmt.Printf("baseline: %s\n", result.BaselinePath)
		}
		if app.Strict && hasFailedChecks(result.Scorecard.Checks) {
			return 1, nil
		}
		return 0, nil
	case "pilot":
		path, err := runPilot(app)
		if err != nil {
			return 1, err
		}
		fmt.Printf("pilot: %s\n", path)
		return 0, nil
	case "evaluate":
		if _, err := runAudit(ctx, app); err != nil {
			return 1, err
		}
		if _, err := runRetrieval(ctx, app); err != nil {
			return 1, err
		}
		if _, err := runClaims(ctx, app); err != nil {
			return 1, err
		}
		result, err := runScore(app)
		if err != nil {
			return 1, err
		}
		printScoreSummary(result.Scorecard, result.ReportPath)
		if result.BaselinePath != "" {
			fmt.Printf("baseline: %s\n", result.BaselinePath)
		}
		if app.Strict && hasFailedChecks(result.Scorecard.Checks) {
			return 1, nil
		}
		return 0, nil
	default:
		usage()
		return 2, fmt.Errorf("unknown command: %s", cmd)
	}
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	code, err := runCommand(os.Args[1], os.Args[2:], time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		os.Exit(1)
	}
	os.Exit(code)
}
