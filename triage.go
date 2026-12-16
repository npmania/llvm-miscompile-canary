package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	formalUnavailable = "unavailable"
	formalUnsupported = "unsupported"
	formalTimeout     = "timeout"

	aliveMiscompile = "miscompile"
	aliveVerified   = "verified"

	llubiMismatch   = "mismatch"
	llubiEquivalent = "equivalent"
	llubiSourceUB   = "source_ub"

	maxAliveTVIRBodyLines = 600

	defaultCommitTimeout = 90 * time.Minute
	commitReserveMargin  = 5 * time.Minute
)

var (
	errNotInteresting = errors.New("not interesting")
	reUBSanRuntime    = regexp.MustCompile(`(?m)(?::\d+(?::\d+)?|<unknown>|0x[0-9a-fA-F]+|\+0x[0-9a-fA-F]+\)): runtime error: `)
	reAliveCorrect    = regexp.MustCompile(`(?m)^\s*(\d+)\s+correct transformations?\b`)
	reAliveIncorrect  = regexp.MustCompile(`(?m)^\s*(\d+)\s+incorrect transformations?\b`)
	reAliveFailed     = regexp.MustCompile(`(?m)^\s*(\d+)\s+failed-to-prove transformations?\b`)
	reAliveErrors     = regexp.MustCompile(`(?m)^\s*(\d+)\s+Alive2 errors?\b`)
)

type triageOpts struct {
	Runner        *runner
	Recipe        *recipe
	Spec          platformSpec
	Profile       string
	GoodTC, BadTC *toolchain
	GoodSHA       string
	BadSHA        string
	TestID        string
	WorkDir       string
	Tarball       string
	SrcDir        string
	BundleDir     string
	BundleBaseURL string
	LLVMSrcDir    string
	CViseBin      string
	ICEOutDir     string
	FlakyAttempts int
	TestTimeout   time.Duration
	ReduceMaxIter int
	ReduceTimeout time.Duration
	CommitTimeout time.Duration
	Jobs          int

	buildClang func(ctx context.Context, wtDir, buildDir, sha string) (string, error)
	testClang  func(ctx context.Context, clangBin, sha string) (bool, string, error)
}

type triageResult struct {
	Dropped         bool      `json:"dropped"`
	DropReason      string    `json:"drop_reason,omitempty"`
	BuildFailed     bool      `json:"build_failed,omitempty"`
	IsICE           bool      `json:"is_ice,omitempty"`
	Detail          string    `json:"detail,omitempty"`
	Incident        *incident `json:"incident,omitempty"`
	BundlePath      string    `json:"bundle_path,omitempty"`
	CommitBisectErr string    `json:"commit_bisect_err,omitempty"`
}

func commitBisectBudget(ctx context.Context, timeout time.Duration) (time.Duration, bool) {
	if timeout <= 0 {
		timeout = defaultCommitTimeout
	}
	dl, ok := ctx.Deadline()
	if !ok {
		return timeout, true
	}
	rem := time.Until(dl)
	reserve := min(commitReserveMargin, timeout)
	avail := rem - reserve
	if avail <= 0 {
		return 0, false
	}
	return min(timeout, avail), true
}

func triage(ctx context.Context, o triageOpts) (*triageResult, error) {
	if o.Runner == nil || o.Recipe == nil || o.BadTC == nil || strings.TrimSpace(o.WorkDir) == "" {
		return nil, errors.New("runner, recipe, bad toolchain, and workDir are required")
	}
	if err := os.MkdirAll(o.WorkDir, 0o755); err != nil {
		return nil, err
	}
	absWork := evalSymlinksExisting(o.WorkDir)

	// copy per build since in-tree configure/make recipes dirty $SRC_DIR
	baseSrc := o.SrcDir
	if baseSrc == "" {
		baseSrc = filepath.Join(absWork, "clean-src")
		tb := o.Tarball
		if tb == "" {
			var err error
			if tb, err = fetchSource(ctx, o.Recipe, o.Runner.CacheDir, o.Runner.MirrorBase, nil); err != nil {
				return nil, fmt.Errorf("fetch source: %w", err)
			}
		}
		if err := unpackSource(ctx, tb, baseSrc, o.Recipe.StripComponents); err != nil {
			return nil, fmt.Errorf("unpack source: %w", err)
		}
		defer os.RemoveAll(baseSrc)
	} else {
		baseSrc = evalSymlinksExisting(baseSrc)
	}

	buildProfile := func(name, prof string, tc *toolchain, extraC, extraEnv []string, saveLTO bool) (*workspace, runOut, error) {
		if err := ctx.Err(); err != nil {
			return nil, runOut{}, err
		}
		dir := filepath.Join(absWork, name)
		src := filepath.Join(dir, "src")
		if err := copyTreeClean(baseSrc, src); err != nil {
			return nil, runOut{}, fmt.Errorf("copy source %s: %w", name, err)
		}
		ws, out, err := o.Runner.build(ctx, runConfig{
			Recipe: o.Recipe, Spec: o.Spec, Profile: prof, TC: tc,
			WorkDir: dir, SrcDir: src, ExtraCFlags: extraC, ExtraEnv: extraEnv, SaveLTOTemps: saveLTO,
		})
		if err == nil && ctx.Err() != nil {
			return nil, runOut{}, ctx.Err()
		}
		return ws, out, err
	}

	badWS, badOut, err := buildProfile("bad-build", o.Profile, o.BadTC, nil, nil, false)
	if err != nil {
		return nil, fmt.Errorf("bad build: %w", err)
	}
	if !badOut.Passed {
		isICE := detectICE(badOut.Output)
		if badOut.ExitCode == 124 && !isICE {
			return &triageResult{
				Dropped:     true,
				DropReason:  "timeout",
				BuildFailed: true,
				Detail:      formatRunExcerpt(badOut, 800),
			}, nil
		}
		var goodWS *workspace
		goodSHA := o.GoodSHA
		if o.GoodTC != nil {
			var goodOut runOut
			var gErr error
			goodWS, goodOut, gErr = buildProfile("good-build", o.Profile, o.GoodTC, nil, nil, false)
			if gErr != nil {
				return nil, fmt.Errorf("good build: %w", gErr)
			}
			if !goodOut.Passed {
				return &triageResult{
					Dropped:     true,
					DropReason:  "not_regression",
					BuildFailed: true,
					IsICE:       isICE,
					Detail:      tailText(badOut.Output, 800),
				}, nil
			}
		} else {
			goodSHA = ""
			if !isICE {
				return &triageResult{
					Dropped:     true,
					DropReason:  "not_regression",
					BuildFailed: true,
					Detail:      tailText(badOut.Output, 800),
				}, nil
			}
		}

		var iceRed iceReduceResult
		if isICE {
			iceRed = reduceICE(ctx, o, absWork, badWS, goodWS, badOut.Output)
		}

		var culpritSHA, culpritSubj, culpritTU, commitErr string
		if o.GoodTC != nil {
			var cbErr error
			culpritSHA, culpritSubj, culpritTU, commitErr, cbErr = runBuildFailCommitBisect(ctx, o, absWork, badWS, goodWS)
			if cbErr != nil {
				return nil, cbErr
			}
		}
		culpritTU = cmp.Or(culpritTU, iceRed.CulpritTU)

		now := time.Now().UTC()
		excerpt := clipCode(sanitizeCode(extractICEExcerpt(badOut.Output, 8000)), 8000)
		if isICE && !isICEExcerpt(excerpt) {
			excerpt = "[compiler ICE] " + excerpt
		}
		inc := &incident{
			ID:                 buildIncidentID(o.Recipe.Name, o.Spec.ID, o.Profile, "build", o.BadSHA, culpritSHA),
			Kind:               incidentKindBuildFail,
			Title:              sanitizeText(o.Recipe.Name + ": " + pick(isICE, "compiler ICE", "build failure")),
			Status:             incidentOpen,
			Confidence:         confNeedsReview,
			GoodSHA:            goodSHA,
			BadSHA:             o.BadSHA,
			CulpritSHA:         culpritSHA,
			CulpritSubject:     culpritSubj,
			CulpritTU:          culpritTU,
			CulpritPass:        iceRed.CulpritPass,
			IsCodeGenPass:      iceRed.IsCodeGenPass,
			ReducedIR:          iceRed.ReducedIR,
			HasReducedIR:       iceRed.HasReducedIR,
			ReducedSource:      iceRed.ReducedSource,
			ReducedSourceLang:  iceRed.ReducedSourceLang,
			HasReducedSource:   iceRed.HasReducedSource,
			StandaloneReproCmd: iceRed.StandaloneReproCmd,
			ErrorExcerpt:       excerpt,
			Affected:           []affected{{Package: o.Recipe.Name, Version: o.Recipe.Version, Platform: o.Spec.ID, Profile: o.Profile}},
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		if o.BundleBaseURL != "" {
			if strings.HasSuffix(o.BundleBaseURL, ".tar.zst") {
				inc.BundleURL = o.BundleBaseURL
			} else {
				inc.BundleURL = strings.TrimRight(o.BundleBaseURL, "/") + "/reproducer-" + inc.ID + ".tar.zst"
			}
		}
		var bundlePath string
		if strings.TrimSpace(o.BundleDir) != "" && (iceRed.PreSrcPath != "" || iceRed.ReducedSourcePath != "" || iceRed.ReducedIRPath != "") {
			var bErr error
			if bundlePath, bErr = packageICEBundle(ctx, inc, o.BundleDir, iceRed); bErr != nil {
				return nil, fmt.Errorf("package ICE reproducer bundle: %w", bErr)
			}
		}
		return &triageResult{Incident: inc, BuildFailed: true, IsICE: isICE, BundlePath: bundlePath, CommitBisectErr: commitErr}, nil
	}
	if o.GoodTC == nil {
		return &triageResult{Dropped: true, DropReason: "passed"}, nil
	}

	var testFailOut string
	testID := strings.TrimSpace(o.TestID)
	if testID == "" {
		allOut, failIDs := o.Runner.testAll(ctx, o.Recipe, badWS, nil, o.TestTimeout)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if allOut.Passed {
			return &triageResult{Dropped: true, DropReason: "flaky"}, nil
		}
		if allOut.ExitCode == 124 && len(failIDs) == 0 {
			return &triageResult{Dropped: true, DropReason: "timeout", Detail: formatRunExcerpt(allOut, 800)}, nil
		}
		testFailOut = allOut.Output
		if len(failIDs) > 0 {
			testID = failIDs[0]
		} else {
			testID = o.Recipe.SmokeTest
		}
	}

	attempts := o.FlakyAttempts
	if attempts <= 0 {
		attempts = 3
	}
	for i := range attempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out := o.Runner.testOne(ctx, o.Recipe, badWS, testID, nil, o.TestTimeout)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if out.Passed {
			return &triageResult{Dropped: true, DropReason: "flaky"}, nil
		}
		if i == 0 && strings.TrimSpace(out.Output) != "" {
			testFailOut = out.Output
		}
	}

	goodWS, goodOut, err := buildProfile("good-build", o.Profile, o.GoodTC, nil, nil, false)
	if err != nil {
		return nil, fmt.Errorf("good build: %w", err)
	}
	if !goodOut.Passed {
		return &triageResult{Dropped: true, DropReason: "not_regression"}, nil
	}
	goodTest := o.Runner.testOne(ctx, o.Recipe, goodWS, testID, nil, o.TestTimeout)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !goodTest.Passed {
		return &triageResult{Dropped: true, DropReason: "not_regression"}, nil
	}

	diagO0 := "build_fail"
	if o0WS, o0Out, err := buildProfile("diag-o0", profDiagO0, o.BadTC, nil, nil, false); err == nil && o0Out.Passed {
		if o.Runner.testOne(ctx, o.Recipe, o0WS, testID, nil, o.TestTimeout).Passed {
			diagO0 = "pass"
		} else {
			diagO0 = "test_fail"
		}
	}
	_ = os.RemoveAll(filepath.Join(absWork, "diag-o0"))
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sanEnv := sanitizerEnv()
	sanWS, sanOut, err := buildProfile("asan-ubsan", profDiagSan, o.GoodTC, nil, sanEnv, false)
	if err != nil {
		return nil, fmt.Errorf("asan/ubsan build: %w", err)
	}
	if !sanOut.Passed && !isCross(o.Spec) && !hasSanitizerReport(sanOut.Output) && isMissingSanitizerRuntime(sanOut.Output) {
		if hostTC, err := resolveToolchain(o.Spec.ID, "", "", "", "", ""); err == nil &&
			hostTC != nil && filepath.Clean(hostTC.Clang) != filepath.Clean(o.GoodTC.Clang) {
			if ws, out, err := buildProfile("asan-ubsan-host", profDiagSan, hostTC, nil, sanEnv, false); err == nil {
				sanWS, sanOut = ws, out
			}
		}
	}
	if err := ctx.Err(); err != nil {
		_ = os.RemoveAll(filepath.Join(absWork, "asan-ubsan"))
		_ = os.RemoveAll(filepath.Join(absWork, "asan-ubsan-host"))
		return nil, err
	}
	sanPassed := false
	if !sanOut.Passed {
		_ = os.RemoveAll(filepath.Join(absWork, "asan-ubsan"))
		_ = os.RemoveAll(filepath.Join(absWork, "asan-ubsan-host"))
		if hasSanitizerReport(sanOut.Output) {
			return &triageResult{Dropped: true, DropReason: "upstream_ub"}, nil
		}
	} else {
		sanTest := o.Runner.testOne(ctx, o.Recipe, sanWS, testID, sanEnv, o.TestTimeout)
		sanPassed = sanTest.Passed
		_ = os.RemoveAll(filepath.Join(absWork, "asan-ubsan"))
		_ = os.RemoveAll(filepath.Join(absWork, "asan-ubsan-host"))
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !sanPassed && hasSanitizerReport(sanTest.Output) {
			return &triageResult{Dropped: true, DropReason: "upstream_ub"}, nil
		}
	}

	runObjTest := func(runCtx context.Context) (bool, string, error) {
		out := o.Runner.testOne(runCtx, o.Recipe, badWS, testID, nil, o.TestTimeout)
		if err := runCtx.Err(); err != nil {
			return false, out.Output, err
		}
		return out.Passed, out.Output, nil
	}
	objRes, err := bisectObjects(ctx, objectBisectOpts{
		Spec: o.Spec, Profile: o.Profile, GoodTC: o.GoodTC, BadTC: o.BadTC,
		GoodBuildDir: goodWS.BuildDir, BadBuildDir: badWS.BuildDir, BadManifestDir: badWS.ManifestDir,
		ScratchDir: filepath.Join(absWork, "object-bisect"),
		Test:       runObjTest,
	})
	if err != nil {
		return nil, fmt.Errorf("object bisect: %w", err)
	}

	var passRes *passBisectResult
	var culpritTU, tuPath, tuName, tuCmd string
	var redRes reduceResult
	var aliveRes, llubiRes formalResult

	if objRes.IsLinkerBug {
		msg := "linker or ThinLTO whole-program bug; single-function verification not applicable"
		passRes = &passBisectResult{CulpritPass: objRes.LinkerName, PassDiff: objRes.LinkDiff}
		aliveRes = formalResult{Status: formalUnsupported, Output: msg}
		llubiRes = formalResult{Status: formalUnsupported, Output: msg}
		if objRes.TargetLink != nil {
			tuCmd = pick(objRes.TargetLink.IsCXX, "clang++ @link.args", "clang @link.args")
		}
	} else {
		passDir := filepath.Join(absWork, "pass-bisect")
		passRes, err = bisectPass(ctx, o.Spec, o.BadTC, objRes.Culprit, filepath.Join(passDir, "pass"), objRes.relinkSingle)
		if o.Profile == profReleaseLTO && !objRes.UsedNativeLTO && (err != nil || passRes.CulpritPassIndex == 0) {
			_, _, _ = objRes.relinkSingle(ctx, objRes.Culprit.BadObj)
			if natObj, natErr := bisectObjects(ctx, objectBisectOpts{
				Spec: o.Spec, Profile: o.Profile, GoodTC: o.GoodTC, BadTC: o.BadTC,
				GoodBuildDir: goodWS.BuildDir, BadBuildDir: badWS.BuildDir, BadManifestDir: badWS.ManifestDir,
				ScratchDir: filepath.Join(absWork, "object-bisect-lto"), ForceNativeLTO: true,
				Test: runObjTest,
			}); natErr == nil && natObj.UsedNativeLTO {
				if natPass, natPassErr := bisectPass(ctx, o.Spec, o.BadTC, natObj.Culprit, filepath.Join(passDir, "pass-lto"), natObj.relinkSingle); natPassErr == nil && (err != nil || natPass.CulpritPassIndex > 0) {
					objRes, passRes, err = natObj, natPass, nil
					_ = os.RemoveAll(filepath.Join(passDir, "pass"))
				} else {
					_ = os.RemoveAll(filepath.Join(passDir, "pass-lto"))
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("pass bisect: %w", err)
		}
		culpritTU = formatCulpritTU(badWS.SrcDir, badWS.BuildDir, objRes.Culprit)

		tuPath, tuName, tuCmd = captureStandaloneTU(ctx, o.Spec, o.Profile, o.BadTC, objRes.Culprit, filepath.Join(passDir, "standalone"))
		redRes, err = runLLVMReduce(ctx, o, badWS, testID, objRes, passRes, filepath.Join(passDir, "reduce"))
		if err != nil {
			return nil, fmt.Errorf("llvm-reduce: %w", err)
		}

		aliveBefore, aliveAfter := passRes.BeforeIRPath, passRes.AfterIRPath
		if redRes.ReducedBeforePath != "" && redRes.ReducedAfterPath != "" {
			aliveBefore, aliveAfter = redRes.ReducedBeforePath, redRes.ReducedAfterPath
		}
		llubiBeforeFunc, llubiAfterFunc := passRes.BeforeIRPath, passRes.AfterIRPath
		if redRes.ReducedBeforePath != "" && redRes.ReducedAfterPath != "" && passRes.CulpritFunc != "" && irDefinesFunction(redRes.ReducedBeforePath, passRes.CulpritFunc) {
			llubiBeforeFunc, llubiAfterFunc = redRes.ReducedBeforePath, redRes.ReducedAfterPath
		}

		if passRes.IsCodeGenPass {
			msg := "culprit pass occurs in backend CodeGen after LLVM IR optimization"
			aliveRes, llubiRes = formalResult{Status: formalUnsupported, Output: msg}, formalResult{Status: formalUnsupported, Output: msg}
		} else if passRes.IsInterprocedural {
			aliveRes = formalResult{Status: formalUnsupported, Output: "interprocedural pass not verified with single-function alive-tv"}
			llubiRes = runLLUBI(ctx, o.BadTC.LLUBI, passRes.BeforeFullIRPath, passRes.AfterFullIRPath,
				llubiBeforeFunc, llubiAfterFunc, passRes.CulpritFunc, 25*time.Second)
		} else {
			aliveRes = runAliveTV(ctx, o.BadTC.AliveTV, aliveBefore, aliveAfter, 60*time.Second)
			llubiRes = runLLUBI(ctx, o.BadTC.LLUBI, passRes.BeforeFullIRPath, passRes.AfterFullIRPath,
				llubiBeforeFunc, llubiAfterFunc, passRes.CulpritFunc, 25*time.Second)
		}
	}

	consIndep := false
	if sanPassed && diagO0 == "pass" {
		consWS, consOut, err := buildProfile("conservative", o.Profile, o.BadTC, conservativeFlags(), nil, false)
		if err != nil {
			return nil, fmt.Errorf("conservative build: %w", err)
		}
		consIndep = consOut.Passed && !o.Runner.testOne(ctx, o.Recipe, consWS, testID, nil, o.TestTimeout).Passed
		_ = os.RemoveAll(filepath.Join(absWork, "conservative"))
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	asanUBSanClean, conf := classifyConfidence(o.Spec, sanPassed, consIndep, diagO0, aliveRes)

	culpritSHA, culpritSubj, commitErr, err := runTriageCommitBisect(ctx, o, absWork, objRes)
	if err != nil {
		return nil, err
	}

	testErr := clipCode(sanitizeCode(tailText(stripWorkDirs(strings.ReplaceAll(strings.TrimSpace(testFailOut), "\r\n", "\n"), badWS.SrcDir, badWS.BuildDir), 4000)), 4000)

	now := time.Now().UTC()
	incID := buildIncidentID(o.Recipe.Name, o.Spec.ID, o.Profile, testID, o.BadSHA, culpritSHA)
	inc := &incident{
		ID:                          incID,
		Title:                       sanitizeText(buildIncidentTitle(o.Recipe.Name, passRes.CulpritPass, passRes.CulpritFunc, culpritTU)),
		Status:                      incidentOpen,
		Confidence:                  conf,
		GoodSHA:                     o.GoodSHA,
		BadSHA:                      o.BadSHA,
		CulpritSHA:                  culpritSHA,
		CulpritSubject:              culpritSubj,
		CulpritTU:                   culpritTU,
		CulpritPass:                 passRes.CulpritPass,
		CulpritPassIndex:            passRes.CulpritPassIndex,
		IsCodeGenPass:               passRes.IsCodeGenPass,
		IsLinkerBug:                 objRes.IsLinkerBug,
		CulpritFunc:                 passRes.CulpritFunc,
		DiagO0Status:                diagO0,
		ASanUBSanClean:              asanUBSanClean,
		ConservativeFlagIndependent: consIndep,
		AliveTVStatus:               aliveRes.Status,
		AliveTVOutput:               aliveRes.Output,
		LLUBIStatus:                 llubiRes.Status,
		LLUBIOutput:                 llubiRes.Output,
		ReducedIR:                   redRes.ReducedIR,
		HasReducedIR:                fileNonEmpty(redRes.ReducedPath),
		StandaloneReproCmd:          tuCmd,
		ErrorExcerpt:                testErr,
		PassDiff:                    clipCode(passRes.PassDiff, 64000),
		Affected:                    []affected{{Package: o.Recipe.Name, Version: o.Recipe.Version, Platform: o.Spec.ID, Profile: o.Profile, TestID: testID}},
		CreatedAt:                   now,
		UpdatedAt:                   now,
	}
	if o.BundleBaseURL != "" {
		if strings.HasSuffix(o.BundleBaseURL, ".tar.zst") {
			inc.BundleURL = o.BundleBaseURL
		} else {
			inc.BundleURL = strings.TrimRight(o.BundleBaseURL, "/") + "/reproducer-" + inc.ID + ".tar.zst"
		}
	}

	var bundlePath string
	if strings.TrimSpace(o.BundleDir) != "" {
		if bundlePath, err = packageReproducerBundle(ctx, inc, o.BundleDir, objRes.decomp, tuPath, tuName, passRes.BeforeIRPath, passRes.AfterIRPath, redRes.ReducedPath, redRes.ReducedBeforePath, redRes.ReducedAfterPath, passRes.BeforeAsmPath, passRes.AfterAsmPath); err != nil {
			return nil, fmt.Errorf("package reproducer bundle: %w", err)
		}
	}
	return &triageResult{Incident: inc, BundlePath: bundlePath, CommitBisectErr: commitErr}, nil
}

func lldBuildFn(o triageOpts) func(context.Context, string, string, string) (string, error) {
	linkerBinName := "ld.lld"
	if o.BadTC != nil && o.BadTC.Linker != "" {
		linkerBinName = filepath.Base(o.BadTC.Linker)
	} else if o.Spec.IsDarwin {
		linkerBinName = "ld64.lld"
	}
	return func(bctx context.Context, wt, bd, _ string) (string, error) {
		return buildProjectToolInWorktree(bctx, wt, bd, o.Spec, o.Jobs, "lld", "lld", linkerBinName)
	}
}

func runTriageCommitBisect(ctx context.Context, o triageOpts, absWork string, objRes *objectBisectResult) (culpritSHA, culpritSubj, commitErr string, err error) {
	if strings.TrimSpace(o.LLVMSrcDir) == "" || o.GoodSHA == "" || o.BadSHA == "" || objRes == nil || (!objRes.IsLinkerBug && objRes.Culprit == nil) {
		return "", "", "", nil
	}
	if err := ctx.Err(); err != nil {
		return "", "", "", err
	}
	commitDur, ok := commitBisectBudget(ctx, o.CommitTimeout)
	if !ok {
		dl, _ := ctx.Deadline()
		return "", "", fmt.Sprintf("skipped: insufficient remaining time (%s) before triage deadline", max(0, time.Until(dl)).Round(time.Second)), nil
	}
	commitCtx, cancel := context.WithTimeout(ctx, commitDur)
	defer cancel()

	buildFn, testFn := o.buildClang, o.testClang
	var cObj *compiledObj
	relinkFn := objRes.relinkSingle
	if objRes.IsLinkerBug {
		relinkFn = objRes.relinkLinker
		if buildFn == nil {
			buildFn = lldBuildFn(o)
		}
		if testFn == nil && objRes.relinkLinker != nil {
			testFn = func(tctx context.Context, lldBin, _ string) (bool, string, error) {
				return objRes.relinkLinker(tctx, lldBin)
			}
		}
	} else {
		copyObj := *objRes.Culprit
		cObj = &copyObj
		if len(cObj.Args) > 0 && cObj.GoodImportBC != "" && o.testClang == nil && o.BadTC != nil {
			probeObj := filepath.Join(absWork, "commit-probe-src.o")
			repro := false
			if compileSingleTUWithClang(commitCtx, o.BadTC.Clang, o.Spec, o.BadTC.SDKRoot, cObj, probeObj) == nil {
				if pass, _, err := objRes.relinkSingle(commitCtx, probeObj); err == nil && !pass {
					repro = true
				}
			}
			if !repro {
				// source compile cannot relink or reproduce against ThinLTO peers, bisect from GoodImportBC
				cObj.Args = nil
			}
		}
	}
	if err := commitCtx.Err(); err != nil {
		if ctx.Err() != nil {
			return "", "", "", ctx.Err()
		}
		return "", "", err.Error(), nil
	}
	var sdkRoot string
	if o.BadTC != nil {
		sdkRoot = o.BadTC.SDKRoot
	}
	sha, subj, err := bisectCommit(commitCtx, commitBisectOpts{
		LLVMSrcDir: o.LLVMSrcDir, GoodSHA: o.GoodSHA, BadSHA: o.BadSHA,
		WorkDir: filepath.Join(absWork, "commit-bisect"), Spec: o.Spec, Jobs: o.Jobs,
		Culprit: cObj, SDKRoot: sdkRoot, RelinkAndTest: relinkFn,
		buildClang: buildFn, testClang: testFn,
	})
	if err != nil {
		if ctx.Err() != nil {
			return "", "", "", ctx.Err()
		}
		return "", "", err.Error(), nil
	}
	return sha, sanitizeText(subj), "", nil
}

func runBuildFailCommitBisect(ctx context.Context, o triageOpts, absWork string, badWS, goodWS *workspace) (culpritSHA, culpritSubj, culpritTU, commitErr string, err error) {
	if strings.TrimSpace(o.LLVMSrcDir) == "" || o.GoodSHA == "" || o.BadSHA == "" || badWS == nil {
		return "", "", "", "", nil
	}
	if err := ctx.Err(); err != nil {
		return "", "", "", "", err
	}
	commitDur, ok := commitBisectBudget(ctx, o.CommitTimeout)
	if !ok {
		dl, _ := ctx.Deadline()
		return "", "", "", fmt.Sprintf("skipped: insufficient remaining time (%s) before triage deadline", max(0, time.Until(dl)).Round(time.Second)), nil
	}
	commitCtx, cancel := context.WithTimeout(ctx, commitDur)
	defer cancel()

	probeDir := filepath.Join(absWork, "build-fail-probe")
	if err := os.MkdirAll(probeDir, 0o755); err != nil {
		return "", "", "", err.Error(), nil
	}
	defer os.RemoveAll(probeDir)

	buildFn, testFn := o.buildClang, o.testClang
	if testFn == nil {
		var isLinker bool
		culpritTU, isLinker, testFn = isolateBuildFailCmd(commitCtx, o, badWS, goodWS, probeDir)
		if commitCtx.Err() != nil {
			if ctx.Err() != nil {
				return "", "", "", "", ctx.Err()
			}
			return "", "", culpritTU, commitCtx.Err().Error(), nil
		}
		if testFn == nil {
			return "", "", "", "could not isolate reproducible failing compile or link command", nil
		}
		if isLinker && buildFn == nil {
			buildFn = lldBuildFn(o)
		}
	}

	var sdkRoot string
	if o.BadTC != nil {
		sdkRoot = o.BadTC.SDKRoot
	}
	sha, subj, bErr := bisectCommit(commitCtx, commitBisectOpts{
		LLVMSrcDir: o.LLVMSrcDir, GoodSHA: o.GoodSHA, BadSHA: o.BadSHA,
		WorkDir: filepath.Join(absWork, "commit-bisect"), Spec: o.Spec, Jobs: o.Jobs,
		SDKRoot: sdkRoot, buildClang: buildFn, testClang: testFn,
	})
	if bErr != nil {
		if ctx.Err() != nil {
			return "", "", "", "", ctx.Err()
		}
		return "", "", culpritTU, bErr.Error(), nil
	}
	return sha, sanitizeText(subj), culpritTU, "", nil
}

func expandFailedCompileRec(rec compileRec) []compileRec {
	if len(rec.Sources) <= 1 {
		if rec.Source == "" && len(rec.Sources) == 1 {
			rec.Source = rec.Sources[0]
		}
		return []compileRec{rec}
	}
	base := stripFlags(rec.FullArgs, stripSources, rec.CWD, rec.Sources...)
	out := make([]compileRec, 0, len(rec.Sources))
	for _, src := range rec.Sources {
		c := rec
		c.Source = src
		c.Sources = []string{src}
		c.FullArgs = append(slices.Clone(base), src)
		out = append(out, c)
	}
	return out
}

func isolateBuildFailCmd(ctx context.Context, o triageOpts, badWS, goodWS *workspace, probeDir string) (culpritTU string, isLinker bool, testFn func(context.Context, string, string) (bool, string, error)) {
	if badWS == nil || badWS.ManifestDir == "" || o.BadTC == nil || o.GoodTC == nil {
		return "", false, nil
	}
	const maxProbes = 16
	dirExists := func(d string) bool {
		if d == "" {
			return true
		}
		info, err := os.Stat(d)
		return err == nil && info.IsDir()
	}
	isExitFail := func(err error) bool {
		var exitErr *exec.ExitError
		return errors.As(err, &exitErr)
	}
	makeTestFn := func(prefix, ext string, run func(tctx context.Context, bin, sha, outPath string) (string, error)) func(context.Context, string, string) (bool, string, error) {
		return func(tctx context.Context, bin, sha string) (bool, string, error) {
			outPath := filepath.Join(probeDir, prefix+shortSHA(sha)+ext)
			defer os.Remove(outPath)
			out, runErr := run(tctx, bin, sha, outPath)
			if tctx.Err() != nil {
				return false, out, tctx.Err()
			}
			if runErr == nil {
				return true, out, nil
			}
			if isExitFail(runErr) {
				return false, out, nil
			}
			return false, out, runErr
		}
	}

	if compRecs, err := readCompileRecs(badWS.ManifestDir); err == nil {
		seen := make(map[string]bool)
		probes := 0
		for i := len(compRecs) - 1; i >= 0 && probes < maxProbes; i-- {
			if ctx.Err() != nil {
				return "", false, nil
			}
			rec := compRecs[i]
			if rec.ExitCode == 0 || !dirExists(rec.CWD) {
				continue
			}
			cands := expandFailedCompileRec(rec)
			for j := len(cands) - 1; j >= 0 && probes < maxProbes; j-- {
				cand := cands[j]
				src := resolvePath(cand.CWD, cand.Source)
				if cand.Source == "" || !fileExists(src) {
					continue
				}
				key := cand.CWD + "\x00" + src + "\x00" + cand.Output
				if seen[key] {
					continue
				}
				seen[key] = true
				probes++

				badOut := filepath.Join(probeDir, fmt.Sprintf("comp_bad_%d.o", probes))
				goodOut := filepath.Join(probeDir, fmt.Sprintf("comp_good_%d.o", probes))
				_, bErr := runBuildFailCompile(ctx, driverFor(o.BadTC, cand.IsCXX), cand.IsCXX, o.Spec, o.BadTC.SDKRoot, cand, badOut)
				_ = os.Remove(badOut)
				if ctx.Err() != nil {
					return "", false, nil
				}
				if !isExitFail(bErr) {
					continue
				}
				_, gErr := runBuildFailCompile(ctx, driverFor(o.GoodTC, cand.IsCXX), cand.IsCXX, o.Spec, o.GoodTC.SDKRoot, cand, goodOut)
				_ = os.Remove(goodOut)
				if ctx.Err() != nil {
					return "", false, nil
				}
				if gErr != nil {
					continue
				}
				tu := formatCulpritTU(badWS.SrcDir, badWS.BuildDir, &compiledObj{SourceFile: src, BadObj: cand.Output})
				sdkRoot := o.BadTC.SDKRoot
				isolated := cand
				return tu, false, makeTestFn("bisect_", ".o", func(tctx context.Context, clangBin, _, outPath string) (string, error) {
					return runBuildFailCompile(tctx, driverForClangBin(clangBin, isolated.IsCXX), isolated.IsCXX, o.Spec, sdkRoot, isolated, outPath)
				})
			}
		}
	}

	if o.BadTC.Linker == "" || o.GoodTC.Linker == "" {
		return "", false, nil
	}
	if linkRecs, err := readLinkRecs(badWS.ManifestDir); err == nil {
		goodBuild := ""
		if goodWS != nil {
			goodBuild = evalSymlinksExisting(goodWS.BuildDir)
		}
		badBuild := evalSymlinksExisting(badWS.BuildDir)
		seen := make(map[string]bool)
		probes := 0
		for i := len(linkRecs) - 1; i >= 0 && probes < maxProbes; i-- {
			if ctx.Err() != nil {
				return "", false, nil
			}
			rec := linkRecs[i]
			if rec.ExitCode == 0 || !dirExists(rec.CWD) {
				continue
			}
			key := rec.CWD + "\x00" + rec.Output
			if seen[key] {
				continue
			}
			seen[key] = true
			probes++

			tryModes := []bool{false}
			if goodBuild != "" {
				tryModes = []bool{true, false}
			}
			for _, mapToGood := range tryModes {
				badBin := filepath.Join(probeDir, fmt.Sprintf("link_bad_%d_%v", probes, mapToGood))
				goodBin := filepath.Join(probeDir, fmt.Sprintf("link_good_%d_%v", probes, mapToGood))
				tag := fmt.Sprintf("bf_%d_%v", probes, mapToGood)

				driverTC := o.GoodTC
				if mapToGood {
					_, bErr := runBuildFailLink(ctx, o.GoodTC, "", o.BadTC.Linker, goodBuild, badBuild, true, rec, probeDir, tag+"_b", badBin)
					_ = os.Remove(badBin)
					if ctx.Err() != nil {
						return "", false, nil
					}
					if !isExitFail(bErr) {
						continue
					}
					_, gErr := runBuildFailLink(ctx, o.GoodTC, "", o.GoodTC.Linker, goodBuild, badBuild, true, rec, probeDir, tag+"_g", goodBin)
					_ = os.Remove(goodBin)
					if ctx.Err() != nil {
						return "", false, nil
					}
					if gErr != nil {
						continue
					}
				} else {
					_, bErr := runBuildFailLink(ctx, o.BadTC, "", o.BadTC.Linker, goodBuild, badBuild, false, rec, probeDir, tag+"_b", badBin)
					_ = os.Remove(badBin)
					if ctx.Err() != nil {
						return "", false, nil
					}
					if !isExitFail(bErr) {
						continue
					}
					_, gErr := runBuildFailLink(ctx, o.GoodTC, "", o.GoodTC.Linker, goodBuild, badBuild, false, rec, probeDir, tag+"_g", goodBin)
					_ = os.Remove(goodBin)
					if ctx.Err() != nil {
						return "", false, nil
					}
					if gErr != nil {
						continue
					}
					_, gbErr := runBuildFailLink(ctx, o.GoodTC, "", o.BadTC.Linker, goodBuild, badBuild, false, rec, probeDir, tag+"_gb", badBin)
					_ = os.Remove(badBin)
					if ctx.Err() != nil {
						return "", false, nil
					}
					if isExitFail(gbErr) {
						driverTC = o.GoodTC
					} else {
						_, bgErr := runBuildFailLink(ctx, o.BadTC, "", o.GoodTC.Linker, goodBuild, badBuild, false, rec, probeDir, tag+"_bg", badBin)
						_ = os.Remove(badBin)
						if ctx.Err() != nil {
							return "", false, nil
						}
						if isExitFail(bgErr) {
							isolated := rec
							linkerPath := o.GoodTC.Linker
							return "", false, makeTestFn("bisect_drv_", "", func(tctx context.Context, clangBin, sha, outPath string) (string, error) {
								return runBuildFailLink(tctx, o.BadTC, driverForClangBin(clangBin, isolated.IsCXX), linkerPath, goodBuild, badBuild, false, isolated, probeDir, "drv_"+shortSHA(sha), outPath)
							})
						}
						driverTC = o.BadTC
					}
				}

				isolated := rec
				useMap := mapToGood
				drv := driverTC
				return "", true, makeTestFn("bisect_ld_", "", func(tctx context.Context, lldBin, sha, outPath string) (string, error) {
					return runBuildFailLink(tctx, drv, "", lldBin, goodBuild, badBuild, useMap, isolated, probeDir, "ld_"+shortSHA(sha), outPath)
				})
			}
		}
	}
	return "", false, nil
}

func classifyConfidence(spec platformSpec, sanPassed, consIndep bool, diagO0 string, aliveRes formalResult) (bool, string) {
	sanFlags, _ := profileCompilerFlags(profDiagSan, spec)
	asanUBSanClean := sanPassed && slices.ContainsFunc(sanFlags, func(f string) bool { return strings.Contains(f, "address") })
	conf := confNeedsReview
	if aliveRes.ProvesBug {
		conf = confConfirmed
	} else if sanPassed && consIndep && diagO0 == "pass" && aliveRes.Status != aliveVerified {
		conf = confLikely
	}
	return asanUBSanClean, conf
}

func containsAny(s string, needles []string) bool {
	return slices.ContainsFunc(needles, func(m string) bool { return strings.Contains(s, m) })
}

func hasSanitizerReport(out string) bool {
	if strings.HasPrefix(out, "ubsan: ") || strings.Contains(out, "\nubsan: ") || reUBSanRuntime.MatchString(out) {
		return true
	}
	return containsAny(out, []string{
		"AddressSanitizer:", "UndefinedBehaviorSanitizer:", "LeakSanitizer:", "Sanitizer:",
		"SEGV on unknown address", "heap-buffer-overflow", "stack-buffer-overflow",
		"heap-use-after-free", "stack-use-after-scope", "stack-use-after-return", "global-buffer-overflow",
		"signed integer overflow:", "shift exponent ", "load of misaligned address", "store to misaligned address",
		"member access within null pointer", "null pointer passed as argument", "execution reached an unreachable program point",
	})
}

func isMissingSanitizerRuntime(out string) bool {
	if strings.Contains(out, "clang_rt") {
		return true
	}
	low := strings.ToLower(out)
	return (strings.Contains(low, "asan") || strings.Contains(low, "ubsan")) &&
		containsAny(low, []string{"cannot find", "cannot open", "no such file", "library not found", "file not found"})
}

type formalResult struct {
	Status, Output string
	ProvesBug      bool
}

func stripIRLineComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			if inQuote && i+1 < len(line) {
				i++
			}
		case '"':
			inQuote = !inQuote
		case ';':
			if !inQuote {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return strings.TrimSpace(line)
}

func countIRBodyLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	inDef, inFunc := false, false
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		code := stripIRLineComment(line)
		if !inFunc {
			if !inDef {
				if !strings.HasPrefix(code, "define ") {
					continue
				}
				switch {
				case strings.HasSuffix(code, "{"):
					inFunc = true
				case strings.Contains(code, "{") && strings.HasSuffix(code, "}"):
					n++
				default:
					inDef = true
				}
				continue
			}
			if code == "" {
				continue
			}
			switch {
			case strings.HasSuffix(code, "{"):
				inDef, inFunc = false, true
			case strings.Contains(code, "{") && strings.HasSuffix(code, "}"):
				inDef = false
				n++
			}
			continue
		}
		if code == "}" {
			inFunc = false
			continue
		}
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#dbg_") ||
			strings.HasPrefix(line, "call void @llvm.dbg.") || strings.HasPrefix(line, "tail call void @llvm.dbg.") ||
			strings.HasPrefix(line, "musttail call void @llvm.dbg.") || strings.HasPrefix(line, "notail call void @llvm.dbg.") {
			continue
		}
		n++
	}
	return n
}

func smallerReducedPair(redBefore, redAfter, origBefore, origAfter string) bool {
	if origBefore == "" || origAfter == "" || !fileExists(origBefore) || !fileExists(origAfter) {
		return true
	}
	return max(countIRBodyLines(redBefore), countIRBodyLines(redAfter)) < max(countIRBodyLines(origBefore), countIRBodyLines(origAfter))
}

func runAliveTV(ctx context.Context, bin, beforeIR, afterIR string, timeout time.Duration) formalResult {
	if beforeIR != "" && afterIR != "" {
		if n := max(countIRBodyLines(beforeIR), countIRBodyLines(afterIR)); n > maxAliveTVIRBodyLines {
			return formalResult{
				Status: formalUnsupported,
				Output: fmt.Sprintf("IR exceeds alive-tv size cutoff (%d > %d body lines)", n, maxAliveTVIRBodyLines),
			}
		}
	}
	if bin = strings.TrimSpace(bin); bin == "" || !fileExists(bin) || beforeIR == "" || afterIR == "" {
		return formalResult{Status: formalUnavailable}
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(runCtx, bin, "--smt-to=30000", beforeIR, afterIR).CombinedOutput()
	return parseAliveTVOutput(string(out), err, errors.Is(runCtx.Err(), context.DeadlineExceeded))
}

func parseAliveTVOutput(out string, runErr error, timedOut bool) formalResult {
	raw := strings.TrimSpace(out)
	clipped := clipAliveTVOutput(raw, 4000)
	if timedOut {
		return formalResult{Status: formalTimeout, Output: clipped}
	}

	matchCount := func(re *regexp.Regexp) (int, bool) {
		m := re.FindStringSubmatch(raw)
		if len(m) < 2 {
			return 0, false
		}
		n, err := strconv.Atoi(m[1])
		return n, err == nil
	}
	correct, hasC := matchCount(reAliveCorrect)
	incorrect, hasI := matchCount(reAliveIncorrect)
	failed, hasF := matchCount(reAliveFailed)
	aliveErrs, hasE := matchCount(reAliveErrors)
	hasSummary := hasC || hasI || hasF || hasE

	if incorrect > 0 || containsAny(raw, []string{"Transformation doesn't verify!", "Target is more poisonous than source",
		"Target's return value is more undefined", "Value mismatch", "Mismatch in memory", "Source is more defined than target"}) {
		return formalResult{Status: aliveMiscompile, Output: clipped, ProvesBug: true}
	}
	if hasSummary {
		switch {
		case failed > 0:
			return formalResult{Status: formalTimeout, Output: clipped}
		case aliveErrs > 0:
			return formalResult{Status: formalUnsupported, Output: clipped}
		case correct > 0 && runErr == nil:
			return formalResult{Status: aliveVerified, Output: clipped}
		default:
			return formalResult{Status: formalUnsupported, Output: clipped}
		}
	}
	switch {
	case strings.Contains(raw, "Timeout"):
		return formalResult{Status: formalTimeout, Output: clipped}
	case runErr != nil || containsAny(raw, []string{"ERROR:", "Unsupported ", "unsupported ",
		"Unknown intrinsic", "Failed to parse", "syntax error", "Assertion ", "LLVM ERROR:"}):
		return formalResult{Status: formalUnsupported, Output: clipped}
	case strings.Contains(raw, "Transformation seems to be correct!"):
		return formalResult{Status: aliveVerified, Output: clipped}
	default:
		return formalResult{Status: formalUnsupported, Output: clipped}
	}
}

func runLLUBI(ctx context.Context, bin, beforeFull, afterFull, beforeFunc, afterFunc, culpritFunc string, timeout time.Duration) formalResult {
	if bin = strings.TrimSpace(bin); bin == "" || !fileExists(bin) {
		return formalResult{Status: formalUnavailable}
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}

	inB, inA, entry := beforeFull, afterFull, "main"
	if inB == "" || !irDefinesFunction(inB, "main") {
		switch {
		case culpritFunc != "" && beforeFunc != "" && afterFunc != "" && irDefinesFunction(beforeFunc, culpritFunc):
			inB, inA, entry = beforeFunc, afterFunc, culpritFunc
		case culpritFunc != "" && inB != "" && irDefinesFunction(inB, culpritFunc):
			entry = culpritFunc
		case inB == "":
			inB, inA = beforeFunc, afterFunc
		}
	}
	if inB == "" || inA == "" {
		return formalResult{Status: formalUnavailable}
	}

	bRes := invokeLLUBI(ctx, bin, inB, entry, false, timeout)
	if bRes.timedOut {
		return formalResult{Status: formalTimeout, Output: headText(bRes.output, 2000)}
	}
	if bRes.unsupported {
		return formalResult{Status: formalUnsupported, Output: headText(bRes.output, 2000)}
	}
	if bRes.ubFailed {
		if strings.Contains(bRes.output, "passing null values for all arguments") {
			return formalResult{Status: formalUnsupported, Output: headText(bRes.output, 2000)}
		}
		// re-run with -verbose to separate unmodeled external calls from source UB
		vRes := invokeLLUBI(ctx, bin, inB, entry, true, timeout)
		if isLLUBIUnsupported(vRes.output) || strings.Contains(vRes.output, "passing null values for all arguments") {
			return formalResult{Status: formalUnsupported, Output: headText(vRes.output, 2000)}
		}
		return formalResult{Status: llubiSourceUB, Output: headText(vRes.output, 2000)}
	}

	aRes := invokeLLUBI(ctx, bin, inA, entry, false, timeout)
	if aRes.timedOut {
		return formalResult{Status: formalTimeout, Output: headText(aRes.output, 2000)}
	}
	if aRes.unsupported {
		return formalResult{Status: formalUnsupported, Output: headText(aRes.output, 2000)}
	}
	summary := fmt.Sprintf("entry=%s before_exit=%d after_exit=%d", entry, bRes.exitCode, aRes.exitCode)
	if aRes.output != "" {
		summary += "\n" + aRes.output
	}
	if aRes.ubFailed || aRes.exitCode != bRes.exitCode {
		return formalResult{Status: llubiMismatch, Output: headText(summary, 2000)}
	}
	if strings.Contains(bRes.output, "passing null values for all arguments") || strings.Contains(aRes.output, "passing null values for all arguments") {
		return formalResult{Status: formalUnsupported, Output: headText(firstNonEmpty(bRes.output, aRes.output), 2000)}
	}
	return formalResult{Status: llubiEquivalent, Output: headText(summary, 2000)}
}

type llubiRun struct {
	exitCode                        int
	output                          string
	ubFailed, unsupported, timedOut bool
}

func invokeLLUBI(ctx context.Context, bin, irPath, entry string, verbose bool, timeout time.Duration) llubiRun {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{"-deterministic", "-max-steps=2000000", "-entry-function=" + entry}
	if verbose {
		args = append(args, "-verbose")
	}
	raw, err := exec.CommandContext(runCtx, bin, append(args, irPath)...).CombinedOutput()
	out := strings.TrimSpace(string(raw))
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return llubiRun{exitCode: 124, output: out, timedOut: true}
	}
	if isLLUBIUnsupported(out) {
		return llubiRun{exitCode: 1, output: out, unsupported: true}
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return llubiRun{exitCode: 1, output: out, unsupported: true}
		}
		code = exitErr.ExitCode()
	}
	ub := (strings.Contains(out, "Execution of function") && strings.Contains(out, "failed")) ||
		strings.Contains(out, "resulted in poison return value")
	return llubiRun{exitCode: code, output: out, ubFailed: ub}
}

func isLLUBIUnsupported(out string) bool {
	return containsAny(strings.ToLower(out), []string{
		"function not found in module", "must be definition", "failed to initialize global values",
		"failed to parse bitcode", "unsupported instruction", "unsupported intrinsic",
		"unsupported call", "unsupported external", "unsupported constant:",
		"unrecognized instruction:", "calling declaration",
		"declaration function", "external function", "inline asm", "inlineasm",
		"exceeded max steps", "exceeded maximum number of execution steps", "step limit",
		"maximum stack depth exceeded", "insufficient stack space", "insufficient heap space",
	})
}

func irDefinesFunction(irPath, fnName string) bool {
	data, err := os.ReadFile(irPath)
	if err != nil {
		return false
	}
	plain, quoted := "@"+fnName+"(", "@\""+fnName+"\"("
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "define ") && (strings.Contains(line, plain) || strings.Contains(line, quoted)) {
			return true
		}
	}
	return false
}

func captureStandaloneTU(ctx context.Context, spec platformSpec, prof string, badTC *toolchain, culprit *compiledObj, outDir string) (string, string, string) {
	if culprit == nil || badTC == nil || os.MkdirAll(outDir, 0o755) != nil {
		return "", "", ""
	}
	ext, drv := ".c", "clang"
	if culprit.IsCXX {
		ext, drv = ".cpp", "clang++"
	}
	name := "standalone_tu" + ext
	dst := filepath.Join(outDir, name)
	formatCmd := func() string {
		outObj := "standalone_tu.o"
		if len(culprit.CompileRec.RawArgs) > 0 || len(culprit.CompileRec.FullArgs) > 0 {
			return drv + " " + joinFlags(standaloneCompileArgs(culprit.CompileRec, name, outObj, true))
		}
		flags, _ := profileCompilerFlags(prof, spec)
		flags = append(slices.Clone(crossTargetArgs(spec)), flags...)
		return drv + " " + joinFlags(append(flags, "-c", name, "-o", outObj))
	}
	if pre := culprit.CompileRec.PreprocessedPath; pre != "" && fileExists(pre) {
		if info, err := os.Stat(pre); err == nil && info.Size() > 0 && copyFile(pre, dst, 0o644) == nil {
			return dst, name, formatCmd()
		}
	}
	if culprit.SourceFile == "" && len(culprit.Args) == 0 {
		return "", "", ""
	}
	preArgs := append(stripFlags(culprit.Args, stripMode|stripOutput|stripDep|stripLink|stripLTO, culprit.WorkDir), "-E", "-frewrite-includes", "-o", dst)
	if _, err := runToolInDir(ctx, driverFor(badTC, culprit.IsCXX), preArgs, culprit.WorkDir); err != nil {
		return "", "", ""
	}
	return dst, name, formatCmd()
}

type reduceSpec struct {
	reduceRelink
	BeforeClang string   `json:"before_clang"`
	AfterClang  string   `json:"after_clang"`
	BeforeFlags []string `json:"before_flags"`
	AfterFlags  []string `json:"after_flags"`
	TestCmd     []string `json:"test_cmd"`
	TestDir     string   `json:"test_dir"`
	TestEnv     []string `json:"test_env"`
	TimeoutSec  int      `json:"timeout_sec"`
}

type reduceResult struct {
	ReducedPath, ReducedIR, ReducedBeforePath, ReducedAfterPath string
}

func insertIntoFilelist(orig, cwd, candObj, extraObj, dst string) (bool, error) {
	raw, err := os.ReadFile(orig)
	if err != nil {
		return false, err
	}
	candCanon := resolvePath(cwd, candObj)
	var b bytes.Buffer
	inserted := false
	for _, line := range nonEmptyLines(string(raw)) {
		b.WriteString(line)
		b.WriteByte('\n')
		if !inserted && (line == candObj || resolvePath(cwd, line) == candCanon) {
			b.WriteString(extraObj)
			b.WriteByte('\n')
			inserted = true
		}
	}
	if !inserted {
		return false, nil
	}
	if err := os.WriteFile(dst, b.Bytes(), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func appendExtraReduceObj(rr reduceRelink, extraObj, scratchDir string) (reduceRelink, bool) {
	if extraObj == "" {
		return rr, false
	}
	out := rr
	out.LinkArgs = slices.Clone(rr.LinkArgs)
	out.ArMembers = slices.Clone(rr.ArMembers)
	if out.ArOut != "" {
		out.ArMembers = append(out.ArMembers, extraObj)
		return out, true
	}
	if out.CandObj == "" {
		return rr, false
	}
	candCanon := resolvePath(out.LinkDir, out.CandObj)
	for i, a := range out.LinkArgs {
		if a == out.CandObj || (!strings.HasPrefix(a, "-") && resolvePath(out.LinkDir, a) == candCanon) {
			out.LinkArgs = slices.Insert(out.LinkArgs, i+1, extraObj)
			return out, true
		}
	}
	dst := filepath.Join(scratchDir, "filelist_reduce_split.txt")
	for i := 0; i < len(out.LinkArgs); i++ {
		a := out.LinkArgs[i]
		if a == "-filelist" && i+1 < len(out.LinkArgs) {
			if ok, err := insertIntoFilelist(resolvePath(out.LinkDir, out.LinkArgs[i+1]), out.LinkDir, out.CandObj, extraObj, dst); err == nil && ok {
				out.LinkArgs[i+1] = dst
				return out, true
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-Wl,") {
			toks := strings.Split(a[4:], ",")
			for j := 0; j+1 < len(toks); j++ {
				if toks[j] == "-filelist" {
					if ok, err := insertIntoFilelist(resolvePath(out.LinkDir, toks[j+1]), out.LinkDir, out.CandObj, extraObj, dst); err == nil && ok {
						toks[j+1] = dst
						out.LinkArgs[i] = "-Wl," + strings.Join(toks, ",")
						return out, true
					}
					j++
				}
			}
			continue
		}
		if a == "-Xlinker" && i+3 < len(out.LinkArgs) && out.LinkArgs[i+1] == "-filelist" && out.LinkArgs[i+2] == "-Xlinker" {
			if ok, err := insertIntoFilelist(resolvePath(out.LinkDir, out.LinkArgs[i+3]), out.LinkDir, out.CandObj, extraObj, dst); err == nil && ok {
				out.LinkArgs[i+3] = dst
				return out, true
			}
			i += 3
		}
	}
	return rr, false
}

func runLLVMReduce(ctx context.Context, o triageOpts, badWS *workspace, testID string, objRes *objectBisectResult, passRes *passBisectResult, scratchDir string) (reduceResult, error) {
	if err := os.MkdirAll(scratchDir, 0o755); err != nil {
		return reduceResult{}, err
	}
	outIR := filepath.Join(scratchDir, "reduced.ll")
	redBefore := filepath.Join(scratchDir, "reduced_before.ll")
	redAfter := filepath.Join(scratchDir, "reduced_after.ll")
	_ = os.Remove(outIR)
	_ = os.Remove(redBefore)
	_ = os.Remove(redAfter)
	inputIR := passRes.BeforeFullIRPath
	if !fileExists(inputIR) {
		inputIR = passRes.BeforeIRPath
	}
	if !fileExists(inputIR) {
		return reduceResult{}, nil
	}
	fallback := func() (reduceResult, error) {
		src := passRes.BeforeIRPath
		if !fileExists(src) {
			src = inputIR
		}
		if err := copyFile(src, outIR, 0o644); err != nil {
			return reduceResult{}, err
		}
		raw, _ := os.ReadFile(outIR)
		return reduceResult{ReducedPath: outIR, ReducedIR: inlineReducedIR(string(raw))}, nil
	}

	if o.BadTC == nil || o.BadTC.LLVMReduce == "" || !fileExists(o.BadTC.LLVMReduce) || objRes.buildRelink == nil {
		return fallback()
	}
	testCmd, testDir, testEnv := o.Runner.testOneCmd(o.Recipe, badWS, testID, nil)
	if len(testCmd) == 0 {
		return fallback()
	}
	rr, err := objRes.buildRelink(filepath.Join(scratchDir, "cand.o"))
	if err != nil {
		return fallback()
	}

	timeoutSec := int(o.TestTimeout.Seconds())
	if timeoutSec <= 0 {
		timeoutSec = int(crossTimeout(o.Spec, 3*time.Minute).Seconds())
	}

	var tuCG []string
	if objRes.Culprit != nil {
		cgArgs := objRes.Culprit.Args
		if len(cgArgs) == 0 {
			cgArgs = objRes.Culprit.CompileRec.FullArgs
		}
		tuCG = tuCodegenFlags(cgArgs, objRes.Culprit.WorkDir)
	}
	optFlags := append(irCompileFlags(o.Spec, o.Profile, o.BadTC), tuCG...)
	o0Flags := append(irO0CompileFlags(o.Spec, o.Profile, o.BadTC), tuCG...)
	goodOptFlags := optFlags
	if o.GoodTC != nil {
		goodOptFlags = append(irCompileFlags(o.Spec, o.Profile, o.GoodTC), tuCG...)
	}
	optNoBase := withoutBaselineFlags(optFlags, o.Spec.BaselineFlags)
	o0NoBase := withoutBaselineFlags(o0Flags, o.Spec.BaselineFlags)
	goodOptNoBase := withoutBaselineFlags(goodOptFlags, o.Spec.BaselineFlags)
	strippedDiffers := !slices.Equal(optNoBase, optFlags) || !slices.Equal(o0NoBase, o0Flags) || !slices.Equal(goodOptNoBase, goodOptFlags)

	type reduceCand struct {
		ir   string
		spec reduceSpec
	}
	makeSpec := func(r reduceRelink, bClang, aClang string, bFlags, aFlags []string) reduceSpec {
		return reduceSpec{
			reduceRelink: r, BeforeClang: bClang, AfterClang: aClang,
			BeforeFlags: bFlags, AfterFlags: aFlags,
			TestCmd: testCmd, TestDir: testDir, TestEnv: testEnv, TimeoutSec: timeoutSec,
		}
	}
	addCands := func(dst []reduceCand, ir string, r reduceRelink) []reduceCand {
		strip := strippedDiffers && irHasTargetAttrs(ir)
		if o.GoodTC != nil && o.GoodTC.Clang != "" {
			if strip {
				dst = append(dst, reduceCand{ir: ir, spec: makeSpec(r, o.GoodTC.Clang, o.BadTC.Clang, goodOptNoBase, optNoBase)})
			}
			dst = append(dst, reduceCand{ir: ir, spec: makeSpec(r, o.GoodTC.Clang, o.BadTC.Clang, goodOptFlags, optFlags)})
		}
		if strip {
			dst = append(dst, reduceCand{ir: ir, spec: makeSpec(r, o.BadTC.Clang, o.BadTC.Clang, o0NoBase, optNoBase)})
		}
		dst = append(dst, reduceCand{ir: ir, spec: makeSpec(r, o.BadTC.Clang, o.BadTC.Clang, o0Flags, optFlags)})
		return dst
	}
	var cands []reduceCand
	if !passRes.IsInterprocedural && passRes.CulpritFunc != "" && o.BadTC.LLVMExtract != "" && fileExists(o.BadTC.LLVMExtract) && fileExists(passRes.BeforeFullIRPath) {
		funcIR := filepath.Join(scratchDir, "culprit_func.ll")
		restIR := filepath.Join(scratchDir, "rest_funcs.ll")
		restObj := filepath.Join(scratchDir, "lmc_reduce_rest.o")
		_, errF := runToolInDir(ctx, o.BadTC.LLVMExtract, []string{"--func=" + passRes.CulpritFunc, "-S", passRes.BeforeFullIRPath, "-o", funcIR}, "")
		_, errR := runToolInDir(ctx, o.BadTC.LLVMExtract, []string{"--delete", "--func=" + passRes.CulpritFunc, "-S", passRes.BeforeFullIRPath, "-o", restIR}, "")
		if errF == nil && errR == nil && fileNonEmpty(funcIR) && fileNonEmpty(restIR) {
			_, errC := runToolInDir(ctx, o.BadTC.Clang, append(slices.Clone(o0Flags), "-x", "ir", "-c", restIR, "-o", restObj), "")
			if errC != nil {
				_, errC = runToolInDir(ctx, o.BadTC.Clang, append(slices.Clone(optFlags), "-x", "ir", "-c", restIR, "-o", restObj), "")
			}
			if errC == nil && fileNonEmpty(restObj) {
				if splitRR, ok := appendExtraReduceObj(rr, restObj, scratchDir); ok {
					cands = addCands(cands, funcIR, splitRR)
				}
			}
		}
	}
	cands = addCands(cands, inputIR, rr)

	var chosenIR string
	var spec reduceSpec
	found := false
	for _, c := range cands {
		if evalReduceCheck(ctx, c.spec, c.ir) {
			chosenIR, spec, found = c.ir, c.spec, true
			break
		}
	}
	if !found && objRes.Culprit != nil {
		preoptIR := filepath.Join(scratchDir, "preopt.ll")
		if _, err := compileCulpritWithBisect(ctx, o.Spec, o.BadTC, objRes.Culprit, 0, "ir", preoptIR, false); err == nil && fileNonEmpty(preoptIR) {
			for _, c := range addCands(nil, preoptIR, rr) {
				if evalReduceCheck(ctx, c.spec, c.ir) {
					chosenIR, spec, found = c.ir, c.spec, true
					break
				}
			}
		}
	}
	if !found {
		return fallback()
	}

	specPath := filepath.Join(scratchDir, "reduce_spec.json")
	if err := writeJSONAtomic(specPath, spec); err != nil {
		return fallback()
	}
	selfExe := o.Runner.LMCBin
	if selfExe == "" {
		if selfExe, err = os.Executable(); err != nil {
			return fallback()
		}
	}
	scriptPath := filepath.Join(scratchDir, "interesting.sh")
	script := fmt.Sprintf("#!/bin/sh\nexec %s reduce-check -spec %s \"$1\"\n", shQuote(selfExe), shQuote(specPath))
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		return fallback()
	}

	maxIter, timeout := o.ReduceMaxIter, o.ReduceTimeout
	if maxIter <= 0 {
		maxIter = 2
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	redCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(redCtx, o.BadTC.LLVMReduce, "-j", "1",
		fmt.Sprintf("--max-pass-iterations=%d", maxIter), "--test="+scriptPath, "-o", outIR, chosenIR)
	cmd.Dir = scratchDir
	setCmdProcessGroup(cmd)
	_ = cmd.Run()

	raw, err := os.ReadFile(outIR)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 || !evalReduceCheck(ctx, spec, outIR) {
		if chosenIR != inputIR && evalReduceCheck(ctx, spec, chosenIR) {
			if err := copyFile(chosenIR, outIR, 0o644); err != nil {
				return fallback()
			}
			raw, err = os.ReadFile(outIR)
			if err != nil || len(bytes.TrimSpace(raw)) == 0 {
				return fallback()
			}
		} else {
			return fallback()
		}
	}

	res := reduceResult{ReducedPath: outIR, ReducedIR: inlineReducedIR(string(raw))}
	passName := strings.TrimSpace(passRes.CulpritPass)
	if !passRes.IsCodeGenPass && o.BadTC.Opt != "" && fileExists(o.BadTC.Opt) && isValidOptPassName(passName) {
		if _, err := runToolInDir(ctx, o.BadTC.Opt, []string{"-passes=" + passName, "-S", outIR, "-o", redAfter}, ""); err == nil && fileNonEmpty(redAfter) {
			afterRaw, readErr := os.ReadFile(redAfter)
			if readErr == nil && cleanIR(string(afterRaw)) != cleanIR(string(raw)) && smallerReducedPair(outIR, redAfter, passRes.BeforeIRPath, passRes.AfterIRPath) {
				beforePass, bOK := runReduceStep(ctx, spec, o.BadTC.Clang, o0Flags, outIR)
				afterPass, aOK := false, false
				if bOK && beforePass {
					afterPass, aOK = runReduceStep(ctx, spec, o.BadTC.Clang, o0Flags, redAfter)
				}
				if bOK && beforePass && aOK && !afterPass && copyFile(outIR, redBefore, 0o644) == nil {
					res.ReducedBeforePath = redBefore
					res.ReducedAfterPath = redAfter
				} else {
					_ = os.Remove(redBefore)
					_ = os.Remove(redAfter)
				}
			} else {
				_ = os.Remove(redAfter)
			}
		} else {
			_ = os.Remove(redAfter)
		}
	}
	return res, nil
}

func cmdReduceCheck(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("reduce-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	specPath := fs.String("spec", "", "reduce spec json path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *specPath == "" || fs.NArg() != 1 {
		return errors.New("usage: lmc reduce-check -spec <json> <candidate.ll>")
	}
	var spec reduceSpec
	if err := readJSON(*specPath, &spec); err != nil {
		return err
	}
	if !evalReduceCheck(ctx, spec, fs.Arg(0)) {
		return errNotInteresting
	}
	return nil
}

func runReduceStep(ctx context.Context, spec reduceSpec, clang string, flags []string, candIR string) (pass, ok bool) {
	args := append(slices.Clone(flags), "-x", "ir", "-c", candIR, "-o", spec.CandObj)
	if _, err := runToolInDir(ctx, clang, args, ""); err != nil {
		return false, false
	}
	if spec.ArOut != "" && createStaticArchive(ctx, spec.ArTool, spec.RanlibTool, spec.ArOut, spec.ArMembers) != nil {
		return false, false
	}
	if _, err := runToolInDir(ctx, spec.LinkDriver, spec.LinkArgs, spec.LinkDir); err != nil {
		return false, false
	}
	to := time.Duration(spec.TimeoutSec) * time.Second
	if to <= 0 {
		to = 3 * time.Minute
	}
	return runCmd(ctx, spec.TestCmd, spec.TestDir, spec.TestEnv, to).Passed, true
}

func evalReduceCheck(ctx context.Context, spec reduceSpec, candIR string) bool {
	refPass, ok := runReduceStep(ctx, spec, spec.BeforeClang, spec.BeforeFlags, candIR)
	if !ok || !refPass {
		return false
	}
	badPass, ok := runReduceStep(ctx, spec, spec.AfterClang, spec.AfterFlags, candIR)
	return ok && !badPass
}

func irCompileFlags(spec platformSpec, prof string, tc *toolchain) []string {
	profFlags, _ := profileCompilerFlags(prof, spec)
	flags := slices.Clone(crossTargetArgs(spec))
	baseLen := len(flags)
	for _, f := range profFlags {
		if !strings.HasPrefix(f, "-flto") {
			flags = append(flags, f)
		}
	}
	if len(flags) == baseLen {
		flags = append(flags, "-O2")
	}
	flags = append(flags, "-Wno-error")
	if spec.IsDarwin && tc != nil && tc.SDKRoot != "" {
		flags = append(flags, "-isysroot", tc.SDKRoot)
	}
	return flags
}

func irO0CompileFlags(spec platformSpec, prof string, tc *toolchain) []string {
	flags := append(slices.Clone(crossTargetArgs(spec)), "-O0")
	if prof == profReleaseLTO {
		flags = append(flags, spec.BaselineFlags...)
	}
	flags = append(flags, "-Wno-error")
	if spec.IsDarwin && tc != nil && tc.SDKRoot != "" {
		flags = append(flags, "-isysroot", tc.SDKRoot)
	}
	return flags
}

func irHasTargetAttrs(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return bytes.Contains(data, []byte(`"target-cpu"=`)) || bytes.Contains(data, []byte(`"target-features"=`))
}

func withoutBaselineFlags(flags, baseline []string) []string {
	out := make([]string, 0, len(flags))
	for _, f := range flags {
		if !slices.Contains(baseline, f) {
			out = append(out, f)
		}
	}
	return out
}

const maxLinkerBundleBytes = 128 << 20

type bundleEntry struct {
	name string
	mode int64
	data []byte
}

func formatResponseFile(args []string) []byte {
	var b strings.Builder
	for _, a := range args {
		if a == "" {
			b.WriteString(`""`)
		} else if strings.ContainsAny(a, " \t\n\"'\\") {
			e := strings.ReplaceAll(strings.ReplaceAll(a, `\`, `\\`), `"`, `\"`)
			b.WriteString(`"` + e + `"`)
		} else {
			b.WriteString(a)
		}
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func stageLinkerReproInputs(decomp *linkDecomp, maxBytes int64) ([]bundleEntry, bool) {
	if decomp == nil {
		return nil, false
	}
	stageDir, err := os.MkdirTemp("", "lmc-bundle-*")
	if err != nil {
		return nil, false
	}
	defer os.RemoveAll(stageDir)

	var entries []bundleEntry
	copied := make(map[string]string)
	arGoodByBad := make(map[string]string, len(decomp.archives))
	for _, g := range decomp.archives {
		arGoodByBad[evalSymlinksExisting(g.badPath)] = firstNonEmpty(g.goodPath, g.badPath)
	}
	var totalBytes int64
	seq := 0
	overflow := false
	stageFile := func(srcPath string) (string, bool) {
		canon := evalSymlinksExisting(srcPath)
		if rel, ok := copied[canon]; ok {
			return rel, true
		}
		info, err := os.Stat(srcPath)
		if err != nil || info.IsDir() || totalBytes+info.Size() > maxBytes {
			overflow = true
			return "", false
		}
		data, err := os.ReadFile(srcPath)
		if err != nil {
			overflow = true
			return "", false
		}
		rel := fmt.Sprintf("inputs/%04d_%s", seq, filepath.Base(srcPath))
		seq++
		copied[canon] = rel
		totalBytes += int64(len(data))
		entries = append(entries, bundleEntry{name: rel, mode: 0o644, data: data})
		return rel, true
	}

	args, err := rewriteLinkArgs(decomp.targetLink.FullArgs, linkRewriteOpts{
		cwd: decomp.targetLink.CWD, scratchDir: stageDir, tag: "repro", stripOut: true,
		mapObj: func(canon string) (string, bool) {
			if uIdx, ok := decomp.directIdx[canon]; ok {
				return stageFile(firstNonEmpty(decomp.units[uIdx].GoodObj, decomp.units[uIdx].BadObj))
			}
			return "", false
		},
		mapAr: func(canon string) (string, bool) {
			if src, ok := arGoodByBad[canon]; ok {
				return stageFile(src)
			}
			return "", false
		},
	})
	if err != nil || overflow {
		return nil, false
	}

	stagePrefix := stageDir + string(filepath.Separator)
	bundleStageFile := func(p string) (string, bool) {
		if !strings.HasPrefix(p, stagePrefix) {
			return p, true
		}
		data, err := os.ReadFile(p)
		if err != nil || totalBytes+int64(len(data)) > maxBytes {
			return "", false
		}
		rel := "inputs/" + filepath.Base(p)
		totalBytes += int64(len(data))
		entries = append(entries, bundleEntry{name: rel, mode: 0o644, data: data})
		return rel, true
	}
	for i, a := range args {
		if strings.HasPrefix(a, stagePrefix) {
			rel, ok := bundleStageFile(a)
			if !ok {
				return nil, false
			}
			args[i] = rel
		} else if strings.HasPrefix(a, "-Wl,") {
			parts := strings.Split(a[4:], ",")
			changed := false
			for j, pt := range parts {
				if strings.HasPrefix(pt, stagePrefix) {
					rel, ok := bundleStageFile(pt)
					if !ok {
						return nil, false
					}
					parts[j], changed = rel, true
				}
			}
			if changed {
				args[i] = "-Wl," + strings.Join(parts, ",")
			}
		}
	}

	args = stripFlags(args, stripHost, "")
	entries = append(entries, bundleEntry{name: "link.args", mode: 0o644, data: formatResponseFile(args)})
	return entries, true
}

func writeReproducerArchive(ctx context.Context, inc *incident, outDir string, entries []bundleEntry) (string, error) {
	if inc == nil || inc.ID == "" {
		return "", errors.New("incident with non-empty ID is required")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	zstdBin, err := exec.LookPath("zstd")
	if err != nil {
		return "", fmt.Errorf("zstd binary required: %w", err)
	}
	summary, err := json.MarshalIndent(inc, "", "  ")
	if err != nil {
		return "", err
	}
	summary = append(summary, '\n')

	allEntries := make([]bundleEntry, 0, len(entries)+2)
	allEntries = append(allEntries,
		bundleEntry{name: "repro.sh", mode: 0o755, data: []byte(generateReproScript(inc))},
		bundleEntry{name: "summary.json", mode: 0o644, data: summary},
	)
	allEntries = append(allEntries, entries...)
	slices.SortFunc(allEntries, func(a, b bundleEntry) int { return strings.Compare(a.name, b.name) })

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	prefix, epoch := "reproducer-"+inc.ID+"/", time.Unix(0, 0).UTC()
	for _, e := range allEntries {
		hdr := &tar.Header{Name: prefix + e.name, Mode: e.mode, Size: int64(len(e.data)), ModTime: epoch, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			return "", err
		}
		if _, err := tw.Write(e.data); err != nil {
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}

	bundlePath := filepath.Join(outDir, "reproducer-"+inc.ID+".tar.zst")
	cmd := exec.CommandContext(ctx, zstdBin, "-q", "-f", "-o", bundlePath)
	cmd.Stdin = bytes.NewReader(tarBuf.Bytes())
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("zstd compress %s: %w (%s)", bundlePath, err, strings.TrimSpace(string(out)))
	}
	return bundlePath, nil
}

func packageICEBundle(ctx context.Context, inc *incident, outDir string, iceRed iceReduceResult) (string, error) {
	var entries []bundleEntry
	if iceRed.ReducedSourcePath != "" && fileNonEmpty(iceRed.ReducedSourcePath) {
		if b, err := os.ReadFile(iceRed.ReducedSourcePath); err == nil {
			entries = append(entries, bundleEntry{name: firstNonEmpty(iceRed.ReducedSourceName, filepath.Base(iceRed.ReducedSourcePath)), mode: 0o644, data: b})
		}
	}
	if iceRed.ReducedIRPath != "" && fileNonEmpty(iceRed.ReducedIRPath) {
		if b, err := os.ReadFile(iceRed.ReducedIRPath); err == nil {
			entries = append(entries, bundleEntry{name: "reduced.ll", mode: 0o644, data: b})
		}
	}
	if iceRed.PreSrcPath != "" && fileNonEmpty(iceRed.PreSrcPath) {
		if info, err := os.Stat(iceRed.PreSrcPath); err == nil && info.Size() <= maxLinkerBundleBytes {
			if b, err := os.ReadFile(iceRed.PreSrcPath); err == nil {
				entries = append(entries, bundleEntry{name: firstNonEmpty(iceRed.PreSrcName, filepath.Base(iceRed.PreSrcPath)), mode: 0o644, data: b})
			}
		}
	}
	return writeReproducerArchive(ctx, inc, outDir, entries)
}

func packageReproducerBundle(ctx context.Context, inc *incident, outDir string, decomp *linkDecomp, tuPath, tuName, beforeIR, afterIR, reducedIR, reducedBeforeIR, reducedAfterIR, beforeAsm, afterAsm string) (string, error) {
	var entries []bundleEntry
	if inc != nil && inc.IsLinkerBug {
		if linkEntries, ok := stageLinkerReproInputs(decomp, maxLinkerBundleBytes); ok {
			entries = append(entries, linkEntries...)
		}
	} else {
		if tuPath != "" && fileExists(tuPath) {
			if b, err := os.ReadFile(tuPath); err == nil {
				entries = append(entries, bundleEntry{name: firstNonEmpty(tuName, filepath.Base(tuPath)), mode: 0o644, data: b})
			}
		} else {
			entries = append(entries, bundleEntry{name: "standalone_tu.c", mode: 0o644, data: []byte("/* Bitcode/LTO module reproduction; see before.ll, after.ll, and reduced.ll */\n")})
		}
		for _, f := range [][2]string{{"before.ll", beforeIR}, {"after.ll", afterIR}, {"reduced.ll", reducedIR}} {
			if f[1] != "" && fileExists(f[1]) {
				b, _ := os.ReadFile(f[1])
				entries = append(entries, bundleEntry{name: f[0], mode: 0o644, data: b})
			} else if f[0] == "reduced.ll" {
				entries = append(entries, bundleEntry{name: f[0], mode: 0o644})
			}
		}
		for _, f := range [][2]string{{"reduced_before.ll", reducedBeforeIR}, {"reduced_after.ll", reducedAfterIR}} {
			if f[1] != "" && fileNonEmpty(f[1]) {
				if b, err := os.ReadFile(f[1]); err == nil && len(b) > 0 {
					entries = append(entries, bundleEntry{name: f[0], mode: 0o644, data: b})
				}
			}
		}
		for _, f := range [][2]string{{"before.s", beforeAsm}, {"after.s", afterAsm}} {
			if f[1] != "" && fileExists(f[1]) {
				if b, err := os.ReadFile(f[1]); err == nil {
					entries = append(entries, bundleEntry{name: f[0], mode: 0o644, data: b})
				}
			}
		}
	}
	return writeReproducerArchive(ctx, inc, outDir, entries)
}

func generateReproScript(inc *incident) string {
	oneLine := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -eu\n\n")
	fmt.Fprintf(&b, "# %s\n", oneLine(inc.ID))
	if inc.CulpritSHA != "" {
		fmt.Fprintf(&b, "# commit: %s\n", oneLine(inc.CulpritSHA))
	}
	if inc.GoodSHA != "" {
		fmt.Fprintf(&b, "# range: %s..%s\n", oneLine(inc.GoodSHA), oneLine(inc.BadSHA))
	} else if inc.BadSHA != "" {
		fmt.Fprintf(&b, "# bad: %s\n", oneLine(inc.BadSHA))
	}
	if inc.isBuildFail() {
		if inc.CulpritTU != "" {
			fmt.Fprintf(&b, "# tu: %s\n", oneLine(inc.CulpritTU))
		}
	} else if inc.CulpritFunc != "" {
		fmt.Fprintf(&b, "# pass: %s (%d) on %s\n", oneLine(inc.CulpritPass), inc.CulpritPassIndex, oneLine(inc.CulpritFunc))
	} else if inc.IsLinkerBug {
		fmt.Fprintf(&b, "# linker: %s\n", oneLine(inc.CulpritPass))
	} else {
		fmt.Fprintf(&b, "# pass: %s (%d)\n", oneLine(inc.CulpritPass), inc.CulpritPassIndex)
	}
	if inc.StandaloneReproCmd != "" {
		fmt.Fprintf(&b, "# standalone: %s\n", oneLine(inc.StandaloneReproCmd))
	}
	if !inc.ASanUBSanClean && slices.ContainsFunc(inc.Affected, func(a affected) bool { return a.Platform == platLinuxRISCV64 }) {
		b.WriteString("# sanitizers: ubsan only (asan disabled on linux-riscv64)\n")
	}

	prof := profDistroO2
	var spec platformSpec
	if len(inc.Affected) > 0 {
		if inc.Affected[0].Profile != "" {
			prof = inc.Affected[0].Profile
		}
		spec, _ = lookupPlatform(inc.Affected[0].Platform)
	}
	targetFlag := crossTargetFlag(inc.Affected)
	ccDef := "clang"
	if strings.HasPrefix(strings.TrimSpace(inc.StandaloneReproCmd), "clang++") || inc.ReducedSourceLang == "cpp" {
		ccDef = "clang++"
	}
	sysrootOpt := ""
	writeDarwinSDK := func() {
		if spec.IsDarwin {
			b.WriteString("if [ -z \"${SDKROOT:-}\" ] && command -v xcrun >/dev/null 2>&1; then\n")
			b.WriteString("  SDKROOT=\"$(xcrun --show-sdk-path 2>/dev/null || true)\"\n")
			b.WriteString("fi\n")
			sysrootOpt = " ${SDKROOT:+-isysroot \"$SDKROOT\"}"
		}
	}

	if inc.isBuildFail() {
		fmt.Fprintf(&b, "\nCLANG=\"${CLANG:-%s}\"\n", ccDef)
		b.WriteString("OPT=\"${OPT:-opt}\"\n")
		b.WriteString("LLC=\"${LLC:-llc}\"\n")
		writeDarwinSDK()
		b.WriteByte('\n')
		lvl := incidentOptLevel(inc)
		llcTriple := ""
		if spec.TargetTriple != "" {
			llcTriple = " -mtriple=" + spec.TargetTriple
		}
		if inc.HasReducedIR {
			b.WriteString("if [ -s reduced.ll ]; then\n")
			cmd := strings.TrimSpace(inc.StandaloneReproCmd)
			switch {
			case strings.HasPrefix(cmd, "opt -passes=") && isValidOptPassName(inc.CulpritPass):
				fmt.Fprintf(&b, "  \"$OPT\" -passes=%s -disable-output reduced.ll\n", sanitizeText(strings.TrimSpace(inc.CulpritPass)))
			case strings.HasPrefix(cmd, "opt "):
				fmt.Fprintf(&b, "  \"$OPT\" %s -disable-output reduced.ll\n", lvl)
			case strings.HasPrefix(cmd, "llc "):
				fmt.Fprintf(&b, "  \"$LLC\" %s%s reduced.ll -o /dev/null\n", lvl, llcTriple)
			default:
				fmt.Fprintf(&b, "  \"$CLANG\"%s%s %s -x ir -c reduced.ll -o /dev/null\n", targetFlag, sysrootOpt, lvl)
			}
			b.WriteString("fi\n")
			return b.String()
		}
		ext := pick(inc.ReducedSourceLang == "c" || ccDef == "clang", ".c", ".cpp")
		redFile := "reduced" + ext
		tuFile := "standalone_tu" + ext
		extraFlags := "-fsyntax-only"
		if fields := strings.Fields(inc.StandaloneReproCmd); len(fields) >= 2 {
			var filtered []string
			for _, f := range fields[1:] {
				if f == redFile || f == tuFile || f == "reduced.o" || f == "-o" {
					continue
				}
				filtered = append(filtered, f)
			}
			if len(filtered) > 0 {
				extraFlags = joinFlags(filtered)
			}
		}
		fmt.Fprintf(&b, "if [ -s %s ]; then\n", redFile)
		fmt.Fprintf(&b, "  \"$CLANG\"%s%s %s %s\n", targetFlag, sysrootOpt, extraFlags, redFile)
		fmt.Fprintf(&b, "elif [ -s %s ]; then\n", tuFile)
		fmt.Fprintf(&b, "  \"$CLANG\"%s%s %s %s\n", targetFlag, sysrootOpt, extraFlags, tuFile)
		b.WriteString("fi\n")
		return b.String()
	}

	if inc.IsLinkerBug {
		ldDef := "ld.lld"
		if spec.IsDarwin {
			ldDef = "ld64.lld"
		}
		fmt.Fprintf(&b, "\nCLANG=\"${CLANG:-${GOOD_CLANG:-%s}}\"\n", ccDef)
		fmt.Fprintf(&b, "BAD_LD=\"${BAD_LD:-${LD:-%s}}\"\n", ldDef)
		b.WriteString("GOOD_LD=\"${GOOD_LD:-}\"\n")
		writeDarwinSDK()
		b.WriteString("\nBAD_LD_BIN=\"$(command -v \"$BAD_LD\" 2>/dev/null || printf '%s' \"$BAD_LD\")\"\n")
		b.WriteString("if [ -f link.args ]; then\n")
		fmt.Fprintf(&b, "  \"$CLANG\"%s%s --ld-path=\"$BAD_LD_BIN\" @link.args -o bad.out\n", targetFlag, sysrootOpt)
		b.WriteString("  if [ -n \"$GOOD_LD\" ]; then\n")
		b.WriteString("    GOOD_LD_BIN=\"$(command -v \"$GOOD_LD\" 2>/dev/null || printf '%s' \"$GOOD_LD\")\"\n")
		fmt.Fprintf(&b, "    \"$CLANG\"%s%s --ld-path=\"$GOOD_LD_BIN\" @link.args -o good.out\n", targetFlag, sysrootOpt)
		b.WriteString("  fi\n")
		b.WriteString("fi\n")
		return b.String()
	}

	o0Flags := []string{"-O0"}
	optFlags := []string{"-O2"}
	if prof == profReleaseLTO {
		o0Flags = append(o0Flags, spec.BaselineFlags...)
		optFlags = append([]string{"-O3"}, spec.BaselineFlags...)
	}
	lvl := incidentOptLevel(inc)
	llcTriple := ""
	if spec.TargetTriple != "" {
		llcTriple = " -mtriple=" + spec.TargetTriple
	}

	fmt.Fprintf(&b, "\nCLANG=\"${CLANG:-%s}\"\n", ccDef)
	b.WriteString("GOOD_CLANG=\"${GOOD_CLANG:-$CLANG}\"\n")
	b.WriteString("BAD_CLANG=\"${BAD_CLANG:-$CLANG}\"\n")
	if inc.IsCodeGenPass {
		b.WriteString("LLC=\"${LLC:-llc}\"\n")
	} else {
		b.WriteString("OPT=\"${OPT:-opt}\"\n")
	}
	b.WriteString("ALIVE_TV=\"${ALIVE_TV:-alive-tv}\"\n")
	writeDarwinSDK()
	b.WriteByte('\n')

	goodCC, badCC := "\"$CLANG\"", "\"$CLANG\""
	goodFlags := o0Flags
	if inc.DiagO0Status != "" && inc.DiagO0Status != "pass" {
		goodCC, badCC = "\"$GOOD_CLANG\"", "\"$BAD_CLANG\""
		goodFlags = optFlags
	}
	emitIR := func(irFile string) {
		fmt.Fprintf(&b, "  %s%s%s %s -x ir -c %s -o good.o\n", goodCC, targetFlag, sysrootOpt, joinFlags(goodFlags), irFile)
		fmt.Fprintf(&b, "  %s%s%s %s -x ir -c %s -o bad.o\n", badCC, targetFlag, sysrootOpt, joinFlags(optFlags), irFile)
		if inc.IsCodeGenPass {
			fmt.Fprintf(&b, "  if command -v \"$LLC\" >/dev/null 2>&1; then\n    \"$LLC\" %s%s %s -o bad.s\n  fi\n", lvl, llcTriple, irFile)
		} else if p := sanitizeText(strings.TrimSpace(inc.CulpritPass)); isValidOptPassName(p) {
			fmt.Fprintf(&b, "  if command -v \"$OPT\" >/dev/null 2>&1; then\n    \"$OPT\" -passes=%s -S %s -o opt_after.ll\n  fi\n", p, irFile)
		} else {
			fmt.Fprintf(&b, "  if command -v \"$OPT\" >/dev/null 2>&1; then\n    \"$OPT\" %s -S %s -o opt_after.ll\n  fi\n", lvl, irFile)
		}
	}

	b.WriteString("if [ -s reduced.ll ]; then\n")
	emitIR("reduced.ll")
	b.WriteString("elif [ -f before.ll ] && [ -s before.ll ]; then\n")
	emitIR("before.ll")
	b.WriteString("fi\n\n")
	b.WriteString("if command -v \"$ALIVE_TV\" >/dev/null 2>&1; then\n")
	b.WriteString("  if [ -s reduced_before.ll ] && [ -s reduced_after.ll ]; then\n")
	b.WriteString("    \"$ALIVE_TV\" --smt-to=30000 reduced_before.ll reduced_after.ll || true\n")
	b.WriteString("  elif [ -s before.ll ] && [ -s after.ll ]; then\n")
	b.WriteString("    \"$ALIVE_TV\" --smt-to=30000 before.ll after.ll || true\n")
	b.WriteString("  fi\n")
	b.WriteString("fi\n")
	return b.String()
}

func formatCulpritTU(srcDir, buildDir string, culprit *compiledObj) string {
	if culprit == nil {
		return ""
	}
	if culprit.SourceFile != "" {
		if rel, ok := relWithinDir(srcDir, culprit.SourceFile); ok {
			return filepath.ToSlash(rel)
		}
		return filepath.Base(culprit.SourceFile)
	}
	if culprit.RelPath != "" {
		return filepath.ToSlash(culprit.RelPath)
	}
	if rel, ok := relWithinDir(buildDir, culprit.BadObj); ok {
		return filepath.ToSlash(rel)
	}
	return filepath.Base(culprit.BadObj)
}

func stripWorkDirs(s string, dirs ...string) string {
	for _, d := range dirs {
		if d == "" {
			continue
		}
		clean := filepath.Clean(d)
		s = strings.ReplaceAll(s, clean+string(filepath.Separator), "")
		if real := evalSymlinksExisting(clean); real != "" && real != clean {
			s = strings.ReplaceAll(s, real+string(filepath.Separator), "")
		}
	}
	return s
}

func buildIncidentID(pkg, plat, prof, testID, badSHA, culpritSHA string) string {
	short := strings.TrimSpace(firstNonEmpty(culpritSHA, badSHA))
	if len(short) > 8 {
		short = short[:8]
	}
	if short == "" {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", pkg, plat, prof, testID)))
		short = hex.EncodeToString(h[:4])
	}
	parts := []string{firstNonEmpty(sanitizeSlug(pkg), "incident")}
	if s := sanitizeSlug(plat); s != "" {
		parts = append(parts, s)
	}
	if s := sanitizeSlug(prof); s != "" {
		parts = append(parts, s)
	}
	parts = append(parts, sanitizeSlug(short))
	return strings.Join(parts, "-")
}

func buildIncidentTitle(pkg, passName, culpritFunc, culpritTU string) string {
	pass, target := firstNonEmpty(passName, "optimization"), firstNonEmpty(culpritFunc, culpritTU)
	switch {
	case pkg != "" && target != "":
		return fmt.Sprintf("%s: %s in %s", pkg, pass, target)
	case pkg != "":
		return fmt.Sprintf("%s: %s", pkg, pass)
	case target != "":
		return fmt.Sprintf("%s in %s", pass, target)
	default:
		return pass
	}
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func copyTreeClean(srcRoot, dstRoot string) error {
	if err := os.RemoveAll(dstRoot); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dstRoot), 0o755); err != nil {
		return err
	}
	if out, err := exec.Command("cp", "-RPp", filepath.Clean(srcRoot), dstRoot).CombinedOutput(); err != nil {
		return fmt.Errorf("cp %s %s: %w (%s)", srcRoot, dstRoot, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func clipAliveTVOutput(raw string, maxBytes int) string {
	raw = strings.TrimSpace(raw)
	if maxBytes <= 0 || len(raw) <= maxBytes {
		return raw
	}
	idx := -1
	for _, marker := range []string{"\nERROR:", "\nTransformation doesn't verify!", "\nSummary:"} {
		if pos := strings.Index(raw, marker); pos >= 0 && (idx < 0 || pos < idx) {
			idx = pos
		}
	}
	if idx > 800 {
		const sep = "\n; ... [omitted IR]\n"
		head := raw[:min(700, idx)]
		if nl := strings.LastIndexByte(head, '\n'); nl > 0 {
			head = head[:nl]
		} else {
			for len(head) > 0 && !utf8.ValidString(head) {
				head = head[:len(head)-1]
			}
		}
		tailBudget := max(min(3200, maxBytes-len(head)-len(sep)), 512)
		tail := clipCode(strings.TrimLeft(raw[idx:], "\r\n"), tailBudget)
		return head + sep + tail
	}
	return headText(raw, maxBytes)
}

func headText(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := s[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "\n...[truncated]"
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type iceReduceSpec struct {
	BadTool        string   `json:"bad_tool"`
	BadArgs        []string `json:"bad_args"`
	BadEnv         []string `json:"bad_env,omitempty"`
	GoodTool       string   `json:"good_tool,omitempty"`
	GoodArgs       []string `json:"good_args,omitempty"`
	GoodEnv        []string `json:"good_env,omitempty"`
	Needles        []string `json:"needles,omitempty"`
	DisallowErrors bool     `json:"disallow_errors,omitempty"`
	TimeoutSec     int      `json:"timeout_sec"`
}

type iceReduceJob struct {
	Platform           string   `json:"platform"`
	TargetTriple       string   `json:"target_triple,omitempty"`
	IsCXX              bool     `json:"is_cxx"`
	Lang               string   `json:"lang"`
	BadSHA             string   `json:"bad_sha"`
	GoodSHA            string   `json:"good_sha,omitempty"`
	UseGood            bool     `json:"use_good,omitempty"`
	Args               []string `json:"args"`
	Needles            []string `json:"needles,omitempty"`
	DisallowErrors     bool     `json:"disallow_errors,omitempty"`
	TimeoutSec         int      `json:"timeout_sec"`
	PreSrcFile         string   `json:"pre_src_file"`
	TrimmedFile        string   `json:"trimmed_file"`
	ReducedFile        string   `json:"reduced_file"`
	StandaloneReproCmd string   `json:"standalone_repro_cmd"`
}

type iceReduceResult struct {
	CulpritTU          string
	CulpritPass        string
	IsCodeGenPass      bool
	ReducedIRPath      string
	ReducedIR          string
	HasReducedIR       bool
	PreSrcPath         string
	PreSrcName         string
	ReducedSourcePath  string
	ReducedSourceName  string
	ReducedSource      string
	ReducedSourceLang  string
	HasReducedSource   bool
	StandaloneReproCmd string
}

var (
	reICEGlibcAssert  = regexp.MustCompile("(?m)Assertion `(.+?)' failed\\.")
	reICEMacAssert    = regexp.MustCompile(`(?m)Assertion failed: \((.+)\), function [^,\n]+, file `)
	reICEUnreachable  = regexp.MustCompile(`(?m)UNREACHABLE executed at ([^\n:]+)`)
	reICELLVMError    = regexp.MustCompile(`(?m)LLVM ERROR:\s*([^\n]+)`)
	reICEBackendFatal = regexp.MustCompile(`(?m)fatal error: error in backend:\s*([^\n]+)`)
	reICECompileError = regexp.MustCompile(`(?m):[0-9]+: (?:fatal )?error:`)
)

func hasCompileError(output string) bool {
	return reICECompileError.MatchString(output)
}

func clipLine(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := s[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

func extractICESignature(output string) []string {
	if m := reICEGlibcAssert.FindStringSubmatch(output); len(m) > 1 {
		return []string{"Assertion", strings.TrimSpace(m[1])}
	}
	if m := reICEMacAssert.FindStringSubmatch(output); len(m) > 1 {
		return []string{"Assertion failed:", strings.TrimSpace(m[1])}
	}
	if m := reICEUnreachable.FindStringSubmatch(output); len(m) > 1 {
		return []string{"UNREACHABLE executed at", filepath.Base(strings.TrimSpace(m[1]))}
	}
	if m := reICELLVMError.FindStringSubmatch(output); len(m) > 1 {
		return []string{"LLVM ERROR:", clipLine(m[1], 120)}
	}
	if m := reICEBackendFatal.FindStringSubmatch(output); len(m) > 1 {
		return []string{"fatal error: error in backend:", clipLine(m[1], 120)}
	}
	return nil
}

func matchesICESig(output string, needles []string) bool {
	if !detectICE(output) {
		return false
	}
	for _, n := range needles {
		if n != "" && !strings.Contains(output, n) {
			return false
		}
	}
	return true
}

func substICEInputArg(args []string, candPath string) []string {
	out := make([]string, 0, len(args)+1)
	found := false
	for _, a := range args {
		if a == "{{INPUT}}" {
			out = append(out, candPath)
			found = true
		} else {
			out = append(out, a)
		}
	}
	if !found {
		out = append(out, candPath)
	}
	return out
}

func evalICEReduceCheck(ctx context.Context, spec iceReduceSpec, candPath string) bool {
	if spec.BadTool == "" || candPath == "" {
		return false
	}
	to := time.Duration(max(spec.TimeoutSec, 15)) * time.Second
	badArgv := append([]string{spec.BadTool}, substICEInputArg(spec.BadArgs, candPath)...)
	badEnv := mergeEnv(os.Environ(), spec.BadEnv)
	badOut := runCmd(ctx, badArgv, "", badEnv, to)
	if badOut.Passed || badOut.ExitCode == 124 || !matchesICESig(badOut.Output, spec.Needles) {
		return false
	}
	if spec.DisallowErrors && hasCompileError(badOut.Output) {
		return false
	}
	if spec.GoodTool != "" {
		goodArgv := append([]string{spec.GoodTool}, substICEInputArg(spec.GoodArgs, candPath)...)
		goodEnv := mergeEnv(os.Environ(), spec.GoodEnv)
		goodOut := runCmd(ctx, goodArgv, "", goodEnv, to)
		if !goodOut.Passed || goodOut.ExitCode == 124 || matchesICESig(goodOut.Output, spec.Needles) {
			return false
		}
	}
	return true
}

func cmdReduceICECheck(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("reduce-ice-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	specPath := fs.String("spec", "", "ice reduce spec json path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *specPath == "" || fs.NArg() != 1 {
		return errors.New("usage: lmc reduce-ice-check -spec <json> <candidate>")
	}
	var spec iceReduceSpec
	if err := readJSON(*specPath, &spec); err != nil {
		return err
	}
	if !evalICEReduceCheck(ctx, spec, fs.Arg(0)) {
		return errNotInteresting
	}
	return nil
}

func extractStdFlag(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-std=") || strings.HasPrefix(a, "--std=") {
			return a
		}
		if (a == "-std" || a == "--std") && i+1 < len(args) {
			return "-std=" + args[i+1]
		}
	}
	return ""
}

func findLatestTmpCrashSource(tmpDir string) string {
	if tmpDir == "" {
		return ""
	}
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return ""
	}
	var bestPath string
	var bestMod time.Time
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(ent.Name()))
		switch ext {
		case ".cpp", ".cc", ".cxx", ".c", ".m", ".mm":
		default:
			continue
		}
		info, err := ent.Info()
		if err != nil || info.Size() == 0 {
			continue
		}
		if bestPath == "" || info.ModTime().After(bestMod) {
			bestPath = filepath.Join(tmpDir, ent.Name())
			bestMod = info.ModTime()
		}
	}
	return bestPath
}

func iceOptLevel(prof string) string {
	if prof == profReleaseLTO {
		return "-O3"
	}
	return "-O2"
}

func iceReductionBudget(ctx context.Context, o triageOpts) (time.Duration, bool) {
	timeout := o.ReduceTimeout
	if timeout <= 0 {
		if o.GoodTC == nil {
			timeout = 45 * time.Minute
		} else {
			timeout = 20 * time.Minute
		}
	}
	dl, ok := ctx.Deadline()
	if !ok {
		return timeout, true
	}
	rem := time.Until(dl)
	reserve := 2 * time.Minute
	if o.GoodTC != nil {
		reserve = max(reserve, rem/2)
	}
	avail := rem - reserve
	if avail <= 30*time.Second {
		return 0, false
	}
	return min(timeout, avail), true
}

func reduceICE(ctx context.Context, o triageOpts, absWork string, badWS, goodWS *workspace, buildOutput string) iceReduceResult {
	var res iceReduceResult
	if badWS == nil || o.BadTC == nil || ctx.Err() != nil {
		return res
	}
	scratchDir := filepath.Join(absWork, "ice-reduce")
	if err := os.MkdirAll(scratchDir, 0o755); err != nil {
		return res
	}
	probeTmp := filepath.Join(scratchDir, "probe-tmp")
	_ = os.MkdirAll(probeTmp, 0o755)

	compRecs, err := readCompileRecs(badWS.ManifestDir)
	if err != nil {
		return res
	}

	var cand compileRec
	var candSrc, crashOut string
	found := false
	seen := make(map[string]bool)
	probes := 0
	const maxProbes = 16
	for i := len(compRecs) - 1; i >= 0 && probes < maxProbes; i-- {
		if ctx.Err() != nil {
			return res
		}
		rec := compRecs[i]
		if rec.ExitCode == 0 {
			continue
		}
		if info, err := os.Stat(rec.CWD); err != nil || !info.IsDir() {
			continue
		}
		cands := expandFailedCompileRec(rec)
		for j := len(cands) - 1; j >= 0 && probes < maxProbes; j-- {
			c := cands[j]
			src := resolvePath(c.CWD, c.Source)
			if c.Source == "" || !fileExists(src) {
				continue
			}
			key := c.CWD + "\x00" + src + "\x00" + c.Output
			if seen[key] {
				continue
			}
			seen[key] = true
			probes++

			outObj := filepath.Join(scratchDir, fmt.Sprintf("probe_%d.o", probes))
			extraEnv, args := buildFailCompileArgs(c, o.Spec, o.BadTC.SDKRoot, outObj)
			args = appendBeforeDashDash(args, []string{"-fno-crash-diagnostics"})
			drv := driverFor(o.BadTC, c.IsCXX)
			if c.IsCXX && filepath.Base(drv) == "clang" {
				args = append([]string{"--driver-mode=g++"}, args...)
			}
			extraEnv = append(extraEnv, "TMPDIR="+probeTmp)
			out, runErr := runToolInDirEnv(ctx, drv, args, c.CWD, extraEnv)
			_ = os.Remove(outObj)
			if runErr != nil && detectICE(out) {
				cand, candSrc, crashOut, found = c, src, out, true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		return res
	}
	res.CulpritTU = formatCulpritTU(badWS.SrcDir, badWS.BuildDir, &compiledObj{SourceFile: candSrc, BadObj: cand.Output})

	needles := extractICESignature(crashOut)
	if len(needles) == 0 {
		needles = extractICESignature(buildOutput)
	}
	fmt.Fprintf(os.Stderr, "[ice-reduce] isolated TU=%s needles=%v\n", res.CulpritTU, needles)

	ext, drvName := ".c", "clang"
	lang := "c"
	if cand.IsCXX {
		ext, drvName, lang = ".cpp", "clang++", "cpp"
	}
	preSrcName := "standalone_tu" + ext
	preSrcPath := filepath.Join(scratchDir, preSrcName)
	badDrv := driverFor(o.BadTC, cand.IsCXX)

	preFlags := stripFlags(cand.FullArgs, stripMode|stripOutput|stripDep|stripLink|stripLTO, cand.CWD)
	preFlags = appendBeforeDashDash(preFlags, []string{"-Wno-error", "-fno-crash-diagnostics", "-E", "-o", preSrcPath})
	preEnv, preFlags := applySDKRoot(&toolchain{Spec: o.Spec, SDKRoot: o.BadTC.SDKRoot}, preFlags)
	if cand.IsCXX && filepath.Base(badDrv) == "clang" {
		preFlags = append([]string{"--driver-mode=g++"}, preFlags...)
	}
	if _, preErr := runToolInDirEnv(ctx, badDrv, preFlags, cand.CWD, append(preEnv, "TMPDIR="+probeTmp)); preErr != nil || !fileNonEmpty(preSrcPath) {
		if pre := cand.PreprocessedPath; pre != "" && fileNonEmpty(pre) {
			_ = copyFile(pre, preSrcPath, 0o644)
		} else if tmpSrc := findLatestTmpCrashSource(badWS.TmpDir); tmpSrc != "" {
			_ = copyFile(tmpSrc, preSrcPath, 0o644)
		}
	}
	if !fileNonEmpty(preSrcPath) {
		return res
	}
	res.PreSrcPath = preSrcPath
	res.PreSrcName = preSrcName
	if preBytes, err := os.ReadFile(preSrcPath); err == nil {
		fmt.Fprintf(os.Stderr, "[ice-reduce] preprocessed %s (%d bytes, %d lines)\n", preSrcName, len(preBytes), bytes.Count(preBytes, []byte{'\n'}))
	}

	selfExe := ""
	if o.Runner != nil && o.Runner.LMCBin != "" {
		selfExe = o.Runner.LMCBin
	} else if exe, exeErr := os.Executable(); exeErr == nil {
		selfExe = exe
	}
	selfExe, _ = filepath.Abs(selfExe)

	drop := append([]string{cand.Source}, cand.Sources...)
	baseFlags := stripFlags(cand.FullArgs, stripMode|stripOutput|stripDep|stripLink|stripInclude|stripSources|stripHost|stripLTO, cand.CWD, drop...)
	lvl := iceOptLevel(o.Profile)

	// Try IR-level reduction first for middle-end / backend ICEs.
	preoptIR := filepath.Join(scratchDir, "preopt.ll")
	irGenArgs := append(slices.Clone(baseFlags), "-Wno-error", "-Xclang", "-disable-llvm-passes", "-emit-llvm", "-S", "-fno-crash-diagnostics", preSrcPath, "-o", preoptIR)
	irGenEnv, irGenArgs := applySDKRoot(&toolchain{Spec: o.Spec, SDKRoot: o.BadTC.SDKRoot}, irGenArgs)
	if cand.IsCXX && filepath.Base(badDrv) == "clang" {
		irGenArgs = append([]string{"--driver-mode=g++"}, irGenArgs...)
	}
	if _, irErr := runToolInDirEnv(ctx, badDrv, irGenArgs, "", append(irGenEnv, "TMPDIR="+probeTmp)); irErr == nil && fileNonEmpty(preoptIR) {
		type irProbe struct {
			tool, displayCmd string
			args             []string
			isCodeGen        bool
		}
		var irProbes []irProbe
		if o.BadTC.Opt != "" && fileExists(o.BadTC.Opt) {
			irProbes = append(irProbes, irProbe{
				tool:       o.BadTC.Opt,
				args:       []string{lvl, "-disable-output", "{{INPUT}}"},
				displayCmd: "opt " + lvl + " -disable-output reduced.ll",
			})
		}
		if o.BadTC.LLC != "" && fileExists(o.BadTC.LLC) {
			llcArgs := []string{lvl}
			if o.Spec.TargetTriple != "" {
				llcArgs = append(llcArgs, "-mtriple="+o.Spec.TargetTriple)
			}
			llcArgs = append(llcArgs, "-o", os.DevNull, "{{INPUT}}")
			irProbes = append(irProbes, irProbe{
				tool:       o.BadTC.LLC,
				args:       llcArgs,
				displayCmd: "llc " + lvl + " reduced.ll",
				isCodeGen:  true,
			})
		}
		if o.BadTC.Clang != "" && fileExists(o.BadTC.Clang) {
			irClangFlags := append(irCompileFlags(o.Spec, o.Profile, o.BadTC), tuCodegenFlags(cand.FullArgs, cand.CWD)...)
			irClangFlags = append(irClangFlags, "-fno-crash-diagnostics", "-x", "ir", "-c", "{{INPUT}}", "-o", os.DevNull)
			irProbes = append(irProbes, irProbe{
				tool:       o.BadTC.Clang,
				args:       irClangFlags,
				displayCmd: "clang " + lvl + " -x ir -c reduced.ll",
			})
		}
		for _, p := range irProbes {
			spec := iceReduceSpec{
				BadTool:    p.tool,
				BadArgs:    p.args,
				BadEnv:     []string{"TMPDIR=" + probeTmp},
				Needles:    needles,
				TimeoutSec: 30,
			}
			if !evalICEReduceCheck(ctx, spec, preoptIR) {
				continue
			}
			res.IsCodeGenPass = p.isCodeGen
			res.StandaloneReproCmd = p.displayCmd
			irInput := preoptIR
			if p.tool == o.BadTC.Opt {
				bisectArgs := []string{lvl, "-opt-bisect-limit=-1", "-disable-output", preoptIR}
				bisectOut := runCmd(ctx, append([]string{o.BadTC.Opt}, bisectArgs...), "", mergeEnv(os.Environ(), []string{"TMPDIR=" + probeTmp}), 30*time.Second)
				if entries := parseBisectOutput(bisectOut.Output); len(entries) > 0 {
					last := entries[len(entries)-1]
					if last.Index > 0 && isValidOptPassName(last.PassName) {
						prepassIR := filepath.Join(scratchDir, "prepass.ll")
						preArgs := []string{lvl, fmt.Sprintf("-opt-bisect-limit=%d", last.Index-1), "-S", preoptIR, "-o", prepassIR}
						if preRun := runCmd(ctx, append([]string{o.BadTC.Opt}, preArgs...), "", mergeEnv(os.Environ(), []string{"TMPDIR=" + probeTmp}), 30*time.Second); preRun.Passed && fileNonEmpty(prepassIR) {
							passSpec := spec
							passSpec.BadArgs = []string{"-passes=" + last.PassName, "-disable-output", "{{INPUT}}"}
							if evalICEReduceCheck(ctx, passSpec, prepassIR) {
								spec = passSpec
								irInput = prepassIR
								res.CulpritPass = last.PassName
								res.StandaloneReproCmd = "opt -passes=" + last.PassName + " -disable-output reduced.ll"
							}
						}
					}
				}
			}
			outIR := filepath.Join(scratchDir, "reduced.ll")
			if o.BadTC.LLVMReduce != "" && fileExists(o.BadTC.LLVMReduce) && selfExe != "" {
				specPath := filepath.Join(scratchDir, "ice_ir_spec.json")
				scriptPath := filepath.Join(scratchDir, "interesting_ice.sh")
				scriptBody := fmt.Sprintf("#!/bin/sh\nexec %s reduce-ice-check -spec %s \"$1\"\n", shQuote(selfExe), shQuote(specPath))
				if writeJSONAtomic(specPath, spec) == nil && os.WriteFile(scriptPath, []byte(scriptBody), 0o755) == nil {
					if budget, ok := iceReductionBudget(ctx, o); ok {
						redCtx, cancel := context.WithTimeout(ctx, budget)
						cmd := exec.CommandContext(redCtx, o.BadTC.LLVMReduce, "-j", "1",
							"--test="+scriptPath, "-o", outIR, irInput)
						cmd.Dir = scratchDir
						setCmdProcessGroup(cmd)
						_ = cmd.Run()
						cancel()
					}
				}
			}
			if fileNonEmpty(outIR) && evalICEReduceCheck(ctx, spec, outIR) {
				res.ReducedIRPath = outIR
				if raw, rErr := os.ReadFile(outIR); rErr == nil {
					res.ReducedIR = inlineReducedIR(string(raw))
				}
				res.HasReducedIR = true
			} else {
				res.ReducedIRPath = irInput
				if raw, rErr := os.ReadFile(irInput); rErr == nil {
					res.ReducedIR = inlineReducedIR(string(raw))
				}
				res.HasReducedIR = true
			}
			return res
		}
	}

	// Frontend / driver ICE reduction via cvise.
	reducedBase := "reduced" + ext
	stdFlag := extractStdFlag(cand.FullArgs)

	type srcCand struct {
		badArgs, goodArgs []string
		badEnv, goodEnv   []string
		rawArgs           []string
		displayCmd        string
	}
	var srcCands []srcCand
	buildSrcCand := func(args, rawArgs []string, display string) srcCand {
		bEnv, bArgs := applySDKRoot(&toolchain{Spec: o.Spec, SDKRoot: o.BadTC.SDKRoot}, append(slices.Clone(args), "-fno-crash-diagnostics"))
		if cand.IsCXX && filepath.Base(badDrv) == "clang" {
			bArgs = append([]string{"--driver-mode=g++"}, bArgs...)
		}
		bEnv = append(bEnv, "TMPDIR="+probeTmp)
		var gArgs, gEnv []string
		if o.GoodTC != nil {
			gDrv := driverFor(o.GoodTC, cand.IsCXX)
			gEnv, gArgs = applySDKRoot(&toolchain{Spec: o.Spec, SDKRoot: o.GoodTC.SDKRoot}, append(slices.Clone(args), "-fno-crash-diagnostics"))
			if cand.IsCXX && filepath.Base(gDrv) == "clang" {
				gArgs = append([]string{"--driver-mode=g++"}, gArgs...)
			}
			gEnv = append(gEnv, "TMPDIR="+probeTmp)
		}
		return srcCand{badArgs: bArgs, goodArgs: gArgs, badEnv: bEnv, goodEnv: gEnv, rawArgs: slices.Clone(rawArgs), displayCmd: display}
	}

	var minArgs []string
	var minDisp []string
	if stdFlag != "" {
		minArgs = append(minArgs, stdFlag)
		minDisp = append(minDisp, stdFlag)
	}
	minArgs = append(minArgs, "-fsyntax-only", "-w", "{{INPUT}}")
	minDisp = append(minDisp, "-fsyntax-only", reducedBase)
	srcCands = append(srcCands, buildSrcCand(minArgs, minArgs, drvName+" "+joinFlags(minDisp)))

	portSyntaxArgs := append(slices.Clone(baseFlags), "-w", "-fsyntax-only", "{{INPUT}}")
	portDispArgs := append(slices.Clone(baseFlags), "-fsyntax-only", reducedBase)
	srcCands = append(srcCands, buildSrcCand(portSyntaxArgs, portSyntaxArgs, drvName+" "+joinFlags(portDispArgs)))

	fullCompileArgs := standaloneCompileArgs(cand, "{{INPUT}}", os.DevNull, false)
	fullRawArgs := standaloneCompileArgs(cand, "{{INPUT}}", os.DevNull, true)
	fullDispArgs := standaloneCompileArgs(cand, reducedBase, "reduced.o", true)
	srcCands = append(srcCands, buildSrcCand(fullCompileArgs, fullRawArgs, drvName+" "+joinFlags(fullDispArgs)))

	var chosenSpec iceReduceSpec
	var chosenRawArgs []string
	chosenDisplay := ""
	hasSrcSpec := false
	for _, sc := range srcCands {
		spec := iceReduceSpec{
			BadTool:    badDrv,
			BadArgs:    sc.badArgs,
			BadEnv:     sc.badEnv,
			Needles:    needles,
			TimeoutSec: 15,
		}
		badArgv := append([]string{spec.BadTool}, substICEInputArg(spec.BadArgs, preSrcPath)...)
		badOut := runCmd(ctx, badArgv, "", mergeEnv(os.Environ(), spec.BadEnv), 15*time.Second)
		if badOut.Passed || badOut.ExitCode == 124 || !matchesICESig(badOut.Output, spec.Needles) {
			continue
		}
		spec.DisallowErrors = !hasCompileError(badOut.Output)
		if o.GoodTC != nil {
			gDrv := driverFor(o.GoodTC, cand.IsCXX)
			goodArgv := append([]string{gDrv}, substICEInputArg(sc.goodArgs, preSrcPath)...)
			gOut := runCmd(ctx, goodArgv, "", mergeEnv(os.Environ(), sc.goodEnv), 30*time.Second)
			if gOut.Passed && gOut.ExitCode != 124 && !matchesICESig(gOut.Output, needles) {
				spec.GoodTool = gDrv
				spec.GoodArgs = sc.goodArgs
				spec.GoodEnv = sc.goodEnv
			}
		}
		chosenSpec, chosenRawArgs, chosenDisplay, hasSrcSpec = spec, sc.rawArgs, sc.displayCmd, true
		fmt.Fprintf(os.Stderr, "[ice-reduce] selected frontend repro (%s, disallow_errors=%v)\n", chosenDisplay, chosenSpec.DisallowErrors)
		break
	}
	if !hasSrcSpec {
		return res
	}
	res.StandaloneReproCmd = chosenDisplay
	res.ReducedSourceLang = lang

	jobs := o.Jobs
	if jobs <= 0 {
		jobs = runtime.NumCPU()
	}
	jobs = max(1, min(jobs, 8))

	trimStart := time.Now()
	trimmedPath := preTrimICESource(ctx, chosenSpec, preSrcPath, scratchDir, jobs)
	if preInfo, pErr := os.Stat(preSrcPath); pErr == nil {
		if trimInfo, tErr := os.Stat(trimmedPath); tErr == nil {
			preLines, trimLines := countFileLines(preSrcPath), countFileLines(trimmedPath)
			fmt.Fprintf(os.Stderr, "[ice-reduce] preTrim: %d -> %d bytes (%d -> %d lines) in %s\n",
				preInfo.Size(), trimInfo.Size(), preLines, trimLines, time.Since(trimStart).Round(time.Millisecond))
		}
	}

	if strings.TrimSpace(o.ICEOutDir) != "" {
		job := iceReduceJob{
			Platform:           o.Spec.ID,
			TargetTriple:       o.Spec.TargetTriple,
			IsCXX:              cand.IsCXX,
			Lang:               lang,
			BadSHA:             o.BadSHA,
			GoodSHA:            o.GoodSHA,
			UseGood:            chosenSpec.GoodTool != "",
			Args:               chosenRawArgs,
			Needles:            slices.Clone(chosenSpec.Needles),
			DisallowErrors:     chosenSpec.DisallowErrors,
			TimeoutSec:         chosenSpec.TimeoutSec,
			PreSrcFile:         preSrcName,
			ReducedFile:        reducedBase,
			StandaloneReproCmd: chosenDisplay,
		}
		if err := stageICEJob(o.ICEOutDir, job, preSrcPath, trimmedPath); err == nil {
			return res
		} else {
			fmt.Fprintf(os.Stderr, "[ice-reduce] warning: failed to stage deferred job (%v); falling back to inline\n", err)
		}
	}

	cviseBin := strings.TrimSpace(o.CViseBin)
	if cviseBin == "" {
		if p, pErr := exec.LookPath("cvise"); pErr == nil {
			cviseBin = p
		}
	}
	if cviseBin == "" {
		if trimmedPath != preSrcPath && fileNonEmpty(trimmedPath) && evalICEReduceCheck(ctx, chosenSpec, trimmedPath) {
			if raw, rErr := os.ReadFile(trimmedPath); rErr == nil {
				res.ReducedSourcePath = trimmedPath
				res.ReducedSourceName = reducedBase
				res.ReducedSource = inlineReducedSource(string(raw))
				res.HasReducedSource = true
			}
		}
		return res
	}

	budget, ok := iceReductionBudget(ctx, o)
	if !ok {
		return res
	}
	if candOut, ok := runCViseReduction(ctx, chosenSpec, preSrcPath, trimmedPath, reducedBase, scratchDir, cviseBin, budget, jobs); ok {
		if raw, rErr := os.ReadFile(candOut); rErr == nil {
			res.ReducedSourcePath = candOut
			res.ReducedSourceName = reducedBase
			res.ReducedSource = inlineReducedSource(string(raw))
			res.HasReducedSource = true
		}
	}
	return res
}

func stageICEJob(iceOutDir string, job iceReduceJob, preSrcPath, trimmedPath string) error {
	if err := os.MkdirAll(iceOutDir, 0o755); err != nil {
		return err
	}
	if err := copyFile(preSrcPath, filepath.Join(iceOutDir, job.PreSrcFile), 0o644); err != nil {
		return err
	}
	job.TrimmedFile = job.PreSrcFile
	if trimmedPath != "" && trimmedPath != preSrcPath && fileNonEmpty(trimmedPath) {
		trimmedName := "trimmed" + filepath.Ext(job.PreSrcFile)
		if err := copyFile(trimmedPath, filepath.Join(iceOutDir, trimmedName), 0o644); err == nil {
			job.TrimmedFile = trimmedName
		}
	}
	if err := writeJSONAtomic(filepath.Join(iceOutDir, "ice_job.json"), job); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "[ice-reduce] staged deferred cvise job -> %s (trimmed=%s)\n", iceOutDir, job.TrimmedFile)
	return nil
}

func runCViseReduction(ctx context.Context, spec iceReduceSpec, preSrcPath, startSrcPath, reducedBase, scratchDir, cviseBin string, budget time.Duration, jobs int) (string, bool) {
	if cviseBin == "" || budget <= 0 {
		return "", false
	}
	cviseDir := filepath.Join(scratchDir, "cvise")
	cviseTmp := filepath.Join(scratchDir, "cvise-tmp")
	if os.MkdirAll(cviseDir, 0o755) != nil || os.MkdirAll(cviseTmp, 0o755) != nil {
		return "", false
	}
	candOut := filepath.Join(cviseDir, reducedBase)
	if copyFile(startSrcPath, candOut, 0o644) != nil {
		return "", false
	}
	checkScript := filepath.Join(cviseDir, "check.sh")
	scriptBody := generateICECheckScript(spec, reducedBase)
	if os.WriteFile(checkScript, []byte(scriptBody), 0o755) != nil {
		return "", false
	}
	absCheckScript, _ := filepath.Abs(checkScript)

	fmt.Fprintf(os.Stderr, "[ice-reduce] running cvise (-n %d, budget %s)...\n", jobs, budget.Round(time.Second))
	cviseStart := time.Now()
	progW := &cviseProgressWriter{}
	redCtx, cancel := context.WithTimeout(ctx, budget)
	cmd := exec.CommandContext(redCtx, cviseBin, "-n", strconv.Itoa(jobs), absCheckScript, reducedBase)
	cmd.Dir = cviseDir
	cmd.Env = mergeEnv(os.Environ(), []string{"TMPDIR=" + cviseTmp})
	cmd.Stdout = progW
	cmd.Stderr = progW
	setCmdProcessGroup(cmd)
	_ = cmd.Run()
	cancel()
	if cInfo, cErr := os.Stat(candOut); cErr == nil {
		fmt.Fprintf(os.Stderr, "[ice-reduce] cvise finished in %s: %d bytes (%d lines)\n",
			time.Since(cviseStart).Round(time.Second), cInfo.Size(), countFileLines(candOut))
	}

	if fileNonEmpty(candOut) {
		if raw, rErr := os.ReadFile(candOut); rErr == nil {
			lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
			if countUnclosedBraces(lines) > 0 {
				polishCand := filepath.Join(scratchDir, "polish_cand"+filepath.Ext(reducedBase))
				closed := closeUnclosedBraces(ctx, spec, lines, polishCand)
				_ = os.Remove(polishCand)
				if len(closed) > len(lines) {
					_ = writeLinesCandidate(candOut, closed)
				}
			}
		}
	}

	if fileNonEmpty(candOut) && evalICEReduceCheck(ctx, spec, candOut) {
		candInfo, cErr := os.Stat(candOut)
		preInfo, pErr := os.Stat(preSrcPath)
		if cErr == nil && pErr == nil && (candInfo.Size() < preInfo.Size() || candInfo.Size() <= maxInlineReducedSourceBytes) {
			return candOut, true
		}
	}
	return "", false
}

func argsHaveTargetFlag(args []string) bool {
	for _, a := range args {
		if a == "-target" || strings.HasPrefix(a, "--target=") || strings.HasPrefix(a, "-target=") {
			return true
		}
	}
	return false
}

func buildDeferredICESpec(job iceReduceJob, hostSpec platformSpec, badTC, goodTC *toolchain, probeTmp string, addCrossTarget bool) iceReduceSpec {
	buildTCArgs := func(tc *toolchain) (string, []string, []string) {
		drv := driverFor(tc, job.IsCXX)
		args := slices.Clone(job.Args)
		if addCrossTarget && job.TargetTriple != "" && job.Platform != hostSpec.ID && !argsHaveTargetFlag(args) {
			args = append([]string{"--target=" + job.TargetTriple}, args...)
		}
		args = appendBeforeDashDash(args, []string{"-fno-crash-diagnostics"})
		env, args := applySDKRoot(&toolchain{Spec: hostSpec, SDKRoot: tc.SDKRoot}, args)
		if job.IsCXX && filepath.Base(drv) == "clang" {
			args = append([]string{"--driver-mode=g++"}, args...)
		}
		env = append(env, "TMPDIR="+probeTmp)
		return drv, args, env
	}

	badDrv, badArgs, badEnv := buildTCArgs(badTC)
	spec := iceReduceSpec{
		BadTool:        badDrv,
		BadArgs:        badArgs,
		BadEnv:         badEnv,
		Needles:        slices.Clone(job.Needles),
		DisallowErrors: job.DisallowErrors,
		TimeoutSec:     max(job.TimeoutSec, 15),
	}
	if goodTC != nil && job.UseGood {
		spec.GoodTool, spec.GoodArgs, spec.GoodEnv = buildTCArgs(goodTC)
	}
	return spec
}

func cmdReduceICE(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("reduce-ice", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jobPath := fs.String("job", "", "deferred ice_job.json path")
	incPath := fs.String("inc", "", "incident JSON path to update")
	badTCBin := fs.String("bad-tc", "", "failing LLVM bin dir")
	goodTCBin := fs.String("good-tc", "", "optional last-known-good LLVM bin dir")
	bundleDir := fs.String("bundle", "", "optional bundle dir to repackage reproducer archive")
	cviseFlag := fs.String("cvise", "", "optional cvise binary path")
	workFlag := fs.String("work", "", "optional scratch dir")
	timeout := fs.Duration("timeout", 180*time.Minute, "cvise reduction timeout")
	jobsFlag := fs.Int("jobs", 0, "parallel cvise jobs (0 = auto)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*jobPath) == "" || strings.TrimSpace(*incPath) == "" || strings.TrimSpace(*badTCBin) == "" {
		return errors.New("-job, -inc, and -bad-tc are required")
	}

	cviseBin := strings.TrimSpace(*cviseFlag)
	if cviseBin == "" {
		var err error
		cviseBin, err = exec.LookPath("cvise")
		if err != nil {
			return fmt.Errorf("cvise binary required: %w", err)
		}
	}

	var job iceReduceJob
	if err := readJSON(*jobPath, &job); err != nil {
		return fmt.Errorf("read job %s: %w", *jobPath, err)
	}
	var inc incident
	if err := readJSON(*incPath, &inc); err != nil {
		return fmt.Errorf("read incident %s: %w", *incPath, err)
	}

	badTC, err := resolveToolchain("", *badTCBin, "", "", "", "")
	if err != nil {
		return fmt.Errorf("bad toolchain: %w", err)
	}
	var goodTC *toolchain
	if strings.TrimSpace(*goodTCBin) != "" && job.UseGood {
		goodTC, err = resolveToolchain("", *goodTCBin, "", "", "", "")
		if err != nil {
			return fmt.Errorf("good toolchain: %w", err)
		}
	}

	workDir := strings.TrimSpace(*workFlag)
	if workDir == "" {
		tmp, err := os.MkdirTemp("", "lmc-reduce-ice-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		workDir = tmp
	} else if err := os.MkdirAll(workDir, 0o755); err != nil {
		return err
	}
	probeTmp := filepath.Join(workDir, "probe-tmp")
	if err := os.MkdirAll(probeTmp, 0o755); err != nil {
		return err
	}

	jobDir := filepath.Dir(*jobPath)
	preSrcPath := filepath.Join(jobDir, job.PreSrcFile)
	if !fileNonEmpty(preSrcPath) {
		return fmt.Errorf("missing preprocessed source %s", preSrcPath)
	}
	trimmedPath := preSrcPath
	if job.TrimmedFile != "" {
		cand := filepath.Join(jobDir, job.TrimmedFile)
		if fileNonEmpty(cand) {
			trimmedPath = cand
		}
	}

	trySources := []string{trimmedPath}
	if trimmedPath != preSrcPath {
		trySources = append(trySources, preSrcPath)
	}
	crossModes := []bool{false}
	if job.TargetTriple != "" && job.Platform != badTC.Spec.ID {
		crossModes = []bool{true, false}
	}

	var chosenSpec iceReduceSpec
	var startPath string
	reproduced := false
	for _, cross := range crossModes {
		spec := buildDeferredICESpec(job, badTC.Spec, badTC, goodTC, probeTmp, cross)
		for _, src := range trySources {
			if evalICEReduceCheck(ctx, spec, src) {
				chosenSpec, startPath, reproduced = spec, src, true
				break
			}
		}
		if reproduced {
			break
		}
		if spec.GoodTool != "" {
			specNoGood := spec
			specNoGood.GoodTool, specNoGood.GoodArgs, specNoGood.GoodEnv = "", nil, nil
			for _, src := range trySources {
				if evalICEReduceCheck(ctx, specNoGood, src) {
					chosenSpec, startPath, reproduced = specNoGood, src, true
					break
				}
			}
			if reproduced {
				break
			}
		}
	}
	if !reproduced {
		fmt.Fprintf(stderr, "[ice-reduce] candidate did not reproduce on this runner; keeping original incident\n")
		return nil
	}

	jobs := *jobsFlag
	if jobs <= 0 {
		jobs = runtime.NumCPU()
	}
	jobs = max(1, min(jobs, 8))

	ext := cmp.Or(filepath.Ext(preSrcPath), ".cpp")
	reducedBase := cmp.Or(job.ReducedFile, "reduced"+ext)
	outPath, ok := runCViseReduction(ctx, chosenSpec, preSrcPath, startPath, reducedBase, workDir, cviseBin, *timeout, jobs)
	if !ok {
		fmt.Fprintf(stderr, "[ice-reduce] cvise did not produce a smaller valid reproducer; keeping original incident\n")
		return nil
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		return err
	}

	inc.ReducedSource = inlineReducedSource(string(raw))
	inc.ReducedSourceLang = cmp.Or(job.Lang, inc.ReducedSourceLang)
	inc.HasReducedSource = true
	inc.StandaloneReproCmd = cmp.Or(inc.StandaloneReproCmd, job.StandaloneReproCmd)
	inc.UpdatedAt = time.Now().UTC()
	if err := writeJSONAtomic(*incPath, &inc); err != nil {
		return err
	}
	if strings.TrimSpace(*bundleDir) != "" {
		iceRed := iceReduceResult{
			PreSrcPath:        preSrcPath,
			PreSrcName:        job.PreSrcFile,
			ReducedSourcePath: outPath,
			ReducedSourceName: reducedBase,
		}
		if _, err := packageICEBundle(ctx, &inc, *bundleDir, iceRed); err != nil {
			return fmt.Errorf("repackage ICE bundle: %w", err)
		}
	}
	fmt.Fprintf(stdout, "reduce-ice: %s -> %d bytes (%d lines)\n", inc.ID, len(raw), bytes.Count(raw, []byte{'\n'}))
	return nil
}

type cviseProgressWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	lines int
}

func (w *cviseProgressWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		data := w.buf.Bytes()
		nl := bytes.IndexByte(data, '\n')
		if nl < 0 {
			break
		}
		line := strings.TrimSpace(string(data[:nl]))
		w.buf.Next(nl + 1)
		if line == "" || w.lines >= 1000 {
			continue
		}
		if strings.Contains(line, "===") || strings.Contains(line, "bytes)") ||
			strings.Contains(line, "Runtime:") || strings.Contains(line, "CRITICAL") ||
			strings.Contains(line, "ERROR") {
			w.lines++
			fmt.Fprintf(os.Stderr, "[cvise] %s\n", line)
		}
	}
	return len(p), nil
}

func countFileLines(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return bytes.Count(b, []byte{'\n'})
}

func isShellIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
		if i == 0 && c >= '0' && c <= '9' {
			return false
		}
	}
	return true
}

func generateICECheckScript(spec iceReduceSpec, candName string) string {
	const candPlaceholder = "__ICE_CAND_PLACEHOLDER__"
	const icePattern = "PLEASE submit a bug report|unable to execute command: Aborted|unable to execute command: Segmentation fault|unable to execute command: Bus error|clang frontend command failed with exit code|LLVM ERROR:|fatal error: error in backend:|UNREACHABLE executed at "
	formatArgs := func(raw []string) string {
		args := substICEInputArg(raw, candPlaceholder)
		parts := make([]string, 0, len(args))
		for _, a := range args {
			if a == candPlaceholder {
				parts = append(parts, `"$cand"`)
			} else {
				parts = append(parts, shQuote(a))
			}
		}
		return strings.Join(parts, " ")
	}
	writeExports := func(b *strings.Builder, env []string) {
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok && isShellIdent(k) {
				fmt.Fprintf(b, "export %s=%s\n", k, shQuote(v))
			}
		}
	}
	to := max(spec.TimeoutSec, 15)

	var b strings.Builder
	b.WriteString("#!/bin/sh\nset -u\n")
	fmt.Fprintf(&b, "cand=\"${1:-%s}\"\n", candName)
	b.WriteString("out=\"$(mktemp \"${TMPDIR:-/tmp}/icechk.XXXXXX\")\"\n")
	b.WriteString("trap 'rm -f \"$out\"' EXIT HUP INT TERM\n")
	b.WriteString("TIMEOUT_BIN=\"\"\n")
	b.WriteString("if command -v timeout >/dev/null 2>&1; then\n")
	b.WriteString("  TIMEOUT_BIN=\"timeout\"\n")
	b.WriteString("fi\n")

	writeExports(&b, spec.BadEnv)
	badCmd := shQuote(spec.BadTool) + " " + formatArgs(spec.BadArgs)
	b.WriteString("rc=0\n")
	b.WriteString("if [ -n \"$TIMEOUT_BIN\" ]; then\n")
	fmt.Fprintf(&b, "  \"$TIMEOUT_BIN\" %d %s >\"$out\" 2>&1 || rc=$?\n", to, badCmd)
	b.WriteString("else\n")
	fmt.Fprintf(&b, "  %s >\"$out\" 2>&1 || rc=$?\n", badCmd)
	b.WriteString("fi\n")
	b.WriteString("if [ \"$rc\" -eq 0 ] || [ \"$rc\" -eq 124 ]; then\n  exit 1\nfi\n")
	fmt.Fprintf(&b, "grep -Eq %s \"$out\" || exit 1\n", shQuote(icePattern))
	for _, n := range spec.Needles {
		if n != "" {
			fmt.Fprintf(&b, "grep -Fq -- %s \"$out\" || exit 1\n", shQuote(n))
		}
	}
	if spec.DisallowErrors {
		b.WriteString("if grep -Eq ':[0-9]+: (fatal )?error:' \"$out\"; then\n  exit 1\nfi\n")
	}

	if spec.GoodTool != "" {
		writeExports(&b, spec.GoodEnv)
		goodCmd := shQuote(spec.GoodTool) + " " + formatArgs(spec.GoodArgs)
		b.WriteString("grc=0\n")
		b.WriteString("if [ -n \"$TIMEOUT_BIN\" ]; then\n")
		fmt.Fprintf(&b, "  \"$TIMEOUT_BIN\" %d %s >\"$out\" 2>&1 || grc=$?\n", to, goodCmd)
		b.WriteString("else\n")
		fmt.Fprintf(&b, "  %s >\"$out\" 2>&1 || grc=$?\n", goodCmd)
		b.WriteString("fi\n")
		b.WriteString("if [ \"$grc\" -ne 0 ]; then\n  exit 1\nfi\n")
		fmt.Fprintf(&b, "if grep -Eq %s \"$out\"; then\n  exit 1\nfi\n", shQuote(icePattern))
	}
	b.WriteString("exit 0\n")
	return b.String()
}

func scanBraceLine(l string, depth int, inBlockComment bool) (int, bool) {
	trimmed := strings.TrimSpace(l)
	if !inBlockComment && strings.HasPrefix(trimmed, "#") {
		return depth, false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if inBlockComment {
			if c == '*' && i+1 < len(l) && l[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(l) {
			if l[i+1] == '/' {
				break
			}
			if l[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
		}
		if c == '"' || c == '\'' {
			q := c
			i++
			for i < len(l) {
				if l[i] == '\\' {
					i += 2
					continue
				}
				if l[i] == q {
					break
				}
				i++
			}
			continue
		}
		if c == '{' {
			depth++
		} else if c == '}' && depth > 0 {
			depth--
		}
	}
	return depth, inBlockComment
}

func countUnclosedBraces(lines []string) int {
	depth := 0
	inBlockComment := false
	for _, l := range lines {
		depth, inBlockComment = scanBraceLine(l, depth, inBlockComment)
	}
	return depth
}

func closeUnclosedBraces(ctx context.Context, spec iceReduceSpec, lines []string, candPath string) []string {
	depth := countUnclosedBraces(lines)
	if depth <= 0 || ctx.Err() != nil {
		return lines
	}
	makeClosed := func(withSemi bool) []string {
		out := slices.Clone(lines)
		if withSemi {
			out = append(out, ";")
		}
		for range depth {
			out = append(out, "}")
		}
		return out
	}
	for _, withSemi := range []bool{false, true} {
		cand := makeClosed(withSemi)
		if writeLinesCandidate(candPath, cand) == nil && evalICEReduceCheck(ctx, spec, candPath) {
			return cand
		}
	}
	return lines
}

func splitTopLevelBlocks(lines []string) [][]string {
	var blocks [][]string
	cur := make([]string, 0, 32)
	depth := 0
	inBlockComment := false

	for _, l := range lines {
		cur = append(cur, l)
		trimmed := strings.TrimSpace(l)
		if !inBlockComment && strings.HasPrefix(trimmed, "#") {
			if depth == 0 && len(cur) > 0 {
				blocks = append(blocks, cur)
				cur = make([]string, 0, 32)
			}
			continue
		}
		depth, inBlockComment = scanBraceLine(l, depth, inBlockComment)
		if !inBlockComment && depth == 0 && len(cur) > 0 {
			if strings.HasSuffix(trimmed, ";") || strings.HasSuffix(trimmed, "}") {
				blocks = append(blocks, cur)
				cur = make([]string, 0, 32)
			}
		}
	}
	if len(cur) > 0 {
		blocks = append(blocks, cur)
	}
	const maxBlocks = 256
	if len(blocks) <= maxBlocks {
		return blocks
	}
	// Keep the last block (crash site) unmerged and coalesce earlier blocks to <= maxBlocks.
	last := blocks[len(blocks)-1]
	head := blocks[:len(blocks)-1]
	targetHead := maxBlocks - 1
	totalHeadLines := 0
	for _, b := range head {
		totalHeadLines += len(b)
	}
	targetLinesPerBlock := max(1, totalHeadLines/targetHead)
	merged := make([][]string, 0, maxBlocks)
	var acc []string
	for idx, b := range head {
		acc = append(acc, b...)
		remBlocks := len(head) - idx - 1
		remSlots := targetHead - len(merged) - 1
		if len(acc) >= targetLinesPerBlock || remBlocks <= remSlots {
			merged = append(merged, acc)
			acc = nil
		}
	}
	if len(acc) > 0 {
		merged = append(merged, acc)
	}
	merged = append(merged, last)
	return merged
}

func writeLinesCandidate(path string, lines []string) error {
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func flattenBlocks(blocks [][]string, skip func(idx int) bool) []string {
	var out []string
	for i, b := range blocks {
		if skip != nil && skip(i) {
			continue
		}
		out = append(out, b...)
	}
	return out
}

func preTrimICESource(ctx context.Context, spec iceReduceSpec, srcPath, scratchDir string, jobs int) string {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return srcPath
	}
	lines := strings.Split(string(raw), "\n")
	origLines := len(lines)
	if origLines <= 200 {
		return srcPath
	}
	trimCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()

	jobs = max(1, min(jobs, 8))
	ext := filepath.Ext(srcPath)
	candPaths := make([]string, jobs)
	for w := range jobs {
		p := filepath.Join(scratchDir, fmt.Sprintf("trim_cand_%d%s", w, ext))
		candPaths[w] = p
		defer os.Remove(p)
	}
	candPath := candPaths[0]

	// Phase 1: Binary-search prefix truncation (drops trailing unparsed declarations/headers).
	lo, hi := 1, len(lines)
	for lo < hi && trimCtx.Err() == nil {
		mid := lo + (hi-lo)/2
		if writeLinesCandidate(candPath, lines[:mid]) != nil {
			break
		}
		if evalICEReduceCheck(trimCtx, spec, candPath) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	if hi < len(lines) {
		lines = slices.Clone(lines[:hi])
	}
	lines = closeUnclosedBraces(trimCtx, spec, lines, candPath)

	// Phase 2: Strip preprocessor linemarkers and blank lines in 1 probe.
	if trimCtx.Err() == nil {
		stripped := make([]string, 0, len(lines))
		for _, l := range lines {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "# ") || strings.HasPrefix(t, "#line ") {
				continue
			}
			stripped = append(stripped, l)
		}
		if len(stripped) > 0 && len(stripped) < len(lines) {
			if writeLinesCandidate(candPath, stripped) == nil && evalICEReduceCheck(trimCtx, spec, candPath) {
				lines = stripped
			}
		}
	}

	// Phase 3: Parallel top-level { ... } block ddmin.
	blocks := splitTopLevelBlocks(lines)
	if len(blocks) >= 4 && trimCtx.Err() == nil {
		var probes atomic.Int32
		const maxBlockProbes = 280
		n := 2
		for len(blocks) >= 2 && probes.Load() < maxBlockProbes && trimCtx.Err() == nil {
			chunkSize := max(1, len(blocks)/n)
			type sliceRange struct{ start, end int }
			var sliceList []sliceRange
			for start := 0; start < len(blocks); start += chunkSize {
				end := min(len(blocks), start+chunkSize)
				if start == 0 && end == len(blocks) {
					continue
				}
				sliceList = append(sliceList, sliceRange{start, end})
			}
			if len(sliceList) == 0 {
				break
			}
			removable := make([]bool, len(sliceList))
			var nextIdx atomic.Int32
			var wg sync.WaitGroup
			workers := min(jobs, len(sliceList))
			for w := range workers {
				wg.Add(1)
				go func(workerID int) {
					defer wg.Done()
					cPath := candPaths[workerID]
					for {
						idx := int(nextIdx.Add(1) - 1)
						if idx >= len(sliceList) || trimCtx.Err() != nil {
							return
						}
						if probes.Add(1) > maxBlockProbes {
							return
						}
						sr := sliceList[idx]
						flat := flattenBlocks(blocks, func(bIdx int) bool {
							return bIdx >= sr.start && bIdx < sr.end
						})
						if len(flat) == 0 || writeLinesCandidate(cPath, flat) != nil {
							continue
						}
						if evalICEReduceCheck(trimCtx, spec, cPath) {
							removable[idx] = true
						}
					}
				}(w)
			}
			wg.Wait()

			var remSlices []sliceRange
			for idx, ok := range removable {
				if ok {
					remSlices = append(remSlices, sliceList[idx])
				}
			}
			if len(remSlices) == 0 {
				if n >= len(blocks) {
					break
				}
				n = min(len(blocks), n*2)
				continue
			}

			applyDrop := func(drops []sliceRange) bool {
				if len(drops) == 0 || probes.Load() >= maxBlockProbes || trimCtx.Err() != nil {
					return false
				}
				probes.Add(1)
				isDropped := func(bIdx int) bool {
					for _, d := range drops {
						if bIdx >= d.start && bIdx < d.end {
							return true
						}
					}
					return false
				}
				flat := flattenBlocks(blocks, isDropped)
				if len(flat) == 0 || writeLinesCandidate(candPath, flat) != nil {
					return false
				}
				if !evalICEReduceCheck(trimCtx, spec, candPath) {
					return false
				}
				kept := make([][]string, 0, len(blocks))
				for i, b := range blocks {
					if !isDropped(i) {
						kept = append(kept, b)
					}
				}
				blocks = kept
				return true
			}

			applied := false
			if len(remSlices) > 1 {
				applied = applyDrop(remSlices)
				if !applied && len(remSlices) >= 4 {
					applied = applyDrop(remSlices[:len(remSlices)/2])
				}
			}
			if !applied {
				// Single slice already verified removable above.
				sr := remSlices[0]
				kept := make([][]string, 0, len(blocks)-(sr.end-sr.start))
				for i, b := range blocks {
					if i < sr.start || i >= sr.end {
						kept = append(kept, b)
					}
				}
				blocks = kept
			}
			if n > len(blocks) {
				n = max(2, len(blocks))
			}
		}
		if flat := flattenBlocks(blocks, nil); len(flat) > 0 && len(flat) < len(lines) {
			lines = flat
		}
	}

	if len(lines) >= origLines {
		return srcPath
	}
	outPath := filepath.Join(scratchDir, "pretrimmed"+ext)
	if writeLinesCandidate(outPath, lines) != nil {
		return srcPath
	}
	return outPath
}
