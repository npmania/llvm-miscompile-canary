package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultRepo       = "npmania/llvm-miscompile-canary"
	defaultAPIBase    = "https://api.github.com"
	defaultSiteURL    = "https://llvm-miscompile-canary.glendalab.com"
	siteDomain        = "llvm-miscompile-canary.glendalab.com"
	maxIssueBodyBytes = 60000
	labelBuildFail    = "build-fail"
	labelCompilerICE  = "compiler-ice"
)

type rxRepl struct {
	re   *regexp.Regexp
	repl string
}

var (
	reMDGHLink     = regexp.MustCompile(`(?i)\[([^\]\n]*)\]\(\s*(?:https?://)?(?:www\.)?github\.com/(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(?:issues|pull|discussions|commits?)/([^\s)]*)|llvm/[^\s)]*)\s*\)`)
	reGHCommitURL  = regexp.MustCompile(`(?i)(?:https?://)?(?:www\.)?github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/commits?/([0-9a-fA-F]{7,40})[^\s)>\]]*`)
	reGHBlockURL   = regexp.MustCompile(`(?i)(?:https?://)?(?:www\.)?github\.com/(?:llvm/[^\s)>\]]*|[A-Za-z0-9_.-]*/?llvm-project[^\s)>\]]*|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(?:issues|pull|discussions)/[^\s)>\]]*)`)
	reRepoSHA      = regexp.MustCompile(`[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@([0-9a-fA-F]{7,40})`)
	reRepoNum      = regexp.MustCompile(`[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d+`)
	rePRParen      = regexp.MustCompile(`[ \t]*\(\s*#\d+\s*\)`)
	reGHNum        = regexp.MustCompile(`(?i)\bGH-\d+`)
	reHandleAt     = regexp.MustCompile(`@+([A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)?)`)
	reHex40        = regexp.MustCompile("(?i)(^|[^0-9a-zA-Z/_-])([0-9a-f]{40})($|[^0-9a-zA-Z/_-])")
	reHexSHA       = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)
	reDedupMarker  = regexp.MustCompile(`<!--\s*lmc-dedup-key:\s*([^\s>]+)\s*-->`)
	reMetaDefLine  = regexp.MustCompile(`^!(\d+)\s*=\s*(.*)$`)
	reSummaryLine  = regexp.MustCompile(`^\^\d+\s*=`)
	reDebugMetaRHS = regexp.MustCompile(`^(?:distinct\s+)?!(?:DI|GenericDI)`)
	reInlineMeta   = regexp.MustCompile(`(?:\s*,\s*|\s+)!(?:dbg|DIAssignID|prof|callees|heapallocsite|srcloc)\s+!\d+\b`)
	reMetaRef      = regexp.MustCompile(`!(\d+)\b`)
	reAttrToken    = regexp.MustCompile(` #\d+\b`)
	reLLUBIExits   = regexp.MustCompile(`before_exit=(-?\d+)\s+after_exit=(-?\d+)`)
	reOptPassName  = regexp.MustCompile(`^[a-z][a-z0-9-]+$`)

	prosePre   = []rxRepl{{regexp.MustCompile(`(?i)&#(?:0*64|x0*40);?`), "@"}, {regexp.MustCompile(`(?i)&#(?:0*35|x0*23);?`), "#"}}
	prosePost  = []rxRepl{{reGHBlockURL, ""}, {reRepoNum, ""}, {regexp.MustCompile(`(?i)llvm/llvm-project`), "llvm-project"}, {rePRParen, ""}, {reGHNum, ""}, {regexp.MustCompile(`(^|[^\w&])#(\d+)`), "${1}${2}"}, {regexp.MustCompile(`([A-Za-z0-9])@+([A-Za-z0-9_-]+)`), "${1}[at]${2}"}, {reHandleAt, "${1}"}}
	proseClean = []rxRepl{{regexp.MustCompile("``([0-9a-f]{7,12})``"), "`$1`"}, {regexp.MustCompile(`[ \t]*\(\s*\)|<\s*>`), ""}, {regexp.MustCompile(`([^\s\n])[ \t]{2,}`), "${1} "}}
)

func pick(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func hexSHA(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "`\"'")
	if !reHexSHA.MatchString(s) {
		return ""
	}
	return shortSHA(strings.ToLower(s))
}

func tickSHA(s string) string {
	if h := hexSHA(s); h != "" {
		return "`" + h + "`"
	}
	return ""
}

func llvmCommitURL(sha string) string {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(sha), "`\"'"))
	if !reHexSHA.MatchString(s) {
		return ""
	}
	return "https://github.com/llvm/llvm-project/commit/" + s
}

func llvmCompareURL(good, bad string) string {
	g := strings.ToLower(strings.Trim(strings.TrimSpace(good), "`\"'"))
	b := strings.ToLower(strings.Trim(strings.TrimSpace(bad), "`\"'"))
	if !reHexSHA.MatchString(g) || !reHexSHA.MatchString(b) {
		return ""
	}
	return "https://github.com/llvm/llvm-project/compare/" + g + "..." + b
}

func sortedUnique(xs []string) []string { slices.Sort(xs); return slices.Compact(xs) }

func sanitizeText(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "```", "'''")
	for range 4 {
		next := s
		for _, r := range prosePre {
			next = r.re.ReplaceAllString(next, r.repl)
		}
		next = reMDGHLink.ReplaceAllStringFunc(next, func(m string) string {
			sub := reMDGHLink.FindStringSubmatch(m)
			if sha := hexSHA(sub[2]); sha != "" {
				return "`" + sha + "`"
			}
			lbl := strings.TrimSpace(sub[1])
			low := strings.ToLower(lbl)
			return pick(lbl != "" && !strings.Contains(low, "llvm/llvm-project") && !strings.Contains(low, "github.com"), lbl, "")
		})
		next = reGHCommitURL.ReplaceAllStringFunc(next, func(m string) string { return tickSHA(reGHCommitURL.FindStringSubmatch(m)[1]) })
		next = reRepoSHA.ReplaceAllStringFunc(next, func(m string) string { return tickSHA(reRepoSHA.FindStringSubmatch(m)[1]) })
		for _, r := range prosePost {
			next = r.re.ReplaceAllString(next, r.repl)
		}
		next = reHex40.ReplaceAllStringFunc(next, func(m string) string {
			sub := reHex40.FindStringSubmatch(m)
			return sub[1] + tickSHA(sub[2]) + sub[3]
		})
		for _, r := range proseClean {
			next = r.re.ReplaceAllString(next, r.repl)
		}
		lines := strings.Split(next, "\n")
		for i, l := range lines {
			lines[i] = strings.TrimRight(l, " \t")
		}
		if next = strings.Join(lines, "\n"); next == s {
			break
		}
		s = next
	}
	return s
}

func sanitizeCode(s string) string {
	for range 4 {
		next := reGHCommitURL.ReplaceAllStringFunc(s, func(m string) string { return hexSHA(reGHCommitURL.FindStringSubmatch(m)[1]) })
		next = reRepoSHA.ReplaceAllStringFunc(next, func(m string) string { return hexSHA(reRepoSHA.FindStringSubmatch(m)[1]) })
		if next = reGHNum.ReplaceAllString(reRepoNum.ReplaceAllString(reGHBlockURL.ReplaceAllString(next, ""), ""), ""); next == s {
			break
		}
		s = next
	}
	return s
}

func parseFence(line string, closing bool) (byte, int, bool) {
	line = strings.TrimRight(line, "\r")
	trim := strings.TrimLeft(line, " ")
	if len(line)-len(trim) >= 4 || len(trim) < 3 || (trim[0] != '`' && trim[0] != '~') {
		return 0, 0, false
	}
	ch, n := trim[0], 0
	for n < len(trim) && trim[n] == ch {
		n++
	}
	rest := trim[n:]
	return ch, n, n >= 3 && ((closing && strings.TrimSpace(rest) == "") || (!closing && (ch != '`' || !strings.ContainsRune(rest, '`'))))
}

func checkNoCrossRefs(s string) error {
	if strings.Contains(strings.ToLower(s), "github.com/llvm/") {
		return errors.New("disallowed github.com/llvm URL")
	}
	for _, re := range []*regexp.Regexp{reRepoNum, reRepoSHA, reGHNum} {
		if m := re.FindString(s); m != "" {
			return fmt.Errorf("disallowed cross-reference: %q", m)
		}
	}
	lines := strings.Split(s, "\n")
	for i := 0; i < len(lines); i++ {
		if ch, n, ok := parseFence(lines[i], false); ok {
			if j := slices.IndexFunc(lines[i+1:], func(l string) bool { c, m, ok := parseFence(l, true); return ok && c == ch && m >= n }); j >= 0 {
				i += j + 1
				continue
			}
		}
		if m := rePRParen.FindString(lines[i]); m != "" {
			return fmt.Errorf("disallowed (#N) PR trailer: %q", m)
		}
		if m := reHandleAt.FindString(lines[i]); m != "" {
			return fmt.Errorf("disallowed @mention: %q", m)
		}
	}
	return nil
}

func cleanIR(ir string) string        { return stripIR(ir, false) }
func cleanIRForDiff(ir string) string { return stripIR(ir, true) }

func splitIRComment(line string) (string, string) {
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
				return line[:i], line[i:]
			}
		}
	}
	return line, ""
}

func transformIRCode(line string, fn func(string) string) string {
	code, comment := splitIRComment(line)
	var b strings.Builder
	segStart := 0
	for i := 0; i < len(code); i++ {
		if code[i] != '"' {
			continue
		}
		if i > segStart {
			b.WriteString(fn(code[segStart:i]))
		}
		j := i + 1
		for j < len(code) {
			if code[j] == '\\' && j+1 < len(code) {
				j += 2
				continue
			}
			if code[j] == '"' {
				j++
				break
			}
			j++
		}
		b.WriteString(code[i:j])
		segStart = j
		i = j - 1
	}
	if segStart < len(code) {
		b.WriteString(fn(code[segStart:]))
	}
	b.WriteString(comment)
	return b.String()
}

func extractIRMetaRefs(s string) []string {
	var refs []string
	transformIRCode(s, func(seg string) string {
		for _, m := range reMetaRef.FindAllStringSubmatch(seg, -1) {
			refs = append(refs, m[1])
		}
		return seg
	})
	return refs
}

func stripTupleMetaIDs(line string, drop map[string]bool) string {
	if len(drop) == 0 {
		return line
	}
	code, comment := splitIRComment(line)
	eq := strings.IndexByte(code, '=')
	if eq < 0 {
		return line
	}
	rhsTrim := strings.TrimSpace(code[eq+1:])
	rest := rhsTrim
	if cut, ok := strings.CutPrefix(rest, "distinct"); ok && len(cut) > 0 && (cut[0] == ' ' || cut[0] == '\t') {
		rest = strings.TrimLeft(cut, " \t")
	}
	if !strings.HasPrefix(rest, "!{") || !strings.HasSuffix(rhsTrim, "}") {
		return line
	}
	openBrace := strings.IndexByte(rhsTrim, '{')
	closeBrace := len(rhsTrim) - 1
	inner := rhsTrim[openBrace+1 : closeBrace]

	var items []string
	inQuote, depth, start := false, 0, 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inQuote {
			if c == '\\' && i+1 < len(inner) {
				i++
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '{', '(', '[':
			depth++
		case '}', ')', ']':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				items = append(items, inner[start:i])
				start = i + 1
			}
		}
	}
	items = append(items, inner[start:])

	var kept []string
	changed := false
	for _, it := range items {
		t := strings.TrimSpace(it)
		if id, ok := strings.CutPrefix(t, "!"); ok && drop[id] {
			changed = true
			continue
		}
		if t != "" {
			kept = append(kept, t)
		}
	}
	if !changed {
		return line
	}
	return code[:eq+1] + " " + rhsTrim[:openBrace+1] + strings.Join(kept, ", ") + "}" + comment
}

func stripIR(ir string, forDiff bool) string {
	ir = strings.ReplaceAll(ir, "\r\n", "\n")
	if strings.TrimSpace(ir) == "" {
		return ""
	}
	dropBase := []string{"; ModuleID =", "source_filename =", "!llvm.dbg.", "!llvm.ident", "!llvm.commandline", "#dbg_", "call void @llvm.dbg.", "tail call void @llvm.dbg.", "musttail call void @llvm.dbg.", "notail call void @llvm.dbg."}
	dropDiff := []string{"target datalayout =", "target triple =", "declare ", "; Function Attrs:", "attributes #", "!llvm.module.flags"}
	hasPref := func(s string, ps []string) bool {
		return slices.ContainsFunc(ps, func(p string) bool { return strings.HasPrefix(s, p) })
	}

	type irLine struct {
		text string
		id   string
		isDI bool
		drop bool
	}
	rawLines := strings.Split(ir, "\n")
	parsed := make([]irLine, len(rawLines))
	metaIdx := make(map[string]int)
	diIDs := make(map[string]bool)

	for i, raw := range rawLines {
		line := strings.TrimRight(raw, " \t\r")
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if hasPref(trim, dropBase) || reSummaryLine.MatchString(trim) || (forDiff && hasPref(trim, dropDiff)) {
			parsed[i].drop = true
			continue
		}
		if m := reMetaDefLine.FindStringSubmatch(trim); len(m) == 3 {
			id, rhs := m[1], strings.TrimSpace(m[2])
			isDI := reDebugMetaRHS.MatchString(rhs)
			parsed[i] = irLine{text: line, id: id, isDI: isDI, drop: isDI}
			metaIdx[id] = i
			if isDI {
				diIDs[id] = true
			}
			continue
		}
		if !strings.HasPrefix(trim, ";") {
			line = transformIRCode(line, func(seg string) string {
				seg = reInlineMeta.ReplaceAllString(seg, "")
				if forDiff {
					seg = reAttrToken.ReplaceAllString(seg, "")
				}
				return seg
			})
			line = strings.TrimRight(line, " \t")
		}
		parsed[i].text = line
	}

	for i := range parsed {
		if !parsed[i].drop && !parsed[i].isDI && (parsed[i].id != "" || strings.HasPrefix(strings.TrimSpace(parsed[i].text), "!")) {
			parsed[i].text = stripTupleMetaIDs(parsed[i].text, diIDs)
		}
	}

	var queue []string
	for _, pl := range parsed {
		if pl.drop || pl.id != "" || strings.TrimSpace(pl.text) == "" {
			continue
		}
		queue = append(queue, extractIRMetaRefs(pl.text)...)
	}
	keepMeta := make(map[string]bool)
	for head := 0; head < len(queue); head++ {
		id := queue[head]
		if keepMeta[id] {
			continue
		}
		idx, ok := metaIdx[id]
		if !ok || parsed[idx].drop || parsed[idx].isDI {
			continue
		}
		keepMeta[id] = true
		if _, rhs, ok := strings.Cut(parsed[idx].text, "="); ok {
			queue = append(queue, extractIRMetaRefs(rhs)...)
		}
	}

	var out []string
	prevBlank := true
	for _, pl := range parsed {
		if pl.drop || (pl.id != "" && !keepMeta[pl.id]) {
			continue
		}
		if strings.TrimSpace(pl.text) == "" {
			if !prevBlank {
				prevBlank, out = true, append(out, "")
			}
			continue
		}
		prevBlank, out = false, append(out, pl.text)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return strings.Join(out, "\n")
}

func isValidOptPassName(pass string) bool {
	p := strings.TrimSpace(pass)
	return p != "frontend-irgen" && p != "inliner-ml-advisor-release" && reOptPassName.MatchString(p)
}

func hasNonInlinedReducedIR(inc *incident) bool {
	if inc == nil || inlineReducedIR(inc.ReducedIR) != "" || !isSafeHTTPURL(inc.BundleURL) {
		return false
	}
	if inc.isBuildFail() {
		return inc.HasReducedIR
	}
	if inc.HasReducedIR {
		return true
	}
	return strings.TrimSpace(inc.ReducedIR) != "" &&
		!strings.Contains(inc.ReducedIR, "...[truncated]") &&
		!strings.Contains(inc.ReducedIR, "; ... [truncated]")
}

func inlineReducedSource(raw string) string {
	raw = strings.ReplaceAll(strings.TrimSpace(raw), "\r\n", "\n")
	if raw == "" || strings.Contains(raw, "...[truncated]") || strings.Contains(raw, "; ... [truncated]") {
		return ""
	}
	src := sanitizeCode(raw)
	if src == "" || len(src) > maxInlineReducedSourceBytes {
		return ""
	}
	return src
}

func hasNonInlinedReducedSource(inc *incident) bool {
	return inc != nil && inc.HasReducedSource && inlineReducedSource(inc.ReducedSource) == "" && isSafeHTTPURL(inc.BundleURL)
}

func inlineReducedIR(raw string) string {
	if strings.Contains(raw, "...[truncated]") || strings.Contains(raw, "; ... [truncated]") {
		return ""
	}
	ir := sanitizeCode(cleanIR(raw))
	if ir == "" || len(ir) > maxInlineReducedIRBytes {
		return ""
	}
	return ir
}

func formatAliveTVOutput(inc *incident) string {
	if inc == nil || inc.isBuildFail() || !strings.EqualFold(strings.TrimSpace(inc.AliveTVStatus), aliveMiscompile) {
		return ""
	}
	raw := strings.ReplaceAll(strings.TrimSpace(inc.AliveTVOutput), "\r\n", "\n")
	if raw == "" {
		return ""
	}
	return clipCode(sanitizeCode(raw), 4000)
}

func incidentOptLevel(inc *incident) string {
	if inc != nil && len(inc.Affected) > 0 && inc.Affected[0].Profile == profReleaseLTO {
		return "-O3"
	}
	return "-O2"
}

func reproCommand(inc *incident) string {
	lvl := incidentOptLevel(inc)
	if inc == nil {
		return "opt " + lvl + " -S"
	}
	if inc.IsLinkerBug {
		return cmp.Or(sanitizeText(inc.CulpritPass), "lld") + " (link repro)"
	}
	if inc.IsCodeGenPass {
		return "llc " + lvl
	}
	if p := sanitizeText(strings.TrimSpace(inc.CulpritPass)); isValidOptPassName(p) {
		return "opt -passes=" + p + " -S"
	}
	return "opt " + lvl + " -S"
}

func profileLabel(prof string) string {
	switch prof {
	case profDistroO2:
		return "-O2"
	case profReleaseLTO:
		return "-O3 -flto=thin"
	default:
		return prof
	}
}

func formatTargets(targets []affected, htmlMode bool) string {
	if len(targets) == 0 {
		return ""
	}
	sorted := slices.Clone(targets)
	slices.SortFunc(sorted, func(a, b affected) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), cmp.Compare(a.TestID, b.TestID), cmp.Compare(a.Platform, b.Platform), cmp.Compare(a.Profile, b.Profile))
	})
	wrap := func(s string) string {
		return pick(htmlMode, "<code>"+html.EscapeString(sanitizeText(s))+"</code>", "`"+escapeCell(s)+"`")
	}
	var out []string
	for i := 0; i < len(sorted); {
		pkg, test := sorted[i].Package, sorted[i].TestID
		var specs []string
		for i < len(sorted) && sorted[i].Package == pkg && sorted[i].TestID == test {
			plat := sorted[i].Platform
			var profs []string
			for i < len(sorted) && sorted[i].Package == pkg && sorted[i].TestID == test && sorted[i].Platform == plat {
				if p := profileLabel(sorted[i].Profile); p != "" {
					if lbl := wrap(p); !slices.Contains(profs, lbl) {
						profs = append(profs, lbl)
					}
				}
				i++
			}
			if plat != "" && len(profs) > 0 {
				specs = append(specs, wrap(plat)+": "+strings.Join(profs, ", "))
			} else if plat != "" {
				specs = append(specs, wrap(plat))
			} else if len(profs) > 0 {
				specs = append(specs, strings.Join(profs, ", "))
			}
		}
		head := wrap(pkg) + pick(test != "", " / "+wrap(test), "")
		out = append(out, head+pick(len(specs) > 0, " ("+strings.Join(specs, "; ")+")", ""))
	}
	return strings.Join(out, "; ")
}

func isSafeHTTPURL(u string) bool {
	low := strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

func platformHasASan(plat string) bool {
	spec, err := lookupPlatform(plat)
	if err != nil {
		return true
	}
	flags, err := profileCompilerFlags(profDiagSan, spec)
	if err != nil {
		return true
	}
	return slices.ContainsFunc(flags, func(f string) bool { return strings.Contains(f, "address") })
}

func isUBSanOnlyIncident(inc *incident) bool {
	if inc == nil || len(inc.Affected) == 0 {
		return false
	}
	for _, a := range inc.Affected {
		if a.Platform == "" || platformHasASan(a.Platform) {
			return false
		}
	}
	return true
}

func incidentMetaRows(incs []*incident, htmlMode bool, siteURL string) [][2]string {
	primary := pickPrimary(incs)
	var hasASanClean, hasASanFail, hasUBSanOnly, consIndep bool
	for _, inc := range incs {
		if inc.ASanUBSanClean {
			hasASanClean = true
		} else if isUBSanOnlyIncident(inc) {
			hasUBSanOnly = true
		} else {
			hasASanFail = true
		}
		consIndep = consIndep || inc.ConservativeFlagIndependent
	}
	raw := func(s string) string {
		return pick(htmlMode, sanitizeText(strings.TrimSpace(s)), escapeCell(s))
	}
	txt := func(s string) string {
		return pick(htmlMode, html.EscapeString(raw(s)), raw(s))
	}
	code := func(s string) string { return pick(htmlMode, "<code>"+html.EscapeString(s)+"</code>", "`"+s+"`") }
	link := func(lbl, href string) string {
		if !isSafeHTTPURL(href) {
			return pick(htmlMode, html.EscapeString(lbl), lbl)
		}
		return pick(htmlMode, fmt.Sprintf(`<a href="%s">%s</a>`, html.EscapeString(href), html.EscapeString(lbl)), fmt.Sprintf("[%s](%s)", lbl, href))
	}
	sha := func(s string) string { return pick(htmlMode, cmp.Or(hexSHA(s), shortSHA(s)), hexSHA(s)) }
	commitCode := func(rawSHA string) string {
		s := sha(rawSHA)
		if s == "" {
			return ""
		}
		if !htmlMode {
			return code(s)
		}
		if u := llvmCommitURL(rawSHA); u != "" {
			return fmt.Sprintf(`<a href="%s" rel="noopener">%s</a>`, u, code(s))
		}
		return code(s)
	}
	var rows [][2]string
	add := func(k, v string) { rows = append(rows, [2]string{k, v}) }

	if htmlMode {
		f := commitCode(primary.FixedSHA)
		var lbls []string
		for _, l := range primary.Labels {
			if s := txt(l); s != "" {
				lbls = append(lbls, s)
			}
		}
		suffix := pick(len(lbls) > 0, " ("+strings.Join(lbls, ", ")+")", "")
		switch primary.Status {
		case incidentResolved:
			add("Status", pick(f != "", "resolved at "+f, "resolved"))
		case incidentClosed:
			add("Status", "closed"+suffix)
		default:
			add("Status", "open"+suffix)
		}
	}
	isBuild := primary.isBuildFail()
	if isBuild {
		add("Kind", pick(isICEExcerpt(primary.ErrorExcerpt), "compiler ICE", "build failure"))
	}
	if c := commitCode(primary.CulpritSHA); c != "" {
		subj := txt(primary.CulpritSubject)
		add("Commit", c+pick(subj != "", " ("+subj+")", ""))
	} else if bad := commitCode(primary.BadSHA); bad != "" {
		if !isBuild {
			bad += " (bad snapshot; commit bisect incomplete)"
		} else if primary.GoodSHA == "" {
			bad += " (observed; no prior good build)"
		}
		add("Commit", bad)
	}
	if g, bad := sha(primary.GoodSHA), sha(primary.BadSHA); g != "" && bad != "" {
		rangeVal := code(g) + " .. " + code(bad)
		if htmlMode {
			if u := llvmCompareURL(primary.GoodSHA, primary.BadSHA); u != "" {
				rangeVal = fmt.Sprintf(`<a href="%s" rel="noopener">%s .. %s</a>`, u, code(g), code(bad))
			}
		}
		add("Range", rangeVal)
	}
	if pass := raw(primary.CulpritPass); pass != "" {
		add("Pass", code(pass)+pick(primary.CulpritPassIndex > 0, " ("+code(fmt.Sprintf("-opt-bisect-limit=%d", primary.CulpritPassIndex))+")", ""))
	}
	if fn, tu := raw(primary.CulpritFunc), raw(primary.CulpritTU); fn != "" && tu != "" {
		add("Function", code(fn)+" ("+code(tu)+")")
	} else if fn != "" {
		add("Function", code(fn))
	} else if tu != "" {
		add("TU", code(tu))
	}
	if tgt := formatTargets(mergedAffected(incs), htmlMode); tgt != "" {
		add(pick(htmlMode, "Targets", "Target"), tgt)
	}
	if !isBuild {
		var diagO0 string
		for _, inc := range incs {
			s := strings.TrimSpace(inc.DiagO0Status)
			if s == "pass" {
				diagO0 = "pass"
				break
			}
			if diagO0 == "" && s != "" {
				diagO0 = s
			}
		}
		if s := txt(diagO0); s != "" {
			add(code("-O0"), s)
		}
		sanVal := code("asan,ubsan") + " clean"
		if hasASanFail {
			sanVal = code("asan,ubsan") + " failed"
		} else if !hasASanClean && hasUBSanOnly {
			sanVal = code("ubsan") + " clean (asan disabled)"
		}
		add("Sanitizers", sanVal)
		add("Conservative", pick(consIndep, "reproduces ("+code("-fno-strict-aliasing -fwrapv -ftrivial-auto-var-init=zero")+")", "masked"))
		if !isOmittedFormalStatus(primary.AliveTVStatus) {
			aliveVal := pick(strings.EqualFold(strings.TrimSpace(primary.AliveTVStatus), aliveVerified), "verified (single pass; earlier pass or UB)", txt(primary.AliveTVStatus))
			add(code("alive-tv"), aliveVal)
		}
		if m := reLLUBIExits.FindStringSubmatch(primary.LLUBIOutput); primary.LLUBIStatus != formalUnsupported && len(m) >= 3 {
			val := code(m[1]) + " (before)" + pick(htmlMode, " -&gt; ", " -> ") + code(m[2]) + " (after)"
			if primary.LLUBIStatus == llubiMismatch && m[1] == m[2] {
				val += " (UB/poison mismatch)"
			}
			add(code("llubi"), val)
		} else if !isOmittedFormalStatus(primary.LLUBIStatus) {
			add(code("llubi"), txt(primary.LLUBIStatus))
		}
	}
	var arts []string
	if u := strings.TrimSpace(primary.BundleURL); u != "" {
		arts = append(arts, link("reproducer.tar.zst", u))
	}
	if htmlMode {
		if u := strings.TrimSpace(primary.IssueURL); u != "" && primary.IssueNumber > 0 {
			arts = append(arts, link(fmt.Sprintf("issue #%d", primary.IssueNumber), u))
		} else if primary.IssueNumber > 0 {
			arts = append(arts, fmt.Sprintf("issue #%d", primary.IssueNumber))
		}
	} else {
		seen := make(map[string]bool, len(incs))
		for _, inc := range append([]*incident{primary}, incs...) {
			if inc.ID != "" && !seen[inc.ID] {
				seen[inc.ID] = true
				arts = append(arts, link(escapeCell(inc.ID), fmt.Sprintf("%s/incidents/%s/", siteURL, inc.ID)))
			}
		}
	}
	if len(arts) > 0 {
		add("Artifacts", strings.Join(arts, " · "))
	}
	return rows
}

type issueSyncCfg struct {
	Repo, Token, APIBase, SiteURL, HeadSHA, StoreDir string
	DryRun, Quiet                                    bool
	Out                                              io.Writer
	HTTPClient                                       *http.Client
}

type issueAction struct {
	Kind, DedupKey, IssueURL, Title, Body, Comment string
	IncidentIDs, Labels                            []string
	IssueNumber                                    int
}

type ghIssue struct {
	Number      int                     `json:"number"`
	HTMLURL     string                  `json:"html_url"`
	State       string                  `json:"state"`
	Title       string                  `json:"title"`
	Body        string                  `json:"body"`
	Labels      []struct{ Name string } `json:"labels"`
	PullRequest *struct{}               `json:"pull_request,omitempty"`
}

type ghClient struct {
	base, token string
	http        *http.Client
}

func (c *ghClient) do(ctx context.Context, method, path string, payload, dst any) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "llvm-miscompile-canary")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("GitHub API %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil && len(raw) > 0 {
		return json.Unmarshal(raw, dst)
	}
	return nil
}

func syncIssues(ctx context.Context, cfg issueSyncCfg, incs []*incident) ([]issueAction, error) {
	cfg.Repo = cmp.Or(strings.TrimSpace(cfg.Repo), defaultRepo)
	cfg.Token = cmp.Or(strings.TrimSpace(cfg.Token), strings.TrimSpace(os.Getenv("GITHUB_TOKEN")))
	cfg.APIBase = strings.TrimRight(cmp.Or(strings.TrimSpace(cfg.APIBase), defaultAPIBase), "/")
	cfg.SiteURL = strings.TrimRight(cmp.Or(strings.TrimSpace(cfg.SiteURL), defaultSiteURL), "/")
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.DryRun && cfg.Out == nil && !cfg.Quiet {
		cfg.Out = os.Stdout
	}
	if !cfg.DryRun && cfg.Token == "" {
		return nil, errors.New("GITHUB_TOKEN is required when -dry-run is false")
	}
	if o, n, ok := strings.Cut(cfg.Repo, "/"); !ok || o == "" || n == "" || strings.Contains(n, "/") {
		return nil, fmt.Errorf("invalid GitHub repository %q", cfg.Repo)
	}
	if strings.EqualFold(cfg.Repo, "llvm/llvm-project") {
		return nil, errors.New("refusing to target upstream llvm/llvm-project")
	}

	cli := &ghClient{cfg.APIBase, cfg.Token, cfg.HTTPClient}
	byNum, byKey := make(map[int]*ghIssue), make(map[string]*ghIssue)
	if !cfg.DryRun || (cfg.APIBase != defaultAPIBase && cfg.Token != "") {
		for page := 1; page <= 10; page++ {
			var batch []ghIssue
			if err := cli.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/issues?state=all&per_page=100&page=%d", cfg.Repo, page), nil, &batch); err != nil {
				if !cfg.DryRun {
					return nil, fmt.Errorf("list issues: %w", err)
				}
				break
			}
			for _, item := range batch {
				if item.PullRequest != nil {
					continue
				}
				iss := item
				byNum[iss.Number] = &iss
				if m := reDedupMarker.FindStringSubmatch(iss.Body); len(m) >= 2 {
					cur := byKey[m[1]]
					if cur == nil || (!strings.EqualFold(cur.State, "open") && strings.EqualFold(iss.State, "open")) {
						byKey[m[1]] = &iss
					}
				}
			}
			if len(batch) < 100 {
				break
			}
		}
	}

	byGroup := make(map[string][]*incident)
	var keys []string
	for _, inc := range incs {
		if inc == nil {
			continue
		}
		k := dedupKey(inc)
		if _, ok := byGroup[k]; !ok {
			keys = append(keys, k)
		}
		byGroup[k] = append(byGroup[k], inc)
	}
	slices.Sort(keys)

	var actions []issueAction
	anyChanged := false
	for _, key := range keys {
		grp := byGroup[key]
		slices.SortFunc(grp, func(a, b *incident) int { return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID)) })
		ex := byKey[key]
		for _, inc := range grp {
			if iss, ok := byNum[inc.IssueNumber]; inc.IssueNumber > 0 && ok {
				if ex == nil || strings.EqualFold(iss.State, "open") || !strings.EqualFold(ex.State, "open") {
					ex = iss
					if strings.EqualFold(iss.State, "open") {
						break
					}
				}
			}
		}
		act, changed, err := syncGroup(ctx, cli, cfg, key, grp, ex)
		if err != nil {
			return nil, err
		}
		anyChanged = anyChanged || changed
		if act != nil {
			actions = append(actions, *act)
			if cfg.DryRun && cfg.Out != nil && act.Kind != "noop" {
				fmt.Fprintf(cfg.Out, "=== [DRY-RUN %s] key=%s incidents=%s ===\nTitle: %s\n", strings.ToUpper(act.Kind), act.DedupKey, strings.Join(act.IncidentIDs, ","), act.Title)
				if len(act.Labels) > 0 {
					fmt.Fprintf(cfg.Out, "Labels: %s\n", strings.Join(act.Labels, ", "))
				}
				if act.Comment != "" {
					fmt.Fprintf(cfg.Out, "Comment:\n\n%s\n", act.Comment)
				}
				if act.Body != "" {
					fmt.Fprintf(cfg.Out, "Body:\n\n%s\n", act.Body)
				}
			}
		}
	}
	if anyChanged && !cfg.DryRun && cfg.StoreDir != "" {
		st, err := loadState(cfg.StoreDir)
		if err != nil {
			return actions, err
		}
		all, err := loadAllIncidents(cfg.StoreDir)
		if err != nil {
			return actions, err
		}
		refreshStateIncidents(st, all, false)
		st.UpdatedAt = time.Now().UTC()
		if err := saveState(cfg.StoreDir, st); err != nil {
			return actions, err
		}
	}
	return actions, nil
}

func groupQualifiesForIssue(incs []*incident) bool {
	return slices.ContainsFunc(incs, func(i *incident) bool {
		if i == nil || i.Status != incidentOpen {
			return false
		}
		if i.isBuildFail() {
			return isICEExcerpt(i.ErrorExcerpt)
		}
		return confRank(i.Confidence) >= confRank(confLikely)
	})
}

func syncGroup(ctx context.Context, cli *ghClient, cfg issueSyncCfg, key string, incs []*incident, ex *ghIssue) (*issueAction, bool, error) {
	var ids []string
	recNum, recURL := 0, ""
	for _, inc := range incs {
		if inc.ID != "" {
			ids = append(ids, inc.ID)
		}
		recNum, recURL = cmp.Or(recNum, inc.IssueNumber), cmp.Or(recURL, inc.IssueURL)
	}
	act := &issueAction{DedupKey: key, IncidentIDs: ids, Title: formatGroupTitle(incs), IssueNumber: recNum, IssueURL: recURL}

	if !slices.ContainsFunc(incs, func(i *incident) bool { return i.Status != incidentResolved }) {
		if ex != nil {
			if strings.EqualFold(ex.State, "closed") {
				return nil, false, nil
			}
			act.IssueNumber, act.IssueURL = ex.Number, ex.HTMLURL
		} else if act.IssueNumber == 0 || !cfg.DryRun {
			return nil, false, nil
		}
		act.Kind, act.Comment = "close", formatCloseComment(incs, cfg.HeadSHA)
		if err := errors.Join(checkNoCrossRefs(act.Comment), checkNoCrossRefs(act.Title)); err != nil {
			return nil, false, fmt.Errorf("close %s: %w", key, err)
		}
		if !cfg.DryRun {
			base := fmt.Sprintf("/repos/%s/issues/%d", cfg.Repo, act.IssueNumber)
			if err := cli.do(ctx, http.MethodPost, base+"/comments", map[string]any{"body": act.Comment}, nil); err != nil {
				return nil, false, err
			}
			if err := cli.do(ctx, http.MethodPatch, base, map[string]any{"state": "closed", "state_reason": "completed"}, nil); err != nil {
				return nil, false, err
			}
		}
		return act, false, nil
	}

	botLabels := groupLabels(incs)
	if ex != nil && strings.EqualFold(ex.State, "closed") {
		changed, err := syncLocalIncidents(cfg, incs, ex.Number, ex.HTMLURL, humanLabels(ex, botLabels), true)
		if err != nil {
			return nil, false, err
		}
		act.Kind, act.IssueNumber, act.IssueURL = "noop", ex.Number, ex.HTMLURL
		return act, changed, nil
	}

	hasOpen := slices.ContainsFunc(incs, func(i *incident) bool { return i.Status == incidentOpen })
	if ex == nil && (!hasOpen || (!(cfg.DryRun && act.IssueNumber > 0) && !groupQualifiesForIssue(incs))) {
		return nil, false, nil
	}

	act.Body, act.Labels = formatGroupBody(incs, key, cfg.SiteURL), botLabels
	if err := errors.Join(checkNoCrossRefs(act.Title), checkNoCrossRefs(act.Body)); err != nil {
		return nil, false, fmt.Errorf("issue %s: %w", key, err)
	}
	method, path := http.MethodPost, fmt.Sprintf("/repos/%s/issues", cfg.Repo)
	if ex != nil {
		act.IssueNumber, act.IssueURL = ex.Number, ex.HTMLURL
		act.Labels = mergeLabels(ex, act.Labels)
		if ex.Title == act.Title && strings.TrimSpace(ex.Body) == strings.TrimSpace(act.Body) && sameLabels(ex, act.Labels) {
			changed, err := syncLocalIncidents(cfg, incs, ex.Number, ex.HTMLURL, humanLabels(ex, botLabels), false)
			if err != nil {
				return nil, false, err
			}
			act.Kind, act.Body = "noop", ""
			return act, changed, nil
		}
		act.Kind, method, path = "update", http.MethodPatch, fmt.Sprintf("/repos/%s/issues/%d", cfg.Repo, ex.Number)
	} else {
		act.Kind = pick(cfg.DryRun && act.IssueNumber > 0, "update", "create")
	}
	if !cfg.DryRun {
		var res ghIssue
		if err := cli.do(ctx, method, path, map[string]any{"title": act.Title, "body": act.Body, "labels": act.Labels}, &res); err != nil {
			return nil, false, err
		}
		act.IssueNumber, act.IssueURL = res.Number, res.HTMLURL
		changed, err := syncLocalIncidents(cfg, incs, res.Number, res.HTMLURL, humanLabels(&res, botLabels), false)
		if err != nil {
			return nil, false, err
		}
		return act, changed, nil
	}
	return act, false, nil
}

func groupLabels(incs []*incident) []string {
	var valid []*incident
	var plats []string
	for _, inc := range incs {
		if inc == nil {
			continue
		}
		valid = append(valid, inc)
		for _, a := range inc.Affected {
			if a.Platform != "" {
				plats = append(plats, a.Platform)
			}
		}
	}
	plats = sortedUnique(plats)
	if len(valid) > 0 && pickPrimary(valid).isBuildFail() {
		labels := []string{labelBuildFail}
		if isICEExcerpt(pickPrimary(valid).ErrorExcerpt) {
			labels = append(labels, labelCompilerICE)
		}
		return append(labels, plats...)
	}
	conf := confNeedsReview
	for _, inc := range valid {
		if confRank(inc.Confidence) > confRank(conf) {
			conf = inc.Confidence
		}
	}
	return append([]string{conf}, plats...)
}

func formatGroupTitle(incs []*incident) string {
	var valid []*incident
	for _, inc := range incs {
		if inc != nil {
			valid = append(valid, inc)
		}
	}
	if len(valid) == 0 {
		return "unknown miscompile"
	}
	primary := pickPrimary(valid)
	pkgs := uniquePkgs(valid)
	pkgStr := strings.Join(pkgs, ", ")
	if len(pkgs) > 3 {
		pkgStr = fmt.Sprintf("%s (+%d more)", strings.Join(pkgs[:3], ", "), len(pkgs)-3)
	}
	var pass, culprit, bad string
	for _, inc := range append([]*incident{primary}, valid...) {
		pass = cmp.Or(pass, plainTitlePart(inc.CulpritPass))
		culprit = cmp.Or(culprit, hexSHA(inc.CulpritSHA))
		bad = cmp.Or(bad, hexSHA(inc.BadSHA))
	}
	subj := cmp.Or(plainTitlePart(pkgStr), plainTitlePart(primary.ID))
	if primary.isBuildFail() {
		tag, verb := "build", "failed to build"
		if isICEExcerpt(primary.ErrorExcerpt) {
			tag, verb = "ice", "compiler crash"
		}
		title := fmt.Sprintf("[%s] %s %s", tag, cmp.Or(subj, "unknown"), verb)
		if culprit != "" {
			title += " at " + culprit
		} else if bad != "" {
			title += " on " + bad
		}
		title = cmp.Or(plainTitlePart(title), "[build] unknown failed to build")
		if r := []rune(title); len(r) > 240 {
			return string(r[:237]) + "..."
		}
		return title
	}
	if subj == "" && pass == "" && culprit == "" && bad == "" {
		return "unknown miscompile"
	}
	title := cmp.Or(subj, "unknown") + " miscompiled"
	if culprit != "" {
		title += " at " + culprit
	} else if bad != "" {
		title += " on " + bad
	}
	if pass != "" {
		title = fmt.Sprintf("[%s] %s", pass, title)
	}
	title = cmp.Or(plainTitlePart(title), "unknown miscompile")
	if r := []rune(title); len(r) > 240 {
		return string(r[:237]) + "..."
	}
	return title
}

func plainTitlePart(s string) string {
	s = sanitizeText(strings.Join(strings.Fields(strings.ReplaceAll(s, "`", "")), " "))
	if strings.ContainsRune(s, '`') {
		s = sanitizeText(strings.ReplaceAll(s, "`", ""))
	}
	return strings.TrimSpace(s)
}

func formatGroupBody(incs []*incident, key, siteURL string) string {
	if len(incs) == 0 {
		return ""
	}
	siteURL = strings.TrimRight(cmp.Or(strings.TrimSpace(siteURL), defaultSiteURL), "/")
	primary := pickPrimary(incs)
	var b strings.Builder
	b.WriteString("| | |\n| --- | --- |\n")
	for _, r := range incidentMetaRows(incs, false, siteURL) {
		fmt.Fprintf(&b, "| %s | %s |\n", r[0], r[1])
	}
	b.WriteByte('\n')
	if primary.isBuildFail() {
		if src := inlineReducedSource(primary.ReducedSource); src != "" {
			f := fenceFor(src)
			lang := cmp.Or(sanitizeText(strings.TrimSpace(primary.ReducedSourceLang)), "cpp")
			cmd := cmp.Or(sanitizeText(strings.TrimSpace(primary.StandaloneReproCmd)), pick(lang == "c", "clang -fsyntax-only reduced.c", "clang++ -fsyntax-only reduced.cpp"))
			fmt.Fprintf(&b, "`%s`:\n\n%s%s\n%s\n%s\n\n", cmd, f, lang, src, f)
		} else if hasNonInlinedReducedSource(primary) {
			fmt.Fprintf(&b, "Reduced reproducer exceeds inline limit; see [reproducer.tar.zst](%s).\n\n", strings.TrimSpace(primary.BundleURL))
		} else if ir := inlineReducedIR(primary.ReducedIR); ir != "" {
			f := fenceFor(ir)
			cmd := cmp.Or(sanitizeText(strings.TrimSpace(primary.StandaloneReproCmd)), reproCommand(primary))
			fmt.Fprintf(&b, "`%s`:\n\n%sllvm\n%s\n%s\n\n", cmd, f, ir, f)
		} else if hasNonInlinedReducedIR(primary) {
			fmt.Fprintf(&b, "Reduced IR exceeds inline limit; see `reduced.ll` in [reproducer.tar.zst](%s).\n\n", strings.TrimSpace(primary.BundleURL))
		}
		rawErr := strings.ReplaceAll(strings.TrimSpace(primary.ErrorExcerpt), "\r\n", "\n")
		if excerpt := clipCode(sanitizeCode(rawErr), 8000); excerpt != "" {
			f := fenceFor(excerpt)
			fmt.Fprintf(&b, "%s\n%s\n%s\n\n", f, excerpt, f)
		}
	} else {
		if aliveOut := formatAliveTVOutput(primary); aliveOut != "" {
			f := fenceFor(aliveOut)
			fmt.Fprintf(&b, "`alive-tv`:\n\n%s\n%s\n%s\n\n", f, aliveOut, f)
		}
		if ir := inlineReducedIR(primary.ReducedIR); ir != "" {
			f := fenceFor(ir)
			fmt.Fprintf(&b, "`%s`:\n\n%sllvm\n%s\n%s\n\n", reproCommand(primary), f, ir, f)
		} else if hasNonInlinedReducedIR(primary) {
			fmt.Fprintf(&b, "Reduced IR exceeds inline limit; see `reduced.ll` in [reproducer.tar.zst](%s).\n\n", strings.TrimSpace(primary.BundleURL))
		} else if rawErr := strings.ReplaceAll(strings.TrimSpace(primary.ErrorExcerpt), "\r\n", "\n"); rawErr != "" {
			if excerpt := clipCode(sanitizeCode(rawErr), 4000); excerpt != "" {
				f := fenceFor(excerpt)
				fmt.Fprintf(&b, "%s\n%s\n%s\n\n", f, excerpt, f)
			}
		}
		if diff := clipCode(sanitizeCode(strings.TrimSpace(primary.PassDiff)), 18000); diff != "" {
			f := fenceFor(diff)
			fmt.Fprintf(&b, "%sdiff\n%s\n%s\n\n", f, diff, f)
		}
	}
	body := truncateBody(strings.TrimRight(b.String(), "\n")+"\n", maxIssueBodyBytes)
	var ids []string
	for _, inc := range incs {
		if inc.ID != "" {
			ids = append(ids, keyToken(inc.ID))
		}
	}
	return fmt.Sprintf("%s\n<!-- lmc-dedup-key: %s -->\n<!-- lmc-incidents: %s -->\n", body, keyToken(cmp.Or(key, dedupKey(incs[0]))), strings.Join(ids, ","))
}

func truncateBody(body string, maxBytes int) string {
	if len(body) <= maxBytes {
		return body
	}
	const suffix = "\n\n...(truncated)\n"
	limit := max(maxBytes-len(suffix)-32, 0)
	cut := body[:limit]
	if nl := strings.LastIndexByte(cut, '\n'); nl >= 0 {
		cut = cut[:nl]
	} else {
		for len(cut) > 0 && !utf8.ValidString(cut) {
			cut = cut[:len(cut)-1]
		}
	}
	var openCh byte
	var openN int
	for _, line := range strings.Split(cut, "\n") {
		if openN == 0 {
			if ch, n, ok := parseFence(line, false); ok {
				openCh, openN = ch, n
			}
		} else if ch, n, ok := parseFence(line, true); ok && ch == openCh && n >= openN {
			openCh, openN = 0, 0
		}
	}
	if openN > 0 {
		cut += "\n" + strings.Repeat(string(openCh), openN)
	}
	return strings.TrimRight(cut, "\n") + suffix
}

func formatCloseComment(incs []*incident, fallbackSHA string) string {
	for _, inc := range incs {
		if sha := tickSHA(inc.FixedSHA); sha != "" {
			return fmt.Sprintf("Fixed at %s.", sha)
		}
	}
	if sha := tickSHA(fallbackSHA); sha != "" {
		return fmt.Sprintf("Fixed at %s.", sha)
	}
	return "Fixed on `main`."
}

func mergedAffected(incs []*incident) []affected {
	var out []affected
	for _, inc := range incs {
		out = append(out, inc.Affected...)
	}
	sortAffected(out)
	return slices.CompactFunc(out, func(a, b affected) bool {
		return a.Package == b.Package && a.Platform == b.Platform && a.Profile == b.Profile && a.TestID == b.TestID
	})
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func pickPrimary(incs []*incident) *incident {
	best := incs[0]
	for _, inc := range incs[1:] {
		if cmp.Or(
			cmp.Compare(confRank(inc.Confidence), confRank(best.Confidence)),
			cmp.Compare(boolRank(isICEExcerpt(inc.ErrorExcerpt)), boolRank(isICEExcerpt(best.ErrorExcerpt))),
			cmp.Compare(boolRank(inlineReducedSource(inc.ReducedSource) != ""), boolRank(inlineReducedSource(best.ReducedSource) != "")),
			cmp.Compare(boolRank(inlineReducedIR(inc.ReducedIR) != ""), boolRank(inlineReducedIR(best.ReducedIR) != "")),
			cmp.Compare(boolRank(inc.PassDiff != ""), boolRank(best.PassDiff != "")),
			cmp.Compare(boolRank(inc.CulpritSHA != ""), boolRank(best.CulpritSHA != "")),
			cmp.Compare(boolRank(inc.ErrorExcerpt != ""), boolRank(best.ErrorExcerpt != "")),
		) > 0 {
			best = inc
		}
	}
	return best
}

func uniquePkgs(incs []*incident) []string {
	var pkgs []string
	for _, inc := range incs {
		for _, a := range inc.Affected {
			if a.Package != "" {
				pkgs = append(pkgs, a.Package)
			}
		}
	}
	return sortedUnique(pkgs)
}

func isBotLabel(name string, botLabels []string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case confConfirmed, confLikely, confNeedsReview, labelBuildFail, labelCompilerICE:
		return true
	}
	if _, ok := platformSpecs[low]; ok {
		return true
	}
	return slices.ContainsFunc(botLabels, func(b string) bool {
		return strings.EqualFold(strings.TrimSpace(b), low)
	})
}

func humanLabels(iss *ghIssue, botLabels []string) []string {
	if iss == nil {
		return nil
	}
	var out []string
	for _, l := range iss.Labels {
		name := sanitizeText(strings.TrimSpace(l.Name))
		if name == "" || isBotLabel(name, botLabels) {
			continue
		}
		if !slices.ContainsFunc(out, func(s string) bool { return strings.EqualFold(s, name) }) {
			out = append(out, name)
		}
	}
	return sortedUnique(out)
}

func syncLocalIncidents(cfg issueSyncCfg, incs []*incident, num int, url string, labels []string, closed bool) (bool, error) {
	if cfg.DryRun {
		return false, nil
	}
	now := time.Now().UTC()
	diskChanged := false
	for _, inc := range incs {
		if inc == nil {
			continue
		}
		changed := false
		if closed {
			if inc.Status == incidentResolved {
				continue
			}
			if inc.Status != incidentClosed {
				inc.Status = incidentClosed
				changed = true
			}
			if inc.ResolvedAt == nil {
				ts := now
				inc.ResolvedAt = &ts
				changed = true
			}
		} else if inc.Status == incidentClosed {
			inc.Status = incidentOpen
			inc.ResolvedAt = nil
			changed = true
		}
		if num > 0 && inc.IssueNumber != num {
			inc.IssueNumber = num
			changed = true
		}
		if url != "" && inc.IssueURL != url {
			inc.IssueURL = url
			changed = true
		}
		if inc.Status != incidentResolved && !slices.Equal(inc.Labels, labels) {
			inc.Labels = slices.Clone(labels)
			changed = true
		}
		if !changed {
			continue
		}
		inc.UpdatedAt = now
		if cfg.StoreDir != "" && inc.ID != "" {
			if _, err := saveIncident(cfg.StoreDir, inc); err != nil {
				return diskChanged, err
			}
			diskChanged = true
		}
	}
	return diskChanged, nil
}

func isConfLabel(name string) bool {
	s := strings.TrimSpace(name)
	return strings.EqualFold(s, confConfirmed) || strings.EqualFold(s, confLikely) || strings.EqualFold(s, confNeedsReview)
}

func mergeLabels(iss *ghIssue, desired []string) []string {
	out := sortedUnique(slices.Clone(desired))
	if iss == nil {
		return out
	}
	hasConf := slices.ContainsFunc(out, isConfLabel)
	for _, l := range iss.Labels {
		name := strings.TrimSpace(l.Name)
		if name == "" {
			continue
		}
		if hasConf && isConfLabel(name) {
			continue
		}
		if !slices.ContainsFunc(out, func(s string) bool { return strings.EqualFold(s, name) }) {
			out = append(out, name)
		}
	}
	return sortedUnique(out)
}

func sameLabels(iss *ghIssue, desired []string) bool {
	if len(iss.Labels) != len(desired) {
		return false
	}
	got := make([]string, len(iss.Labels))
	for i, l := range iss.Labels {
		got[i] = strings.ToLower(strings.TrimSpace(l.Name))
	}
	want := make([]string, len(desired))
	for i, l := range desired {
		want[i] = strings.ToLower(strings.TrimSpace(l))
	}
	slices.Sort(got)
	slices.Sort(want)
	return slices.Equal(got, want)
}

func fenceFor(s string) string {
	maxRun, cur := 2, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			maxRun = max(maxRun, cur)
		} else {
			cur = 0
		}
	}
	return strings.Repeat("`", maxRun+1)
}

func escapeCell(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(sanitizeText(s), "|", `\|`), "\n", " "))
}

func clipCode(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := s[:maxBytes]
	if nl := strings.LastIndexByte(cut, '\n'); nl > 0 {
		cut = cut[:nl]
	} else {
		for len(cut) > 0 && !utf8.ValidString(cut) {
			cut = cut[:len(cut)-1]
		}
	}
	return cut + "\n; ... [truncated]"
}
