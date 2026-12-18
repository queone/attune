package main

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/queone/gkit/color"
)

// captureRun invokes a fresh app in-process, capturing stdout/stderr by
// swapping the package-level os.Stdout/os.Stderr vars around the call. Every
// run gets private XDG homes and no ATTUNE_STORE, so a store remembered on
// the developer's Mac can never change what a test sees.
func captureRun(t *testing.T, args []string) (code int, stdout, stderr string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(t.TempDir(), "data"))
	t.Setenv("ATTUNE_STORE", "")
	t.Setenv("NO_UPDATE_CHECK", "1")
	origOut, origErr := os.Stdout, os.Stderr
	ro, wo, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	re, we, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wo, we
	defer func() { os.Stdout, os.Stderr = origOut, origErr }()

	code = newApp().run(args)

	wo.Close()
	we.Close()
	outBytes, _ := io.ReadAll(ro)
	errBytes, _ := io.ReadAll(re)
	return code, string(outBytes), string(errBytes)
}

//gavel:serial sets environment variables and swaps os.Stdout and os.Stderr
func TestVersionOutput(t *testing.T) {
	for _, args := range [][]string{{"-v"}, {"--version"}, {"v"}, {"version"}} {
		code, out, errOut := captureRun(t, args)
		if code != 0 {
			t.Errorf("%v: code = %d, want 0", args, code)
		}
		want := "attune v" + programVersion + "\n"
		if out != want {
			t.Errorf("%v: stdout = %q, want %q", args, out, want)
		}
		if errOut != "" {
			t.Errorf("%v: stderr not empty: %q", args, errOut)
		}
	}
}

//gavel:serial sets environment variables and swaps os.Stdout and os.Stderr
func TestHelpOutput(t *testing.T) {
	for _, args := range [][]string{{}, {"-h"}, {"--help"}, {"h"}, {"help"}} {
		code, out, _ := captureRun(t, args)
		if code != 0 {
			t.Errorf("%v: code = %d, want 0", args, code)
		}
		lines := strings.Split(out, "\n")
		if lines[0] != "attune v"+programVersion {
			t.Errorf("%v: first line %q", args, lines[0])
		}
		if lines[1] != "Reconcile cloud state from YAML specs kept in an encrypted store" {
			t.Errorf("%v: second line %q", args, lines[1])
		}
		last := -1
		for _, section := range []string{"\nUsage\n", "\nCommands\n", "\nOptions\n"} {
			idx := strings.Index(out, section)
			if idx < 0 || idx < last {
				t.Errorf("%v: section %q missing or out of order", args, strings.TrimSpace(section))
			}
			last = idx
		}
		for _, want := range []string{"(p|plan)", "-d, --diagnostic", "-t, --store PATH", "-P, --provider NAME", "Default provider for specs that omit provider", "az login for azure, aws", "configure for aws", "-H, --prune-hosts[=BOOL]", "off by default", "  key show", "  rename OLD NEW", "  edit NAME", "-b, --by FIELD", "macOS only", "status of the store, key, entries, and last save"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: help output missing %q", args, want)
			}
		}
		for _, gone := range []string{"bundle", "--specs", "push", "pull", "attune diff"} {
			if strings.Contains(out, gone) {
				t.Errorf("%v: help still mentions %q", args, gone)
			}
		}
	}
}

//gavel:serial changes gkit's global color switch
func TestHelpHeaderAndHeadingsAreBoldWhite(t *testing.T) {
	plain := color.ClearCode(usage())
	defer color.SetEnabled(true)()
	defer color.Set256(true)()
	out := usage()
	lines := strings.Split(out, "\n")
	if lines[0] != color.Heading("attune")+" v"+programVersion {
		t.Fatalf("first line %q", lines[0])
	}
	for _, name := range []string{"Usage", "Commands", "Options"} {
		if !strings.Contains(out, "\n"+color.Heading(name)+"\n") {
			t.Fatalf("heading %s is not bold white", name)
		}
	}
	if color.ClearCode(out) != plain {
		t.Fatal("stripping escapes does not yield the plain help")
	}
	restore := color.SetEnabled(false)
	out = usage()
	restore()
	if strings.Contains(out, "\x1b[") || out != plain {
		t.Fatalf("color disabled: %q", out)
	}
}

// The root README points readers to the help instead of copying it, so the
// two can never drift apart, and it never uses the retired word bundle.
func TestReadmePointsToHelpWithoutACopy(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(b)
	if !strings.Contains(readme, "Run `attune -h` for the full help") {
		t.Error("README lacks the line pointing to attune -h")
	}
	for line := range strings.SplitSeq(readme, "\n") {
		rest, header := strings.CutPrefix(line, "attune v")
		header = header && rest != "" && rest[0] >= '0' && rest[0] <= '9'
		if header || strings.Contains(line, "Print attune v") {
			t.Errorf("README carries a copy of the help: %q", line)
		}
	}
	if strings.Contains(strings.ToLower(readme), "bundle") {
		t.Fatal("README still uses the word bundle")
	}
}

//gavel:serial sets environment variables and swaps os.Stdout and os.Stderr
func TestInvalidInputsIncludeRecoveryGuidance(t *testing.T) {
	code, _, errOut := captureRun(t, []string{"unknown"})
	if code != 2 {
		t.Errorf("code = %d, want 2", code)
	}
	if !strings.Contains(errOut, "attune help") {
		t.Errorf("stderr = %q, missing recovery guidance", errOut)
	}

	code, _, errOut = captureRun(t, []string{"validate", "--unknown"})
	if code != 2 {
		t.Errorf("code = %d, want 2", code)
	}
	if !strings.Contains(errOut, "attune help") {
		t.Errorf("stderr = %q, missing recovery guidance", errOut)
	}
}

// validateSyntheticSpec stores yaml as the only spec in a fresh store and
// validates it. add validates before saving, so a bad spec is refused there
// with the same parser message validate would give.
func validateSyntheticSpec(t *testing.T, yaml string) (code int, stdout, stderr string) {
	t.Helper()
	h := newHarness(t)
	h.mustRun("init", "-N")
	file := filepath.Join(h.root, "role-assignment.yaml")
	if err := os.WriteFile(file, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = h.run("add", "role-assignment.yaml", file)
	if code != 0 {
		return code, stdout, stderr
	}
	return h.run("validate")
}

func TestLegacyPrincipalFormsValidateOfflineWithoutArtifacts(t *testing.T) {
	t.Parallel()
	code, _, errOut := validateSyntheticSpec(t,
		"kind: roleAssignment\nprincipal: synthetic-group\nprincipalType: SeCuRiTyGrOuP\nrole: synthetic-role\nscope:\n  resourceGroup: synthetic-resources\n")
	if code != 0 {
		t.Errorf("securityGroup alias: code = %d, stderr = %q", code, errOut)
	}

	code, _, errOut = validateSyntheticSpec(t,
		"kind: roleAssignment\nprincipal: 00000000-0000-0000-0000-000000000004\nrole: synthetic-role\nscope:\n  resourceGroup: synthetic-resources\n")
	if code != 0 {
		t.Errorf("literal id: code = %d, stderr = %q", code, errOut)
	}
}

func TestNamedPrincipalWithoutTypeHasRecoveryGuidance(t *testing.T) {
	t.Parallel()
	code, _, errOut := validateSyntheticSpec(t,
		"kind: roleAssignment\nprincipal: synthetic-group\nrole: synthetic-role\nscope:\n  resourceGroup: synthetic-resources\n")
	if code != 1 {
		t.Fatalf("code = %d, want 1 (stderr=%q)", code, errOut)
	}
	for _, principalType := range []string{"group", "securityGroup", "servicePrincipal", "user"} {
		if !strings.Contains(errOut, principalType) {
			t.Errorf("stderr = %q, missing mention of %q", errOut, principalType)
		}
	}
}

// TestInvalidSpecInputExitsOneWithRecoveryGuidance covers AT4's remaining
// named categories (named-principal-without-type is covered separately
// above): unknown kind, malformed YAML, and a missing required field.
// Confirms exit 1 (not 2 — spec-content errors, not CLI-argument errors)
// with the "attune: add:" contextual prefix, since add validates first.
func TestInvalidSpecInputExitsOneWithRecoveryGuidance(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		yaml string
	}{
		{"unknown_kind", "kind: bogusKind\nname: x\n"},
		{"malformed_yaml", "kind: [unterminated\n"},
		{"missing_required_field", "kind: securityGroup\nowners: []\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := validateSyntheticSpec(t, tc.yaml)
			if code != 1 {
				t.Errorf("code = %d, want 1 (stderr=%q)", code, errOut)
			}
			if !strings.Contains(errOut, "attune: add:") {
				t.Errorf("stderr = %q, missing contextual recovery guidance prefix", errOut)
			}
		})
	}
}

const publicExampleRoot = "../../examples"

func TestPublicExampleValidatesOfflineWithoutWrites(t *testing.T) {
	t.Parallel()
	before := collectFileNames(t, publicExampleRoot)
	h := newHarness(t)
	h.mustRun("init", "-N")
	h.mustRun("add", "attune.yaml", filepath.Join(publicExampleRoot, "attune.yaml"))
	h.mustRun("add", filepath.Join(publicExampleRoot, "specs"))
	want := "attune validate: OK (6 specs) content=v0.1.0\n"
	if out := h.mustRun("validate"); out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	after := collectFileNames(t, publicExampleRoot)
	if len(before) != len(after) {
		t.Errorf("validate modified the example")
	}
}

func TestPublicExampleHasOneOfEverySupportedKind(t *testing.T) {
	t.Parallel()
	bundle, err := loadDir(t, filepath.Join(publicExampleRoot, "specs"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if bundle.Len() != 6 {
		t.Errorf("bundle.Len() = %d, want 6", bundle.Len())
	}
	counts := map[string]int{
		"dns": len(bundle.Dns), "groups": len(bundle.Groups), "apps": len(bundle.Apps),
		"roleDefinitions": len(bundle.RoleDefinitions), "roleAssignments": len(bundle.RoleAssignments),
		"resourceGroups": len(bundle.ResourceGroups),
	}
	for name, count := range counts {
		if count != 1 {
			t.Errorf("%s count = %d, want 1", name, count)
		}
	}
}

// TestPublicExampleContainsOnlySafeDocumentationValues — AT15.
func TestPublicExampleContainsOnlySafeDocumentationValues(t *testing.T) {
	t.Parallel()
	forbidden := []string{
		"/users/", "/home/", "c:\\",
		"-----begin certificate-----", "-----begin private key-----", "-----begin rsa private key-----",
	}
	err := filepath.WalkDir(publicExampleRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lower := strings.ToLower(string(content))
		for _, f := range forbidden {
			if strings.Contains(lower, f) {
				t.Errorf("%s: unsafe content %q found", path, f)
			}
		}
		for line := range strings.SplitSeq(lower, "\n") {
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			for _, word := range []string{"password", "secret", "token", "credential"} {
				if strings.Contains(name, word) && strings.TrimSpace(value) != "" && strings.TrimSpace(value) != "true" && strings.TrimSpace(value) != "false" {
					t.Errorf("%s: secret-shaped assignment %q", path, line)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	bundle, err := loadDir(t, filepath.Join(publicExampleRoot, "specs"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, record := range bundle.Dns {
		if !isReservedName(record.Zone) {
			t.Errorf("DNS zone %q is not an RFC 2606 reserved name", record.Zone)
		}
		switch strings.ToUpper(record.RecordType) {
		case "CNAME", "MX", "NS":
			for _, value := range record.Values {
				fields := strings.Fields(value)
				host := ""
				if len(fields) > 0 {
					host = fields[len(fields)-1]
				}
				host = strings.TrimSuffix(host, ".")
				if !isReservedName(host) {
					t.Errorf("DNS value %q does not target an RFC 2606 reserved name", value)
				}
			}
		}
	}
}

func isReservedName(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if slices.Contains([]string{"example", "example.com", "example.net", "example.org"}, name) {
		return true
	}
	for _, suffix := range []string{".example", ".example.com", ".example.net", ".example.org"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func collectFileNames(t *testing.T, root string) []string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			names = append(names, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	return names
}

// yellowCode/greenCode are the raw SGR prefixes color.Yel5/color.Grn5 emit,
// asserted directly so a palette change fails loudly here.
const (
	yellowCode = "\x1b[38;5;220m"
	greenCode  = "\x1b[38;5;46m"
)

//gavel:serial changes gkit's global color switch
func TestPlanBlockRendersYellowProspectiveWording(t *testing.T) {
	restore := color.SetEnabled(true)
	defer restore()
	changes := []Change{
		{Kind: "dnsRecordSet", Action: ActionCreate, Key: "dnsRecordSet|www", Summary: "missing"},
		{Kind: "securityGroup", Action: ActionUpdate, Key: "securityGroup|eng", Summary: "owners or members differ"},
		{Kind: "appRegistration", Action: ActionDelete, Key: "appRegistration|old", Summary: "absent from specs"},
	}
	out := renderPlanBlock("azure", changes, false)
	lines := strings.Split(out, "\n")
	if lines[0] != "attune plan: provider=azure" {
		t.Errorf("header = %q, want uncolored %q", lines[0], "attune plan: provider=azure")
	}
	for i := 1; i <= len(changes); i++ {
		if !strings.HasPrefix(lines[i], yellowCode) {
			t.Errorf("change line %d = %q, want yellow prefix", i, lines[i])
		}
	}
	if !strings.Contains(out, color.Yel5("3 change(s) would be made.")) {
		t.Errorf("output %q missing yellow prospective trailer", out)
	}
	plain := color.ClearCode(out)
	for _, want := range []string{"+ create", "~ update", "- delete", "dnsRecordSet|www", "missing"} {
		if !strings.Contains(plain, want) {
			t.Errorf("plain output %q missing %q", plain, want)
		}
	}
	if zero := color.ClearCode(renderPlanBlock("azure", nil, false)); !strings.Contains(zero, "0 change(s) would be made.") {
		t.Errorf("zero-change plan = %q, want prospective zero trailer", zero)
	}
}

//gavel:serial changes gkit's global color switch
func TestApplyConfirmationRendersGreenPastTense(t *testing.T) {
	restore := color.SetEnabled(true)
	defer restore()
	if got := color.ClearCode(applyHeader("azure")); got != "attune apply: provider=azure" {
		t.Errorf("applyHeader = %q, want %q", got, "attune apply: provider=azure")
	}
	if !strings.HasPrefix(applyHeader("azure"), greenCode) {
		t.Errorf("applyHeader = %q, want green prefix", applyHeader("azure"))
	}
	verbs := map[Action]string{ActionCreate: "created", ActionUpdate: "updated", ActionDelete: "deleted"}
	for action, verb := range verbs {
		c := Change{Kind: "dnsRecordSet", Action: action, Key: "dnsRecordSet|www", Summary: "missing"}
		line := renderAppliedLine(c)
		if !strings.HasPrefix(line, greenCode) {
			t.Errorf("%s line = %q, want green prefix", verb, line)
		}
		fields := strings.Fields(color.ClearCode(line))
		wantFields := []string{changeSymbol(action), verb, c.Kind, c.Key, c.Summary}
		if !slices.Equal(fields, wantFields) {
			t.Errorf("%s line fields = %v, want %v", verb, fields, wantFields)
		}
	}
	trailer := renderApplyTrailer(3)
	if color.ClearCode(trailer) != "\n3 change(s) made.\n" {
		t.Errorf("trailer = %q, want %q", color.ClearCode(trailer), "\n3 change(s) made.\n")
	}
	if !strings.Contains(trailer, greenCode) {
		t.Errorf("trailer = %q, want green wrapping", trailer)
	}
}

//gavel:serial changes gkit's global color switch
func TestRenderingUncoloredWhenColorDisabled(t *testing.T) {
	restore := color.SetEnabled(false)
	defer restore()
	change := Change{Kind: "dnsRecordSet", Action: ActionCreate, Key: "dnsRecordSet|www", Summary: "missing",
		Diffs: []FieldDiff{{Field: "ttl", Old: "300", New: "600"}}}
	for name, out := range map[string]string{
		"plan block":    renderPlanBlock("azure", []Change{change}, true),
		"apply header":  applyHeader("azure"),
		"applied line":  renderAppliedLine(change),
		"apply trailer": renderApplyTrailer(1),
	} {
		if color.ClearCode(out) != out {
			t.Errorf("%s = %q, want no ANSI escapes when color disabled", name, out)
		}
	}
}

//gavel:serial changes gkit's global color switch
func TestZeroChangeApplyTrailerHasNoChangeLines(t *testing.T) {
	restore := color.SetEnabled(true)
	defer restore()
	got := color.ClearCode(applyHeader("azure") + "\n" + renderApplyTrailer(0))
	want := "attune apply: provider=azure\n\n0 change(s) made.\n"
	if got != want {
		t.Errorf("zero-change apply block = %q, want %q", got, want)
	}
}

func TestGroundingAndValidateLinesAppendContentVersion(t *testing.T) {
	t.Parallel()
	if got, want := groundingLine("azure", 6, "v1.2.3"), "attune: provider=azure specs=6 authenticated=yes content=v1.2.3\n"; got != want {
		t.Errorf("groundingLine with version = %q, want %q", got, want)
	}
	if got, want := groundingLine("azure", 6, ""), "attune: provider=azure specs=6 authenticated=yes\n"; got != want {
		t.Errorf("groundingLine without version = %q, want %q", got, want)
	}
	if got, want := validateLine(6, "v1.2.3"), "attune validate: OK (6 specs) content=v1.2.3\n"; got != want {
		t.Errorf("validateLine with version = %q, want %q", got, want)
	}
	if got, want := validateLine(6, ""), "attune validate: OK (6 specs)\n"; got != want {
		t.Errorf("validateLine without version = %q, want %q", got, want)
	}
}

// validateWithConfig runs `attune validate` from a temp directory holding
// the given attune.yaml content and one valid DNS spec.
func validateWithConfig(t *testing.T, config string) (code int, stdout, stderr string) {
	t.Helper()
	h := newHarness(t)
	h.mustRun("init", "-N")
	dir := t.TempDir()
	spec := "kind: dnsRecordSet\nzone: example.com\ntype: A\nname: www\nttl: 300\nvalues:\n  - 192.0.2.10\n"
	if err := os.WriteFile(filepath.Join(dir, "dns.yaml"), []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "attune.yaml"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	h.mustRun("add", "attune.yaml", filepath.Join(dir, "attune.yaml"))
	h.mustRun("add", "dns.yaml", filepath.Join(dir, "dns.yaml"))
	return h.run("validate")
}

func TestValidateOutputIncludesDeclaredContentVersion(t *testing.T) {
	t.Parallel()
	code, out, errOut := validateWithConfig(t, "provider: azure\nspecs: specs\ncontent_version: v1.2.3\n")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	if want := "attune validate: OK (1 specs) content=v1.2.3\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestValidateOutputUnchangedWithoutContentVersion(t *testing.T) {
	t.Parallel()
	code, out, errOut := validateWithConfig(t, "provider: azure\nspecs: specs\n")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, errOut)
	}
	if want := "attune validate: OK (1 specs)\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

//gavel:serial changes gkit's global color switch
func TestDnsZoneCreateRendersStandardCreatedLine(t *testing.T) {
	restore := color.SetEnabled(true)
	defer restore()
	line := renderAppliedLine(Change{Kind: "dnsZone", Action: ActionCreate, Key: "dnsZone|example.com", Summary: "missing"})
	if !strings.HasPrefix(line, greenCode) {
		t.Errorf("line = %q, want green prefix", line)
	}
	fields := strings.Fields(color.ClearCode(line))
	want := []string{"+", "created", "dnsZone", "dnsZone|example.com", "missing"}
	if !slices.Equal(fields, want) {
		t.Errorf("fields = %v, want %v", fields, want)
	}
}

func TestVerboseFlagParses(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"-V"}, {"--verbose"}} {
		overrides, err := parseFlags(args)
		if err != nil {
			t.Fatalf("%v: parseFlags: %v", args, err)
		}
		if !overrides.Verbose {
			t.Errorf("%v: Verbose = false, want true", args)
		}
		if !Resolve(nil, overrides).Verbose {
			t.Errorf("%v: resolved Verbose = false, want true", args)
		}
	}
	if _, err := parseFlags([]string{"-V=true"}); err == nil {
		t.Error("parseFlags(-V=true): expected does-not-take-a-value error")
	}
}

//gavel:serial changes gkit's global color switch
func TestVerbosePlanBlockShowsFieldDiffs(t *testing.T) {
	restore := color.SetEnabled(true)
	defer restore()
	changes := []Change{{
		Kind: "resourceGroup", Action: ActionUpdate, Key: "resourceGroup|rg", Summary: "location or declared tags differ",
		Diffs: []FieldDiff{
			{Field: "location", Old: "eastus", New: "westus2"},
			{Field: "tag config_version", Old: "0.13.0", New: "0.14.0"},
		},
	}}
	verbose := renderPlanBlock("azure", changes, true)
	plain := color.ClearCode(verbose)
	for _, want := range []string{"      location: eastus -> westus2", "      tag config_version: 0.13.0 -> 0.14.0"} {
		if !strings.Contains(plain, want) {
			t.Errorf("verbose output %q missing %q", plain, want)
		}
	}
	for line := range strings.SplitSeq(verbose, "\n") {
		if strings.Contains(line, "->") && !strings.HasPrefix(line, yellowCode) {
			t.Errorf("diff line %q not yellow", line)
		}
	}
	terse := renderPlanBlock("azure", changes, false)
	if strings.Contains(color.ClearCode(terse), "location: eastus") {
		t.Errorf("default output leaked diff detail: %q", terse)
	}
	if got, want := len(strings.Split(terse, "\n")), len(strings.Split(verbose, "\n"))-len(changes[0].Diffs); got != want {
		t.Errorf("terse line count = %d, want %d", got, want)
	}
}

func TestRenderFieldDiffForms(t *testing.T) {
	t.Parallel()
	cases := []struct {
		diff FieldDiff
		want string
	}{
		{FieldDiff{Field: "ttl", Old: "300", New: "600"}, "ttl: 300 -> 600"},
		{FieldDiff{Field: "members added", New: "alice, carol"}, "members added: alice, carol"},
		{FieldDiff{Field: "members removed", Old: "bob"}, "members removed: bob"},
	}
	for _, c := range cases {
		if got := renderFieldDiff(c.diff); got != c.want {
			t.Errorf("renderFieldDiff(%+v) = %q, want %q", c.diff, got, c.want)
		}
	}
}

// The help screen follows the shared standard: three header lines, then the
// sections the renderer accepts, with the standard rows left to the renderer.
func TestHelpDocFollowsTheStandard(t *testing.T) {
	t.Parallel()
	if err := helpDoc().Check(); err != nil {
		t.Fatal(err)
	}
}

// TestProviderFlagMustNameARegisteredProvider — AT2: -P nope fails before
// any live call and lists the registered providers; -P azure validates.
func TestProviderFlagMustNameARegisteredProvider(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	_, errs := h.mustFail(1, "validate", "-P", "nope")
	if !strings.Contains(errs, `unknown provider "nope"; registered: aws, azure`) {
		t.Errorf("stderr = %q", errs)
	}
	if out := h.mustRun("validate", "-P", "azure"); !strings.HasPrefix(out, "attune validate: OK (6 specs)") {
		t.Errorf("stdout = %q", out)
	}
}

// TestLiveRunPrintsOneBlockPerProvider — AT5: a bundle spanning two
// providers grounds and plans both in name order, then applies both, with
// one grounding line, one diagnostic line, one plan block, and one apply
// block each.
//
//gavel:serial changes the provider registry and gkit's global color switch
func TestLiveRunPrintsOneBlockPerProvider(t *testing.T) {
	restore := color.SetEnabled(false)
	defer restore()
	snapshot := snapshotRegistry()
	t.Cleanup(func() { restoreRegistry(snapshot) })
	for _, name := range []string{"beta", "alpha"} {
		Register(ProviderSpec{Name: name, Kinds: validKinds, New: func(Settings, map[string]any) (LiveProvider, error) {
			return &fakeProvider{name: name}, nil
		}})
	}
	record := func(provider, host string) DnsRecord {
		return DnsRecord{Provider: provider, Zone: "example.com", RecordType: "A", Name: host, TTL: 300, Values: []string{"192.0.2.10"}}
	}
	bundle := &Bundle{Dns: []DnsRecord{record("beta", "b1"), record("alpha", "a1"), record("beta", "b2")}}
	var out, errb strings.Builder
	a := &app{stdout: &out, stderr: &errb}
	settings := Settings{ContentVersion: "v9", Diagnostic: true, PruneDNS: true}
	if code := a.runLive(cmdApply, settings, nil, bundle, "/x/store"); code != 0 {
		t.Fatalf("runLive exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	wantErr := "attune: provider=alpha specs=1 authenticated=yes content=v9\n" +
		"attune: diagnostic fake=alpha store=/x/store\n" +
		"attune: provider=beta specs=2 authenticated=yes content=v9\n" +
		"attune: diagnostic fake=beta store=/x/store\n"
	if errb.String() != wantErr {
		t.Errorf("stderr = %q\nwant %q", errb.String(), wantErr)
	}
	stdout := out.String()
	order := []string{
		"attune plan: provider=alpha\n", "example.com|A|a1", "1 change(s) would be made.",
		"attune plan: provider=beta\n", "example.com|A|b1", "example.com|A|b2", "2 change(s) would be made.",
		"attune apply: provider=alpha\n", "created", "1 change(s) made.",
		"attune apply: provider=beta\n", "2 change(s) made.",
	}
	last := -1
	for _, want := range order {
		idx := strings.Index(stdout, want)
		if idx < 0 || idx < last {
			t.Errorf("stdout lacks %q in order:\n%s", want, stdout)
		}
		if idx >= 0 {
			last = idx
		}
	}
	if strings.Index(stdout, "attune apply: provider=alpha") < strings.Index(stdout, "attune plan: provider=beta") {
		t.Errorf("apply started before every provider was planned:\n%s", stdout)
	}
}

// TestAwsExampleValidatesOffline — AT1: the second public example, an aws
// store with one Route 53 record set, validates offline without writes.
func TestAwsExampleValidatesOffline(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "examples", "aws")
	before := collectFileNames(t, root)
	h := newHarness(t)
	h.mustRun("init", "-N")
	h.mustRun("add", "attune.yaml", filepath.Join(root, "attune.yaml"))
	h.mustRun("add", filepath.Join(root, "specs"))
	want := "attune validate: OK (8 specs) content=v0.1.0\n"
	if out := h.mustRun("validate"); out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if len(before) != len(collectFileNames(t, root)) {
		t.Errorf("validate modified the example")
	}
}

// TestAwsExampleHasOneOfEveryHostKind — AT1: the aws example holds one
// spec per kind the aws provider supports.
func TestAwsExampleHasOneOfEveryHostKind(t *testing.T) {
	t.Parallel()
	bundle, err := loadDir(t, filepath.Join("..", "..", "examples", "aws", "specs"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	counts := map[string]int{"dns": len(bundle.Dns), "iamRoles": len(bundle.IamRoles), "buckets": len(bundle.Buckets),
		"firewalls": len(bundle.Firewalls), "instances": len(bundle.Instances), "addresses": len(bundle.Addresses),
		"budgets": len(bundle.Budgets), "healthChecks": len(bundle.HealthChecks)}
	for name, count := range counts {
		if count != 1 {
			t.Errorf("%s count = %d, want 1", name, count)
		}
	}
	if got := bundle.Providers(); len(got) != 1 || got[0] != "aws" {
		t.Errorf("providers = %v, want [aws]", got)
	}
	if len(bundle.Instances) == 1 && bundle.Instances[0].MetadataHopLimit != 1 {
		t.Errorf("instance metadataHopLimit = %d, want 1", bundle.Instances[0].MetadataHopLimit)
	}
}

// TestPruneHostsFlagParsesAndDefaultsOff — AT6: -H and --prune-hosts parse
// in both forms and host pruning is off without them.
func TestPruneHostsFlagParsesAndDefaultsOff(t *testing.T) {
	t.Parallel()
	if Resolve(nil, Overrides{}).PruneHosts {
		t.Error("PruneHosts defaults on")
	}
	for _, args := range [][]string{{"-H"}, {"--prune-hosts"}, {"-H=true"}} {
		overrides, err := parseFlags(args)
		if err != nil || overrides.PruneHosts == nil || !*overrides.PruneHosts || !Resolve(nil, overrides).PruneHosts {
			t.Errorf("%v: parseFlags = %+v, %v", args, overrides, err)
		}
	}
	overrides, err := parseFlags([]string{"-H=false"})
	if err != nil || overrides.PruneHosts == nil || *overrides.PruneHosts {
		t.Errorf("-H=false: %+v, %v", overrides, err)
	}
}

// TestPruneMonitoringFlagParses — AT6: -M and --prune-monitoring parse and
// the help shows the flag off by default.
//
//gavel:serial sets environment variables and swaps os.Stdout and os.Stderr
func TestPruneMonitoringFlagParses(t *testing.T) {
	for _, args := range [][]string{{"-M"}, {"--prune-monitoring"}} {
		overrides, err := parseFlags(args)
		if err != nil || overrides.PruneMonitoring == nil || !*overrides.PruneMonitoring || !Resolve(nil, overrides).PruneMonitoring {
			t.Errorf("%v: %+v %v", args, overrides, err)
		}
	}
	_, out, _ := captureRun(t, []string{"-h"})
	if !strings.Contains(out, "-M, --prune-monitoring[=BOOL]") || !strings.Contains(out, "Delete unmanaged budgets and health checks; off by default") {
		t.Errorf("help lacks the -M row")
	}
}

// TestValidateWarnsWhenConfiguredRegionIsManagementRegion: an attune.yaml
// aws block naming us-east-1 still validates OK but warns on stderr, since
// an organization's region guardrail denies regional services there.
func TestValidateWarnsWhenConfiguredRegionIsManagementRegion(t *testing.T) {
	t.Parallel()
	code, out, errs := validateWithConfig(t, "provider: aws\naws:\n  region: us-east-1\n")
	want := "attune: warning: attune.yaml aws.region names us-east-1" + managementRegionHint + "\n"
	if code != 0 || !strings.HasPrefix(out, "attune validate: OK (1 specs)") || errs != want {
		t.Fatalf("code=%d stdout=%q stderr=%q, want warning %q", code, out, errs, want)
	}
}

// TestValidateWarnsWhenBucketNamesManagementRegion: a bucket whose region is
// us-east-1 validates OK with one warning naming the bucket.
func TestValidateWarnsWhenBucketNamesManagementRegion(t *testing.T) {
	t.Parallel()
	code, out, errs := validateSyntheticSpec(t, "provider: aws\nkind: bucket\nname: backups\nregion: us-east-1\nencryption: aes256\n")
	want := "attune: warning: bucket backups names region us-east-1" + managementRegionHint + "\n"
	if code != 0 || !strings.HasPrefix(out, "attune validate: OK (1 specs)") || errs != want {
		t.Fatalf("code=%d stdout=%q stderr=%q, want warning %q", code, out, errs, want)
	}
}

// TestValidateStaysQuietForWorkloadRegion: a workload region in the aws block
// or a bucket produces no warning.
func TestValidateStaysQuietForWorkloadRegion(t *testing.T) {
	t.Parallel()
	if code, _, errs := validateWithConfig(t, "provider: aws\naws:\n  region: us-east-2\n"); code != 0 || errs != "" {
		t.Fatalf("config: code=%d stderr=%q, want silence", code, errs)
	}
	if code, _, errs := validateSyntheticSpec(t, "provider: aws\nkind: bucket\nname: backups\nregion: us-east-2\nencryption: aes256\n"); code != 0 || errs != "" {
		t.Fatalf("bucket: code=%d stderr=%q, want silence", code, errs)
	}
}

// TestAzureDocAndExampleCoverSignInFields — AT6: the azure provider doc
// names every sign-in field, and the example registration declares them.
func TestAzureDocAndExampleCoverSignInFields(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "azure.md"))
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile(filepath.Join(publicExampleRoot, "specs", "app-registration.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"redirectUris", "signInAudience", "idTokenIssuance", "secrets", "tenant", "issuedAfter", "validForDays"} {
		if !strings.Contains(string(doc), "`"+want+"`") {
			t.Errorf("docs/azure.md lacks `%s`", want)
		}
		if want != "tenant" && !strings.Contains(string(example), want+":") {
			t.Errorf("example lacks %s", want)
		}
	}
}

// TestDiagnosticLineListsOtherTenants — AT5: the diagnostic suffix names
// the signed-in tenant and each other tenant only when one is declared.
func TestDiagnosticLineListsOtherTenants(t *testing.T) {
	t.Parallel()
	if got := tenantsSuffix("home", nil); got != "" {
		t.Errorf("no other tenants: %q", got)
	}
	if got := tenantsSuffix("home", []string{"a", "b"}); got != " tenants=home,a,b" {
		t.Errorf("suffix = %q", got)
	}
}

// TestDeliveryProviderIsGroundedBeforeAnyPlan — AT5: a provider named only
// by a delivery target is grounded first with specs=0 and no plan block,
// is grounded once when it also holds specs, and stops the run before any
// plan when it cannot be reached.
//
//gavel:serial changes the provider registry and gkit's global color switch
func TestDeliveryProviderIsGroundedBeforeAnyPlan(t *testing.T) {
	restore := color.SetEnabled(false)
	defer restore()
	snapshot := snapshotRegistry()
	t.Cleanup(func() { restoreRegistry(snapshot) })
	sink := &fakeSink{name: "zeta"}
	Register(ProviderSpec{Name: "alpha", Kinds: validKinds, New: func(Settings, map[string]any) (LiveProvider, error) {
		return &fakeProvider{name: "alpha"}, nil
	}})
	Register(ProviderSpec{Name: "zeta", Kinds: validKinds, SecretTarget: "parameter", New: func(Settings, map[string]any) (LiveProvider, error) {
		return sink, nil
	}})
	site := AppRegistration{Provider: "alpha", Name: "site", Secrets: []Secret{{Name: "host", ValidForDays: 730, DeliverTo: &Delivery{Provider: "zeta", Field: "parameter", Target: "/app/host"}}}}

	var out, errb strings.Builder
	a := &app{stdout: &out, stderr: &errb}
	if code := a.runLive(cmdApply, Settings{}, nil, &Bundle{Apps: []AppRegistration{site}}, "/x/store"); code != 0 {
		t.Fatalf("runLive exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	wantErr := "attune: provider=zeta specs=0 authenticated=yes\nattune: provider=alpha specs=1 authenticated=yes\n"
	if errb.String() != wantErr {
		t.Errorf("stderr = %q\nwant %q", errb.String(), wantErr)
	}
	if strings.Contains(out.String(), "provider=zeta") {
		t.Errorf("delivery-only provider printed a block:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "value delivered to zeta parameter /app/host") || sink.delivered["/app/host"] != "synthetic-secret-value" {
		t.Errorf("delivery did not happen:\n%s", out.String())
	}

	sink.grounds = 0
	record := DnsRecord{Provider: "zeta", Zone: "example.com", RecordType: "A", Name: "www", TTL: 300, Values: []string{"192.0.2.10"}}
	out.Reset()
	errb.Reset()
	if code := a.runLive(cmdPlan, Settings{}, nil, &Bundle{Apps: []AppRegistration{site}, Dns: []DnsRecord{record}}, "/x/store"); code != 0 {
		t.Fatalf("runLive with zeta specs exit %d: %s", code, errb.String())
	}
	if sink.grounds != 1 || strings.Count(errb.String(), "provider=zeta") != 1 {
		t.Errorf("zeta grounded %d times, stderr %q", sink.grounds, errb.String())
	}

	sink.failGround = true
	out.Reset()
	errb.Reset()
	if code := a.runLive(cmdApply, Settings{}, nil, &Bundle{Apps: []AppRegistration{site}}, "/x/store"); code != 1 {
		t.Errorf("unreachable sink exit %d, want 1", code)
	}
	if out.Len() != 0 || strings.Contains(errb.String(), "provider=alpha") {
		t.Errorf("run continued past an unreachable sink:\nstdout: %s\nstderr: %s", out.String(), errb.String())
	}
}

// TestDocsDescribeSecretDelivery — AT6: the azure doc names deliverTo and
// the delivered line, and the aws doc names the parameter write.
func TestDocsDescribeSecretDelivery(t *testing.T) {
	t.Parallel()
	for file, wants := range map[string][]string{
		"azure.md": {"`deliverTo`", "value delivered to aws parameter"},
		"aws.md":   {"`ssm put-parameter`", "`SecureString`"},
	} {
		doc, err := os.ReadFile(filepath.Join("..", "..", "docs", file))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(doc), want) {
				t.Errorf("docs/%s lacks %s", file, want)
			}
		}
	}
}

// TestReferencedProviderPlansAndAppliesFirst — AT2 and AT4: a provider
// holding an address referenced by one that sorts before it plans and
// applies first, every plan block precedes every apply block, and the
// record is sent with the address the other provider's apply returned.
//
//gavel:serial changes the provider registry and gkit's global color switch
func TestReferencedProviderPlansAndAppliesFirst(t *testing.T) {
	restore := color.SetEnabled(false)
	defer restore()
	snapshot := snapshotRegistry()
	t.Cleanup(func() { restoreRegistry(snapshot) })
	dns := &fakeProvider{name: "alpha", dns: []DnsRecord{}}
	host := &fakeHost{name: "zeta", newIP: "203.0.113.20"}
	Register(ProviderSpec{Name: "alpha", Kinds: validKinds, New: func(Settings, map[string]any) (LiveProvider, error) { return dns, nil }})
	Register(ProviderSpec{Name: "zeta", Kinds: validKinds, New: func(Settings, map[string]any) (LiveProvider, error) { return host, nil }})
	bundle := &Bundle{
		Addresses: []StaticAddress{{Provider: "zeta", Name: "web", Instance: "web"}},
		Dns:       []DnsRecord{{Provider: "alpha", Zone: "example.com", RecordType: "A", Name: "@", TTL: 300, Values: []string{"${staticAddress:web:publicIp}"}}},
	}
	var out, errb strings.Builder
	a := &app{stdout: &out, stderr: &errb}
	if code := a.runLive(cmdApply, Settings{PruneDNS: true}, nil, bundle, "/x/store"); code != 0 {
		t.Fatalf("runLive exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	wantErr := "attune: provider=zeta specs=1 authenticated=yes\nattune: provider=alpha specs=1 authenticated=yes\n"
	if errb.String() != wantErr {
		t.Errorf("stderr = %q\nwant %q", errb.String(), wantErr)
	}
	stdout := out.String()
	order := []string{
		"attune plan: provider=zeta\n", "staticAddress|web",
		"attune plan: provider=alpha\n", "awaits ${staticAddress:web:publicIp}",
		"attune apply: provider=zeta\n", "attune apply: provider=alpha\n",
	}
	last := -1
	for _, want := range order {
		idx := strings.Index(stdout, want)
		if idx < 0 || idx < last {
			t.Errorf("stdout lacks %q in order:\n%s", want, stdout)
		}
		if idx >= 0 {
			last = idx
		}
	}
	if len(dns.putDNS) != 1 || strings.Join(dns.putDNS[0].Values, ",") != "203.0.113.20" {
		t.Errorf("record sent = %+v, want the new address", dns.putDNS)
	}
}
