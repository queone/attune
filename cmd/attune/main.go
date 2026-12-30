// attune reconciles Azure state from YAML specs kept in an encrypted store
// it manages itself. See README.md in this directory.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/queone/gkit/color"
	"github.com/queone/gkit/help"
	"github.com/queone/gkit/lockbox"
	"github.com/queone/gkit/update"
	"golang.org/x/term"
)

const (
	programName    = "attune"
	programVersion = "1.19.10"
	modulePath     = "github.com/queone/attune"
	installPath    = modulePath + "/cmd/attune"
)

var validKinds = []string{
	"dnsRecordSet",
	"securityGroup",
	"appRegistration",
	"roleDefinition",
	"roleAssignment",
	"resourceGroup",
	"iamRole",
	"bucket",
	"firewall",
	"instance",
	"staticAddress",
	"budget",
	"healthCheck",
}

type commandKind int

const (
	cmdPlan commandKind = iota
	cmdApply
	cmdValidate
)

// storeVerbs are the commands that manage the spec store.
var storeVerbs = []string{"init", "st", "add", "edit", "rename", "rm", "ls", "cat", "render", "key", "log", "diff", "restore", "purge", "merge"}

// messageVerbs are the store commands that save and so accept -m.
var messageVerbs = []string{"init", "add", "edit", "rename", "rm", "key", "restore", "purge", "merge"}

// app carries the process-level dependencies so tests can swap them for fakes.
type app struct {
	stdout io.Writer
	stderr io.Writer
	stdin  io.Reader
	keys   lockbox.KeyStore
	env    lockbox.Env
	host   string
	// user is the OS user every logged save names.
	user string
	// message is the -m reason for this command's save; messageSet
	// reports that -m was given.
	message    string
	messageSet bool
	// approve runs once restore, purge, or merge has passed its checks, just
	// before the change is saved; a later Touch ID approval check belongs here.
	approve    func(req approval) error
	kdf        lockbox.KDF
	goos       string
	storeEnv   string
	isTerminal func() bool
	readSecret func(prompt string) ([]byte, error)
	readLine   func(prompt string) (string, error)
	editor     func(path string) error
	now        func() time.Time
	// checkUpdate asks whether a newer attune exists; only st and the help
	// screen call it.
	checkUpdate func() (update.Result, error)
	// stderrTerminal reports whether stderr is a terminal, so the help
	// screen's notice never reaches a pipe or a log.
	stderrTerminal func() bool
}

func newApp() *app {
	a := &app{
		stdout:     os.Stdout,
		stderr:     os.Stderr,
		stdin:      os.Stdin,
		keys:       lockbox.SecurityKeyStore{Service: "attune"},
		env:        lockbox.EnvFromOS(),
		host:       lockbox.Hostname(lockbox.DefaultExecutor, os.Hostname),
		user:       os.Getenv("USER"),
		kdf:        lockbox.DefaultKDF,
		goos:       runtime.GOOS,
		storeEnv:   os.Getenv("ATTUNE_STORE"),
		isTerminal: func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		readSecret: terminalSecret,
		editor:     terminalEditor,
		now:        time.Now,
	}
	a.readLine = a.terminalLine
	a.approve = a.confirm
	a.checkUpdate = checkUpdate
	a.stderrTerminal = func() bool { return term.IsTerminal(int(os.Stderr.Fd())) }
	return a
}

// helpNotice prints one stderr line after the help screen when a newer
// attune exists and stderr is a terminal. It prints nothing for an error, a
// skip, or no update, and never changes the help text or the exit code.
func (a *app) helpNotice() {
	if a.stderrTerminal == nil || !a.stderrTerminal() {
		return
	}
	if r, err := a.checkUpdate(); err == nil && r.Available {
		a.errorf("%s available; run go install %s@%s", r.Latest, installPath, r.Latest)
	}
}

// thisVersion is the running attune's release version, as tags name it.
const thisVersion = "v" + programVersion

// checkUpdate asks the Go module proxy, at most once a day, whether a newer
// attune exists. It never installs anything.
func checkUpdate() (update.Result, error) {
	dir, err := update.CacheDir(programName)
	if err != nil {
		return update.Result{Current: thisVersion}, err
	}
	return update.Check(update.Options{Module: modulePath, Current: thisVersion, CacheFile: filepath.Join(dir, "update-check")})
}

// terminalSecret prompts on stderr and reads one line with echo off.
func terminalSecret(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return b, err
}

// terminalLine prompts on stderr and reads one visible line.
func (a *app) terminalLine(prompt string) (string, error) {
	fmt.Fprint(a.stderr, prompt)
	line, err := bufio.NewReader(a.stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func main() {
	os.Exit(newApp().run(os.Args[1:]))
}

func (a *app) errorf(format string, args ...any) {
	fmt.Fprintf(a.stderr, "attune: "+format+"\n", args...)
}

// run dispatches attune's commands and returns the process exit code.
func (a *app) run(args []string) int {
	if len(args) == 1 && isVersionArg(args[0]) {
		fmt.Fprintf(a.stdout, "attune v%s\n", programVersion)
		return 0
	}
	if len(args) == 0 || (len(args) == 1 && isHelpArg(args[0])) {
		fmt.Fprint(a.stdout, usage())
		a.helpNotice()
		return 0
	}
	if a.goos != "darwin" {
		a.errorf("attune store support is macOS only")
		return 1
	}
	switch args[0] {
	case "p", "plan":
		return a.reconcile(cmdPlan, args[1:])
	case "a", "apply":
		return a.reconcile(cmdApply, args[1:])
	case "c", "validate":
		return a.reconcile(cmdValidate, args[1:])
	}
	if slices.Contains(storeVerbs, args[0]) {
		return a.storeCommand(args[0], args[1:])
	}
	a.errorf("unknown command %q; run `attune help`", args[0])
	return 2
}

// reconcile runs plan, apply, or validate against the store.
func (a *app) reconcile(cmd commandKind, args []string) int {
	overrides, err := parseFlags(args)
	if err != nil {
		a.errorf("%s; run `attune help`", err)
		return 2
	}
	storeFlag := ""
	if overrides.Store != nil {
		storeFlag = *overrides.Store
	}
	ref, err := a.resolveStore(storeFlag)
	if err != nil {
		a.errorf("resolve store path: %s", err)
		return 1
	}
	st, err := a.openStore(ref.path)
	if err != nil {
		a.errorf("%s", err)
		return 1
	}
	defer st.Close()
	config, err := storedConfig(st)
	if err != nil {
		a.errorf("%s", err)
		return 1
	}
	settings := Resolve(config, overrides)
	if _, err := LookupProvider(settings.Provider); err != nil {
		a.errorf("%s", err)
		return 1
	}
	if settings.Kind != "" && !slices.Contains(validKinds, settings.Kind) {
		a.errorf("unknown kind %q", settings.Kind)
		return 1
	}
	bundle, err := loadStoreBundle(st, settings.Provider)
	if err != nil {
		a.errorf("validate specs: %s", err)
		return 1
	}
	if bundle.IsEmpty() {
		a.errorf("no specs found")
		return 1
	}
	if cmd == cmdValidate {
		for _, w := range managementRegionWarnings(config, bundle) {
			a.errorf("warning: %s", w)
		}
		fmt.Fprint(a.stdout, validateLine(bundle.Len(), settings.ContentVersion))
		return 0
	}
	return a.runLive(cmd, settings, config, bundle, ref.path)
}

// plannedProvider is one provider's grounded state and planned changes.
type plannedProvider struct {
	name     string
	provider LiveProvider
	account  Account
	options  *Options
	changes  []Change
}

// runLive grounds and plans every provider the bundle uses, a referenced
// provider before the providers that reference it and otherwise in name
// order, printing one grounding line and one plan block each. Only
// then does apply run, one confirmation block per provider in the same
// order, so a provider that cannot be reached stops the run before any
// other provider is changed.
func (a *app) runLive(cmd commandKind, settings Settings, config *Config, bundle *Bundle, storePath string) int {
	// Providers a secret is delivered to are grounded first, so their
	// targets can be read during any provider's plan and an unreachable
	// one stops the run before any plan or change.
	type groundedProvider struct {
		provider LiveProvider
		account  Account
	}
	grounded := map[string]groundedProvider{}
	ground := func(name string) (LiveProvider, Account, bool) {
		if g, ok := grounded[name]; ok {
			return g.provider, g.account, true
		}
		spec, err := LookupProvider(name)
		if err != nil {
			a.errorf("%s", err)
			return nil, Account{}, false
		}
		var block map[string]any
		if config != nil {
			block = config.ProviderBlocks[spec.ConfigBlock]
		}
		provider, err := spec.New(settings, block)
		if err != nil {
			a.errorf("configure provider %s: %s", name, err)
			return nil, Account{}, false
		}
		part := bundle.ForProvider(name)
		account, err := provider.Ground()
		if err != nil {
			a.errorf("authenticate provider: %s", err)
			return nil, Account{}, false
		}
		fmt.Fprint(a.stderr, groundingLine(name, part.Len(), settings.ContentVersion))
		if settings.Diagnostic {
			fmt.Fprintf(a.stderr, "attune: diagnostic %s%s store=%s\n", provider.Describe(), tenantsSuffix(account.Tenant, part.Tenants()), storePath)
		}
		grounded[name] = groundedProvider{provider: provider, account: account}
		return provider, account, true
	}
	sinks := map[string]SecretSink{}
	for _, name := range bundle.DeliveryProviders() {
		provider, _, ok := ground(name)
		if !ok {
			return 1
		}
		sink, ok := provider.(SecretSink)
		if !ok {
			a.errorf("provider %s cannot receive secret deliveries", name)
			return 1
		}
		sinks[name] = sink
	}
	order, err := bundle.ProviderOrder()
	if err != nil {
		a.errorf("%s", err)
		return 1
	}
	outputs := NewOutputs()
	var plans []plannedProvider
	for _, name := range order {
		provider, account, ok := ground(name)
		if !ok {
			return 1
		}
		part := bundle.ForProvider(name)
		options := &Options{
			Provider:            name,
			Subscription:        account.Subscription,
			Kind:                settings.Kind,
			PruneDNS:            settings.PruneDNS,
			PruneIdentities:     settings.PruneIdentities,
			PruneRoles:          settings.PruneRoles,
			PruneResourceGroups: settings.PruneResourceGroups,
			PruneHosts:          settings.PruneHosts,
			PruneMonitoring:     settings.PruneMonitoring,
			Sinks:               sinks,
			Outputs:             outputs,
			ReferencedKinds:     bundle.ReferencedKindsOn(name),
		}
		changes, err := Plan(provider, part, options)
		if err != nil {
			a.errorf("plan provider changes: %s", err)
			return 1
		}
		fmt.Fprint(a.stdout, renderPlanBlock(name, changes, settings.Verbose))
		plans = append(plans, plannedProvider{name: name, provider: provider, account: account, options: options, changes: changes})
	}
	if cmd != cmdApply {
		return 0
	}
	for _, p := range plans {
		fmt.Fprintln(a.stdout, applyHeader(p.name))
		if err := Apply(p.provider, p.changes, p.options, func(c Change) {
			fmt.Fprintln(a.stdout, renderAppliedLine(c))
		}); err != nil {
			a.errorf("apply provider change: %s", err)
			return 1
		}
		fmt.Fprint(a.stdout, renderApplyTrailer(len(p.changes)))
	}
	return 0
}

// storedConfig parses the store's attune.yaml entry, or returns nil when
// the store holds none.
func storedConfig(st *lockbox.Store) (*Config, error) {
	entries, err := st.Entries()
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Target != configName {
			continue
		}
		latest, ok, err := st.Latest(e.ID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, nil
		}
		return ParseConfig(latest.Content)
	}
	return nil, nil
}

// loadStoreBundle parses every stored spec, attune.yaml excepted, exactly
// as directory mode parses files, with defaultProvider for specs that name
// no provider.
func loadStoreBundle(st *lockbox.Store, defaultProvider string) (*Bundle, error) {
	entries, err := st.Entries()
	if err != nil {
		return nil, err
	}
	var sources []specSource
	for _, e := range entries {
		if e.Target == configName || !isSpecKey(e.Target) {
			continue
		}
		latest, ok, err := st.Latest(e.ID)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		sources = append(sources, specSource{name: e.Target, content: latest.Content})
	}
	return loadSources(sources, defaultProvider)
}

// changeSymbol maps an Action to its one-character change marker.
func changeSymbol(a Action) string {
	switch a {
	case ActionCreate:
		return "+"
	case ActionDelete:
		return "-"
	case ActionReplace:
		return "!"
	default:
		return "~"
	}
}

// pastTense maps an Action to the past-tense verb used on apply
// confirmation lines.
func pastTense(a Action) string {
	switch a {
	case ActionCreate:
		return "created"
	case ActionUpdate:
		return "updated"
	case ActionDelete:
		return "deleted"
	default:
		return "unknown"
	}
}

// renderPlanBlock renders the prospective change block for one provider:
// an uncolored header naming it, one yellow line per change, and the
// yellow "would be made" trailer. With verbose set, each change's
// field-level diffs follow its line as indented yellow lines.
func renderPlanBlock(provider string, changes []Change, verbose bool) string {
	var b strings.Builder
	b.WriteString("attune plan: provider=" + provider + "\n")
	for _, c := range changes {
		line := fmt.Sprintf("  %s %-6s %-15s %s  %s", changeSymbol(c.Action), c.Action.String(), c.Kind, c.Key, c.Summary)
		b.WriteString(color.Yel5(line) + "\n")
		if verbose {
			for _, d := range c.Diffs {
				b.WriteString(color.Yel5("      "+renderFieldDiff(d)) + "\n")
			}
		}
	}
	b.WriteString("\n" + color.Yel5(fmt.Sprintf("%d change(s) would be made.", len(changes))) + "\n")
	return b.String()
}

// renderFieldDiff renders one field-level difference for verbose output:
// scalar changes as `field: old -> new`, set-valued changes as the added
// or removed entries alone.
func renderFieldDiff(d FieldDiff) string {
	switch {
	case d.Old == "":
		return fmt.Sprintf("%s: %s", d.Field, d.New)
	case d.New == "":
		return fmt.Sprintf("%s: %s", d.Field, d.Old)
	default:
		return fmt.Sprintf("%s: %s -> %s", d.Field, d.Old, d.New)
	}
}

// applyHeader renders the green header that opens one provider's apply
// confirmation block.
func applyHeader(provider string) string {
	return color.Grn5("attune apply: provider=" + provider)
}

// renderAppliedLine renders one green confirmation line, mirroring the
// plan-line columns with the past-tense verb in place of the action.
func renderAppliedLine(c Change) string {
	return color.Grn5(fmt.Sprintf("  %s %-7s %-15s %s  %s", changeSymbol(c.Action), pastTense(c.Action), c.Kind, c.Key, c.Summary))
}

// renderApplyTrailer renders the green trailer printed after every change
// applied successfully.
func renderApplyTrailer(applied int) string {
	return "\n" + color.Grn5(fmt.Sprintf("%d change(s) made.", applied)) + "\n"
}

// tenantsSuffix renders the ` tenants=<home>,<other>` diagnostic suffix
// when any spec names a tenant other than the signed-in one.
func tenantsSuffix(home string, others []string) string {
	if len(others) == 0 {
		return ""
	}
	return " tenants=" + strings.Join(append([]string{home}, others...), ",")
}

// contentSuffix renders the optional ` content=<value>` output suffix for a
// declared spec content version.
func contentSuffix(contentVersion string) string {
	if contentVersion == "" {
		return ""
	}
	return " content=" + contentVersion
}

// validateLine renders the `attune validate` success line, appending the
// declared content version when one is set.
func validateLine(specs int, contentVersion string) string {
	return fmt.Sprintf("attune validate: OK (%d specs)%s\n", specs, contentSuffix(contentVersion))
}

// groundingLine renders the non-secret grounding line a live run prints
// for each provider, appending the declared content version when one is
// set.
func groundingLine(provider string, specs int, contentVersion string) string {
	return fmt.Sprintf("attune: provider=%s specs=%d authenticated=yes%s\n", provider, specs, contentSuffix(contentVersion))
}

// parseFlags parses the reconciler flag surface. String flags (-t/-P/-g/-S/
// -k) consume the next argument unless given inline as flag=value.
// Boolean flags (-r/-I/-R/-G) accept bare form (true) or flag=true/false.
func parseFlags(args []string) (Overrides, error) {
	var overrides Overrides
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name := arg
		var inline *string
		if before, after, ok := strings.Cut(arg, "="); ok {
			name = before
			v := after
			inline = &v
		}
		value := func() (string, error) {
			if inline != nil {
				return *inline, nil
			}
			i++
			if i >= len(args) {
				return "", fmt.Errorf("%s requires a value", name)
			}
			return args[i], nil
		}
		switch name {
		case "-t", "--store":
			v, err := value()
			if err != nil {
				return overrides, err
			}
			overrides.Store = &v
		case "-P", "--provider":
			v, err := value()
			if err != nil {
				return overrides, err
			}
			overrides.Provider = &v
		case "-g", "--resource-group":
			v, err := value()
			if err != nil {
				return overrides, err
			}
			overrides.ResourceGroup = &v
		case "-S", "--subscription":
			v, err := value()
			if err != nil {
				return overrides, err
			}
			overrides.Subscription = &v
		case "-k", "--kind":
			v, err := value()
			if err != nil {
				return overrides, err
			}
			overrides.Kind = v
		case "-r", "--prune":
			b, err := boolValue(inline)
			if err != nil {
				return overrides, err
			}
			overrides.PruneDNS = &b
		case "-I", "--prune-identities":
			b, err := boolValue(inline)
			if err != nil {
				return overrides, err
			}
			overrides.PruneIdentities = &b
		case "-R", "--prune-roles":
			b, err := boolValue(inline)
			if err != nil {
				return overrides, err
			}
			overrides.PruneRoles = &b
		case "-G", "--prune-resource-groups":
			b, err := boolValue(inline)
			if err != nil {
				return overrides, err
			}
			overrides.PruneResourceGroups = &b
		case "-H", "--prune-hosts":
			b, err := boolValue(inline)
			if err != nil {
				return overrides, err
			}
			overrides.PruneHosts = &b
		case "-M", "--prune-monitoring":
			b, err := boolValue(inline)
			if err != nil {
				return overrides, err
			}
			overrides.PruneMonitoring = &b
		case "-d", "--diagnostic":
			if inline != nil {
				return overrides, fmt.Errorf("%s does not take a value", name)
			}
			overrides.Diagnostic = true
		case "-V", "--verbose":
			if inline != nil {
				return overrides, fmt.Errorf("%s does not take a value", name)
			}
			overrides.Verbose = true
		default:
			return overrides, fmt.Errorf("unknown flag %q", name)
		}
	}
	return overrides, nil
}

func boolValue(inline *string) (bool, error) {
	if inline == nil {
		return true, nil
	}
	switch *inline {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("boolean flag value must be true or false")
	}
}

func isVersionArg(a string) bool { return a == "-v" || a == "--version" || a == "v" || a == "version" }
func isHelpArg(a string) bool {
	return a == "-h" || a == "-?" || a == "--help" || a == "h" || a == "help"
}

// heading renders a help heading in bold white, like the name on line one.
// helpDoc describes the help screen.
func helpDoc() help.Doc {
	return help.Doc{
		Name:        programName,
		Version:     programVersion,
		Description: "Reconcile cloud state from YAML specs kept in an encrypted store",
		URL:         "github.com/queone/" + programName,
		Sections: []help.Section{
			{Title: "Usage", Rows: []help.Row{{Form: programName + " COMMAND [flags]", Meaning: "Keep DNS, groups, app registrations, roles, resource groups, hosts, budgets, and health checks matching the stored specs"}},
				Lines: []string{
					"Store path order: -t, then ATTUNE_STORE, then the path init -t remembered in",
					"$XDG_CONFIG_HOME/attune/store, then $XDG_DATA_HOME/attune/attune.store.",
					"Live commands need the provider's CLI signed in: az login for azure, aws",
					"configure for aws. init and edit need a terminal. The store is macOS only.",
				}},
			{Title: "Commands", Rows: []help.Row{
				{Form: "(c|validate) [flags]", Meaning: "check the stored specs offline"},
				{Form: "(p|plan) [flags]", Meaning: "read live state and show the changes"},
				{Form: "(a|apply) [flags]", Meaning: "create, update, and permitted prune operations"},
				{Form: "init [-N] [-t PATH]", Meaning: "unlock an existing store, or create one with -N"},
				{Form: "st", Meaning: "status of the store, key, entries, and last save"},
				{Form: "add DIR | NAME [FILE]", Meaning: "import a directory of specs, or store one from a file or stdin"},
				{Form: "edit NAME", Meaning: "change a stored spec in $EDITOR or from stdin and save a validated version"},
				{Form: "rename OLD NEW", Meaning: "change an entry's name, keeping its versions"},
				{Form: "rm NAME", Meaning: "remove an entry; restore can bring it back"},
				{Form: "ls [-b FIELD]", Meaning: "list entries by name, or by captured"},
				{Form: "cat NAME", Meaning: "print one stored spec"},
				{Form: "render [-o DIR] [-a] [-f]", Meaning: "write the stored specs into a browsable directory"},
				{Form: "log [NAME]", Meaning: "list the store's saves, newest first, or only those that changed NAME"},
				{Form: "diff SAVE [NAME]", Meaning: "show what one save changed"},
				{Form: "restore NAME SAVE", Meaning: "put a spec back to how it was at SAVE; validated like edit"},
				{Form: "purge NAME", Meaning: "erase a removed spec's stored content for good, after typing NAME"},
				{Form: "merge COPY [-k KEY=SIDE]...", Meaning: "take in a sync conflict copy's changes"},
				{Form: "key show", Meaning: "store path, key id, keychain and store state"},
				{Form: "key restore", Meaning: "put the key back in the keychain with the passphrase"},
				{Form: "key rm [-f]", Meaning: "delete the keychain item after a prompt"},
				{Form: "key passphrase", Meaning: "change the recovery passphrase"},
				{Form: "(v|version)", Meaning: "print attune v" + programVersion},
				{Form: "(h|help)", Meaning: "show this help"},
			}, Lines: []string{
				"A NAME is a relative path ending in .yaml or .yml (res/dns/zone.yaml), or",
				"attune.yaml for the configuration. add and edit validate before saving.",
				"Drift against the provider is what plan reports; st never contacts one.",
				"render writes plaintext copies of the store; delete the directory when done.",
				"A SAVE is any unique prefix of an id that log prints.",
			}},
			{Title: "Options", Rows: []help.Row{
				{Form: "-t, --store PATH", Meaning: "Store file for this command; init -t also remembers it"},
				{Form: "-m, --message MSG", Meaning: "Reason recorded with this command's save"},
				{Form: "-P, --provider NAME", Meaning: "Default provider for specs that omit provider"},
				{Form: "-S, --subscription ID", Meaning: "Azure subscription for live commands"},
				{Form: "-g, --resource-group NAME", Meaning: "Azure resource group for live commands"},
				{Form: "-k, --kind KIND", Meaning: "Limit plan and apply to one spec kind"},
				{Form: "-r, --prune[=BOOL]", Meaning: "Delete unmanaged DNS records; on by default"},
				{Form: "-I, --prune-identities[=BOOL]", Meaning: "Delete unmanaged groups and app registrations; off by default"},
				{Form: "-R, --prune-roles[=BOOL]", Meaning: "Delete unmanaged role definitions and assignments; off by default"},
				{Form: "-G, --prune-resource-groups[=BOOL]", Meaning: "Delete unmanaged resource groups; off by default"},
				{Form: "-H, --prune-hosts[=BOOL]", Meaning: "Delete unmanaged instances, addresses, firewalls, buckets, and IAM roles; off by default"},
				{Form: "-M, --prune-monitoring[=BOOL]", Meaning: "Delete unmanaged budgets and health checks; off by default"},
				{Form: "-d, --diagnostic", Meaning: "Print non-secret account and target grounding on live commands"},
				{Form: "-V, --verbose", Meaning: "Field-level detail on plan and apply"},
				{Form: "-N, --new", Meaning: "Create a new store (init)"},
				{Form: "-f, --force", Meaning: "Render into a non-empty directory; skip the key rm prompt"},
				{Form: "-o, --output DIR", Meaning: "Render into DIR instead of a fresh private temp directory (render)"},
				{Form: "-a, --all", Meaning: "Render every stored version too, under versions/ (render)"},
				{Form: "-b, --by FIELD", Meaning: "Sort ls by name (the default) or captured, newest first"},
				{Form: "-k, --keep KEY=this|other", Meaning: "Side merge keeps for one conflict; repeat for each"},
			}},
		},
	}
}

// usage returns the help screen.
func usage() string { return helpDoc().String() }
