package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/queone/gkit/color"
	"github.com/queone/gkit/lockbox"
)

// schema2KeyID and schema2Key unlock testdata/schema2.store, a store that
// attune v1.18 (gkit v0.96.0, lockbox schema 2) wrote with three saves:
// init, add attune.yaml, and add dns.yaml.
const schema2KeyID = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"

func schema2Key() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// useSchema2Store puts the schema 2 fixture where the harness store lives
// and its key in the harness keychain.
func (h *harness) useSchema2Store() {
	h.t.Helper()
	b, err := os.ReadFile("testdata/schema2.store")
	if err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(h.store, b, 0o600); err != nil {
		h.t.Fatal(err)
	}
	if err := h.keys.Put(schema2KeyID, schema2Key()); err != nil {
		h.t.Fatal(err)
	}
}

// storeKey returns the harness store's data key.
func (h *harness) storeKey(path string) []byte {
	h.t.Helper()
	hdr, err := lockbox.ParseHeader(h.bytes(path))
	if err != nil {
		h.t.Fatal(err)
	}
	return h.keys.Keys[lockbox.KeyIDString(hdr.KeyID)]
}

func (h *harness) bytes(path string) []byte {
	h.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		h.t.Fatal(err)
	}
	return b
}

// loadStore opens the store file at path below the CLI.
func (h *harness) loadStore(path string) *lockbox.Store {
	h.t.Helper()
	st, err := lockbox.Load(path, h.storeKey(path))
	if err != nil {
		h.t.Fatal(err)
	}
	return st
}

// saves lists the harness store's saves, newest first.
func (h *harness) saves() []lockbox.SaveRecord {
	h.t.Helper()
	st := h.loadStore(h.store)
	defer st.Close()
	saves, err := st.Saves()
	if err != nil {
		h.t.Fatal(err)
	}
	return saves
}

// plainImage returns the decrypted database image of the store at path.
func (h *harness) plainImage(path string) []byte {
	h.t.Helper()
	_, plain, err := lockbox.Open(h.bytes(path), h.storeKey(path))
	if err != nil {
		h.t.Fatal(err)
	}
	return plain
}

// entryID returns the id of the store entry named name, removed or not.
func (h *harness) entryID(name string) int64 {
	h.t.Helper()
	st := h.loadStore(h.store)
	defer st.Close()
	all, err := st.AllEntries()
	if err != nil {
		h.t.Fatal(err)
	}
	for _, e := range all {
		if e.Target == name {
			return e.ID
		}
	}
	h.t.Fatalf("no entry %s", name)
	return 0
}

// pipeEdit runs edit NAME with content on standard input.
func (h *harness) pipeEdit(name, content string, extra ...string) {
	h.t.Helper()
	h.app.isTerminal = func() bool { return false }
	h.app.stdin = strings.NewReader(content)
	defer func() {
		h.app.isTerminal = func() bool { return true }
		h.app.stdin = strings.NewReader("")
	}()
	h.mustRun(append([]string{"edit", name}, extra...)...)
}

// dnsWith is the testdata dns.yaml with its ttl and name replaced.
func dnsWith(ttl, name string) string {
	return "kind: dnsRecordSet\nzone: example.com\ntype: A\nname: " + name + "\nttl: " + ttl + "\nvalues:\n  - 192.0.2.10\n"
}

// mustUnchanged runs args, wants exit 1, and fails when the store file
// changed. It returns stderr.
func (h *harness) mustUnchanged(args ...string) string {
	h.t.Helper()
	before := h.bytes(h.store)
	_, errs := h.mustFail(1, args...)
	if !bytes.Equal(before, h.bytes(h.store)) {
		h.t.Fatalf("attune %s changed the store file", strings.Join(args, " "))
	}
	return errs
}

func TestEverySavingCommandRecordsMessageAndUser(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	check := func(action, message string) {
		t.Helper()
		r := h.saves()[0]
		if r.Action != action || r.Message != message || r.User != "tester" || r.Host != "np10" {
			t.Fatalf("newest save %+v, want action %q message %q user tester", r, action, message)
		}
	}
	h.mustRun("init", "-N", "-m", "why")
	check("init", "why")
	h.mustRun("add", "attune.yaml", h.cfg, "--message=why")
	check("add attune.yaml "+h.cfg, "why")
	h.mustRun("add", h.specs)
	check("add "+h.specs, "")
	h.pipeEdit("dns.yaml", dnsWith("600", "www"), "-m", "why")
	check("edit dns.yaml", "why")
	h.mustRun("rename", "app.yaml", "apps/app.yaml", "-m", "why")
	check("rename app.yaml apps/app.yaml", "why")
	renamed := shortID(h.saves()[0].ID)
	h.mustRun("rm", "apps/app.yaml", "-m", "why")
	check("rm apps/app.yaml", "why")
	h.mustRun("restore", "apps/app.yaml", renamed, "-m", "why")
	check("restore apps/app.yaml "+renamed, "why")
	h.mustRun("rm", "apps/app.yaml")
	check("rm apps/app.yaml", "")
	h.app.readLine = func(string) (string, error) { return "apps/app.yaml\n", nil }
	h.mustRun("purge", "apps/app.yaml", "-m", "why")
	check("purge apps/app.yaml", "why")
	h.mustRun("key", "passphrase", "-m", "why")
	check("key passphrase", "why")
}

func TestMessageIsRefusedByCommandsThatDoNotSave(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	for _, args := range [][]string{
		{"ls", "-m", "x"},
		{"cat", "-m", "x", "dns.yaml"},
		{"init", "-m", "x"},
		{"key", "show", "-m", "x"},
		{"log", "-m", "x"},
	} {
		if _, errs := h.mustFail(2, args...); !strings.Contains(errs, "-m applies only") {
			t.Fatalf("attune %s: %q", strings.Join(args, " "), errs)
		}
	}
}

//gavel:serial changes gkit's global color switch
func TestLogListsSavesNewestFirst(t *testing.T) {
	defer color.SetEnabled(false)()
	h := newHarness(t)
	h.mustRun("init", "-N")
	h.mustRun("add", "attune.yaml", h.cfg)
	h.pipeEdit("attune.yaml", h.read(h.cfg)+"# changed\n", "-m", "fix")
	lines := strings.Split(strings.TrimSpace(h.mustRun("log")), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "SAVE") {
		t.Fatalf("log lines %q", lines)
	}
	saves := h.saves()
	for i, want := range []string{"edit attune.yaml", "add attune.yaml", "init"} {
		f := strings.Fields(lines[i+1])
		if f[0] != shortID(saves[i].ID) || len(f[0]) != 8 || f[3] != "np10" || f[4] != "tester" || !strings.Contains(lines[i+1], want) {
			t.Fatalf("log row %d %q, want %s", i, lines[i+1], want)
		}
	}
	if !strings.HasSuffix(lines[1], "fix") || !strings.HasSuffix(lines[3], "-") {
		t.Fatalf("log messages %q", lines)
	}
	if got := strings.Split(strings.TrimSpace(h.mustRun("log", "attune.yaml")), "\n"); len(got) != 3 {
		t.Fatalf("log attune.yaml %q", got)
	}
}

//gavel:serial changes gkit's global color switch
func TestDiffShowsWhatOneSaveChanged(t *testing.T) {
	defer color.SetEnabled(false)()
	h := newHarness(t)
	h.initAndAdd()
	added := shortID(h.saves()[0].ID)
	out := h.mustRun("diff", added)
	if !strings.Contains(out, line("added", "dns.yaml")) || !strings.Contains(out, "+kind: dnsRecordSet\n") {
		t.Fatalf("diff of an add %q", out)
	}
	h.pipeEdit("dns.yaml", dnsWith("600", "www"))
	edit := h.saves()[0]
	want := line("updated", "dns.yaml") +
		"--- dns.yaml@" + shortID(edit.Parent) + "\n+++ dns.yaml@" + shortID(edit.ID) + "\n" +
		"@@ -2,6 +2,6 @@\n zone: example.com\n type: A\n name: www\n-ttl: 300\n+ttl: 600\n values:\n   - 192.0.2.10\n"
	if out := h.mustRun("diff", shortID(edit.ID)); out != want {
		t.Fatalf("diff of an edit\n got %q\nwant %q", out, want)
	}
	if out := h.mustRun("diff", shortID(edit.ID), "dns.yaml"); out != want {
		t.Fatalf("diff limited to dns.yaml %q", out)
	}
	if _, errs := h.mustFail(1, "diff", shortID(edit.ID), "app.yaml"); !strings.Contains(errs, "did not change app.yaml") {
		t.Fatalf("diff of an untouched name %q", errs)
	}
	h.mustRun("rename", "app.yaml", "apps/app.yaml")
	if out := h.mustRun("diff", shortID(h.saves()[0].ID)); out != line("renamed", "app.yaml -> apps/app.yaml") {
		t.Fatalf("diff of a rename %q", out)
	}
	h.mustRun("rm", "apps/app.yaml")
	if out := h.mustRun("diff", shortID(h.saves()[0].ID)); out != line("removed", "apps/app.yaml") {
		t.Fatalf("diff of an rm %q", out)
	}
	h.app.readLine = func(string) (string, error) { return "apps/app.yaml", nil }
	h.mustRun("purge", "apps/app.yaml")
	if out := h.mustRun("diff", shortID(h.saves()[0].ID)); out != line("purged", "apps/app.yaml")+"content purged\n" {
		t.Fatalf("diff of a purge %q", out)
	}
	if out := h.mustRun("diff", added); !strings.Contains(out, line("added", "app.yaml")+"content purged\n") {
		t.Fatalf("diff of an add whose content was purged %q", out)
	}
}

func TestDiffStartsAtTheRecordedHistory(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.mustRun("init", "-N")
	if out := h.mustRun("diff", shortID(h.saves()[0].ID)); out != "history starts at this save\n" {
		t.Fatalf("diff of a new store's first save %q", out)
	}
	h = newHarness(t)
	h.useSchema2Store()
	old := h.saves()
	if len(old) != 3 {
		t.Fatalf("fixture saves %+v", old)
	}
	if _, errs := h.mustFail(1, "diff", shortID(old[0].ID)); !strings.Contains(errs, "predates the recorded history") {
		t.Fatalf("diff of a save before history %q", errs)
	}
	h.pipeEdit("dns.yaml", dnsWith("600", "www"))
	if out := h.mustRun("diff", shortID(h.saves()[0].ID)); out != "history starts at this save\nattune.yaml\ndns.yaml\n" {
		t.Fatalf("diff of the first recorded save %q", out)
	}
}

func TestRestorePutsASpecBackToASave(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	base := shortID(h.saves()[0].ID)
	original := h.mustRun("cat", "dns.yaml")
	h.pipeEdit("dns.yaml", dnsWith("600", "www"))
	count := len(h.saves())
	out := h.mustRun("restore", "dns.yaml", base)
	if out != "restored dns.yaml to "+base+"; run attune plan to see the cloud changes\n" {
		t.Fatalf("restore output %q", out)
	}
	if got := h.mustRun("cat", "dns.yaml"); got != original {
		t.Fatalf("restored content %q", got)
	}
	if saves := h.saves(); len(saves) != count+1 || saves[0].Action != "restore dns.yaml "+base {
		t.Fatalf("restore save %+v", saves[0])
	}
}

func TestRestoreBringsBackRemovedAndRenamedSpecs(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	base := shortID(h.saves()[0].ID)
	app := h.mustRun("cat", "app.yaml")
	h.mustRun("rm", "app.yaml")
	h.mustRun("restore", "app.yaml", base)
	if got := h.mustRun("cat", "app.yaml"); got != app {
		t.Fatalf("restored removed entry %q", got)
	}
	h.mustRun("rename", "dns.yaml", "d2.yaml")
	h.mustRun("restore", "d2.yaml", base)
	h.mustRun("cat", "dns.yaml")
	if _, errs := h.mustFail(1, "cat", "d2.yaml"); !strings.Contains(errs, "not registered") {
		t.Fatalf("rename not undone: %q", errs)
	}
}

func TestRestoreRefusesInvalidOrPurgedContent(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	base := shortID(h.saves()[0].ID)
	h.pipeEdit("dns.yaml", dnsWith("300", "www2"))
	h.mustRun("add", "dns2.yaml", h.spec("dns.yaml"))
	if errs := h.mustUnchanged("restore", "dns.yaml", base); !strings.Contains(errs, "duplicate resource key") || !strings.Contains(errs, "nothing saved") {
		t.Fatalf("restore to content that does not validate %q", errs)
	}
	h.mustRun("rm", "app.yaml")
	h.app.readLine = func(string) (string, error) { return "app.yaml", nil }
	h.mustRun("purge", "app.yaml")
	if errs := h.mustUnchanged("restore", "app.yaml", base); !strings.Contains(errs, "purged") {
		t.Fatalf("restore to purged content %q", errs)
	}
}

func TestSavePrefixMustMatchOneSave(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	if errs := h.mustUnchanged("restore", "dns.yaml", "zzzz"); !strings.Contains(errs, `"zzzz"`) {
		t.Fatalf("unknown prefix %q", errs)
	}
	// Seventeen saves must share a first hex digit.
	shared := ""
	for i := 0; shared == "" && i < 20; i++ {
		h.pipeEdit("dns.yaml", dnsWith([]string{"600", "700"}[i%2], "www"))
		seen := map[string]bool{}
		for _, r := range h.saves() {
			if seen[r.ID[:1]] {
				shared = r.ID[:1]
				break
			}
			seen[r.ID[:1]] = true
		}
	}
	if _, errs := h.mustFail(1, "diff", shared); !strings.Contains(errs, `"`+shared+`" is ambiguous`) {
		t.Fatalf("ambiguous prefix %q", errs)
	}
}

func TestPurgeErasesARemovedSpecsContent(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	marker := "leakedsecret4711"
	secret := filepath.Join(h.root, "secret.yaml")
	if err := os.WriteFile(secret, []byte(dnsWith("300", marker)), 0o600); err != nil {
		t.Fatal(err)
	}
	h.mustRun("add", "secret.yaml", secret)
	h.mustRun("rm", "secret.yaml")
	if !bytes.Contains(h.plainImage(h.store), []byte(marker)) {
		t.Fatal("rm should keep the removed content until purge")
	}
	h.app.readLine = func(string) (string, error) { return "secret.yaml\n", nil }
	code, out, errs := h.run("purge", "secret.yaml")
	if code != 0 || out != line("purged", "secret.yaml") || !strings.Contains(errs, "iCloud file versions still hold the content") {
		t.Fatalf("purge: code %d out %q err %q", code, out, errs)
	}
	if bytes.Contains(h.plainImage(h.store), []byte(marker)) {
		t.Fatal("the saved store still holds the purged content")
	}
	st := h.loadStore(h.store)
	defer st.Close()
	versions, err := st.Versions(h.entryID("secret.yaml"))
	if err != nil || len(versions) == 0 {
		t.Fatalf("versions %v %v", versions, err)
	}
	for _, v := range versions {
		if !v.Purged || len(v.Content) != 0 {
			t.Fatalf("version not purged: %+v", v)
		}
	}
}

func TestPurgeRefusesWithoutAConfirmedRemovedEntry(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	if errs := h.mustUnchanged("purge", "dns.yaml"); !strings.Contains(errs, "run attune rm dns.yaml first") {
		t.Fatalf("purge of a live entry %q", errs)
	}
	h.mustRun("rm", "dns.yaml")
	h.app.readLine = func(string) (string, error) { return "app.yaml\n", nil }
	if errs := h.mustUnchanged("purge", "dns.yaml"); !strings.Contains(errs, "did not match") {
		t.Fatalf("purge with a wrong name %q", errs)
	}
	h.app.isTerminal = func() bool { return false }
	if errs := h.mustUnchanged("purge", "dns.yaml"); !strings.Contains(errs, "needs a terminal") {
		t.Fatalf("purge without a terminal %q", errs)
	}
}

// A refused command on a store whose history has not started writes
// nothing: no history start and no schema upgrade.
func TestRefusalsLeaveAStoreWithoutHistoryUnchanged(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.useSchema2Store()
	refusals := []struct {
		args []string
		want string
	}{
		{[]string{"rm", "nope.yaml"}, "not registered"},
		{[]string{"rename", "nope.yaml", "other.yaml"}, "not registered"},
		{[]string{"add", "dns.yaml", h.spec("dns.yaml")}, "already registered"},
		{[]string{"purge", "dns.yaml"}, "run attune rm dns.yaml first"},
		{[]string{"restore", "dns.yaml", "zzzz"}, `"zzzz"`},
	}
	for _, r := range refusals {
		if errs := h.mustUnchanged(r.args...); !strings.Contains(errs, r.want) {
			t.Fatalf("attune %s: %q", strings.Join(r.args, " "), errs)
		}
	}
	h.app.isTerminal = func() bool { return false }
	h.app.stdin = strings.NewReader("")
	if errs := h.mustUnchanged("edit", "dns.yaml"); !strings.Contains(errs, "nothing saved") {
		t.Fatalf("edit with empty input %q", errs)
	}
	if bytes.Contains(h.plainImage(h.store), []byte("merged_saves")) {
		t.Fatal("a refusal upgraded the store to schema 5")
	}
}

// conflictCopy copies the harness store beside it the way a sync conflict
// does, then applies change to the copy as another Mac's save.
func (h *harness) conflictCopy(change func(st *lockbox.Store)) string {
	h.t.Helper()
	copyPath := filepath.Join(filepath.Dir(h.store), "attune 2.store")
	if err := os.WriteFile(copyPath, h.bytes(h.store), 0o600); err != nil {
		h.t.Fatal(err)
	}
	h.otherMacSave(copyPath, change)
	return copyPath
}

// otherMacSave applies change to the store at path and saves it as np11.
func (h *harness) otherMacSave(path string, change func(st *lockbox.Store)) {
	h.t.Helper()
	st := h.loadStore(path)
	defer st.Close()
	change(st)
	if _, err := st.SaveLogged(lockbox.SaveInfo{Host: "np11", User: "other", Action: "edit dns.yaml", At: testNow}); err != nil {
		h.t.Fatal(err)
	}
}

// setContent returns a change that stores content as name's new version.
func setContent(h *harness, name, content string) func(st *lockbox.Store) {
	return func(st *lockbox.Store) {
		all, err := st.Entries()
		if err != nil {
			h.t.Fatal(err)
		}
		e := entryFor(all, name)
		if _, err := st.AddVersion(e.ID, []byte(content), "np11"); err != nil {
			h.t.Fatal(err)
		}
	}
}

func TestApprovalGuardsRestorePurgeAndMerge(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	base := shortID(h.saves()[0].ID)
	h.mustRun("rm", "app.yaml")
	copyPath := h.conflictCopy(setContent(h, "dns.yaml", dnsWith("900", "www")))
	var asked []string
	h.app.approve = func(req approval) error {
		asked = append(asked, req.Action)
		return errors.New("not approved")
	}
	for _, args := range [][]string{{"restore", "app.yaml", base}, {"purge", "app.yaml"}, {"merge", copyPath}} {
		if errs := h.mustUnchanged(args...); !strings.Contains(errs, "not approved") {
			t.Fatalf("attune %s: %q", strings.Join(args, " "), errs)
		}
	}
	if strings.Join(asked, ",") != "restore,purge,merge" {
		t.Fatalf("approvals asked %v", asked)
	}
}

func TestMergeTakesInACopysChange(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	copyPath := h.conflictCopy(setContent(h, "dns.yaml", dnsWith("900", "www")))
	copyBytes := h.bytes(copyPath)
	out := h.mustRun("merge", copyPath, "-m", "why")
	if out != line("merged", "dns.yaml")+"merged "+copyPath+"; move it aside, then run attune plan\n" {
		t.Fatalf("merge output %q", out)
	}
	if got := h.mustRun("cat", "dns.yaml"); got != dnsWith("900", "www") {
		t.Fatalf("merged content %q", got)
	}
	if r := h.saves()[0]; r.Action != "merge "+copyPath || r.Message != "why" {
		t.Fatalf("merge save %+v", r)
	}
	if !bytes.Equal(copyBytes, h.bytes(copyPath)) {
		t.Fatal("merge changed the copy")
	}
	if out := h.mustRun("merge", copyPath); out != copyPath+" holds no save the store lacks; move it aside\n" {
		t.Fatalf("second merge %q", out)
	}
}

func TestMergeConflictNeedsAChosenSide(t *testing.T) {
	t.Parallel()
	for side, want := range map[string]string{"other": dnsWith("900", "www"), "this": dnsWith("600", "www")} {
		t.Run(side, func(t *testing.T) {
			h := newHarness(t)
			h.initAndAdd()
			copyPath := h.conflictCopy(setContent(h, "dns.yaml", dnsWith("900", "www")))
			h.pipeEdit("dns.yaml", dnsWith("600", "www"))
			key := fmt.Sprintf("entry %d", h.entryID("dns.yaml"))
			errs := h.mustUnchanged("merge", copyPath)
			if !strings.Contains(errs, fmt.Sprintf("conflict %q: dns.yaml: both copies changed this entry", key)) || !strings.Contains(errs, "nothing saved") {
				t.Fatalf("merge with an unchosen conflict %q", errs)
			}
			h.mustRun("merge", copyPath, "-k", key+"="+side)
			if got := h.mustRun("cat", "dns.yaml"); got != want {
				t.Fatalf("-k %s=%s kept %q", key, side, got)
			}
		})
	}
}

// A spec name holding @ gets an escaped conflict key, which -k takes back.
func TestMergeConflictKeyEscapesTheName(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	copyPath := h.conflictCopy(func(st *lockbox.Store) {
		e, err := st.AddEntry("x@y.yaml", 0o600, "", lockbox.UnknownOwnership)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddVersion(e.ID, []byte(dnsWith("300", "alt")), "np11"); err != nil {
			t.Fatal(err)
		}
	})
	mine := filepath.Join(h.root, "mine.yaml")
	if err := os.WriteFile(mine, []byte(dnsWith("300", "mine")), 0o600); err != nil {
		t.Fatal(err)
	}
	h.mustRun("add", "x@y.yaml", mine)
	key := "target x%40y.yaml@"
	errs := h.mustUnchanged("merge", copyPath)
	if !strings.Contains(errs, fmt.Sprintf("conflict %q: x@y.yaml: both copies hold this target and host", key)) || !strings.Contains(errs, "nothing saved") {
		t.Fatalf("merge with a target conflict %q", errs)
	}
	count := len(h.saves())
	h.mustRun("merge", copyPath, "-k", key+"=this")
	if len(h.saves()) != count+1 {
		t.Fatal("merge with the escaped key saved nothing")
	}
	if got := h.mustRun("cat", "x@y.yaml"); got != dnsWith("300", "mine") {
		t.Fatalf("-k %s=this kept %q", key, got)
	}
}

// A refused restore or merge, and a merge with nothing to take in, never
// reach the approval step.
func TestRefusalsAskForNoApproval(t *testing.T) {
	t.Parallel()
	var asked []string
	track := func(h *harness) {
		h.app.approve = func(req approval) error {
			asked = append(asked, req.Action)
			return nil
		}
	}
	refuse := func(h *harness, want string, args ...string) {
		t.Helper()
		asked = nil
		if errs := h.mustUnchanged(args...); !strings.Contains(errs, want) {
			t.Fatalf("attune %s: %q", strings.Join(args, " "), errs)
		}
		if len(asked) != 0 {
			t.Fatalf("attune %s asked for approval %v", strings.Join(args, " "), asked)
		}
	}

	h := newHarness(t)
	h.initAndAdd()
	track(h)
	base := shortID(h.saves()[0].ID)
	h.mustRun("rename", "dns.yaml", "zones/dns.yaml")
	other := filepath.Join(h.root, "other.yaml")
	if err := os.WriteFile(other, []byte(dnsWith("300", "other")), 0o600); err != nil {
		t.Fatal(err)
	}
	h.mustRun("add", "dns.yaml", other)
	refuse(h, "another live entry holds the name", "restore", "zones/dns.yaml", base)

	h = newHarness(t)
	h.initAndAdd()
	track(h)
	base = shortID(h.saves()[0].ID)
	h.pipeEdit("dns.yaml", dnsWith("300", "www2"))
	h.mustRun("add", "dns2.yaml", h.spec("dns.yaml"))
	refuse(h, "duplicate resource key", "restore", "dns.yaml", base)

	h = newHarness(t)
	h.initAndAdd()
	track(h)
	copyPath := h.conflictCopy(setContent(h, "dns.yaml", dnsWith("900", "www")))
	h.pipeEdit("dns.yaml", dnsWith("600", "www"))
	refuse(h, "pick a side for each conflict", "merge", copyPath)

	h = newHarness(t)
	h.initAndAdd()
	track(h)
	copyPath = h.conflictCopy(setContent(h, "dns.yaml", "kind: nonsense\n"))
	refuse(h, "do not validate", "merge", copyPath)

	h = newHarness(t)
	h.initAndAdd()
	track(h)
	copyPath = h.conflictCopy(setContent(h, "dns.yaml", dnsWith("900", "www")))
	h.mustRun("merge", copyPath)
	asked = nil
	if out := h.mustRun("merge", copyPath); out != copyPath+" holds no save the store lacks; move it aside\n" {
		t.Fatalf("second merge %q", out)
	}
	if len(asked) != 0 {
		t.Fatalf("a merge with nothing to take in asked for approval %v", asked)
	}
}

func TestMergeRefusesCopiesItCannotTakeIn(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	unrelated := filepath.Join(h.root, "unrelated.store")
	if code, out, errs := h.runRaw("init", "-N", "-t", unrelated); code != 0 {
		t.Fatalf("init unrelated: %d %q %q", code, out, errs)
	}
	if errs := h.mustUnchanged("merge", unrelated); !strings.Contains(errs, "share no logged save") {
		t.Fatalf("merge of an unrelated store %q", errs)
	}
	copyPath := h.conflictCopy(setContent(h, "dns.yaml", dnsWith("900", "www")))
	h.mustRun("merge", copyPath)
	h.otherMacSave(copyPath, setContent(h, "dns.yaml", dnsWith("1200", "www")))
	if errs := h.mustUnchanged("merge", copyPath); !strings.Contains(errs, "already merged") {
		t.Fatalf("merge of an already merged copy %q", errs)
	}
	if err := os.Remove(copyPath); err != nil {
		t.Fatal(err)
	}
	copyPath = h.conflictCopy(setContent(h, "dns.yaml", "kind: nonsense\n"))
	if errs := h.mustUnchanged("merge", copyPath); !strings.Contains(errs, "do not validate") {
		t.Fatalf("merge of specs that do not validate %q", errs)
	}
	if _, errs := h.mustFail(2, "merge", copyPath, "-k", "entry 1=both"); !strings.Contains(errs, "usage") {
		t.Fatalf("merge with a bad side %q", errs)
	}
}

func TestOpeningTheStoreReportsADivergedCopy(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	copyPath := h.conflictCopy(setContent(h, "dns.yaml", dnsWith("900", "www")))
	_, _, errs := h.run("cat", "dns.yaml")
	if !strings.Contains(errs, "0 save(s) only in the store, 1 only in the copy; run attune merge "+copyPath) {
		t.Fatalf("divergence warning %q", errs)
	}
}

//gavel:serial changes gkit's global color switch
func TestASchema2StoreUpgradesOnItsNextSave(t *testing.T) {
	defer color.SetEnabled(false)()
	h := newHarness(t)
	h.useSchema2Store()
	if bytes.Contains(h.plainImage(h.store), []byte("merged_saves")) {
		t.Fatal("fixture already holds schema 5 tables")
	}
	if got := lsNames(h.mustRun("ls")); strings.Join(got, ",") != "attune.yaml,dns.yaml" {
		t.Fatalf("fixture entries %v", got)
	}
	h.pipeEdit("dns.yaml", dnsWith("600", "www"))
	if !bytes.Contains(h.plainImage(h.store), []byte("merged_saves")) {
		t.Fatal("the first save did not write schema 5")
	}
	lines := strings.Split(strings.TrimSpace(h.mustRun("log")), "\n")
	if len(lines) != 5 || !strings.Contains(lines[1], "edit dns.yaml") || !strings.Contains(lines[4], "init") {
		t.Fatalf("log after the upgrade %q", lines)
	}
}

func TestANewerSchemaNamesTheUpgradeStep(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.initAndAdd()
	key := h.storeKey(h.store)
	hdr, plain, err := lockbox.Open(h.bytes(h.store), key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plain, []byte("schema_version5")) {
		t.Fatal("no schema_version row to raise")
	}
	sealed, err := lockbox.Seal(hdr, key, bytes.ReplaceAll(plain, []byte("schema_version5"), []byte("schema_version9")))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.store, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	hint := "run go install github.com/queone/attune/cmd/attune@latest"
	if _, errs := h.mustFail(1, "cat", "dns.yaml"); !strings.Contains(errs, hint) {
		t.Fatalf("cat of a newer store %q", errs)
	}
	if out, _ := h.mustFail(1, "st"); !strings.Contains(out, hint) {
		t.Fatalf("st of a newer store %q", out)
	}
}
