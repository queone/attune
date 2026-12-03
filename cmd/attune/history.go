package main

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/queone/gkit/color"
	"github.com/queone/gkit/lockbox"
)

// approval names one protected change: the action (restore, purge, or
// merge), the entry name or copy path it acts on, and the save it targets,
// if any.
type approval struct {
	Action string
	Target string
	Save   string
}

// confirm is the default approval. purge warns and needs its entry name
// typed at a terminal; restore and merge pass without a prompt for now.
func (a *app) confirm(req approval) error {
	if req.Action != "purge" {
		return nil
	}
	if !a.isTerminal() {
		return errors.New("purge needs a terminal to confirm; nothing purged")
	}
	a.errorf("warning: purge erases every stored version of %s for good. Conflict copies, backups, "+
		"APFS local snapshots, and iCloud file versions still hold the content, and its name and save messages stay in the store.", req.Target)
	got, err := a.readLine("Type " + req.Target + " to purge it: ")
	if err != nil {
		return fmt.Errorf("read confirmation: %w; nothing purged", err)
	}
	if strings.TrimSpace(got) != req.Target {
		return errors.New("the typed name did not match; nothing purged")
	}
	return nil
}

// shortID is the save-id prefix log prints.
func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// findSave returns the one save whose id starts with prefix.
func findSave(st *lockbox.Store, prefix string) (lockbox.SaveRecord, error) {
	saves, err := st.Saves()
	if err != nil {
		return lockbox.SaveRecord{}, err
	}
	var found []lockbox.SaveRecord
	if prefix != "" {
		for _, r := range saves {
			if strings.HasPrefix(r.ID, prefix) {
				found = append(found, r)
			}
		}
	}
	switch len(found) {
	case 0:
		return lockbox.SaveRecord{}, fmt.Errorf("no save matches %q; run `attune log` for the ids", prefix)
	case 1:
		return found[0], nil
	}
	return lockbox.SaveRecord{}, fmt.Errorf("save %q is ambiguous: %d saves start with it; give more characters", prefix, len(found))
}

// resolveEntry returns the live entry named name, otherwise the most
// recently removed entry with that name, otherwise nil.
func resolveEntry(st *lockbox.Store, name string) (*lockbox.Entry, error) {
	all, err := st.AllEntries()
	if err != nil {
		return nil, err
	}
	var pick *lockbox.Entry
	var newest uint64
	for i := range all {
		e := &all[i]
		if e.Target != name {
			continue
		}
		if !e.Removed {
			return e, nil
		}
		hist, err := st.EntryHistory(e.ID)
		if err != nil {
			return nil, err
		}
		var gen uint64
		if len(hist) > 0 {
			gen = hist[len(hist)-1].Generation
		}
		if pick == nil || gen > newest {
			pick, newest = e, gen
		}
	}
	return pick, nil
}

// printTable prints rows as aligned columns; every row after the header is
// dark grey, and the last column is never padded.
func printTable(w io.Writer, rows [][]string) {
	widths := make([]int, len(rows[0]))
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], len(c))
		}
	}
	for ri, r := range rows {
		cells := make([]string, len(r))
		for i, c := range r {
			cell := c
			if i < len(r)-1 {
				cell = fmt.Sprintf("%-*s", widths[i], c)
			}
			if ri > 0 {
				cell = color.Gra4(cell)
			}
			cells[i] = cell
		}
		fmt.Fprintln(w, strings.Join(cells, "  "))
	}
}

// orDash returns s, or "-" when s is empty.
func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// cmdLog lists the store's saves newest first, or only the saves that
// recorded one entry.
func (a *app) cmdLog(ref storeRef, args []string) int {
	_, pos, err := parseArgs(args, nil)
	if err != nil || len(pos) > 1 {
		a.errorf("log: usage: attune log [NAME]")
		return 2
	}
	st, err := a.openStore(ref.path)
	if err != nil {
		a.errorf("log: %s", err)
		return 1
	}
	defer st.Close()
	saves, err := st.Saves()
	if err != nil {
		a.errorf("log: %s", err)
		return 1
	}
	if len(pos) == 1 {
		e, err := resolveEntry(st, pos[0])
		if err != nil {
			a.errorf("log: %s", err)
			return 1
		}
		if e == nil {
			a.errorf("log: %s is not registered", pos[0])
			return 1
		}
		hist, err := st.EntryHistory(e.ID)
		if err != nil {
			a.errorf("log: %s", err)
			return 1
		}
		recorded := map[string]bool{}
		for _, h := range hist {
			recorded[h.SaveID] = true
		}
		saves = slices.DeleteFunc(saves, func(r lockbox.SaveRecord) bool { return !recorded[r.ID] })
	}
	rows := [][]string{{"SAVE", "WHEN", "MAC", "USER", "ACTION", "MESSAGE"}}
	for _, r := range saves {
		when := "-"
		if !r.At.IsZero() {
			when = r.At.Local().Format(time.DateTime)
		}
		rows = append(rows, []string{shortID(r.ID), when, orDash(r.Host), orDash(r.User), orDash(r.Action), orDash(r.Message)})
	}
	printTable(a.stdout, rows)
	return 0
}

// cmdDiff shows what one save changed in each entry it recorded, compared
// with the save before it.
func (a *app) cmdDiff(ref storeRef, args []string) int {
	_, pos, err := parseArgs(args, nil)
	if err != nil || len(pos) == 0 || len(pos) > 2 {
		a.errorf("diff: usage: attune diff SAVE [NAME]")
		return 2
	}
	st, err := a.openStore(ref.path)
	if err != nil {
		a.errorf("diff: %s", err)
		return 1
	}
	defer st.Close()
	r, err := findSave(st, pos[0])
	if err != nil {
		a.errorf("diff: %s", err)
		return 1
	}
	if _, err := st.EntriesAt(r.ID); err != nil {
		if errors.Is(err, lockbox.ErrNoHistory) {
			a.errorf("diff: save %s predates the recorded history; nothing to compare", shortID(r.ID))
		} else {
			a.errorf("diff: %s", err)
		}
		return 1
	}
	states, err := st.SaveEntries(r.ID)
	if err != nil {
		a.errorf("diff: %s", err)
		return 1
	}
	before := map[int64]lockbox.EntryState{}
	start := r.Parent == ""
	if !start {
		at, err := st.EntriesAt(r.Parent)
		switch {
		case errors.Is(err, lockbox.ErrNoHistory):
			start = true
		case err != nil:
			a.errorf("diff: %s", err)
			return 1
		}
		for _, s := range at {
			before[s.ID] = s
		}
	}
	if len(pos) == 2 {
		name := pos[1]
		states = slices.DeleteFunc(states, func(s lockbox.EntryState) bool {
			b, had := before[s.ID]
			return s.Target != name && (!had || b.Target != name)
		})
		if len(states) == 0 {
			a.errorf("diff: save %s did not change %s", shortID(r.ID), name)
			return 1
		}
	}
	if start {
		fmt.Fprintln(a.stdout, "history starts at this save")
		for _, s := range states {
			fmt.Fprintln(a.stdout, s.Target)
		}
		return 0
	}
	for _, s := range states {
		if err := a.diffEntry(st, r, before, s); err != nil {
			a.errorf("diff: %s", err)
			return 1
		}
	}
	return 0
}

// diffEntry prints one entry's change at save r against its state before.
func (a *app) diffEntry(st *lockbox.Store, r lockbox.SaveRecord, before map[int64]lockbox.EntryState, s lockbox.EntryState) error {
	b, had := before[s.ID]
	wasLive := had && !b.Removed
	versions, err := st.Versions(s.ID)
	if err != nil {
		return err
	}
	byID := map[int64]lockbox.Version{}
	purged := false
	for _, v := range versions {
		byID[v.ID] = v
		purged = purged || v.Purged
	}
	var oldVersion int64
	if had {
		oldVersion = b.VersionID
	}
	content := func() {
		if oldVersion == s.VersionID {
			return
		}
		ov, nv := byID[oldVersion], byID[s.VersionID]
		if ov.Purged || nv.Purged {
			fmt.Fprintln(a.stdout, "content purged")
			return
		}
		oldName := s.Target + "@" + shortID(r.Parent)
		if had {
			oldName = b.Target + "@" + shortID(r.Parent)
		}
		unifiedDiff(a.stdout, oldName, s.Target+"@"+shortID(r.ID), splitLines(ov.Content), splitLines(nv.Content))
	}
	switch {
	case !wasLive && s.Removed:
		if purged {
			fmt.Fprintln(a.stdout, status("purged", s.Target))
			fmt.Fprintln(a.stdout, "content purged")
		} else {
			fmt.Fprintln(a.stdout, status("unchanged", s.Target))
		}
	case wasLive && s.Removed:
		fmt.Fprintln(a.stdout, status("removed", s.Target))
	case !wasLive:
		word := "added"
		if had {
			word = "restored"
		}
		fmt.Fprintln(a.stdout, status(word, s.Target))
		content()
	default:
		changed := false
		if b.Target != s.Target {
			fmt.Fprintln(a.stdout, status("renamed", b.Target+" -> "+s.Target))
			changed = true
		}
		if b.VersionID != s.VersionID {
			fmt.Fprintln(a.stdout, status("updated", s.Target))
			content()
			changed = true
		}
		if !changed {
			fmt.Fprintln(a.stdout, status("unchanged", s.Target))
		}
	}
	return nil
}

// cmdRestore puts one entry back to its recorded state at a save, when the
// result validates with the rest of the store.
func (a *app) cmdRestore(ref storeRef, args []string) int {
	_, pos, err := parseArgs(args, nil)
	if err != nil || len(pos) != 2 {
		a.errorf("restore: usage: attune restore NAME SAVE")
		return 2
	}
	name := pos[0]
	st, err := a.openStore(ref.path)
	if err != nil {
		a.errorf("restore: %s", err)
		return 1
	}
	defer st.Close()
	e, err := resolveEntry(st, name)
	if err != nil {
		a.errorf("restore: %s", err)
		return 1
	}
	if e == nil {
		a.errorf("restore: %s is not registered", name)
		return 1
	}
	r, err := findSave(st, pos[1])
	if err != nil {
		a.errorf("restore: %s", err)
		return 1
	}
	if err := st.Restore(e.ID, r.ID); err != nil {
		if errors.Is(err, lockbox.ErrExists) {
			a.errorf("restore: another live entry holds the name %s had at save %s; rename or remove it first; nothing saved", name, shortID(r.ID))
		} else {
			a.errorf("restore: %s; nothing saved", err)
		}
		return 1
	}
	all, err := st.Entries()
	if err != nil {
		a.errorf("restore: %s", err)
		return 1
	}
	for _, live := range all {
		if live.ID != e.ID {
			continue
		}
		latest, ok, err := st.Latest(live.ID)
		if err != nil {
			a.errorf("restore: %s", err)
			return 1
		}
		if ok {
			if err := validateEntry(st, live.Target, latest.Content, live.ID); err != nil {
				a.errorf("restore: %s: %s; nothing saved", live.Target, err)
				return 1
			}
		}
	}
	if err := a.approve(approval{Action: "restore", Target: name, Save: r.ID}); err != nil {
		a.errorf("restore: %s", err)
		return 1
	}
	if err := a.save(st, "restore "+strings.Join(pos, " ")); err != nil {
		a.errorf("restore: %s", err)
		return 1
	}
	fmt.Fprintf(a.stdout, "restored %s to %s; run attune plan to see the cloud changes\n", name, shortID(r.ID))
	return 0
}

// cmdPurge erases a removed entry's stored content after the approval.
func (a *app) cmdPurge(ref storeRef, args []string) int {
	_, pos, err := parseArgs(args, nil)
	if err != nil || len(pos) != 1 {
		a.errorf("purge: usage: attune purge NAME")
		return 2
	}
	name := pos[0]
	st, err := a.openStore(ref.path)
	if err != nil {
		a.errorf("purge: %s", err)
		return 1
	}
	defer st.Close()
	e, err := resolveEntry(st, name)
	if err != nil {
		a.errorf("purge: %s", err)
		return 1
	}
	switch {
	case e == nil:
		a.errorf("purge: %s is not registered", name)
		return 1
	case !e.Removed:
		a.errorf("purge: %s is live; run attune rm %s first", name, name)
		return 1
	}
	if err := a.approve(approval{Action: "purge", Target: name}); err != nil {
		a.errorf("purge: %s", err)
		return 1
	}
	if err := st.Purge(e.ID); err != nil {
		a.errorf("purge: %s; nothing saved", err)
		return 1
	}
	if err := a.save(st, "purge "+name); err != nil {
		a.errorf("purge: %s", err)
		return 1
	}
	fmt.Fprintln(a.stdout, status("purged", name))
	return 0
}

// cmdMerge takes in the changes a sync conflict copy holds since the newest
// save it shares with the store. It never changes the copy.
func (a *app) cmdMerge(ref storeRef, args []string) int {
	usage := func() int {
		a.errorf("merge: usage: attune merge COPY [-k KEY=this|other]...")
		return 2
	}
	keeps, rest, err := splitFlag(args, "-k", "--keep", "KEY=this|other")
	if err != nil {
		return usage()
	}
	_, pos, err := parseArgs(rest, nil)
	if err != nil || len(pos) != 1 {
		return usage()
	}
	choices := map[string]lockbox.Side{}
	for _, k := range keeps {
		i := strings.LastIndex(k, "=")
		if i <= 0 {
			return usage()
		}
		switch k[i+1:] {
		case "this":
			choices[k[:i]] = lockbox.KeepThis
		case "other":
			choices[k[:i]] = lockbox.KeepOther
		default:
			return usage()
		}
	}
	copyPath, err := absPath(pos[0])
	if err != nil {
		a.errorf("merge: %s", err)
		return 1
	}
	if copyPath == filepath.Clean(ref.path) {
		a.errorf("merge: %s is the store itself; name a conflict copy beside it", pos[0])
		return 1
	}
	st, err := a.openStore(ref.path)
	if err != nil {
		a.errorf("merge: %s", err)
		return 1
	}
	defer st.Close()
	other, err := a.openCopy(copyPath)
	if err != nil {
		a.errorf("merge: %s", err)
		return 1
	}
	defer other.Close()
	res, err := st.Merge(other, choices)
	if errors.Is(err, lockbox.ErrConflicts) {
		for _, c := range res.Conflicts {
			a.errorf("merge: conflict %q: %s: %s", c.Key, c.Target, c.Reason)
		}
		a.errorf("merge: nothing saved; pick a side for each conflict with -k 'KEY=this' or -k 'KEY=other'")
		return 1
	}
	if err != nil {
		a.errorf("merge: %s; nothing saved", err)
		return 1
	}
	if len(res.Merged) == 0 {
		fmt.Fprintf(a.stdout, "%s holds no save the store lacks; move it aside\n", pos[0])
		return 0
	}
	if err := validateStore(st); err != nil {
		a.errorf("merge: the merged specs do not validate: %s; nothing saved", err)
		return 1
	}
	if err := a.approve(approval{Action: "merge", Target: copyPath}); err != nil {
		a.errorf("merge: %s", err)
		return 1
	}
	if err := a.save(st, "merge "+pos[0]); err != nil {
		a.errorf("merge: %s", err)
		return 1
	}
	for _, e := range res.Applied {
		fmt.Fprintln(a.stdout, status("merged", e.Target))
	}
	fmt.Fprintf(a.stdout, "merged %s; move it aside, then run attune plan\n", pos[0])
	return 0
}

// openCopy loads a store copy with its own key from the keychain.
func (a *app) openCopy(path string) (*lockbox.Store, error) {
	_, hdr, err := readStoreHeader(path)
	if err != nil {
		return nil, err
	}
	key, err := a.keys.Get(lockbox.KeyIDString(hdr.KeyID))
	if err != nil {
		return nil, fmt.Errorf("key for %s: %w", path, err)
	}
	other, err := lockbox.Load(path, key)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, schemaHint(err))
	}
	return other, nil
}

// validateStore checks the stored configuration and every stored spec
// together, the way validate does.
func validateStore(st *lockbox.Store) error {
	config, err := storedConfig(st)
	if err != nil {
		return err
	}
	_, err = loadStoreBundle(st, Resolve(config, Overrides{}).Provider)
	return err
}

// splitLines splits content into lines without their newlines.
func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// diffOp is one line of a line diff: ' ' kept, '-' removed, '+' added.
type diffOp struct {
	kind byte
	text string
}

// lineDiff returns a shortest edit script from a to b, using Myers'
// algorithm.
func lineDiff(a, b []string) []diffOp {
	n, m := len(a), len(b)
	most := n + m
	off := most + 1
	v := make([]int, 2*most+3)
	var trace [][]int
	for d := 0; d <= most; d++ {
		trace = append(trace, slices.Clone(v))
		done := false
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x, y = x+1, y+1
			}
			v[off+k] = x
			if x >= n && y >= m {
				done = true
				break
			}
		}
		if done {
			break
		}
	}
	var ops []diffOp
	x, y := n, m
	for d, v := range slices.Backward(trace) {

		k := x - y
		var pk int
		if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := v[off+pk]
		py := px - pk
		for x > px && y > py {
			ops = append(ops, diffOp{' ', a[x-1]})
			x, y = x-1, y-1
		}
		if d > 0 {
			if x == px {
				ops = append(ops, diffOp{'+', b[y-1]})
			} else {
				ops = append(ops, diffOp{'-', a[x-1]})
			}
		}
		x, y = px, py
	}
	slices.Reverse(ops)
	return ops
}

// diffContext is the number of unchanged lines around each change.
const diffContext = 3

// unifiedDiff writes the change from a to b as a unified diff with
// diffContext lines of context, or nothing when the two are equal.
func unifiedDiff(w io.Writer, oldName, newName string, a, b []string) {
	ops := lineDiff(a, b)
	if !slices.ContainsFunc(ops, func(o diffOp) bool { return o.kind != ' ' }) {
		return
	}
	fmt.Fprintln(w, color.Red5("--- "+oldName))
	fmt.Fprintln(w, color.Grn5("+++ "+newName))
	// oldAt and newAt count the old and new lines before each op.
	oldAt := make([]int, len(ops)+1)
	newAt := make([]int, len(ops)+1)
	for i, o := range ops {
		oldAt[i+1], newAt[i+1] = oldAt[i], newAt[i]
		if o.kind != '+' {
			oldAt[i+1]++
		}
		if o.kind != '-' {
			newAt[i+1]++
		}
	}
	for i := 0; i < len(ops); {
		for i < len(ops) && ops[i].kind == ' ' {
			i++
		}
		if i == len(ops) {
			break
		}
		start, end := max(0, i-diffContext), i+1
		for j := i + 1; j < len(ops); {
			if ops[j].kind != ' ' {
				end = j + 1
				j++
				continue
			}
			run := j
			for run < len(ops) && ops[run].kind == ' ' {
				run++
			}
			if run == len(ops) || run-j > 2*diffContext {
				break
			}
			j = run
		}
		stop := min(len(ops), end+diffContext)
		fmt.Fprintln(w, color.Gra5(fmt.Sprintf("@@ -%s +%s @@",
			hunkRange(oldAt[start], oldAt[stop]-oldAt[start]), hunkRange(newAt[start], newAt[stop]-newAt[start]))))
		for _, o := range ops[start:stop] {
			l := string(o.kind) + o.text
			switch o.kind {
			case '-':
				l = color.Red5(l)
			case '+':
				l = color.Grn5(l)
			}
			fmt.Fprintln(w, l)
		}
		i = stop
	}
}

// hunkRange renders one side of a hunk header: the first line, counted from
// 1, and the line count; an empty side names the line before it.
func hunkRange(before, count int) string {
	if count == 0 {
		return fmt.Sprintf("%d,0", before)
	}
	return fmt.Sprintf("%d,%d", before+1, count)
}
