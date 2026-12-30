# attune History

> One section per release that made a decision or accepted a risk, newest first, with the reason for each. What a release changed is in `CHANGELOG.md` and git, and settled design is in `arch.md`. Search this file before you ask to reopen a decision.

The full text up to v1.19.2, with the blocks that some bullets here refer to, is in
`git show v1.19.2:./history.md`, run from this folder.

## v1.19.13

Decisions:
- No test proves that help or the README never names removed commands, by gavel's test rule. The
  help ban also wrongly covered the live `diff` command.
- The check that retired AWS command pairs stay refused remains, because it guards the allowlist.

## v1.19.3

Decisions:
- attune moves from Govna to gavel v0.69.0, because Govna is frozen and gavel replaces it.
- `history.md` keeps only decisions and risks; `git show v1.19.2:./history.md` keeps the full old text.
- A test that changes the environment, the working folder, standard streams, the `now` clock, the provider
  registry, or gkit's color switch runs serial. All other tests run in parallel.
- A test that unsets a variable restores any value the test process inherited.
- `README.md` says that `./build.sh` installs attune only from a clean release tag, as gavel does.

Risks:
- A clean race run proves only that run. A new test that changes shared state needs its own serial mark.
- `./build.sh` now needs Bash 5 and Go, and its first run downloads the pinned gavel build.

## v1.19.2

Decisions:
- `purge` keeps its approval order, because it already checks before it asks.
- The approval order changes now, so a later Touch ID check (`nod`) never prompts for a refused restore or merge.

Risks:
- A refusal inside `lockbox.Restore` or `lockbox.Merge` is covered by the order, but tests name a representative set.

## v1.19.1

Decisions:
- `add DIR` keeps partial saves, so a re-run after adding one new file picks it up.

Risks:
- On a schema 2 store, a partly refused `add DIR` still saves, which upgrades the store to schema 5.

## v1.19.0

Decisions:
- `restore` replaces the planned `revert` name, to match `lockbox.Restore` and macfit.
- `purge` has no flag that skips its prompt, so no unattended process can purge.
- `merge` saves nothing until each conflict has a side, and never changes or deletes the copy.
- `diff` uses its own line diff, with no new dependency and no plaintext file on disk.
- A reason is optional, so scripted `cat | sd | edit` pipelines keep working.

Risks:
- attune v1.18.x cannot open the store after its first v1.19.0 save; upgrade every Mac first.
- Conflict copies, backups, APFS snapshots, and iCloud file versions keep purged content.
- `restore` records a save even when the entry already has that state.

## v1.18.0

Decisions:
- Update and delete lines keep their summary, since the operator already knows an existing resource's id.
- Buckets, budgets, DNS records and zones, resource groups, and role definitions and assignments show no id.
- An update's `Put` call may return an empty id and makes no extra lookup call.
- Piped `edit` refuses empty input, so a failed pipe step cannot replace a stored spec with nothing.
- Piped `edit` refuses invalid input with nothing saved, since no editor is open to fix it.

Risks:
- No live apply has confirmed a printed id yet; a post-release check on a new instance remains.

## v1.17.0

Decisions:
- attune does not probe the guardrail before writes; it discards CLI error text, and SNS and CloudWatch have no dry-run.
- A CloudWatch denial leaves the topic and tagged check; the next apply after the guardrail edit adds the alarm.
- A topic left by a failed Route 53 create stays out of scope; prune cannot find it if the spec goes first.

Risks:
- No organization with an unedited guardrail was available to test the denial live.
- The hint omits `cloudwatch:DescribeAlarms`, which plan reads and the documented edit does not list.

## v1.16.1

Risks:
- The fault existed since v1.9.0; an unfiltered plan listed firewalls first and hid it.

## v1.16.0

Decisions:
- An unset `metadataHopLimit` stays unmanaged, so the image's default remains and existing specs plan no change.
- The guardrail check stays out of this release so the hop-limit fix is not delayed.

Risks:
- No live AWS call has confirmed the combined `--http-tokens` and `--http-put-response-hop-limit` call; a post-release check on mud's VM covers it.
