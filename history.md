# attune History

> One section per release, newest first: what the release added, changed, removed, or deferred in the product, its design, and its code, and why. Governance, toolchain, and release mechanics stay in `CHANGELOG.md` and git. Settled design is in `arch.md`. Search it to learn why a release changed the product.

## v1.19.2

Changed:
- attune pins gkit v0.101.2, up from v0.101.0.
- A save that `attune merge` took in from a conflict copy now shows as `in store`, not `lost`, on the Mac that made it.
- A merge conflict key escapes `%` and `@` in the spec name, such as `target x%40y.yaml@`, so each name gets its own key.
- `restore` and `merge` ask for approval only after their checks pass, just before they save.

Decisions:
- `purge` keeps its approval order, because it already checks before it asks.
- The approval order changes now, so a later Touch ID check (`nod`) never prompts for a refused restore or merge.

Risks:
- A refusal inside `lockbox.Restore` or `lockbox.Merge` is covered by the order, but tests name a representative set.

## v1.19.1

Added:
- A test runs refused commands on a store without history and requires the store file to stay unchanged.
- A test covers `add DIR` with one invalid file: it saves the valid files and exits 1.

Changed:
- `docs/store.md` states that `add DIR` saves the files that validate and exits 1 when it refuses any.

Decisions:
- `add DIR` keeps partial saves, so a re-run after adding one new file picks it up.

Risks:
- On a schema 2 store, a partly refused `add DIR` still saves, which upgrades the store to schema 5.

## v1.19.0

Added:
- `-m MSG` records a reason with every command that saves the store.
- `log [NAME]` lists saves newest first with id, time, Mac, user, command, and reason.
- `diff SAVE [NAME]` shows what one save changed as a unified diff, computed in process.
- `restore NAME SAVE` returns one spec to its state at a save; the result must validate.
- `purge NAME` erases a removed spec's stored content after the user types NAME at a terminal.
- `merge COPY` takes in the saves of a sync conflict copy; `-k KEY=this|other` picks each conflict's side.
- Opening the store reports how a conflict copy diverged and names `attune merge COPY`.

Changed:
- attune uses gkit v0.101.0; the first save writes lockbox schema 5.
- The save log keeps every save instead of the newest 100.
- `rm` keeps the removed spec's versions, so `restore` can bring it back until `purge`.
- An unsupported store schema error names `go install github.com/queone/attune/cmd/attune@latest`.

Deferred:
- Undo of every entry that one save changed, as one command.
- The `nod` Touch ID approval check; `restore`, `purge`, and `merge` share one approval function for it.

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

Added:
- Apply prints the provider id for each created instance, Elastic IP, IAM role, firewall, health check, app registration, and security group.
- A created Elastic IP's applied line shows its allocation id, then its public address.
- `attune edit NAME` reads the new spec from standard input when standard input is not a terminal.

Changed:
- Five capability `Put` calls return the provider id; `PutAddress` returns the allocation id and the public address.
- `edit` without a terminal no longer fails with `edit needs a terminal`.

Decisions:
- Update and delete lines keep their summary, since the operator already knows an existing resource's id.
- Buckets, budgets, DNS records and zones, resource groups, and role definitions and assignments show no id.
- An update's `Put` call may return an empty id and makes no extra lookup call.
- Piped `edit` refuses empty input, so a failed pipe step cannot replace a stored spec with nothing.
- Piped `edit` refuses invalid input with nothing saved, since no editor is open to fix it.

Risks:
- No live apply has confirmed a printed id yet; a post-release check on a new instance remains.

## v1.17.0

Changed:
- A health check's apply creates its SNS topic and subscriptions before the Route 53 check, so an SNS denial leaves nothing.
- A rejected SNS or CloudWatch call in `us-east-1` names the region guardrail fix in its error.

Decisions:
- attune does not probe the guardrail before writes; it discards CLI error text, and SNS and CloudWatch have no dry-run.
- A CloudWatch denial leaves the topic and tagged check; the next apply after the guardrail edit adds the alarm.
- A topic left by a failed Route 53 create stays out of scope; prune cannot find it if the spec goes first.

Risks:
- No organization with an unedited guardrail was available to test the denial live.
- The hint omits `cloudwatch:DescribeAlarms`, which plan reads and the documented edit does not list.

## v1.16.1

Changed:
- An instance's live security group shows as its firewall name in a plan filtered with `-k instance`.
- Before, such a plan compared the group id with the spec's name and reported false firewall drift.

Risks:
- The fault existed since v1.9.0; an unfiltered plan listed firewalls first and hid it.

## v1.16.0

Added:
- The `instance` kind accepts optional `metadataHopLimit` from 1 to 64, so containers on a bridge network cannot reach role credentials.
- Launch sets the declared hop limit in `run-instances` metadata options.
- Plan reports a different live hop limit as an instance update; `-V` shows `metadataHopLimit: OLD -> NEW`.
- Apply sets the hop limit with one `modify-instance-metadata-options` call, without a restart.

Changed:
- The `update:` line names a release as the latest only when it equals the running version.
- The `update:` line shows `none (checked TIME)` when the proxy lists an older release, such as before it sees a new tag.
- The `update:` line joins a multi-line error with `; ` on one line.
- gkit moves to v0.96.0, so the first update check after an upgrade asks the module proxy again.

Deferred:
- A pre-apply check of the region guardrail for `healthCheck` calls; no clean probe exists from the project account (tracked in plan.md).

Decisions:
- An unset `metadataHopLimit` stays unmanaged, so the image's default remains and existing specs plan no change.
- The guardrail check stays out of this release so the hop-limit fix is not delayed.

Risks:
- No live AWS call has confirmed the combined `--http-tokens` and `--http-put-response-hop-limit` call; a post-release check on mud's VM covers it.
