---
name: land
description: >-
  Land the current f2do worktree into the repository's main branch only after
  an explicit landing request such as Land Changes or /land. Do not invoke this
  skill for review, preparation, verification, or skill installation alone.
metadata:
  delta-action: land
---

# Land f2do changes

Use this skill only when the user has explicitly requested that the current
changes be landed. The request that invoked this skill already authorizes the
landing operation; do not ask for the same merge permission again.

This repository has no contribution guide, pull-request template, CI workflow,
or merge script. Its configured source remote is `origin`, its target branch is
`main`, and its `local` remote points to the user's primary checkout. Land the
verified result on both `origin/main` and that clean primary checkout.

## Safeguards

- Preserve unrelated work. Stop if the current worktree has tracked or
  untracked changes:

  ```sh
  test -z "$(git status --porcelain=v1 --untracked-files=all)"
  ```

- Resolve conflicts automatically only when the intended result is
  unambiguous. Never use a blanket `checkout --ours`, `checkout --theirs`, or
  force push. Stop and report the conflict when its correct resolution is not
  clear.
- Never force push, rewrite history, reset the user's primary checkout, or
  bypass remote permissions or branch protection.
- Do not print, copy, or write private keys, tokens, or other credentials. On
  an explicit landing request, the SSH fallback may pass candidate private-key
  paths under `~/.ssh` to `ssh-add`, but it must never display their contents.
- If any required check fails or cannot be verified, the changes are not
  landed.

## Preflight

Run all commands from the current project worktree.

1. Confirm the source branch and destination configuration:

   ```sh
   test "$(git branch --show-current)" = main
   test "$(git remote get-url origin)" != ""
   test "$(git remote get-url local)" != ""
   ```

   The source branch may only be different from `main` if its `HEAD` is the
   explicitly requested change to land; the destination remains `main`.

2. Resolve the primary checkout from the local remote and require it to be a
   clean `main` checkout. The local URL is expected to point at its `.git`
   directory:

   ```sh
   local_git="$(git remote get-url local)"
   case "$local_git" in
     */.git) primary_dir="${local_git%/.git}" ;;
     *) echo "cannot resolve primary checkout from local remote" >&2; exit 1 ;;
   esac
   test "$(git -C "$primary_dir" branch --show-current)" = main
   test -z "$(git -C "$primary_dir" status --porcelain=v1 --untracked-files=all)"
   ```

3. Verify the SSH agent and the actual source remote without exposing key
   details. If the agent has no loaded identity, attempt to add every regular
   non-public-key file directly under `~/.ssh`; this supports both standard
   `id_*` names and user-selected key names without reading key material into
   the worktree:

   ```sh
   test -n "${SSH_AUTH_SOCK:-}"
   origin_key="$HOME/.ssh/id_geesawra"
   test -f "$origin_key"
   if ! ssh-add -l >/dev/null 2>&1; then
     key_count=0
     failed_keys=0
     for key in "$HOME"/.ssh/*; do
       [ -f "$key" ] || continue
       case "$key" in
         *.pub|*/config|*/known_hosts|*/known_hosts.old|*/authorized_keys|*/authorized_keys2) continue ;;
       esac
       key_count=$((key_count + 1))
       if ! ssh-add "$key" </dev/null >/dev/null 2>&1; then
         failed_keys=$((failed_keys + 1))
       fi
     done
     test "$key_count" -gt 0
     test "$failed_keys" -eq 0
   fi
   ssh-add -l >/dev/null 2>&1
   GIT_SSH_COMMAND="ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -i $origin_key" \
     git ls-remote origin refs/heads/main
   ```

   If any of these fail, stop and report that the changes have not landed.
   Use the machine's existing OpenSSH agent and the explicit
   `~/.ssh/id_geesawra` identity for `origin`; do not switch to HTTPS or create
   credentials. Passphrase-protected keys must already be unlockable by the
   agent or be loaded by the user before invoking Land Changes; do not obtain
   passphrases through the conversation.

4. Fetch the current destination ref and record the source commit:

   ```sh
   GIT_SSH_COMMAND="ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -i $origin_key" \
     git fetch --prune origin main
   git fetch local main
   source_commit="$(git rev-parse HEAD)"
   origin_commit="$(git rev-parse origin/main)"
   ```

## Integration and conflict handling

If `origin/main` is an ancestor of `HEAD`, use `HEAD` as the integration
commit. Otherwise, create a detached temporary worktree and merge the current
destination into the requested changes so the source worktree remains
untouched while conflicts are evaluated:

```sh
integration_dir="$(mktemp -d "${TMPDIR:-/tmp}/f2do-land.XXXXXX")"
git worktree add --detach "$integration_dir" HEAD
git -C "$integration_dir" merge --no-edit origin/main
```

For conflicts, inspect the actual files and preserve both the intended current
change and unrelated destination changes. Resolve a conflict automatically
only when that result is obvious from the surrounding implementation and
repository rules. For an ambiguous conflict, leave the source worktree
unchanged, clean the temporary worktree after discarding only its temporary
merge state, and report the conflict as not landed.

When a non-fast-forward merge is required and the resolution is clear, create
the merge commit with the repository's commit format:

```sh
GIT_EDITOR=true git -C "$integration_dir" commit -m '*: merge main for landing'
```

Set `integration_commit` to the resulting commit. If a temporary worktree was
used, run all checks from that worktree and remove it only after it is clean:

```sh
git -C "$integration_dir" status --porcelain=v1 --untracked-files=all
git worktree remove "$integration_dir"
```

If the destination moved after the preflight, fetch it again and repeat the
integration and verification process. Do not push a stale non-fast-forward
result.

## Required verification

Run the repository's actual Just targets from the integration worktree (or the
current worktree when no temporary worktree was needed):

```sh
just test
just lint
```

`just test` is the repository-defined Nix-wrapped test command and excludes
the intentionally long-running `TestWeblog`; `just lint` is the
repository-defined Nix-wrapped `golangci-lint` command. Do not substitute
unwrapped host Go commands.

Determine whether the integration diff touches the Tamago path:

```sh
base_commit="$(git merge-base origin/main "$integration_commit")"
changed_files="$(git diff --name-only "$base_commit" "$integration_commit")"
```

If `changed_files` includes `safe/armory.go`, `safe/armory_codec.go`,
`safe/armory_derivation.go`, any `safe/armory_medium_*.go`,
`cmd/f2do_armory/main.go`, `flake.nix`, `go.mod`, `go.sum`, `justfile`, or
`TAMAGO.md`, run both target builds through the Nix development shell:

```sh
trap 'rm -f f2do_armory-microsd f2do_armory-emmc' EXIT
nix develop .#default --command just tamago-build medium=microsd
nix develop .#default --command just tamago-build medium=emmc
file f2do_armory-microsd f2do_armory-emmc
```

The expected result is a statically linked 32-bit ARM EABI5 executable for
each medium. Generated binaries must be removed by the trap before reporting
the result.

No browser, dummy-HCD, or physical-device test is required for an unrelated
change; run those only when the changed files and project request require
them. Existing project checks are evidence, not permission to skip a required
target build.

## Landing

Immediately before pushing, repeat the SSH remote check and destination fetch:

```sh
ssh-add -l >/dev/null 2>&1
GIT_SSH_COMMAND="ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -i $origin_key" \
  git fetch --prune origin main
origin_commit="$(git rev-parse origin/main)"
git merge-base --is-ancestor "$origin_commit" "$integration_commit"
```

If the ancestry check fails, return to the integration step and rerun every
required check. Otherwise publish without force:

```sh
GIT_SSH_COMMAND="ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -i $origin_key" \
  git push origin "$integration_commit:refs/heads/main"
git push local "$integration_commit:refs/heads/main"
```

The first push publishes the verified change to the source repository. The
second updates the clean primary checkout through its configured receive-pack.
If either push fails, stop and report that the changes have not fully landed;
never compensate with a force push or by changing branch protection.

Verify both destinations and the primary checkout after the pushes:

```sh
test "$(GIT_SSH_COMMAND="ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -i $origin_key" \
  git ls-remote origin refs/heads/main | awk '{print $1}')" = "$integration_commit"
test "$(git -C "$primary_dir" rev-parse refs/heads/main)" = "$integration_commit"
test "$(git -C "$primary_dir" rev-parse HEAD)" = "$integration_commit"
test -z "$(git -C "$primary_dir" status --porcelain=v1 --untracked-files=all)"
```

Only after all four checks pass may the landing be reported as successful.

## Outcome reporting

Report the landed short commit SHA, the verified `origin/main` and primary
checkout result, and the exact local checks that passed. Include a verified
remote commit or CI URL only when one actually exists; do not invent links.
There is no configured CI workflow in this repository.

When this skill is running in a subthread and `report_subthread_status` is
available, report the final outcome to the parent:

- Use `status: "success"` only after both destination verifications pass.
- Use `status: "failure"` for dirty state, unavailable SSH authentication,
  failed or unverifiable checks, unresolved conflicts, or either failed push.
- Keep the title sentence-case and concise, such as `Landed on main` or
  `Blocked by merge conflicts`.
- Keep the description to one short line naming the commit and the meaningful
  result. A prepared commit, passing local checks, or a topic-branch push
  alone is not landing success.

If the status tool is unavailable, report the same outcome directly in the
conversation. Never describe a partial push or prepared integration as landed.
