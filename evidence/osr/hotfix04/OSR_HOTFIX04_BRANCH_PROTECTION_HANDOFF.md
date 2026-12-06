# WARDEN-OSR-HOTFIX-04 — Branch protection maintainer handoff

## Observed state

A read-only GET of
`/repos/SITorch/Warden/branches/main/protection` returned HTTP 403:

```text
Upgrade to GitHub Pro or make this repository public to enable this feature.
```

Raw response: `raw/OSR_HF04_GH_FINAL_BRANCH_PROTECTION.json`. This mission made
no branch-protection, ruleset, repository-settings, or collaborator-permission
change. The response is a plan limitation on a private repository; it is not
proof that protection is absent forever and it is not a CI failure.

## Recommended maintainer configuration

Perform this only after CI names are stable and the repository's visibility and
plan permit it:

1. Keep `main` immutable except through reviewed Pull Requests.
2. Require a Pull Request before merging to `main`.
3. Dismiss stale approvals when new commits are pushed.
4. Require conversation resolution.
5. Block force pushes to `main`.
6. Block branch deletion of `main`.
7. Require successful status checks using the exact job names from the final
   hosted run:
   - `Format, build, test, config and BPF integrity`
   - `Dependency audit and license policy`
   - `Secret scanning`
   - `Documentation link check`
8. Restrict who can bypass protection and use least-privilege repository
   administration.
9. Re-check after any workflow rename, because required status-check names are
   exact strings.

The status-check names above are taken from the actual final run
`45677956220`; no names were invented.

## Manual steps for the maintainer

1. Open repository **Settings → Branches** (or **Rules** on newer GitHub plans).
2. Add a protection rule or ruleset targeting `main`.
3. Enable the requirements listed above.
4. Select the four exact check names observed in the hosted run.
5. Save the rule and verify with a non-merging test PR that a failing check
   blocks merge.
6. Do not merge PR #9 until the owner explicitly authorizes publication.

## Status

```text
BRANCH_PROTECTION = BLOCKED (private repository API returned 403)
MAIN_MODIFIED     = NO
PR9_MERGED        = NO
```
