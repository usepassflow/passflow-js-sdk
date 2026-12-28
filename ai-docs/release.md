# Release playbook — passflow-js-sdk (`@passflow/core`)

Authored 2026-10-28 by `/dev:release` in autonomous mode. No interview was run; every
line below is what detection could read out of the repo, and anything it could not read
is marked `unknown` with what would settle it. Checked again on 2026-12-29 against
`.github/workflows/publish.yml`, `.github/workflows/node.js.yml`, `package.json` and
`CONTRIBUTING.md`.

## Authority

- `.github/workflows/publish.yml` — owns publishing. It is the ONLY publisher; nothing
  publishes from a developer machine.
- `.github/workflows/node.js.yml` — owns the pre-merge gate on pushes to `main`, on PRs
  into it and on manual dispatch: frozen install, `pnpm lint`, `pnpm corpus:check`,
  `pnpm test`, `pnpm build` and `pnpm check:types-consumer --skip-build`, on Node 22.x,
  24.x and 26.x.
- `package.json` — owns the version, the entry points, the published file set, and the
  pnpm version (`packageManager`, read by `pnpm/action-setup` in both workflows).
- `CONTRIBUTING.md` — owns the tooling and the dependency age policy
  (`pnpm-workspace.yaml`'s `minimumReleaseAge`, which every install re-checks, the
  publish job's included). It says nothing about releasing.
- `CLAUDE.md` — has no release procedure. It is not an authority here.

There is no RELEASE.md and no release tooling (no changesets, no release-please, no
semantic-release, no standard-version). The CI workflow is the whole of the machinery.

## Artifacts

One npm package, `@passflow/core`, to registry.npmjs.org, public, with npm provenance
signed by GitHub Actions OIDC. `package.json`'s `files` field decides what ships;
`exports` decides what is importable. "Released" means: the tag is on origin, the
workflow concluded success, and the registry serves the version.

## Stages

One publish job on one trigger, straight to the public registry, with two channels
chosen by the version in `package.json` ("Pick the dist-tag"):

- `X.Y.Z` goes out under the dist-tag `latest`.
- `X.Y.Z-rc.N` is a release candidate: it goes out under the dist-tag `rc`, so
  `npm install @passflow/core` never resolves to it, and its GitHub release is marked
  as a prerelease.
- Any other version fails the run before the tests run, and nothing is published.

There is no environment gating in either workflow.

## Dependencies

1. **Lockfile in sync** — `pnpm install --frozen-lockfile` proves it, and both workflows
   run exactly that, so a drifted lockfile fails CI and the publish job. The same install
   re-checks every locked version against the 3-day `minimumReleaseAge` (see
   `CONTRIBUTING.md`): a lockfile holding a version younger than that fails the publish
   too.
2. **Internal lockstep** — none. Single package, no workspace, no
   `optionalDependencies`, no platform packages.
3. **External prerequisites** — none blocking. `passflow-react-sdk` consumes this
   package and must be released after it when a change is breaking, but this package's
   release never waits on that one.

## CI/CD

`publish.yml`, triggered on `push` of a tag matching `v*`, on GitHub-hosted
`ubuntu-24.04-arm` runners with Node 24.x. Two jobs: `publish` runs
`pnpm install --frozen-lockfile`, checks the tag against the version, picks the dist-tag,
runs `pnpm test`, `pnpm build` and `pnpm check:types-consumer --skip-build` (the packed
tarball must type-check under node16, nodenext, bundler and CJS), then
`npm publish --provenance --access public --tag <dist-tag>` with `id-token: write` and
`NODE_AUTH_TOKEN: ''` — the empty token is deliberate; auth is OIDC trusted publishing,
so no npm secret exists and a local npm login is irrelevant. `release-page` then
`needs: publish` and creates the GitHub release (a prerelease for an `rc` version).

The split is on purpose and should survive a tidy-up: it keeps `contents: write` out
of the job that runs `pnpm install`, `pnpm test` and `pnpm build`, i.e. third-party
code, and that job takes no checkout so the write token never reaches a working tree.

**The soft-fail shape specific to this project**: as of v0.17.0 the workflow asserts
that the tag matches `package.json`'s version ("Verify tag matches package version",
ported from `passflow-react-sdk`), so the old shape — a tag pushed at a commit whose
manifest says something else, publishing the MANIFEST's version and concluding green —
now fails the run instead. The guard was added because the release page made that shape
worse: a mismatch would have produced a durable page asserting a version that was never
published, aimed at exactly the readers who cannot check npm.

Still read the publish step's own confirmation line rather than the run conclusion,
because the guard proves tag/manifest agreement, not that a publish happened:

    gh run view <id> --log | grep -E '^\+ @passflow/core@'

That line names the version actually published.

`release-page` is idempotent (`gh release view ... || gh release create ...`), so a
re-run does not fail on "release already exists". A release created with
`secrets.GITHUB_TOKEN` does NOT fire `release: published`, so nothing may be keyed on
that event.

There are no `if:` conditions, no `continue-on-error`, and no guard job that can
decide "nothing to publish", so a skipped job is not a shape this project produces. A
version that is neither `X.Y.Z` nor `X.Y.Z-rc.N` fails the run; it is not skipped.

Every action is pinned by commit SHA (`actions/checkout` v7.0.1, `pnpm/action-setup`
v6.1.1, `actions/setup-node` v7.1.0).

**Known drift from the sibling repo**, deliberately not reconciled during a release: the
publish job runs Node 24.x, `passflow-react-sdk`'s runs 22.x. The checkout pin and the
frozen install now match.

## Deploy monitoring

`none`. This repo publishes a library; it deploys no service and exposes no health
endpoint. There is nothing to watch after the registry serves the version.

## Verification

- `git ls-remote --tags origin refs/tags/vX.Y.Z` — exactly one ref, at the merge SHA.
- The publish run concluded success AND its log carries `+ @passflow/core@X.Y.Z`.
- `https://registry.npmjs.org/@passflow/core/X.Y.Z` returns 200. Query the registry
  directly rather than through `npm view`: npm's local metadata cache served a stale
  `0.14.1` for several minutes after 0.15.0 published.
- The version's dist-tag has moved to it: `dist-tags.latest`, or `dist-tags.rc` for a
  release candidate (then `latest` must not move). Observed propagation for 0.15.0 was
  roughly nine minutes between the workflow reporting success and the single-version
  endpoint answering 200, with `latest` flipping after that. An early 404 is lag, not
  failure; poll.

## Rollback

- **Pushed tag** — immutable in practice. Never delete, never retarget. Forward fix.
- **Registry version** — immutable; npm does not allow republishing a version. Mask then
  fix forward: `npm dist-tag add @passflow/core@<last-good> latest` to stop new
  installs picking it up, `npm deprecate @passflow/core@X.Y.Z "<reason>"` for a durable
  warning, then release the next version. Do not unpublish; it breaks dependents and npm
  constrains it to a 72-hour window anyway.
- **Pre-tag state** — fully reversible. Reset the branch or close the PR.

## Decisions

`unknown` — who may authorise a release of this package in general is not recorded
anywhere in the repo. For the 0.16.0 run the repository owner authorised it explicitly in
session. TODO: record the standing rule (owner only? any maintainer? does a breaking
change need a second pair of eyes?).

What the release command may do without asking, as exercised on 0.16.0: open the release
PR, merge it once CI is green, push the tag, and let the workflow publish — reporting each
irreversible step as it happens rather than pausing for it.

## Known gaps in this file

- This playbook is tracked. `.gitignore` ignored all of `ai-docs/` until 2026-10-28, which
  made it machine-local; the ignore is now narrowed to `ai-docs/sessions/`, so the
  per-session scratch stays out of history and the durable notes do not.
- `Decisions` is `unknown`, as above.

verified: 2026-12-29 @ 713c583
