# Releasing

## Where the version comes from

The extension's own version is `EXTENSION_VERSION` in
[extension_config.cmake](../extension_config.cmake), and it is what the built
artifact carries. Nothing derives it from Git, so a release is two edits and a
tag rather than a tag alone:

1. Set `EXTENSION_VERSION` to the release version, without the `-dev` suffix.
2. Tag the commit `v<version>`, matching what `EXTENSION_VERSION` now says.
3. Set `EXTENSION_VERSION` back to the next `-dev` version.

The DuckDB version an artifact is built against is pinned in places that must
agree: the `duckdb` submodule, `duckdb_version` and `duckdb_commit` in
[the workflow](../.github/workflows/MainDistributionPipeline.yml), and the
`extension-ci-tools` branch the workflow reuses. `docs/UPDATING.md` covers
moving them. They follow whatever Community Extensions' own `build.yml` builds a
descriptor's `ref` against — at 0.5.1 the version `v2.0.0`, the commit that tag
names (`d54cbbe3`) and the `v2.0-cyanoptera` ci-tools branch; at 0.5.0 it was the
pre-release `v2.0.0-alpha46057` — so read them there before a release, and move
all of them together.

## Never publish a locally built artifact

A local checkout usually has no tags in the `duckdb` submodule, so DuckDB
reports its own version as `v0.0.1` and stamps that into anything built here:

```
$ ./build/release/duckdb -c "select version()"
v0.0.1
```

An extension refuses to load into a DuckDB whose version does not match the one
it was built against, so such an artifact loads nowhere but the tree that
produced it. Release binaries come from the distribution workflow, which checks
out a tagged DuckDB. Locally this is noise, not a defect — but it is the reason
`make release` output is for testing only.

## Before tagging

Everything below runs without a database:

```sh
make release
ctest --test-dir build/release/extension/oracle_scanner --output-on-failure
scripts/check_no_oracle_client.sh
scripts/capture_inventory.sh   # hashes must match PROVENANCE.md
```

And with one, against every endpoint the release is claimed to support:

```sh
scripts/run_live_stages.sh
```

## GitHub Release

Once the tag's distribution matrix is green, publish a GitHub Release for the
tag. Nothing builds from it, but the repository page shows the latest Release,
not the latest tag, so a release without one keeps advertising the previous
version. The text is the release notes, with links to other notes made absolute
(a relative `RELEASE_NOTES_x.md` resolves against `releases/` there and leads
nowhere). Attach no binaries: users install from Community Extensions, and a
locally built artifact loads nowhere (see above).

```sh
gh release create v<version> --verify-tag --latest \
  --title "oracle_scanner <version>" --notes-file docs/RELEASE_NOTES_<version>.md
```

## Community Extensions submission

The submission is a pull request against
[`duckdb/community-extensions`](https://github.com/duckdb/community-extensions),
not a change in this repository: a descriptor file under `extensions/` naming
this repository and the exact commit to build.

**The descriptor is written and kept here**, at
[community-extension-description.yml](community-extension-description.yml), so
that what was submitted stays under version control. It is submission-ready as
it stands — copy it verbatim to `extensions/oracle_scanner/description.yml` in a
fork of their repository, with no editing. Nothing in this repository reads it. Its
field names were checked against a published descriptor. `requires_toolchains:
vcpkg` is required, not optional: OpenSSL comes from vcpkg through `vcpkg.json`,
and without the toolchain their build has nothing to resolve it with.

Since Community moved to DuckDB 2.0 (October 2026) the descriptor names two
commits: `repo.ref`, built against the DuckDB that Community builds for — 2.0 —
and `repo.variegata`, built only when a maintainer starts a DuckDB 1.5.6 build
by hand. This project builds for 2.0 only, so `variegata` stays at the v0.4.0
commit, the last 1.5.6 release, and only `ref` moves. `ref_next` is gone.

Before submitting, three things have to be true:

1. The full distribution matrix is green on the commit being named. Run it by
   hand from the Actions tab, or push the tag, which triggers it.
2. `EXTENSION_VERSION` in `extension_config.cmake` carries no `-dev` suffix, and
   the extension reports it: `SELECT extension_version FROM duckdb_extensions()
   WHERE extension_name = 'oracle_scanner'`.
3. `repo.ref` names that commit **by its full SHA**, not by a tag. A SHA cannot
   be moved; a tag can, and the registry builds whatever the ref points at when
   it builds — so a tag lets the thing that ships differ from the thing that was
   reviewed. 24 of 25 published descriptors sampled pin a SHA. Tag the release
   as well, for people rather than for the build. **Take the descriptor's schema
from that repository's template rather than from here** — it is theirs and it
changes. What this project has to supply it with:

| They ask for | This project's answer |
| --- | --- |
| extension name | `oracle_scanner` |
| license | Apache-2.0, see [LICENSE](../LICENSE) |
| repository and ref | the full commit SHA of the release, which is also tagged `v<version>` |
| a one-line description | reads Oracle over TNS/TTC with no Oracle client |
| platforms to skip | `excluded_platforms: wasm_mvp;wasm_eh;wasm_threads;windows_amd64_mingw` |
| a smoke test that runs in their CI | see below |

### Why the descriptor excludes WebAssembly

`excluded_platforms` has to be set, and it has to match `exclude_archs` in this
repository's own workflow, or their build attempts a target ours does not.

The reason is not a build problem to be fixed later. TNS runs over a raw TCP
stream, and no browser WebAssembly runtime has one — so the extension refuses
at connect, by name, and an artifact that always refuses is worse than no
artifact. `docs/CAPABILITIES.md` states this as the support boundary, which is
what a reviewer should be pointed at if they ask.

`windows_amd64_mingw` is excluded for a different reason: the MSVC target,
`windows_amd64`, is the Windows build that matters and it passes, while mingw is
a second toolchain whose failures here have been its own strictness rather than
anything a user would meet.

Neither exclusion is exceptional. Of the 319 extensions published in that
registry, 193 set `excluded_platforms` and 132 of those exclude mingw;
`httpserver` and `shellfs`, which likewise need a socket or a process, exclude
the same three wasm targets.

Their CI has no Oracle, so the smoke test cannot connect to one. It has to
prove the extension loads and registers its surface:

```sql
SELECT loaded FROM duckdb_extensions() WHERE extension_name = 'oracle_scanner';
SELECT count(*) FROM duckdb_functions() WHERE function_name LIKE 'oracle%';
```

Anything that reaches a database belongs in the live lanes, which are triggered
by hand and need credentials that exist nowhere but the maintainer's own
environment.
