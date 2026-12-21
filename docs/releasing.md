# Release procedure

Maintainers follow these steps to prepare a source release on Linux. The examples use [v0.1.1](releases/v0.1.1.md). A release stays unpublished until a maintainer signs off and creates the tag and GitHub release by hand. The build and checks below run locally.

The commands use Bash, Git, gzip, tar and `sha256sum`. They were tested with Git 2.43 and gzip 1.12.

## Build the candidate

Start in a checkout of the commit to release, at the repository root. The block stops if the working tree has changes or the output directory already exists. It writes the archive, the full commit ID and the checksums under the ignored `artifacts/` directory. It then compares the archive's file list with the files committed at that revision.

```bash
(
  set -euo pipefail
  version=0.1.1
  name="evpn-fabric-lab-$version"
  out="artifacts/releases/v$version"
  test -z "$(git status --porcelain)"
  rev=$(git rev-parse --verify 'HEAD^{commit}')
  mkdir -p "$(dirname "$out")"
  mkdir "$out"
  git archive --format=tar --prefix="$name/" "$rev" | gzip -n -9 > "$out/$name.tar.gz"
  printf '%s\n' "$rev" > "$out/REVISION"
  cd "$out"
  sha256sum "$name.tar.gz" REVISION > SHA256SUMS
  sha256sum -c SHA256SUMS
  test "$(tar -tzf "$name.tar.gz" | cut -d/ -f1 | sort -u)" = "$name"
  diff <(tar -tzf "$name.tar.gz" | grep -v '/$' | LC_ALL=C sort) \
    <(git ls-tree --full-tree -r --name-only "$rev" | sed "s#^#$name/#" | LC_ALL=C sort)
)
```

`git archive` reads only committed files, so ignored and untracked local files stay out. The archive has one top-level directory named after the release. `gzip -n` omits the file name and time stamp. The same revision built with the same Git and gzip versions gives the same bytes. To rebuild, move the old output directory aside first.

## Write the release text

This block turns the release notes at `REVISION` into the GitHub release text. It checks that `REVISION` is the current commit, drops the title line and points relative links at the tag. It then checks that every link target exists at that revision.

```bash
(
  set -euo pipefail
  version=0.1.1
  out="artifacts/releases/v$version"
  notes="$out/RELEASE_NOTES.md"
  rev=$(cat "$out/REVISION")
  test "$rev" = "$(git rev-parse --verify 'HEAD^{commit}')"
  test ! -e "$notes"
  base="https://github.com/restack/evpn-fabric-lab/blob/v$version"
  src=$(git show "$rev:docs/releases/v$version.md")
  test "$(head -n 1 <<< "$src")" = "# EVPN Fabric Lab v$version"
  tail -n +2 <<< "$src" | sed -e '1{/^$/d;}' -e "s#](\.\./\.\./#](${base}/#g" > "$notes"
  if grep -nE '\]\([^h]' "$notes"; then exit 1; fi
  grep -oE "\]\(${base}/[^)#]+" "$notes" | sed "s#^](${base}/##" |
    while read -r path; do git cat-file -e "$rev:$path"; done
)
```

## Verify the source

Use an ordinary account on any Linux machine with Python 3.11 or newer. Docker and root access are not needed. Copy the archive, `REVISION` and `SHA256SUMS` into an empty directory and run this block there.

```bash
(
  set -euo pipefail
  name=evpn-fabric-lab-0.1.1
  sha256sum -c SHA256SUMS
  tar -xzf "$name.tar.gz"
  cd "$name"
  python3 -m venv .venv
  .venv/bin/python -m pip install -r requirements.txt
  make test-static
)
```

Repeat the static tests on Python 3.11, 3.12 and 3.13 when possible. Record the Python versions and the test count.

## Run the live checks

The live suites are optional for a release. Run them only on a dedicated machine or VM prepared with the [clean host guide](clean-host.md). Use the extracted source from the previous step.

```bash
make build-images LAB=06-evpn-multihoming
make test-integration
```

The default suite skips Lab 08 and the BFD comparison. Each needs its own opt-in. Lab 08 also needs the [Kubernetes tools](clean-host.md#kubernetes-tools).

```bash
EFL_BFD=1 EFL_KUBERNETES=1 make test-integration
```

Record each batch in [the integration results](integration-results.md#ubuntu-vm-runs) with its revision, guest and command. Keep failed batches. If the validated scope changes, update the release notes and build a new candidate from the new commit.

## Check before publishing

- `REVISION` names the commit that the tag will point to.
- The [GitHub Actions workflow](../.github/workflows/static.yml) passed on `main` at that commit, including the Python matrix and site deployment.
- `sha256sum -c SHA256SUMS` passes on the files to be uploaded.
- The archive contains `LICENSE`, `THIRD_PARTY.md` and `LICENSES/`.
- The release notes match the validated revisions and limitations.
- The release text uses absolute links into the tagged tree and no local paths.

## Sign off and publish

The maintainer records the signoff before publishing. It names the revision, the archive checksum, the static test results and any live batches with their scope. It also lists the checks that were skipped.

After signoff the maintainer creates the annotated `v0.1.1` tag at `REVISION`. The GitHub release uses the release text and attaches the archive, `REVISION` and `SHA256SUMS`.
