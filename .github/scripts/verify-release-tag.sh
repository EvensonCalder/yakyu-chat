#!/usr/bin/env bash
set -euo pipefail

tag=${1:?Release tag is required}
expected_commit=${2:-}
expected_tag_object=${3:-}
repo=${GITHUB_REPOSITORY:?GitHub repository is required}

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

if [[ ! "$tag" =~ ^v[A-Za-z0-9._+-]*-yakyu[A-Za-z0-9._+-]*$ ]] ||
   ! git check-ref-format "refs/tags/$tag"; then
  fail 'Expected a valid Yakyu release tag of the form v*-yakyu*.'
fi

if ! ref=$(gh api "repos/$repo/git/ref/tags/$tag"); then
  fail "Could not read the existing GitHub tag ref for $tag."
fi
if ! tag_object=$(jq -er --arg ref "refs/tags/$tag" \
  'select(.ref == $ref and .object.type == "tag") | .object.sha | select(test("^[0-9a-f]{40}$"))' <<< "$ref"); then
  fail "Release tag $tag must be annotated and signed."
fi
if [[ -n "$expected_tag_object" && "$tag_object" != "$expected_tag_object" ]]; then
  fail "Tag $tag moved from $expected_tag_object to $tag_object."
fi

if ! object=$(gh api "repos/$repo/git/tags/$tag_object"); then
  fail "Could not read the GitHub tag object $tag_object for $tag."
fi
if ! jq -e '.verification.verified == true' <<< "$object" > /dev/null; then
  reason=$(jq -r '.verification.reason // "unknown"' <<< "$object")
  fail "GitHub did not verify the signature on $tag ($tag_object): $reason."
fi
if ! commit=$(jq -er --arg tag "$tag" --arg sha "$tag_object" \
  'select(.tag == $tag and .sha == $sha and .object.type == "commit")
   | .object.sha | select(test("^[0-9a-f]{40}$"))' <<< "$object"); then
  fail "Expected signed tag $tag ($tag_object) to point directly to a commit."
fi
if [[ -n "$expected_commit" && "$commit" != "$expected_commit" ]]; then
  fail "Tag $tag points to $commit, expected $expected_commit."
fi

printf 'GitHub verified %s (%s) for build commit %s.\n' "$tag" "$tag_object" "$commit" >&2
printf '%s %s\n' "$commit" "$tag_object"
