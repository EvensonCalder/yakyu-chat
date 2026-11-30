#!/usr/bin/env bash
set -euo pipefail

artifact_dir=${1:?Artifact directory is required}
source_dir=${2:?Release source directory is required}
tag=${RELEASE_TAG:?Verified tag is required}
commit=${RELEASE_COMMIT:?Verified build commit is required}
tag_object=${RELEASE_TAG_OBJECT:?Verified tag object is required}
repo=${GITHUB_REPOSITORY:?GitHub repository is required}

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

prefix="Yakyu-Chat_$tag"
assets=(
  "$artifact_dir/yakyu-release-web/${prefix}_Web-PWA.zip"
  "$artifact_dir/yakyu-release-macos/${prefix}_macOS_arm64.dmg"
  "$artifact_dir/yakyu-release-macos/${prefix}_macOS_arm64.app.tar.gz"
  "$artifact_dir/yakyu-release-windows/${prefix}_Windows_x64-setup.exe"
  "$artifact_dir/yakyu-release-windows/${prefix}_Windows_x64.msi"
  "$artifact_dir/yakyu-release-linux/${prefix}_Linux_amd64.deb"
  "$artifact_dir/yakyu-release-linux/${prefix}_Linux_x86_64.tar.gz"
  "$artifact_dir/yakyu-release-android/${prefix}_Android_arm64.apk"
)
shopt -s nullglob dotglob
staged=("$artifact_dir"/*/*)
if (( ${#staged[@]} != ${#assets[@]} )); then
  fail "Expected ${#assets[@]} staged release files, found ${#staged[@]}."
fi
for asset in "${assets[@]}"; do
  [[ -f "$asset" && -s "$asset" && ! -L "$asset" ]] || fail "Missing or invalid release file $asset."
done

[[ "$(git -C "$source_dir" rev-parse HEAD)" == "$commit" ]] ||
  fail "Release notes source differs from verified build commit $commit."
previous_tag=$(git -C "$source_dir" describe --tags --abbrev=0 --match 'v*-yakyu*' HEAD^ 2>/dev/null || true)
if [[ -n "$previous_tag" ]]; then
  range="$previous_tag..HEAD"
  compare_link="https://github.com/$repo/compare/$previous_tag...$tag"
else
  range="origin/main..HEAD"
  compare_link="https://github.com/$repo/commits/$tag"
fi
changes=$(git -C "$source_dir" log --no-merges --pretty=format:'- %s (%h)' "$range" 2>/dev/null ||
  git -C "$source_dir" log -n 20 --no-merges --pretty=format:'- %s (%h)')
notes=$(printf "%s\n" "## What's Changed" "" "$changes" "" \
  "> **macOS (Apple Silicon, ad-hoc signed)**: Open once via **System Settings → Privacy & Security → Open Anyway**, or run \`xattr -cr \"/Applications/Yakyu Chat.app\"\` if macOS Gatekeeper flags quarantine." \
  "" "**Full Changelog**: $compare_link")

releases=$(gh api --paginate --slurp "repos/$repo/releases?per_page=100")
existing=$(jq -r --arg tag "$tag" \
  'first(.[][] | select(.tag_name == $tag) | if .draft then "draft" else "published" end) // empty' <<< "$releases")
if [[ -n "$existing" ]]; then
  fail "A $existing release for $tag already exists. Inspect it before retrying."
fi

release_flags=()
case "${tag,,}" in
  *-alpha*|*-beta*|*-rc*) release_flags+=(--prerelease) ;;
esac
printf 'Staged assets for %s at %s:\n' "$tag" "$commit"
printf '  %s\n' "${assets[@]##*/}"
bash .github/scripts/verify-release-tag.sh "$tag" "$commit" "$tag_object" > /dev/null
gh release create "$tag" --repo "$repo" --draft --verify-tag --target "$commit" \
  --title "Yakyu Chat $tag" --notes-file - "${release_flags[@]}" "${assets[@]}" <<< "$notes"

expected_assets=$(printf '%s\n' "${assets[@]##*/}" | jq -Rsc 'split("\n")[:-1] | sort')
draft=$(gh release view "$tag" --repo "$repo" --json isDraft,assets)
if ! jq -e --argjson expected "$expected_assets" \
  '.isDraft and (.assets | all(.state == "uploaded" and .size > 0))
   and ([.assets[].name] | sort) == $expected' <<< "$draft" > /dev/null; then
  fail "Draft release $tag does not contain the complete staged asset set."
fi

bash .github/scripts/verify-release-tag.sh "$tag" "$commit" "$tag_object" > /dev/null
gh release edit "$tag" --repo "$repo" --tag "$tag" --verify-tag --draft=false
