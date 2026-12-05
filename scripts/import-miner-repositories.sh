#!/usr/bin/env bash
# NEXUS unified miner repository importer
# Imports complete source repository snapshots AND their Git histories as subtrees.
set -Eeuo pipefail
IFS=$'\n\t'

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
DEST_ROOT="vendor/miner-repositories"
MANIFEST="$DEST_ROOT/IMPORT-MANIFEST.tsv"
TMP="$(mktemp -d)"
ASKPASS="$TMP/askpass.sh"
trap 'rm -rf "$TMP"' EXIT

: "${GITHUB_ACTOR:=x-access-token}"
TOKEN="${NEXUS_MERGE_TOKEN:-}"

cat >"$ASKPASS" <<'ASKPASS_EOF'
#!/usr/bin/env sh
case "$1" in
  *Username*) printf '%s\n' "x-access-token" ;;
  *Password*) printf '%s\n' "${NEXUS_MERGE_TOKEN:-}" ;;
  *) printf '\n' ;;
esac
ASKPASS_EOF
chmod 700 "$ASKPASS"
export GIT_ASKPASS="$ASKPASS" GIT_TERMINAL_PROMPT=0 NEXUS_MERGE_TOKEN="$TOKEN"

# owner|repo|branch|visibility
SOURCES=(
  "Azazeleous|The-Mint|main|public"
  "Azazeleous|Defi-|main|public"
  "Azazeleous|CVC|main|public"
  "machackabook|Cryptic|main|public"
  "machackabook|Cryptic-Nexus-Axis|main|public"
  "machackabook|Project-NexusCryptic|main|private"
  "machackabook|Gaia-The-Nexus-Generation|main|public"
  "machackabook|The-Pearl-of-The-Oasis|main|private"
  "Azazeleous|Graphing|main|public"
  "machackabook|Graphing|main|public"
)

if [[ -z "$TOKEN" ]]; then
  echo "ERROR: NEXUS_MERGE_TOKEN is required to read the two private source repositories." >&2
  echo "Grant read-only Contents access to machackabook/Project-NexusCryptic and machackabook/The-Pearl-of-The-Oasis." >&2
  exit 20
fi

if [[ ! -x "$(git --exec-path)/git-subtree" ]]; then
  echo "ERROR: git subtree is unavailable on this runner." >&2
  exit 21
fi

mkdir -p "$DEST_ROOT"
touch "$MANIFEST"

# Preflight every source before modifying the target branch.
declare -A SOURCE_SHAS
for item in "${SOURCES[@]}"; do
  IFS='|' read -r owner repo ref visibility <<<"$item"
  url="https://github.com/$owner/$repo.git"
  sha="$(git ls-remote "$url" "refs/heads/$ref" | awk 'NR==1 {print $1}')"
  if [[ -z "$sha" ]]; then
    echo "ERROR: cannot read $owner/$repo@$ref; aborting before imports." >&2
    exit 22
  fi
  SOURCE_SHAS["$owner/$repo"]="$sha"
  printf 'PREFLIGHT OK  %-48s %s\n' "$owner/$repo" "$sha"
done

# Import each complete repository into an isolated prefix. Existing imports are
# preserved and skipped, making reruns safe and avoiding overwriting local work.
for item in "${SOURCES[@]}"; do
  IFS='|' read -r owner repo ref visibility <<<"$item"
  key="$owner/$repo"
  prefix="$DEST_ROOT/$owner/$repo"
  remote="nexus-import-$(
    printf '%s' "$key" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9-' '-'
  )"

  if [[ -d "$prefix" ]]; then
    echo "PRESERVED  $prefix (already imported; no overwrite)"
    continue
  fi

  url="https://github.com/$owner/$repo.git"
  git remote remove "$remote" >/dev/null 2>&1 || true
  git remote add "$remote" "$url"
  git fetch --no-tags "$remote" "+refs/heads/$ref:refs/remotes/$remote/$ref"
  git subtree add --prefix="$prefix" -m "Import complete repository $key@$ref into $prefix" "$remote" "$ref"
  git remote remove "$remote"

  sha="${SOURCE_SHAS[$key]}"
  if ! grep -Fq "$key"$'\t' "$MANIFEST"; then
    printf '%s\t%s\t%s\t%s\n' "$key" "$ref" "$sha" "$visibility" >>"$MANIFEST"
  fi
  echo "IMPORTED   $key -> $prefix @ $sha"
done

git add "$DEST_ROOT"
if ! git diff --cached --quiet; then
  git -c user.name="NEXUS Repository Integrator" \
      -c user.email="nexus-integrator@users.noreply.github.com" \
      commit -m "Record unified miner repository import manifest"
fi

echo
echo "IMPORT COMPLETE"
echo "Imported repositories are preserved under: $DEST_ROOT/"
echo "Source history is retained through git subtree merges."
