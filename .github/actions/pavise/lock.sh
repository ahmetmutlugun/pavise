#!/usr/bin/env bash
# Checks an IPA against its capability lockfile for the Pavise Action: writes the
# result to the job summary and the `new_capabilities` output, and keeps one
# comment on the pull request up to date. Tested by tests/action_lock.rs.
#
# Env: IPA, LOCKFILE, LINK_MAPS (one path or glob per line), COMMENT, TOKEN, and
# the variables GitHub sets. Must run on macOS's bash 3.2.
set -euo pipefail

if ! pavise lock --help > /dev/null 2>&1; then
  echo "::error::This version of Pavise has no 'lock' command. Set the 'version' input to a newer release"
  exit 2
fi

# Files matching a glob. `**` goes through find, as bash 3.2 has no globstar.
expand() {
  case "$1" in
    *'**'*)
      local base="${1%%[*?[]*}"
      case "$base" in
        */*) find "${base%/*}/" -type f -path "$1" | sort ;;
        *) find . -type f -path "./$1" | sort ;;
      esac ;;
    *) compgen -G "$1" ;;
  esac
}

ARGS=("$IPA" --check --lockfile "$LOCKFILE")
while IFS= read -r line; do
  line="${line#"${line%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  [ -n "$line" ] || continue
  if [ -f "$line" ]; then
    ARGS+=(--link-map "$line")
    continue
  fi
  files=$(expand "$line" 2> /dev/null || true)
  if [ -z "$files" ]; then
    echo "::error::No link map matches '${line}'. Is LD_GENERATE_MAP_FILE=YES set for the build?"
    exit 2
  fi
  while IFS= read -r file; do ARGS+=(--link-map "$file"); done <<< "$files"
done <<< "$LINK_MAPS"

REPORT="${RUNNER_TEMP}/pavise-lock.md"
code=0
pavise lock "${ARGS[@]}" --markdown "$REPORT" || code=$?
case "$code" in
  0) NEW=false ;;
  1) NEW=true ;;
  *) echo "::error::Pavise could not check ${LOCKFILE} (exit ${code})"; exit "$code" ;;
esac
echo "new_capabilities=${NEW}" >> "$GITHUB_OUTPUT"
{ echo; cat "$REPORT"; } >> "$GITHUB_STEP_SUMMARY"

[ "$COMMENT" = "true" ] || exit 0
PR=$(jq -r '.pull_request.number // empty' "$GITHUB_EVENT_PATH")
[ -n "$PR" ] || exit 0

# Runs a GraphQL query with the variables given as a JSON object on stdin.
# The token goes through a config file descriptor to stay out of `ps`.
graphql() {
  local reply
  reply=$(jq --arg query "$1" '{query: $query, variables: .}' \
    | curl -sS --fail-with-body --max-time 30 -K <(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN") \
        -H 'Content-Type: application/json' --data-binary @- "$GITHUB_GRAPHQL_URL") \
    || { echo "${reply:-no reply}" | head -c 500 >&2; return 1; }
  # GraphQL reports refusals with status 200.
  if ! jq -e 'has("errors") | not' <<< "$reply" > /dev/null; then
    jq -r '.errors[0].message? // "unknown error"' <<< "$reply" >&2
    return 1
  fi
  printf '%s\n' "$reply"
}

# One comment per lockfile, so a repository with two apps gets two.
MARKER="<!-- pavise-lock $(jq -rn --arg f "$LOCKFILE" '$f | @base64') -->"

comment() {
  local after=null page subject='' id=''
  while :; do
    page=$(jq -n --arg repo "$GITHUB_REPOSITORY" --argjson number "$PR" --argjson after "$after" \
        '($repo | split("/")) as [$owner, $name] | {$owner, $name, $number, $after}' \
      | graphql 'query($owner: String!, $name: String!, $number: Int!, $after: String) {
          viewer { login }
          repository(owner: $owner, name: $name) { pullRequest(number: $number) {
            id
            comments(first: 100, after: $after) {
              nodes { id body author { login } }
              pageInfo { hasNextPage endCursor }
            }
          } }
        }') || return 1
    subject=$(jq -r '.data.repository.pullRequest.id' <<< "$page")
    # Only our own comment: anyone can write the marker. A bot's viewer login
    # ends in "[bot]", its author login doesn't.
    id=$(jq -r --arg marker "$MARKER" '
      (.data.viewer.login | rtrimstr("[bot]")) as $me
      | [.data.repository.pullRequest.comments.nodes[]
         | select(.author.login == $me and (.body | startswith($marker))) | .id][0] // empty' <<< "$page")
    [ -z "$id" ] || break
    after=$(jq '.data.repository.pullRequest.comments.pageInfo
      | if .hasNextPage then .endCursor else null end' <<< "$page")
    [ "$after" != null ] || break
  done

  local body="${RUNNER_TEMP}/pavise-comment.md"
  { echo "$MARKER"; cat "$REPORT"; } > "$body"
  if [ -n "$id" ]; then
    jq -n --arg id "$id" --rawfile body "$body" '{$id, $body}' \
      | graphql 'mutation($id: ID!, $body: String!) {
          updateIssueComment(input: {id: $id, body: $body}) { clientMutationId } }' > /dev/null
  elif [ "$NEW" = true ]; then
    # Nothing to say on a pull request that never added a capability.
    jq -n --arg id "$subject" --rawfile body "$body" '{$id, $body}' \
      | graphql 'mutation($id: ID!, $body: String!) {
          addComment(input: {subjectId: $id, body: $body}) { clientMutationId } }' > /dev/null
  fi
}

# The summary has the same content, so a comment that can't be posted isn't an error.
if ! comment; then
  echo "::warning::Could not comment on the pull request. The job needs 'pull-requests: write', which pull requests from forks don't get"
fi
