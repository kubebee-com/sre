# Decode once and pass the same document to validation and the result parser.
plan=$(jq -ces '
  if length != 1 then error("expected one solution") else .[0] end |
  if has("summary") then . else (.structured_output // .result // .output // .response // .text) end |
  if type == "string" then fromjson else . end | select(type == "object")
' "$solution")
action=$(printf '%s' "$plan" | jq -r '.action_type')
if [ "$action" = GitOpsPR ]; then
  repo=$(printf '%s' "$plan" | jq -r '.target_repo // ""')
  dir=$(jq -nr --arg key "$repo" --arg repos "$SRE_GITOPS_REPOS" '
    $repos | split(",") | map(split("=")) |
    if $key == "" and length == 1 then .[0][1]
    else .[] | select(.[0] == $key) | .[1] end')
  [ -n "$dir" ] && [ -d "$dir/.git" ] || { echo "Missing target checkout" >&2; exit 1; }
  printf '%s' "$plan" | jq -er '.gitops_patch | select(type == "string" and length > 0)' |
    git -C "$dir" apply --check --whitespace=error - || { echo "Proposed patch failed validation" >&2; exit 1; }
fi
printf '\n===SRE_SOLUTION_BEGIN===\n%s\n===SRE_SOLUTION_END===\n' "$plan"
