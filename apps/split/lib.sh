# Shared by install.sh and uninstall.sh (sourced, not run). Needs $dest (the patch directory).

# Whether a manifest entry may be deleted: inside $dest, no "..", and no symlink on the way, so a planted link under
# $dest cannot lead a delete outside it.
safe_entry() {
  case "$1" in
    *..*) return 1 ;;
    "$dest"/*) ;;
    *) return 1 ;;
  esac
  _cur=$dest
  _rest=${1#"$dest"/}
  while [ -n "$_rest" ]; do
    _part=${_rest%%/*}
    case "$_rest" in */*) _rest=${_rest#*/} ;; *) _rest= ;; esac
    _cur=$_cur/$_part
    [ ! -L "$_cur" ] || return 1
  done
  return 0
}

# Removes the files a manifest lists ($1), skipping unsafe entries with a message. $2, if set, is a file of entries to keep.
remove_entries() {
  while IFS= read -r _f; do
    if ! safe_entry "$_f"; then
      echo "skipping unsafe manifest entry: $_f" >&2
      continue
    fi
    if [ -n "${2:-}" ] && grep -Fxq -- "$_f" "$2"; then continue; fi
    rm -f -- "$_f" || die "could not remove $_f"
  done < "$1"
}

# Removes the now-empty directories of the entries in $1, deepest first. rmdir refuses a directory that holds a file.
remove_empty_dirs() {
  while IFS= read -r _f; do
    safe_entry "$_f" || continue
    _d=$(dirname "$_f")
    while [ "$_d" != "$dest" ]; do printf '%s\n' "$_d"; _d=$(dirname "$_d"); done
  done < "$1" | sort -ru | while IFS= read -r _d; do rmdir "$_d" 2>/dev/null || true; done
}
