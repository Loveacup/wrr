#!/usr/bin/env bash
# Atomic macOS rollout and cache-dir utility for WRR.
set -euo pipefail

CODESIGN_BIN="${CODESIGN_BIN:-codesign}"
LAUNCHCTL_BIN="${LAUNCHCTL_BIN:-launchctl}"
CURL_BIN="${CURL_BIN:-curl}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

TARGET_BIN="${HOME}/.local/bin/wrr"
PLIST_PATH="${HOME}/Library/LaunchAgents/local.wrr.serve.plist"
PROFILE_PATH="${HOME}/.config/wrr/profile.json"
STATE_CACHE_DIR="${HOME}/.local/state/wrr"
BACKUP_DIR=""
LABEL="local.wrr.serve"
TARGET_UID="$(id -u)"
SIGNER="WRR Local Signer"
HEALTH_URL="http://127.0.0.1:18991/v1/health"
HEALTH_TIMEOUT="15"
PID_STABLE_SECS="2"
TOKEN_ENV="WRR_SERVE_TOKEN"
TOKEN_ENV_EXPLICIT=0
TOKEN_FILE=""

MODE=""
CANDIDATE=""
STAGED=""
ROLLBACK_STAGED=""

cleanup() {
  if [ -n "$STAGED" ] && [ -e "$STAGED" ]; then
    rm -f -- "$STAGED"
  fi
  if [ -n "$ROLLBACK_STAGED" ] && [ -e "$ROLLBACK_STAGED" ]; then
    rm -f -- "$ROLLBACK_STAGED"
  fi
}
trap cleanup EXIT

die() {
  printf 'macos_atomic_rollout: %s\n' "$1" >&2
  exit "${2:-1}"
}

usage() {
  printf '%s\n' \
    "Usage: macos_atomic_rollout.sh (--candidate PATH | --check | --migrate-cache-dir) [options]" \
    "Options:" \
    "  --target-bin PATH         Target binary path (default: \$HOME/.local/bin/wrr)" \
    "  --plist PATH              LaunchAgent plist path" \
    "  --profile PATH            Profile JSON path" \
    "  --state-cache-dir DIR     Unified state cache directory" \
    "  --backup-dir DIR          Backup directory (created 0700)" \
    "  --label LABEL             Launchd label (default: local.wrr.serve)" \
    "  --uid UID                 Target GUI uid (default: current uid)" \
    "  --signer NAME             Codesign identity name (default: WRR Local Signer)" \
    "  --health-url URL          Health endpoint URL" \
    "  --health-timeout SECS     Positive integer timeout seconds (default: 15)" \
    "  --pid-stable-secs SECS    Non-negative integer stability window (default: 2)" \
    "  --token-env VAR           Env var containing bearer token (default: WRR_SERVE_TOKEN)" \
    "  --token-file PATH         File containing bearer token" \
    "  -h, --help                Show help"
}

set_mode() {
  local new_mode="$1"
  if [ -n "$MODE" ] && [ "$MODE" != "$new_mode" ]; then
    die "conflicting modes: --${MODE} and --${new_mode}" 2
  fi
  MODE="$new_mode"
}

require_value() {
  local opt="$1"
  if [ "$#" -lt 2 ] || [ -z "$2" ]; then
    die "option ${opt} requires a non-empty value" 2
  fi
}

while [ "$#" -gt 0 ]; do
  arg="$1"
  case "$arg" in
    -h|--help)
      usage
      exit 0
      ;;
    --check)
      set_mode "check"
      shift
      ;;
    --migrate-cache-dir)
      set_mode "migrate-cache-dir"
      shift
      ;;
    --candidate)
      require_value "$@"
      set_mode "rollout"
      CANDIDATE="$2"
      shift 2
      ;;
    --candidate=*)
      set_mode "rollout"
      CANDIDATE="${arg#*=}"
      [ -n "$CANDIDATE" ] || die "option --candidate requires a non-empty value" 2
      shift
      ;;
    --target-bin)
      require_value "$@"
      TARGET_BIN="$2"
      shift 2
      ;;
    --target-bin=*)
      TARGET_BIN="${arg#*=}"
      [ -n "$TARGET_BIN" ] || die "option --target-bin requires a non-empty value" 2
      shift
      ;;
    --plist)
      require_value "$@"
      PLIST_PATH="$2"
      shift 2
      ;;
    --plist=*)
      PLIST_PATH="${arg#*=}"
      [ -n "$PLIST_PATH" ] || die "option --plist requires a non-empty value" 2
      shift
      ;;
    --profile)
      require_value "$@"
      PROFILE_PATH="$2"
      shift 2
      ;;
    --profile=*)
      PROFILE_PATH="${arg#*=}"
      [ -n "$PROFILE_PATH" ] || die "option --profile requires a non-empty value" 2
      shift
      ;;
    --state-cache-dir)
      require_value "$@"
      STATE_CACHE_DIR="$2"
      shift 2
      ;;
    --state-cache-dir=*)
      STATE_CACHE_DIR="${arg#*=}"
      [ -n "$STATE_CACHE_DIR" ] || die "option --state-cache-dir requires a non-empty value" 2
      shift
      ;;
    --backup-dir)
      require_value "$@"
      BACKUP_DIR="$2"
      shift 2
      ;;
    --backup-dir=*)
      BACKUP_DIR="${arg#*=}"
      [ -n "$BACKUP_DIR" ] || die "option --backup-dir requires a non-empty value" 2
      shift
      ;;
    --label)
      require_value "$@"
      LABEL="$2"
      shift 2
      ;;
    --label=*)
      LABEL="${arg#*=}"
      [ -n "$LABEL" ] || die "option --label requires a non-empty value" 2
      shift
      ;;
    --uid)
      require_value "$@"
      TARGET_UID="$2"
      shift 2
      ;;
    --uid=*)
      TARGET_UID="${arg#*=}"
      [ -n "$TARGET_UID" ] || die "option --uid requires a non-empty value" 2
      shift
      ;;
    --signer)
      require_value "$@"
      SIGNER="$2"
      shift 2
      ;;
    --signer=*)
      SIGNER="${arg#*=}"
      [ -n "$SIGNER" ] || die "option --signer requires a non-empty value" 2
      shift
      ;;
    --health-url)
      require_value "$@"
      HEALTH_URL="$2"
      shift 2
      ;;
    --health-url=*)
      HEALTH_URL="${arg#*=}"
      [ -n "$HEALTH_URL" ] || die "option --health-url requires a non-empty value" 2
      shift
      ;;
    --health-timeout)
      require_value "$@"
      HEALTH_TIMEOUT="$2"
      shift 2
      ;;
    --health-timeout=*)
      HEALTH_TIMEOUT="${arg#*=}"
      [ -n "$HEALTH_TIMEOUT" ] || die "option --health-timeout requires a non-empty value" 2
      shift
      ;;
    --pid-stable-secs)
      require_value "$@"
      PID_STABLE_SECS="$2"
      shift 2
      ;;
    --pid-stable-secs=*)
      PID_STABLE_SECS="${arg#*=}"
      [ -n "$PID_STABLE_SECS" ] || die "option --pid-stable-secs requires a non-empty value" 2
      shift
      ;;
    --token-env)
      require_value "$@"
      TOKEN_ENV="$2"
      TOKEN_ENV_EXPLICIT=1
      shift 2
      ;;
    --token-env=*)
      TOKEN_ENV="${arg#*=}"
      TOKEN_ENV_EXPLICIT=1
      [ -n "$TOKEN_ENV" ] || die "option --token-env requires a non-empty value" 2
      shift
      ;;
    --token-file)
      require_value "$@"
      TOKEN_FILE="$2"
      shift 2
      ;;
    --token-file=*)
      TOKEN_FILE="${arg#*=}"
      [ -n "$TOKEN_FILE" ] || die "option --token-file requires a non-empty value" 2
      shift
      ;;
    *)
      die "unknown argument: ${arg}" 2
      ;;
  esac
done

[ -n "$MODE" ] || die "one of --candidate, --check, or --migrate-cache-dir is required" 2

if [ -n "$TOKEN_FILE" ] && [ "$TOKEN_ENV_EXPLICIT" -eq 1 ]; then
  die "cannot combine --token-env and --token-file" 2
fi
if ! [[ "$TOKEN_ENV" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
  die "invalid --token-env variable name" 2
fi
if ! [[ "$HEALTH_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
  die "--health-timeout must be a positive integer" 2
fi
if ! [[ "$PID_STABLE_SECS" =~ ^[0-9]+$ ]]; then
  die "--pid-stable-secs must be a non-negative integer" 2
fi
if ! [[ "$TARGET_UID" =~ ^[0-9]+$ ]]; then
  die "--uid must be a non-negative integer" 2
fi

if [ "$MODE" = "check" ]; then
  "$PYTHON_BIN" -c '
import json, os, plistlib, stat, sys

plist_path, profile_path, target_raw = sys.argv[1:4]

def norm(val):
    if not isinstance(val, str):
        return None
    stripped = val.strip()
    if not stripped:
        return None
    return os.path.normpath(os.path.expanduser(stripped))

target_dir = norm(target_raw)
if target_dir is None:
    sys.stderr.write("macos_atomic_rollout: invalid --state-cache-dir\n")
    sys.exit(2)

plist_dir = None
if os.path.exists(plist_path):
    try:
        with open(plist_path, "rb") as fh:
            pdata = plistlib.load(fh)
        if not isinstance(pdata, dict):
            raise ValueError("plist root is not a mapping")
        env_map = pdata.get("EnvironmentVariables")
        if isinstance(env_map, dict):
            plist_dir = norm(env_map.get("WRR_CACHE_DIR"))
    except Exception:
        sys.stderr.write("macos_atomic_rollout: failed to parse plist\n")
        sys.exit(2)

profile_dir = None
if os.path.exists(profile_path):
    try:
        with open(profile_path, "r", encoding="utf-8") as fh:
            jdata = json.load(fh)
        if not isinstance(jdata, dict):
            raise ValueError("profile root is not an object")
        profile_dir = norm(jdata.get("cache_dir"))
    except Exception:
        sys.stderr.write("macos_atomic_rollout: failed to parse profile.json\n")
        sys.exit(2)

def is_within(base_real, candidate_real):
    try:
        return os.path.commonpath([base_real, candidate_real]) == base_real
    except ValueError:
        return False

def dir_has_missing_or_newer_files(old_dir, dst_dir):
    old_real = os.path.realpath(old_dir)
    for root, dirnames, filenames in os.walk(old_dir, followlinks=False):
        rel_root = os.path.relpath(root, old_dir)
        dst_root = dst_dir if rel_root == "." else os.path.join(dst_dir, rel_root)

        for dname in list(dirnames):
            src_d = os.path.join(root, dname)
            if os.path.islink(src_d):
                if not is_within(old_real, os.path.realpath(src_d)):
                    continue
                if not os.path.lexists(os.path.join(dst_root, dname)):
                    return True

        for fname in filenames:
            src_f = os.path.join(root, fname)
            dst_f = os.path.join(dst_root, fname)
            if os.path.islink(src_f):
                if not is_within(old_real, os.path.realpath(src_f)):
                    continue
                if not os.path.lexists(dst_f):
                    return True
                continue
            src_st = os.lstat(src_f)
            if not stat.S_ISREG(src_st.st_mode):
                continue
            if not os.path.lexists(dst_f):
                return True
            dst_st = os.lstat(dst_f)
            if stat.S_ISREG(dst_st.st_mode) and src_st.st_mtime_ns > dst_st.st_mtime_ns:
                return True
    return False

default_legacy_cache = os.path.normpath(os.path.expanduser("~/.cache/wrr"))
target_real = os.path.realpath(target_dir)
legacy_cache_dirs_present = []
seen_reals = {target_real}
for candidate in (plist_dir, profile_dir, default_legacy_cache):
    if candidate and os.path.isdir(candidate):
        cand_real = os.path.realpath(candidate)
        if cand_real not in seen_reals:
            seen_reals.add(cand_real)
            legacy_cache_dirs_present.append(candidate)

config_unified = (plist_dir == target_dir and profile_dir == target_dir)
split_brain = (plist_dir != profile_dir)
legacy_needs_migration = any(
    dir_has_missing_or_newer_files(d, target_dir) for d in legacy_cache_dirs_present
)
needs_migration = (not config_unified) or legacy_needs_migration
unified = not needs_migration

print(json.dumps({
    "unified": unified,
    "target_state_cache_dir": target_dir,
    "plist_cache_dir": plist_dir,
    "profile_cache_dir": profile_dir,
    "legacy_cache_dirs_present": legacy_cache_dirs_present,
    "split_brain": split_brain,
    "needs_migration": needs_migration,
}, indent=2))
sys.exit(0 if unified else 1)
' "$PLIST_PATH" "$PROFILE_PATH" "$STATE_CACHE_DIR"
  exit $?
fi
if [ "$MODE" = "migrate-cache-dir" ]; then
  if [ -z "$BACKUP_DIR" ]; then
    BACKUP_DIR="${HOME}/.local/state/wrr-rollout-backups/$(date -u +%Y%m%dT%H%M%SZ)-$$"
  fi
  "$PYTHON_BIN" -c '
import json, os, plistlib, shutil, stat, sys

plist_path, profile_path, target_raw, backup_dir = sys.argv[1:5]

def norm(val):
    if not isinstance(val, str):
        return None
    stripped = val.strip()
    if not stripped:
        return None
    return os.path.normpath(os.path.expanduser(stripped))

def is_within(base_real, candidate_real):
    try:
        return os.path.commonpath([base_real, candidate_real]) == base_real
    except ValueError:
        return False

def atomic_write_bytes(path, data, mode, times_ns=None):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp_path = os.path.join(parent, f".{os.path.basename(path)}.tmp.{os.getpid()}")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        if times_ns is not None:
            os.utime(tmp_path, ns=times_ns)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

def write_cold_backup(backup_dir, bucket, source_idx, rel_path, file_path):
    dest = os.path.join(backup_dir, bucket, f"{source_idx}-{os.path.normpath(rel_path)}")
    parent = os.path.dirname(dest)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    cur = os.path.abspath(parent)
    base = os.path.abspath(backup_dir)
    while True:
        os.chmod(cur, 0o700)
        if cur == base:
            break
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
    st = os.lstat(file_path)
    with open(file_path, "rb") as rf:
        body = rf.read()
    atomic_write_bytes(dest, body, 0o600, times_ns=(st.st_atime_ns, st.st_mtime_ns))

target_dir = norm(target_raw)
if target_dir is None:
    sys.stderr.write("macos_atomic_rollout: invalid --state-cache-dir\n")
    sys.exit(2)

if not (os.path.isfile(plist_path) and os.access(plist_path, os.R_OK)):
    sys.stderr.write("macos_atomic_rollout: plist missing or unreadable\n")
    sys.exit(1)

try:
    raw_plist = open(plist_path, "rb").read()
    plist_fmt = plistlib.FMT_BINARY if raw_plist.startswith(b"bplist00") else plistlib.FMT_XML
    plist_mode = stat.S_IMODE(os.stat(plist_path).st_mode)
    pdata = plistlib.loads(raw_plist)
    if not isinstance(pdata, dict):
        raise ValueError("plist root is not a mapping")
except Exception:
    sys.stderr.write("macos_atomic_rollout: failed to parse plist\n")
    sys.exit(2)

profile_exists = os.path.exists(profile_path)
jdata = None
if profile_exists:
    try:
        with open(profile_path, "r", encoding="utf-8") as fh:
            jdata = json.load(fh)
        if not isinstance(jdata, dict):
            raise ValueError("profile root is not an object")
    except Exception:
        sys.stderr.write("macos_atomic_rollout: failed to parse profile.json\n")
        sys.exit(2)

# Create backup dir (0700) and preserve plist + profile (0600).
os.makedirs(backup_dir, mode=0o700, exist_ok=True)
os.chmod(backup_dir, 0o700)
shutil.copy2(plist_path, os.path.join(backup_dir, os.path.basename(plist_path)))
if profile_exists:
    with open(profile_path, "rb") as src_fh:
        profile_raw = src_fh.read()
    backup_profile = os.path.join(backup_dir, os.path.basename(profile_path))
    atomic_write_bytes(backup_profile, profile_raw, 0o600)

# Create target state cache dir (0700).
os.makedirs(target_dir, mode=0o700, exist_ok=True)
os.chmod(target_dir, 0o700)
target_real = os.path.realpath(target_dir)

env_map = pdata.get("EnvironmentVariables")
plist_old = norm(env_map.get("WRR_CACHE_DIR")) if isinstance(env_map, dict) else None
profile_old = norm(jdata.get("cache_dir")) if isinstance(jdata, dict) else None

default_legacy_cache = os.path.normpath(os.path.expanduser("~/.cache/wrr"))
sources = []
seen_reals = {target_real}
for candidate in (plist_old, profile_old, default_legacy_cache):
    if candidate and os.path.isdir(candidate):
        cand_real = os.path.realpath(candidate)
        if cand_real not in seen_reals:
            seen_reals.add(cand_real)
            sources.append(candidate)

copied_files = 0
updated_newer_files = 0
skipped_existing = 0
skipped_symlinks = 0

for source_idx, old_dir in enumerate(sources):
    old_real = os.path.realpath(old_dir)
    for root, dirnames, filenames in os.walk(old_dir, followlinks=False):
        rel_root = os.path.relpath(root, old_dir)
        dst_root = target_dir if rel_root == "." else os.path.join(target_dir, rel_root)
        os.makedirs(dst_root, exist_ok=True)

        # Handle directory symlinks safely without descending outside old_real.
        for dname in list(dirnames):
            src_d = os.path.join(root, dname)
            if os.path.islink(src_d):
                if not is_within(old_real, os.path.realpath(src_d)):
                    skipped_symlinks += 1
                    continue
                dst_d = os.path.join(dst_root, dname)
                if os.path.lexists(dst_d):
                    skipped_existing += 1
                else:
                    os.symlink(os.readlink(src_d), dst_d)
                    copied_files += 1

        for fname in filenames:
            src_f = os.path.join(root, fname)
            dst_f = os.path.join(dst_root, fname)
            rel_f = fname if rel_root == "." else os.path.join(rel_root, fname)
            if os.path.islink(src_f):
                if not is_within(old_real, os.path.realpath(src_f)):
                    skipped_symlinks += 1
                    continue
                if os.path.lexists(dst_f):
                    skipped_existing += 1
                else:
                    os.symlink(os.readlink(src_f), dst_f)
                    copied_files += 1
                continue

            st = os.lstat(src_f)
            if not stat.S_ISREG(st.st_mode):
                continue
            times_ns = (st.st_atime_ns, st.st_mtime_ns)
            if os.path.lexists(dst_f):
                dst_st = os.lstat(dst_f)
                if stat.S_ISREG(dst_st.st_mode) and st.st_mtime_ns > dst_st.st_mtime_ns:
                    write_cold_backup(backup_dir, "overwritten", source_idx, rel_f, dst_f)
                    with open(src_f, "rb") as rf:
                        body = rf.read()
                    atomic_write_bytes(dst_f, body, stat.S_IMODE(st.st_mode), times_ns=times_ns)
                    updated_newer_files += 1
                else:
                    write_cold_backup(backup_dir, "skipped-older", source_idx, rel_f, src_f)
                    skipped_existing += 1
                continue
            with open(src_f, "rb") as rf:
                body = rf.read()
            atomic_write_bytes(dst_f, body, stat.S_IMODE(st.st_mode), times_ns=times_ns)
            copied_files += 1

# Atomically update plist preserving unrelated keys, format, and permissions.
if not isinstance(env_map, dict):
    env_map = {}
    pdata["EnvironmentVariables"] = env_map
env_map["WRR_CACHE_DIR"] = target_dir
updated_plist_bytes = plistlib.dumps(pdata, fmt=plist_fmt)
atomic_write_bytes(plist_path, updated_plist_bytes, plist_mode)

# Atomically update profile.json preserving unrelated keys and mode 0600.
profile_updated = False
if profile_exists and isinstance(jdata, dict):
    jdata["cache_dir"] = target_dir
    updated_profile_bytes = (json.dumps(jdata, indent=2) + "\n").encode("utf-8")
    atomic_write_bytes(profile_path, updated_profile_bytes, 0o600)
    profile_updated = True

print(json.dumps({
    "status": "migrated",
    "target_state_cache_dir": target_dir,
    "backup_dir": backup_dir,
    "plist_updated": True,
    "profile_updated": profile_updated,
    "migrated_sources": sources,
    "copied_files": copied_files,
    "updated_newer_files": updated_newer_files,
    "skipped_files": skipped_existing + skipped_symlinks,
    "skipped_existing": skipped_existing,
    "skipped_symlinks": skipped_symlinks,
}, indent=2))
' "$PLIST_PATH" "$PROFILE_PATH" "$STATE_CACHE_DIR" "$BACKUP_DIR"
  exit $?
fi

# Preflight checks (zero live changes on failure).
[ -e "$CANDIDATE" ] || die "candidate does not exist: ${CANDIDATE}" 1
[ ! -L "$CANDIDATE" ] || die "candidate must not be a symlink" 1
[ -f "$CANDIDATE" ] || die "candidate must be a regular file" 1
[ -x "$CANDIDATE" ] || die "candidate must be executable" 1

[ -f "$PLIST_PATH" ] && [ -r "$PLIST_PATH" ] || die "plist missing or unreadable" 1
[ -n "$TARGET_BIN" ] || die "target binary path is empty" 1
[ ! -d "$TARGET_BIN" ] || die "target binary path is a directory" 1
TARGET_DIR="$(dirname "$TARGET_BIN")"
[ -d "$TARGET_DIR" ] && [ -w "$TARGET_DIR" ] || die "target directory missing or not writable" 1

AUTH_TOKEN=""
if [ -n "$TOKEN_FILE" ]; then
  [ -f "$TOKEN_FILE" ] && [ -r "$TOKEN_FILE" ] || die "token file missing or unreadable" 1
  AUTH_TOKEN="$("$PYTHON_BIN" -c '
import sys
data = open(sys.argv[1], "rb").read()
if b"\x00" in data:
    sys.exit(2)
text = data.decode("utf-8")
if text.endswith("\r\n"):
    text = text[:-2]
elif text.endswith("\n") or text.endswith("\r"):
    text = text[:-1]
if not text or "\n" in text or "\r" in text:
    sys.exit(2)
sys.stdout.write(text)
' "$TOKEN_FILE")" || die "token file empty or invalid" 1
else
  AUTH_TOKEN="${!TOKEN_ENV:-}"
  [ -n "$AUTH_TOKEN" ] || die "auth token env var ${TOKEN_ENV} is missing or empty" 1
  case "$AUTH_TOKEN" in
    *$'\n'*|*$'\r'*) die "auth token contains invalid newline characters" 1 ;;
  esac
fi

# Stage candidate in the same directory as target-bin for atomic rename.
STAGED="$(mktemp "${TARGET_DIR}/.wrr-rollout-stage.XXXXXX")"
cp -p -- "$CANDIDATE" "$STAGED"

# Re-sign staged binary.
"$CODESIGN_BIN" --force --sign "$SIGNER" --identifier "$LABEL" --timestamp=none "$STAGED" \
  || die "codesign signing failed" 1

# Strict signature verification and Designated Requirement checks.
"$CODESIGN_BIN" --verify --strict --verbose=2 "$STAGED" >/dev/null 2>&1 \
  || die "codesign strict verification failed" 1

DV_OUT="$("$CODESIGN_BIN" -dv --verbose=2 "$STAGED" 2>&1)" \
  || die "codesign -dv inspection failed" 1

"$PYTHON_BIN" -c '
import sys
output, label, signer = sys.argv[1], sys.argv[2], sys.argv[3]
lines = [line.strip() for line in output.splitlines()]
if f"Identifier={label}" not in lines:
    sys.stderr.write("codesign Identifier mismatch\n")
    sys.exit(1)
if f"Authority={signer}" not in lines:
    sys.stderr.write("codesign Authority mismatch\n")
    sys.exit(1)
if any(line == "Signature=adhoc" for line in lines):
    sys.stderr.write("codesign ad-hoc signature rejected\n")
    sys.exit(1)
' "$DV_OUT" "$LABEL" "$SIGNER" || die "codesign metadata verification failed" 1

DR_OUT="$("$CODESIGN_BIN" -d -r- "$STAGED" 2>&1)" \
  || die "codesign designated requirement inspection failed" 1

"$PYTHON_BIN" -c '
import re, sys
output, label = sys.argv[1], sys.argv[2]
des_lines = []
for raw in output.splitlines():
    stripped = raw.strip()
    if stripped.startswith("#"):
        continue
    m = re.match(r"^designated\s*=>\s*(.+)$", stripped)
    if m:
        des_lines.append(m.group(1))
if not des_lines:
    sys.stderr.write("missing designated requirement\n")
    sys.exit(1)
expr = des_lines[-1]
if re.search(r"\bcdhash\b", expr):
    sys.stderr.write("cdhash-based designated requirement rejected\n")
    sys.exit(1)
ident_clause = f"identifier \"{label}\""
if ident_clause not in expr:
    sys.stderr.write("designated requirement missing expected identifier\n")
    sys.exit(1)
if not re.search(r"certificate root\s*=\s*H\"[0-9a-fA-F]{40}\"", expr):
    sys.stderr.write("designated requirement missing certificate root hash\n")
    sys.exit(1)
' "$DR_OUT" "$LABEL" || die "codesign designated requirement verification failed" 1

now_ms() {
  "$PYTHON_BIN" -c 'import time; print(int(time.monotonic() * 1000))'
}

file_sha256() {
  shasum -a 256 "$1" | awk '{print $1}'
}

reload_service() {
  local service_target="gui/${TARGET_UID}/${LABEL}"
  local bootout_rc=0
  "$LAUNCHCTL_BIN" bootout "$service_target" >/dev/null 2>&1 || bootout_rc=$?
  if [ "$bootout_rc" -eq 0 ]; then
    local unload_deadline
    unload_deadline=$(($(now_ms) + 3000))
    while [ "$(now_ms)" -lt "$unload_deadline" ]; do
      if ! "$LAUNCHCTL_BIN" print "$service_target" >/dev/null 2>&1; then
        break
      fi
      sleep 0.2
    done
  fi
  "$LAUNCHCTL_BIN" bootstrap "gui/${TARGET_UID}" "$PLIST_PATH" >/dev/null 2>&1
}

probe_once() {
  local req_max="$1"
  local service_target="gui/${TARGET_UID}/${LABEL}"
  PROBE_PID=""
  PROBE_ANON=""
  PROBE_AUTH=""

  local print_out=""
  if print_out="$("$LAUNCHCTL_BIN" print "$service_target" 2>/dev/null)"; then
    PROBE_PID="$("$PYTHON_BIN" -c '
import re, sys
m = re.search(r"(?m)^\s*pid\s*=\s*([1-9][0-9]*)\s*$", sys.argv[1])
if m:
    sys.stdout.write(m.group(1))
' "$print_out")"
  fi
  if [ -z "$PROBE_PID" ]; then
    return 1
  fi

  PROBE_ANON="$("$CURL_BIN" --noproxy '*' -sS -o /dev/null -w '%{http_code}' \
    --connect-timeout 2 --max-time "$req_max" "$HEALTH_URL" 2>/dev/null || true)"
  if [ "$PROBE_ANON" != "401" ]; then
    return 1
  fi

  PROBE_AUTH="$(
    _WRR_ROLLOUT_TOKEN="$AUTH_TOKEN" "$PYTHON_BIN" -c '
import os, sys
tok = os.environ["_WRR_ROLLOUT_TOKEN"]
escaped = tok.replace("\\", "\\\\").replace("\"", "\\\"")
sys.stdout.write(f"header = \"Authorization: Bearer {escaped}\"\n")
' | "$CURL_BIN" --noproxy '*' -sS -o /dev/null -w '%{http_code}' \
      --connect-timeout 2 --max-time "$req_max" -K - "$HEALTH_URL" 2>/dev/null || true
  )"
  if [ "$PROBE_AUTH" != "200" ]; then
    return 1
  fi
  return 0
}

VERIFIED_PID=""
VERIFY_FAILURE_REASON=""

verify_health_and_pid() {
  local timeout_secs="$1"
  local stable_secs="$2"
  local start_ms deadline_ms current_ms rem_ms req_max
  VERIFIED_PID=""
  VERIFY_FAILURE_REASON="health_timeout"
  start_ms="$(now_ms)"
  deadline_ms=$((start_ms + timeout_secs * 1000))

  while true; do
    current_ms="$(now_ms)"
    rem_ms=$((deadline_ms - current_ms))
    if [ "$rem_ms" -le 0 ]; then
      VERIFY_FAILURE_REASON="health_timeout"
      return 1
    fi
    req_max=$(((rem_ms + 999) / 1000))
    if [ "$req_max" -gt 5 ]; then
      req_max=5
    fi
    if [ "$req_max" -lt 1 ]; then
      req_max=1
    fi

    if probe_once "$req_max"; then
      local first_pid="$PROBE_PID"
      if [ "$stable_secs" -eq 0 ]; then
        VERIFIED_PID="$first_pid"
        VERIFY_FAILURE_REASON=""
        return 0
      fi
      current_ms="$(now_ms)"
      if [ $((current_ms + stable_secs * 1000)) -gt "$deadline_ms" ]; then
        VERIFY_FAILURE_REASON="stability_window_exceeds_health_timeout"
        return 1
      fi
      sleep "$stable_secs"
      current_ms="$(now_ms)"
      rem_ms=$((deadline_ms - current_ms))
      req_max=$(((rem_ms + 999) / 1000))
      if [ "$req_max" -lt 1 ]; then
        req_max=1
      fi
      if [ "$req_max" -gt 5 ]; then
        req_max=5
      fi
      if ! probe_once "$req_max"; then
        VERIFY_FAILURE_REASON="health_regressed"
        return 1
      fi
      if [ "$PROBE_PID" != "$first_pid" ]; then
        VERIFY_FAILURE_REASON="pid_changed"
        return 1
      fi
      VERIFIED_PID="$PROBE_PID"
      VERIFY_FAILURE_REASON=""
      return 0
    fi

    current_ms="$(now_ms)"
    if [ $((current_ms + 200)) -ge "$deadline_ms" ]; then
      VERIFY_FAILURE_REASON="health_timeout"
      return 1
    fi
    sleep 0.2
  done
}

# Step 4: Backup previous binary and write 0600 manifest (zero secrets).
NEW_SHA256="$(file_sha256 "$STAGED")"
if [ -z "$BACKUP_DIR" ]; then
  BACKUP_DIR="${HOME}/.local/state/wrr-rollout-backups/$(date -u +%Y%m%dT%H%M%SZ)-$$"
fi
mkdir -p -- "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

OLD_SHA256=""
HAS_BACKUP=0
BACKUP_FILE=""
if [ -f "$TARGET_BIN" ]; then
  OLD_SHA256="$(file_sha256 "$TARGET_BIN")"
  BACKUP_FILE="${BACKUP_DIR}/wrr.prev"
  cp -p -- "$TARGET_BIN" "$BACKUP_FILE"
  HAS_BACKUP=1
fi

TIMESTAMP_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
MANIFEST_PATH="${BACKUP_DIR}/manifest.json"
"$PYTHON_BIN" -c '
import json, os, sys
manifest_path, ts, label, signer, target_bin, backup_file, old_sha, new_sha = sys.argv[1:9]
data = {
    "timestamp_utc": ts,
    "label": label,
    "signer": signer,
    "target_bin": target_bin,
    "backup_file": backup_file or None,
    "old_sha256": old_sha or None,
    "new_sha256": new_sha,
}
tmp_path = manifest_path + f".tmp.{os.getpid()}"
fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, manifest_path)
except Exception:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
    raise
' "$MANIFEST_PATH" "$TIMESTAMP_UTC" "$LABEL" "$SIGNER" "$TARGET_BIN" "$BACKUP_FILE" "$OLD_SHA256" "$NEW_SHA256"

# Step 5: Atomic swap into place.
mv -f -- "$STAGED" "$TARGET_BIN"
STAGED=""

rollback_and_exit() {
  local failure_reason="$1"
  local rollback_attempted="false"
  local rollback_succeeded="false"
  local status="failed_no_backup"
  local restored_sha=""

  if [ "$HAS_BACKUP" -eq 1 ] && [ -f "$BACKUP_FILE" ]; then
    rollback_attempted="true"
    ROLLBACK_STAGED="$(mktemp "${TARGET_DIR}/.wrr-rollout-rollback.XXXXXX")"
    cp -p -- "$BACKUP_FILE" "$ROLLBACK_STAGED"
    mv -f -- "$ROLLBACK_STAGED" "$TARGET_BIN"
    ROLLBACK_STAGED=""
    restored_sha="$(file_sha256 "$TARGET_BIN")"

    if reload_service && verify_health_and_pid "$HEALTH_TIMEOUT" 0; then
      rollback_succeeded="true"
      status="rolled_back"
    else
      rollback_succeeded="false"
      status="rollback_failed"
    fi
  fi

  "$PYTHON_BIN" -c '
import json, sys
status, attempted, succeeded, reason, target_bin, restored_sha, backup_dir = sys.argv[1:8]
print(json.dumps({
    "status": status,
    "rollback_attempted": attempted == "true",
    "rollback_succeeded": succeeded == "true",
    "failure_reason": reason,
    "target_bin": target_bin,
    "restored_sha256": restored_sha or None,
    "backup_dir": backup_dir,
}, indent=2))
' "$status" "$rollback_attempted" "$rollback_succeeded" "$failure_reason" "$TARGET_BIN" "$restored_sha" "$BACKUP_DIR"

  printf 'macos_atomic_rollout: rollout failed (%s); status=%s\n' "$failure_reason" "$status" >&2
  exit 1
}

# Step 6 & 7: Reload via bootout + bootstrap and verify health + PID stability.
if ! reload_service; then
  rollback_and_exit "bootstrap_failed"
fi
if ! verify_health_and_pid "$HEALTH_TIMEOUT" "$PID_STABLE_SECS"; then
  rollback_and_exit "${VERIFY_FAILURE_REASON}"
fi

"$PYTHON_BIN" -c '
import json, sys
target_bin, backup_dir, label, signer, old_sha, new_sha, pid_str = sys.argv[1:8]
print(json.dumps({
    "status": "ok",
    "target_bin": target_bin,
    "backup_dir": backup_dir,
    "label": label,
    "signer": signer,
    "old_sha256": old_sha or None,
    "new_sha256": new_sha,
    "pid": int(pid_str),
    "health_verified": True,
}, indent=2))
' "$TARGET_BIN" "$BACKUP_DIR" "$LABEL" "$SIGNER" "$OLD_SHA256" "$NEW_SHA256" "$VERIFIED_PID"
exit 0
