#!/usr/bin/env bash
set -euo pipefail

DO_CORE=0
DO_KERNEL=0
DO_CHECK=0
DO_CLEANUP=0

if [ $# -eq 0 ]; then
  DO_CHECK=1
fi

for arg in "$@"; do
  case "$arg" in
    --core) DO_CORE=1 ;;
    --kernel) DO_KERNEL=1 ;;
    --check) DO_CHECK=1 ;;
    --cleanup) DO_CLEANUP=1 ;;
    -h|--help)
      echo "Usage: $0 [--core] [--kernel] [--check] [--cleanup]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CAIRN_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LOCAL_BIN="$HOME/.local/bin"
LOCAL_OPT="$HOME/.local/opt"
TOOLS_DIR="$HOME/tools"
MAIN_VENV="$HOME/sapper-ctf/.venv"
VOL3_VENV="$TOOLS_DIR/vol3-venv"

mkdir -p "$LOCAL_BIN" "$LOCAL_OPT" "$TOOLS_DIR"
export PATH="$LOCAL_BIN:$PATH"

setup_proxy() {
  if [ -z "${HTTPS_PROXY:-}" ] && [ -z "${HTTP_PROXY:-}" ]; then
    if nc -z -w 1 127.0.0.1 7897 >/dev/null 2>&1; then
      export HTTP_PROXY="http://127.0.0.1:7897"
      export HTTPS_PROXY="http://127.0.0.1:7897"
      export http_proxy="$HTTP_PROXY"
      export https_proxy="$HTTPS_PROXY"
      export ALL_PROXY="http://127.0.0.1:7897"
      echo "[*] Auto-detected proxy: $HTTPS_PROXY"
    fi
  fi
}

run_sudo() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif sudo -n true >/dev/null 2>&1; then
    sudo "$@"
  else
    sudo "$@"
  fi
}

# --- C8 ch8.4/8.5: fixed-version installers (idempotent, sha256-gated) ---
# C8 ch8.4/8.5 installers (8.12-R3: candidate isolation + atomic publish;
# any failure keeps the live entry, its target files and the wrapper untouched)
C8_RZGHIDRA_ROOT="${C8_RZGHIDRA_ROOT:-$LOCAL_OPT/rizin-ghidra}"
C8_STAGE_ROOT="${C8_STAGE_ROOT:-$LOCAL_OPT/.staging-c8env}"

# r5: publish a wrapper file by staging a same-dir temp and rename()ing it over
# the live name. Never installs directly onto the live file.
publish_wrapper() { c8_with_signals publish_wrapper_inner "$@"; }
publish_wrapper_inner() { # isolated traps; one writer across publishers
  set +m
  # Private child globals remain available when its EXIT trap runs after return.
  src="$1"; dst="$2"; tmp=""
  exec 9>"$LOCAL_BIN/.c8-publish.lock" || exit 1
  flock -n 9 || { echo '[FAIL] publication already in progress' >&2; exit 1; }
  trap 'rm -f -- "$tmp"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  tmp=$(mktemp "$(dirname "$dst")/.c8-wrapper.XXXXXX") || exit 1
  install -m 755 "$src" "$tmp" && bash -n "$tmp" \
    && cmp -s "$src" "$tmp" && [ -x "$tmp" ] \
    || { echo "[FAIL] wrapper staging/validation failed: $dst" >&2; exit 1; }
  mv -fT "$tmp" "$dst" || { echo "[FAIL] wrapper publish failed: $dst" >&2; exit 1; }
}

verify_rzghidra_candidate() { c8_with_signals verify_rzghidra_candidate_inner "$@"; }
verify_rzghidra_candidate_inner() { # cancellable private fixture and process group
  set +m
  local cand="$1"
  vf_dir=""; vp=""; vr=0
  mkdir -p "$C8_STAGE_ROOT" || exit 1
  vf_dir=$(mktemp -d "$C8_STAGE_ROOT/verify.XXXXXX") || exit 1
  vc_cleanup() {
    if [ -n "$vp" ]; then
      kill -TERM -- "-$vp" 2>/dev/null || true
      sleep 0.5
      kill -KILL -- "-$vp" 2>/dev/null || true
      wait "$vp" 2>/dev/null || true
    fi
    rm -rf "$vf_dir"
  }
  trap vc_cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  vc_run() {
    local budget="$1"; shift
    setsid timeout -k 5 "$budget" "$@" > "$vf_dir/probe.out" 2> "$vf_dir/probe.err" &
    vp=$!; vr=0; wait "$vp" || vr=$?
    kill -TERM -- "-$vp" 2>/dev/null || true
    kill -KILL -- "-$vp" 2>/dev/null || true
    vp=""
    return "$vr"
  }
  # r5: every backend call here is bounded (gcc 30s, each rizin 45s) so a
  # hung candidate binary cannot wedge the installer. `timeout -k` escalates.
  [ -x "$cand/bin/rizin" ] || { echo "  verify: no rizin binary"; return 1; }
  vc_run 45 "$cand/bin/rizin" -v && head -1 "$vf_dir/probe.out" | grep -q '0\.7\.3' || { echo '  verify: version mismatch/timeout/error'; exit 1; }
  vc_run 45 "$cand/bin/rizin" -qq -N -c 'Lc' /bin/true && grep -qi ghidra "$vf_dir/probe.out" || { echo '  verify: plugin missing/timeout/error'; exit 1; }
  local sla pspec
  # -L: `current` is a symlink; without it find does not descend the start path
  sla=$(find -L "$cand" -name '*.sla' -type f 2>/dev/null | head -1)
  pspec=$(find -L "$cand" -name '*.pspec' -type f 2>/dev/null | head -1)
  [ -n "$sla" ] && [ -n "$pspec" ] || { echo "  verify: sleigh data incomplete"; return 1; }
  local vf="$vf_dir/verify-fixture.c"
  cat > "$vf" <<'VEOF'
#include <stdio.h>
int c8_transform(int a, int b) { int t = a * 7 + 13; if (t > b) { return t - b; } return b + t / 2; }
int main(int argc, char **argv) { printf("%d\n", c8_transform(argc * 3, 11)); return 0; }
VEOF
  vc_run 30 gcc -O0 -o "$vf_dir/verify-fixture" "$vf" || { echo '  verify: compile failed/timeout'; exit 1; }
  local addr out
  vc_run 45 "$cand/bin/rizin" -q -N -e scr.color=0 -c 'aaa' -c 'afl~sym.c8_transform' "$vf_dir/verify-fixture" || exit 1
  addr=$(awk '$NF=="sym.c8_transform"{print $1; exit}' "$vf_dir/probe.out")
  [ -n "$addr" ] || { echo "  verify: named function not located (or listing timeout/error)"; return 1; }
  vc_run 45 "$cand/bin/rizin" -q -N -e scr.color=0 -c 'aaa' -c "s $addr" -c 'pdg' "$vf_dir/verify-fixture" || exit 1
  out=$(cat "$vf_dir/probe.out")
  printf '%s' "$out" | grep -q '{' && printf '%s' "$out" | grep -q 'if' && printf '%s' "$out" | grep -Eq '\* 7|7 \*' \
    || { echo "  verify: pdg output missing/semantically wrong (or decompile timeout/error)"; return 1; }
  vc_run 45 "$cand/bin/rizin" -q -N -e scr.color=0 -c 'aaa' -c "s 0x$addr" -c 'pdg' "$vf_dir/verify-fixture" || exit 1
  out=$(cat "$vf_dir/probe.out")
  printf '%s' "$out" | grep -q '{' || { echo "  verify: address-mode pdg failed (or timeout/error)"; return 1; }
  return 0
}

publish_rzghidra_candidate() { c8_with_signals publish_rzghidra_candidate_inner "$@"; }
publish_rzghidra_candidate_inner() { # lock scoped to this transaction
  set +m
  cand="$1"; root="$C8_RZGHIDRA_ROOT"; prev=""; tmp_link=""
  switched=0; committed=0; recovery=""; wtmp=""
  link="$root/current"
  exec 9>"$LOCAL_BIN/.c8-publish.lock" || exit 1
  flock -n 9 || { echo '[FAIL] publication already in progress' >&2; exit 1; }
  [ ! -e "$link" ] || [ -L "$link" ] || { echo '[FAIL] current must be a symlink' >&2; exit 1; }
  recovery=$(mktemp -d "$root/.recovery.XXXXXX") || exit 1
  wtmp="$LOCAL_BIN/.ctf-decompile.c8tmp.${recovery##*.}"
  tmp_link="$root/.current.c8tmp.${recovery##*.}"
  [ ! -L "$link" ] || prev=$(readlink "$link")
  printf '%s\n' "$prev" > "$recovery/previous-current"
  printf '%s\n' "$cand" > "$recovery/candidate"
  if [ -e "$LOCAL_BIN/ctf-decompile" ]; then
    cp -p "$LOCAL_BIN/ctf-decompile" "$recovery/previous-wrapper" || exit 1
  fi
  publication_exit() {
    local rc=$? rolled=0
    set +e
    trap '' INT TERM
    if [ "$switched" -eq 1 ] && [ "$committed" -eq 0 ]; then
      if [ -n "$prev" ]; then
        rm -f "$tmp_link"
        ln -s "$prev" "$tmp_link" && mv -fT "$tmp_link" "$link" && rolled=1
      else
        rm -f "$link" && rolled=1
      fi
      if [ -f "$recovery/previous-wrapper" ]; then
        if ! cmp -s "$recovery/previous-wrapper" "$LOCAL_BIN/ctf-decompile"; then
          install -m 755 "$recovery/previous-wrapper" "$wtmp" \
            && mv -fT "$wtmp" "$LOCAL_BIN/ctf-decompile" || rolled=0
        fi
      else
        rm -f "$LOCAL_BIN/ctf-decompile" || rolled=0
      fi
      if [ "$rolled" -eq 1 ]; then
        echo '[ROLLBACK] current and wrapper restored' >&2
      else
        echo "[ROLLBACK-FAIL] recovery retained: $recovery" >&2
        rc=1
      fi
    fi
    rm -f "$wtmp" "$tmp_link"
    echo "[RECOVERY] $recovery" >&2
    exit "$rc"
  }
  trap publication_exit EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  # 0) stage the new wrapper FIRST (nothing live touched yet)
  rm -f "$wtmp"
  install -m 755 "$CAIRN_ROOT/scripts/ctf-decompile" "$wtmp" \
    || { rm -f "$wtmp"; echo "[FAIL] wrapper staging failed; live entry unchanged" >&2; return 1; }
  bash -n "$wtmp" && cmp -s "$wtmp" "$CAIRN_ROOT/scripts/ctf-decompile" \
    && [ -x "$wtmp" ] && verify_rzghidra_candidate "$cand" || exit 1
  # Switch via same-directory rename, retaining the raw previous link target.
  rm -f "$tmp_link"
  ln -s "$cand" "$tmp_link" || { rm -f "$wtmp" "$tmp_link"; echo "[FAIL] atomic switch failed; live entry unchanged" >&2; return 1; }
  # Arm rollback before rename: a signal between rename and assignment is safe.
  switched=1
  if ! mv -T "$tmp_link" "$link"; then
    echo '[FAIL] current switch failed' >&2; exit 1
  fi
  if ! mv -fT "$wtmp" "$LOCAL_BIN/ctf-decompile"; then
    echo '[FAIL] wrapper publish failed; rolling back current' >&2; exit 1
  fi
  committed=1
  printf 'committed\n' > "$recovery/state"
  [ -z "$prev" ] || echo "[+] previous prefix kept for rollback: $prev"
  return 0
}

install_rzghidra_pair() {
  local stage="$C8_STAGE_ROOT"
  mkdir -p "$stage" "$C8_RZGHIDRA_ROOT"
  local live=""
  [ -L "$C8_RZGHIDRA_ROOT/current" ] && live="$(readlink -f "$C8_RZGHIDRA_ROOT/current")"
  if [ -n "$live" ] && verify_rzghidra_candidate "$live" >/dev/null 2>&1; then
    echo "[+] rizin 0.7.3 + rz-ghidra v0.7.0 live entry functional: $live"
    publish_wrapper "$CAIRN_ROOT/scripts/ctf-decompile" "$LOCAL_BIN/ctf-decompile" || return 1
    return 0
  fi
  local legacy="$C8_RZGHIDRA_ROOT/0.7.3-0.7.0"
  if [ -z "$live" ] && [ -x "$legacy/bin/rizin" ] && verify_rzghidra_candidate "$legacy" >/dev/null 2>&1; then
    echo "[+] migrating accepted prefix under stable ref: current -> $legacy"
    publish_rzghidra_candidate "$legacy" || return 1
    return 0
  fi
  echo "[*] Building NEW candidate (live entry untouched until acceptance)..."
  local rz_tgz="$stage/rizin-src-v0.7.3.tar.xz"
  local rzg_tgz="$stage/rz-ghidra-src-v0.7.0.tar.gz"
    echo "e0ed25ada6be42098d38da9ccef4befbd549e477e80f8dffa5ca1b8ff9fbda74  $rz_tgz" | sha256sum -c >/dev/null 2>&1 \
      || { setup_proxy; curl -fsSL --max-time 600 -o "$rz_tgz" \
           "https://github.com/rizinorg/rizin/releases/download/v0.7.3/rizin-src-v0.7.3.tar.xz" \
           || { echo "[FAIL] rizin-src download failed; keeping existing entry" >&2; return 1; }; }
    echo "e0ed25ada6be42098d38da9ccef4befbd549e477e80f8dffa5ca1b8ff9fbda74  $rz_tgz" | sha256sum -c >/dev/null 2>&1 \
      || { echo "[FAIL] rizin-src sha256 mismatch" >&2; return 1; }
    echo "62b9bc3e8f92efd7aa08a5fec710a19ef976c07f1dae9ba8f76539cc8b6fff6f  $rzg_tgz" | sha256sum -c >/dev/null 2>&1 \
      || { setup_proxy; curl -fsSL --max-time 900 -o "$rzg_tgz" \
           "https://github.com/rizinorg/rz-ghidra/releases/download/v0.7.0/rz-ghidra-src-v0.7.0.tar.gz" \
           || { echo "[FAIL] rz-ghidra-src download failed; keeping existing entry" >&2; return 1; }; }
    echo "62b9bc3e8f92efd7aa08a5fec710a19ef976c07f1dae9ba8f76539cc8b6fff6f  $rzg_tgz" | sha256sum -c >/dev/null 2>&1 \
      || { echo "[FAIL] rz-ghidra-src sha256 mismatch" >&2; return 1; }
    local cand="$C8_RZGHIDRA_ROOT/.candidates/v0.7.3-0.7.0-$(date -u +%Y%m%dT%H%M%SZ)"
    mkdir -p "$cand"
    rm -rf "$stage/rizin-v0.7.3" "$stage/rz-ghidra"
    tar -xJf "$rz_tgz" -C "$stage" && tar -xzf "$rzg_tgz" -C "$stage"
    ( cd "$stage/rizin-v0.7.3" \
      && meson setup build --buildtype=release --prefix="$cand" \
      && ninja -C build -j"$(nproc)" && ninja -C build install ) \
      > "$stage/build-rizin.log" 2>&1 \
      || { echo "[FAIL] rizin build failed; live entry unchanged; see $stage/build-rizin.log" >&2; return 1; }
    ( cd "$stage/rz-ghidra" \
      && cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$cand" \
           -DCMAKE_INSTALL_PREFIX="$cand" -DBUILD_CUTTER_PLUGIN=OFF \
           -DBUILD_DECOMPILE_EXECUTABLE=OFF -DBUILD_DECOMPILE_CLI_EXECUTABLE=OFF \
      && cmake --build build -j"$(nproc)" && cmake --install build ) \
      > "$stage/build-rzghidra.log" 2>&1 \
      || { echo "[FAIL] rz-ghidra build failed; live entry unchanged; see $stage/build-rzghidra.log" >&2; return 1; }
    if ! verify_rzghidra_candidate "$cand"; then
      echo "[FAIL] candidate rejected at $cand; live entry unchanged" >&2
      return 1
    fi
    { echo "rizin-src-v0.7.3.tar.xz sha256 e0ed25ada6be42098d38da9ccef4befbd549e477e80f8dffa5ca1b8ff9fbda74"; \
      echo "rz-ghidra-src-v0.7.0.tar.gz sha256 62b9bc3e8f92efd7aa08a5fec710a19ef976c07f1dae9ba8f76539cc8b6fff6f"; \
      echo "built $(date -u +%Y-%m-%dT%H:%M:%SZ) by setup-ctf-toolchain.sh (ENV-2, candidate flow)"; } > "$cand/SOURCE.md"
    publish_rzghidra_candidate "$cand" || return 1
    echo "[+] candidate accepted and published: $C8_RZGHIDRA_ROOT/current -> $cand"
}

install_jdumpspider() {
  local jds_dir="$TOOLS_DIR/JDumpSpider/dev-20250409T071858"
  local jds_jar="$jds_dir/JDumpSpider-1.1-SNAPSHOT-full.jar"
  local jds_sha="e8ddd7bb514f6ed0bad60efb1ae9e6f7656620b2d67fc977a3773d8ba5e55d49"
  local stage="$C8_STAGE_ROOT"
  mkdir -p "$stage"
  if [ -f "$jds_jar" ] \
     && echo "$jds_sha  $jds_jar" | sha256sum -c >/dev/null 2>&1 \
     && java8 -jar "$jds_jar" 2>/dev/null | grep -q 'please give a heap filepath'; then
    echo "[+] JDumpSpider dev-20250409T071858 already installed and runnable: $jds_jar"
  else
    echo "[*] Installing JDumpSpider dev-20250409T071858..."
    local jds_tgz="$stage/JDumpSpider-1.1-SNAPSHOT-full.jar"
    echo "$jds_sha  $jds_tgz" | sha256sum -c >/dev/null 2>&1 \
      || { setup_proxy; curl -fsSL --max-time 300 -o "$jds_tgz" \
           "https://github.com/whwlsfb/JDumpSpider/releases/download/dev-20250409T071858/JDumpSpider-1.1-SNAPSHOT-full.jar" \
           || { echo "[FAIL] JDumpSpider download failed; keeping existing entry" >&2; return 1; }; }
    echo "$jds_sha  $jds_tgz" | sha256sum -c >/dev/null 2>&1 \
      || { echo "[FAIL] JDumpSpider sha256 mismatch" >&2; return 1; }
    python3 - "$jds_tgz" <<'PYCHK' || { echo "[FAIL] JDumpSpider zip structure check failed" >&2; return 1; }
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
assert z.testzip() is None
mf = z.read('META-INF/MANIFEST.MF').decode('utf-8', 'replace')
assert 'Main-Class: cn.wanghw.Main' in mf, mf
print('jar-structure-ok')
PYCHK
    mkdir -p "$jds_dir"
    install -m 644 "$jds_tgz" "$jds_dir/.jar.tmp.$$" \
      || { echo "[FAIL] staged jar install failed; live jar untouched" >&2; return 1; }
    java8 -jar "$jds_dir/.jar.tmp.$$" 2>/dev/null | grep -q 'please give a heap filepath' \
      || { echo "[FAIL] staged jar probe failed; live jar untouched" >&2; rm -f "$jds_dir/.jar.tmp.$$"; return 1; }
    mv -f "$jds_dir/.jar.tmp.$$" "$jds_jar"
    { echo "tag: dev-20250409T071858 (official release)"; \
      echo "asset: JDumpSpider-1.1-SNAPSHOT-full.jar (335838 bytes, Main-Class cn.wanghw.Main)"; \
      echo "sha256: $jds_sha"; \
      echo "installed $(date -u +%Y-%m-%dT%H:%M:%SZ) by setup-ctf-toolchain.sh (ENV-3)"; } > "$jds_dir/SOURCE.md"
    echo "$jds_sha  $(basename "$jds_jar")" > "$jds_dir/SHA256SUMS"
  fi
  publish_wrapper "$CAIRN_ROOT/scripts/jdumpspider" "$LOCAL_BIN/jdumpspider"
}

install_core() {
  setup_proxy
  echo "=== [C8-11] Installing core WSL2 CTF toolchain ==="

  local apt_pkgs=(
    tshark ruby-full steghide pngcheck zbar-tools sqlite3 upx-ucl gdb-multiarch
    openjdk-8-jdk cmake g++ unzip xz-utils curl git ca-certificates
    gdbserver pkg-config meson ninja-build
  )
  local missing_apt=()
  for pkg in "${apt_pkgs[@]}"; do
    if ! dpkg -s "$pkg" >/dev/null 2>&1; then
      missing_apt+=("$pkg")
    fi
  done
  if [ "${#missing_apt[@]}" -gt 0 ]; then
    echo "[*] apt-get install: ${missing_apt[*]}"
    run_sudo env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    run_sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing_apt[@]}"
  else
    echo "[+] apt packages already installed"
  fi

  # Keep JDK 11 as system default java/javac (jadx 11+ / cfr compatibility) while providing java8/javac8
  if [ -x /usr/lib/jvm/java-11-openjdk-amd64/bin/java ]; then
    local cur_java
    cur_java="$(readlink -f "$(command -v java 2>/dev/null || true)" 2>/dev/null || true)"
    if [[ "$cur_java" != *java-11-openjdk* ]]; then
      echo "[*] Restoring JDK 11 as default java..."
      run_sudo update-alternatives --set java /usr/lib/jvm/java-11-openjdk-amd64/bin/java || true
    fi
  fi
  if [ -x /usr/lib/jvm/java-11-openjdk-amd64/bin/javac ]; then
    local cur_javac
    cur_javac="$(readlink -f "$(command -v javac 2>/dev/null || true)" 2>/dev/null || true)"
    if [[ "$cur_javac" != *java-11-openjdk* ]]; then
      echo "[*] Restoring JDK 11 as default javac..."
      run_sudo update-alternatives --set javac /usr/lib/jvm/java-11-openjdk-amd64/bin/javac || true
    fi
  fi
  if [ -f "$HOME/.config/sec-env.sh" ] && ! grep -q 'JAVA8_HOME' "$HOME/.config/sec-env.sh"; then
    echo '[ -d /usr/lib/jvm/java-8-openjdk-amd64 ] && export JAVA8_HOME=/usr/lib/jvm/java-8-openjdk-amd64' >> "$HOME/.config/sec-env.sh"
  fi
  cat > "$LOCAL_BIN/java8" <<'WRAP'
#!/usr/bin/env bash
exec /usr/lib/jvm/java-8-openjdk-amd64/bin/java "$@"
WRAP
  cat > "$LOCAL_BIN/javac8" <<'WRAP'
#!/usr/bin/env bash
exec /usr/lib/jvm/java-8-openjdk-amd64/bin/javac "$@"
WRAP
  chmod +x "$LOCAL_BIN/java8" "$LOCAL_BIN/javac8"

  # Native Linux Ruby gems (never bare gem / /mnt/e/ruby)
  local gem_missing=()
  for g in one_gadget seccomp-tools zsteg; do
    local gp
    gp="$(command -v "$g" 2>/dev/null || true)"
    if [ -z "$gp" ] || [[ "$gp" == /mnt/* ]]; then
      gem_missing+=("$g")
    fi
  done
  if [ "${#gem_missing[@]}" -gt 0 ]; then
    echo "[*] /usr/bin/gem install: ${gem_missing[*]}"
    run_sudo /usr/bin/gem install --no-document "${gem_missing[@]}"
  else
    echo "[+] Ruby gems already installed in native Linux path"
  fi

  # Main Python venv: scapy + refresh lockfile
  if ! "$MAIN_VENV/bin/python" -c "import scapy" >/dev/null 2>&1; then
    echo "[*] Installing scapy into $MAIN_VENV"
    uv pip install --python "$MAIN_VENV/bin/python" scapy
    uv pip freeze --python "$MAIN_VENV/bin/python" > "$HOME/sapper-ctf/requirements.lock"
  else
    echo "[+] scapy already installed in $MAIN_VENV"
  fi

  # rizin + rz-ghidra (portable static/Linux release)
  if ! command -v rizin >/dev/null 2>&1; then
    echo "[*] Installing rizin portable..."
    local rz_ver="0.7.3"
    local rz_url="https://github.com/rizinorg/rizin/releases/download/v${rz_ver}/rizin-v${rz_ver}-static-x86_64.tar.xz"
    local rz_tmp
    rz_tmp="$(mktemp -d)"
    curl -fsSL "$rz_url" -o "$rz_tmp/rizin.tar.xz"
    rm -rf "$LOCAL_OPT/rizin"
    mkdir -p "$LOCAL_OPT/rizin"
    tar -xJf "$rz_tmp/rizin.tar.xz" -C "$LOCAL_OPT/rizin"
    local rz_bin
    rz_bin="$(find "$LOCAL_OPT/rizin" -maxdepth 3 -type f -name rizin -executable | head -n 1)"
    if [ -z "$rz_bin" ]; then
      echo "[FAIL] rizin binary not found after extraction" >&2
      rm -rf "$rz_tmp"
      return 1
    fi
    ln -sf "$rz_bin" "$LOCAL_BIN/rizin"
    local rz_dir
    rz_dir="$(dirname "$rz_bin")"
    [ -x "$rz_dir/rz-asm" ] && ln -sf "$rz_dir/rz-asm" "$LOCAL_BIN/rz-asm"
    [ -x "$rz_dir/rz-bin" ] && ln -sf "$rz_dir/rz-bin" "$LOCAL_BIN/rz-bin"
    rm -rf "$rz_tmp"
  else
    echo "[+] rizin already installed: $(command -v rizin)"
  fi

  # ENV-2: headless native decompilation (rizin 0.7.3 + rz-ghidra v0.7.0, independent prefix)
  install_rzghidra_pair
  # ENV-3: fixed-build JDumpSpider + thin wrapper (Java 8 absolute path)
  install_jdumpspider

  # jadx
  # fd >= 10.x static (required by pi find --no-require-git; Ubuntu 22.04 fdfind 8.3.1 crashes)
  if ! ( [ -x "$LOCAL_BIN/fd" ] && "$LOCAL_BIN/fd" --no-require-git --version >/dev/null 2>&1 ); then
    echo "[*] Installing static fd v10.2.0..."
    local fd_ver="10.2.0"
    local fd_tmp
    fd_tmp="$(mktemp -d)"
    curl -fsSL "https://github.com/sharkdp/fd/releases/download/v${fd_ver}/fd-v${fd_ver}-x86_64-unknown-linux-musl.tar.gz" -o "$fd_tmp/fd.tar.gz"
    tar -xzf "$fd_tmp/fd.tar.gz" -C "$fd_tmp"
    rm -rf "$LOCAL_OPT/fd"
    mkdir -p "$LOCAL_OPT/fd"
    cp "$fd_tmp"/fd-v*/fd "$LOCAL_OPT/fd/fd"
    chmod +x "$LOCAL_OPT/fd/fd"
    ln -sf "$LOCAL_OPT/fd/fd" "$LOCAL_BIN/fd"
    rm -rf "$fd_tmp"
  else
    echo "[+] fd already supports --no-require-git: $($LOCAL_BIN/fd --version 2>&1)"
  fi

  if ! command -v jadx >/dev/null 2>&1; then
    echo "[*] Installing jadx..."
    local jadx_ver="1.5.1"
    local jadx_tmp
    jadx_tmp="$(mktemp -d)"
    curl -fsSL "https://github.com/skylot/jadx/releases/download/v${jadx_ver}/jadx-${jadx_ver}.zip" -o "$jadx_tmp/jadx.zip"
    rm -rf "$LOCAL_OPT/jadx"
    mkdir -p "$LOCAL_OPT/jadx"
    unzip -q "$jadx_tmp/jadx.zip" -d "$LOCAL_OPT/jadx"
    chmod +x "$LOCAL_OPT/jadx/bin/jadx"
    ln -sf "$LOCAL_OPT/jadx/bin/jadx" "$LOCAL_BIN/jadx"
    rm -rf "$jadx_tmp"
  else
    echo "[+] jadx already installed: $(command -v jadx)"
  fi

  # bkcrack (build from source on Ubuntu 22.04 to match native glibc 2.35)
  if ! (command -v bkcrack >/dev/null 2>&1 && bkcrack --help >/dev/null 2>&1); then
    echo "[*] Building bkcrack from source..."
    local bk_ver="1.7.1"
    local bk_tmp
    bk_tmp="$(mktemp -d)"
    git clone --depth 1 --branch "v${bk_ver}" https://github.com/kimci86/bkcrack.git "$bk_tmp/src"
    cmake -S "$bk_tmp/src" -B "$bk_tmp/build" -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build "$bk_tmp/build" -j"$(nproc)" >/dev/null
    local bk_bin
    bk_bin="$(find "$bk_tmp/build" -type f -name bkcrack -executable | head -n 1)"
    if [ -z "$bk_bin" ]; then
      echo "[FAIL] bkcrack binary not found after build" >&2
      rm -rf "$bk_tmp"
      return 1
    fi
    rm -rf "$LOCAL_OPT/bkcrack"
    mkdir -p "$LOCAL_OPT/bkcrack"
    cp "$bk_bin" "$LOCAL_OPT/bkcrack/bkcrack"
    chmod +x "$LOCAL_OPT/bkcrack/bkcrack"
    ln -sf "$LOCAL_OPT/bkcrack/bkcrack" "$LOCAL_BIN/bkcrack"
    rm -rf "$bk_tmp"
  else
    echo "[+] bkcrack already installed and runnable: $(command -v bkcrack)"
  fi

  # pyinstxtractor-ng
  if ! command -v pyinstxtractor >/dev/null 2>&1; then
    echo "[*] Installing pyinstxtractor-ng..."
    mkdir -p "$LOCAL_OPT/pyinstxtractor"
    curl -fsSL "https://raw.githubusercontent.com/extremecoders-re/pyinstxtractor/master/pyinstxtractor.py" -o "$LOCAL_OPT/pyinstxtractor/pyinstxtractor.py"
    cat > "$LOCAL_BIN/pyinstxtractor" <<EOF
#!/usr/bin/env bash
exec "$MAIN_VENV/bin/python" "$LOCAL_OPT/pyinstxtractor/pyinstxtractor.py" "\$@"
EOF
    chmod +x "$LOCAL_BIN/pyinstxtractor"
  else
    echo "[+] pyinstxtractor already installed: $(command -v pyinstxtractor)"
  fi

  # pycdc
  if ! command -v pycdc >/dev/null 2>&1; then
    echo "[*] Building pycdc..."
    local pycdc_tmp
    pycdc_tmp="$(mktemp -d)"
    git clone --depth 1 https://github.com/zrax/pycdc.git "$pycdc_tmp/src"
    cmake -S "$pycdc_tmp/src" -B "$pycdc_tmp/build" -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build "$pycdc_tmp/build" -j"$(nproc)" >/dev/null
    mkdir -p "$LOCAL_OPT/pycdc"
    cp "$pycdc_tmp/build/pycdc" "$LOCAL_OPT/pycdc/pycdc"
    [ -f "$pycdc_tmp/build/pycdas" ] && cp "$pycdc_tmp/build/pycdas" "$LOCAL_OPT/pycdc/pycdas"
    ln -sf "$LOCAL_OPT/pycdc/pycdc" "$LOCAL_BIN/pycdc"
    [ -f "$LOCAL_OPT/pycdc/pycdas" ] && ln -sf "$LOCAL_OPT/pycdc/pycdas" "$LOCAL_BIN/pycdas"
    rm -rf "$pycdc_tmp"
  else
    echo "[+] pycdc already installed: $(command -v pycdc)"
  fi

  # vol3 in isolated venv
  if ! command -v vol3 >/dev/null 2>&1; then
    echo "[*] Installing volatility3 into isolated venv $VOL3_VENV..."
    uv venv "$VOL3_VENV"
    uv pip install --python "$VOL3_VENV/bin/python" volatility3
    cat > "$LOCAL_BIN/vol3" <<EOF
#!/usr/bin/env bash
if [ ! -w "\${HOME:-/tmp}/.cache" ] 2>/dev/null; then
  export XDG_CACHE_HOME="/tmp"
fi
exec "$VOL3_VENV/bin/vol" "\$@"
EOF
    chmod +x "$LOCAL_BIN/vol3"
  else
    echo "[+] vol3 already installed: $(command -v vol3)"
  fi

  # ENV-4: sagemath (apt 9.5-4)
  if ! command -v sage >/dev/null 2>&1; then
    echo "[*] Installing sagemath..."
    setup_proxy
    run_sudo env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    run_sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends sagemath
  else
    echo "[+] sage already installed: $(command -v sage)"
  fi

  # ENV-5: AI/ML security libs into MAIN_VENV (PyTorch >=2.15 dropped cp310 wheels)
  if ! "$MAIN_VENV/bin/python" -c "import torch, sklearn, xgboost, scipy, joblib, safetensors" >/dev/null 2>&1; then
    echo "[*] Installing AI/ML security libs into $MAIN_VENV..."
    setup_proxy
    [ -f "$HOME/sapper-ctf/requirements.lock" ] && cp "$HOME/sapper-ctf/requirements.lock" "$HOME/sapper-ctf/requirements.lock.bak"
    "$LOCAL_BIN/uv" pip install --python "$MAIN_VENV/bin/python" \
      --extra-index-url https://download.pytorch.org/whl/cpu \
      --index-strategy unsafe-best-match \
      "torch>=2.4,<2.15" scikit-learn xgboost scipy joblib safetensors
    "$LOCAL_BIN/uv" pip freeze --python "$MAIN_VENV/bin/python" > "$HOME/sapper-ctf/requirements.lock"
  else
    echo "[+] AI/ML security libs already installed in $MAIN_VENV"
  fi

  # ENV-6: phpggc (official repo has no GitHub Releases; tracks master, record commit SHA)
  if [ ! -x "$LOCAL_BIN/phpggc" ] || [ ! -f "$TOOLS_DIR/phpggc/phpggc" ]; then
    echo "[*] Installing phpggc into $TOOLS_DIR/phpggc..."
    setup_proxy
    if [ ! -d "$TOOLS_DIR/phpggc/.git" ]; then
      rm -rf "$TOOLS_DIR/phpggc"
      git clone --depth 1 https://github.com/ambionics/phpggc.git "$TOOLS_DIR/phpggc"
    fi
    git -C "$TOOLS_DIR/phpggc" rev-parse HEAD > "$TOOLS_DIR/phpggc/.installed-commit"
    cat > "$LOCAL_BIN/phpggc" <<EOF
#!/usr/bin/env bash
exec /usr/bin/php -d phar.readonly=0 "$TOOLS_DIR/phpggc/phpggc" "\$@"
EOF
    chmod +x "$LOCAL_BIN/phpggc"
  else
    echo "[+] phpggc already installed: $(command -v phpggc)"
  fi

  # ENV-9: Phase 10.5 incremental Python libs into MAIN_VENV
  if ! "$MAIN_VENV/bin/python" -c "import onnx, fickling, lightgbm, pandas, matplotlib, dpkt, pypdf, Registry, Evtx, pefile, lief, plyfile, soundfile" >/dev/null 2>&1; then
    echo "[*] Installing ENV-9 incremental Python libs into $MAIN_VENV..."
    setup_proxy
    [ -f "$HOME/sapper-ctf/requirements.lock" ] && cp "$HOME/sapper-ctf/requirements.lock" "$HOME/sapper-ctf/requirements.lock.bak-env9"
    "$LOCAL_BIN/uv" pip install --python "$MAIN_VENV/bin/python" \
      onnx fickling lightgbm pandas matplotlib dpkt pypdf \
      python-registry python-evtx pefile lief plyfile soundfile
    "$LOCAL_BIN/uv" pip freeze --python "$MAIN_VENV/bin/python" > "$HOME/sapper-ctf/requirements.lock"
  else
    echo "[+] ENV-9 incremental Python libs already installed in $MAIN_VENV"
  fi

  # ENV-10: Phase 10.5 lightweight apt DFIR/traffic/RE CLIs
  if ! command -v foremost >/dev/null 2>&1 || ! command -v ewfinfo >/dev/null 2>&1 || ! command -v tcpflow >/dev/null 2>&1 || ! command -v ngrep >/dev/null 2>&1 || ! command -v unrar >/dev/null 2>&1 || ! command -v apktool >/dev/null 2>&1 || ! command -v protoc >/dev/null 2>&1 || ! command -v john >/dev/null 2>&1 || ! command -v fcrackzip >/dev/null 2>&1 || ! command -v monodis >/dev/null 2>&1; then
    echo "[*] Installing ENV-10 apt packages..."
    setup_proxy
    run_sudo env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    run_sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      foremost ewf-tools tcpflow ngrep unrar apktool \
      protobuf-compiler john fcrackzip mono-utils libsndfile1
  else
    echo "[+] ENV-10 apt packages already installed"
  fi
}

install_kernel() {
  setup_proxy
  echo "=== [C8-11] Installing optional kernel tools ==="
  if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    run_sudo env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    run_sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends qemu-system-x86
  fi
  if ! command -v vmlinux-to-elf >/dev/null 2>&1; then
    uv tool install --python "$MAIN_VENV/bin/python" git+https://github.com/marin-m/vmlinux-to-elf || true
  fi
}

run_cleanup() {
  echo "=== [C8-11] Cleaning safe redundant artifacts ==="
  # 1. Repo telemetry pollution from earlier tests
  if [ -f "$CAIRN_ROOT/.cairn-outputs/telemetry.jsonl" ]; then
    echo "[CLEAN] $CAIRN_ROOT/.cairn-outputs/telemetry.jsonl"
    rm -f "$CAIRN_ROOT/.cairn-outputs/telemetry.jsonl"
    rmdir "$CAIRN_ROOT/.cairn-outputs" 2>/dev/null || true
  fi

  # 2. Empty orphan workspace directories under ~/.local/share/cairn/workspaces/
  local ws_root="$HOME/.local/share/cairn/workspaces"
  if [ -d "$ws_root" ]; then
    while IFS= read -r -d '' d; do
      if [ -z "$(find "$d" -type f 2>/dev/null | head -n 1)" ]; then
        echo "[CLEAN] empty workspace dir: $d"
        rm -rf "$d"
      fi
    done < <(find "$ws_root" -mindepth 1 -maxdepth 1 -type d -print0)
  fi

  # 3. Stale ~/.pi/agent/*.bak* files
  if [ -d "$HOME/.pi/agent" ]; then
    while IFS= read -r -d '' f; do
      echo "[CLEAN] stale pi backup: $f"
      rm -f "$f"
    done < <(find "$HOME/.pi/agent" -maxdepth 1 -type f -name '*.bak*' -print0)
  fi

  # 4. Broken symlinks in ~/.local/bin
  if [ -d "$LOCAL_BIN" ]; then
    while IFS= read -r -d '' link; do
      echo "[CLEAN] broken symlink: $link"
      rm -f "$link"
    done < <(find "$LOCAL_BIN" -maxdepth 1 -xtype l -print0)
  fi

  # 5. apt & uv cache cleanup (safe)
  if command -v apt-get >/dev/null 2>&1 && ( [ "$(id -u)" -eq 0 ] || sudo -n true >/dev/null 2>&1 ); then
    echo "[CLEAN] apt-get autoremove & clean"
    run_sudo env DEBIAN_FRONTEND=noninteractive apt-get autoremove -y -qq >/dev/null
    run_sudo apt-get clean >/dev/null
  fi
  if command -v uv >/dev/null 2>&1; then
    echo "[CLEAN] uv cache prune"
    timeout 30 uv cache prune >/dev/null 2>&1 || true
  fi
}

# --- C8 ch8.6: bounded functional checks (no download/apt/build during --check) ---
run_c8_functional_checks() { c8_with_signals run_c8_functional_checks_inner "$@"; }

c8_with_signals() {
  local c8_old_int c8_old_term c8_monitor=0 c8_cancel=0
  c8_old_int=$(trap -p INT); c8_old_term=$(trap -p TERM)
  [[ $- != *m* ]] || c8_monitor=1
  # r5: the checks run in a SUBSHELL so the EXIT/INT/TERM traps installed for
  # cleanup are scoped to it and cannot leak into the caller (bash traps set
  # inside a function otherwise persist past `return` and fire at script end).
  # Exit status of the subshell = failure count (0..N).
  #
  # Cancellation: the caller signals THIS shell. The cleanup traps live in the
  # subshell, so we forward the signal to the subshell's process group and wait
  # for it to reap its own tree + temp dir before we return the cancelled rc.
  # INT is only deliverable to async children under job control (POSIX: a
  # non-interactive shell makes background children ignore SIGINT), hence set -m.
  set -m
  ( "$@" ) &
  local c8_sub=$!
  # forward the signal, then WAIT for the subshell: its own trap reaps the
  # setsid'd children and removes the temp dir, then exits with the cancelled rc.
  # Only escalate to KILL if it has not exited after 10s (its cleanup uses
  # at most ~1.5s per child).
  c8_forward() { # $1 = signal name, $2 = rc
    local sig="$1" rc="$2" i
    kill -"$sig" -- "$c8_sub" 2>/dev/null || true
    for i in $(seq 1 100); do kill -0 "$c8_sub" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$c8_sub" 2>/dev/null; then kill -KILL -- "$c8_sub" 2>/dev/null || true; fi
    wait "$c8_sub" 2>/dev/null || true
    c8_cancel="$rc"
  }
  trap 'c8_forward TERM 143' TERM
  trap 'c8_forward INT 130' INT
  local rc=0
  wait "$c8_sub" || rc=$?
  trap - INT TERM
  [ -z "$c8_old_int" ] || eval "$c8_old_int"
  [ -z "$c8_old_term" ] || eval "$c8_old_term"
  if [ "$c8_monitor" -eq 1 ]; then set -m; else set +m; fi
  [ "$c8_cancel" -eq 0 ] || rc="$c8_cancel"
  return "$rc"
}

run_c8_functional_checks_inner() {
  set +m
  local out_dir="${CAIRN_C8_CHECK_OUT:-$HOME/.cache/cairn-c8-checks}"
  mkdir -p "$out_dir"
  local fx
  fx="$(mktemp -d /tmp/c8-functional.XXXXXX)"
  local failures=0
  note() { echo "  [C8-$1] $2"; }
  # r5: unified cleanup. Every process started here goes through `c8_run`
  # (own session), so on normal exit / error / INT / TERM we reap exactly our
  # own process groups and remove our temp dir. No global process-name
  # matching -> other users' rizin/Java/GDB are never touched.
  local -a C8_PIDS=()
  c8_cleanup() {
    local rc=${1:-$?} p
    set +e
    trap - EXIT INT TERM
    [ -n "${C8_FINAL_RC:-}" ] && rc="$C8_FINAL_RC"
    for p in "${C8_PIDS[@]:-}"; do
      [ -n "$p" ] || continue
      if kill -0 -- "-$p" 2>/dev/null; then
        kill -TERM -- "-$p" 2>/dev/null; sleep 0.5; kill -KILL -- "-$p" 2>/dev/null
      fi
      wait "$p" 2>/dev/null
    done
    rm -rf "$fx"
    exit "$rc"
  }
  trap c8_cleanup EXIT
  trap 'c8_cleanup 130' INT
  trap 'c8_cleanup 143' TERM
  # c8_run BUDGET KILL_GRACE CMD... : own session, bounded TERM->KILL, reaped; sets C8_RC.
  c8_run() {
    local budget="$1" grace="$2"; shift 2
    setsid timeout -k "$grace" "$budget" "$@" &
    local p=$!
    C8_PIDS+=("$p")
    C8_RC=0; wait "$p" || C8_RC=$?
    C8_PGID="$p"
  }
  # c8_sweep PID : kill anything left in THIS check's session; prints the residue
  c8_sweep() {
    local g="$1" r=""
    if kill -0 -- "-$g" 2>/dev/null; then
      r=$(ps -eo pid=,pgid=,args= 2>/dev/null | awk -v g="$g" '$2==g' | head -3)
      kill -TERM -- "-$g" 2>/dev/null; sleep 0.5; kill -KILL -- "-$g" 2>/dev/null
    fi
    printf '%s' "$r"
  }

  # ---------- ENV-1 gdbserver (budget 30s) ----------
  note ENV1 "gdbserver functional check (stdio pipe, breakpoint+variable, cap 30s)"
  if ! command -v gdbserver >/dev/null 2>&1 || ! command -v gdb-batch >/dev/null 2>&1; then
    note ENV1 "MISSING: gdbserver/gdb-batch entry not found"
    failures=$((failures+1))
  else
    local v
    c8_run 5 2 gdbserver --version > "$out_dir/env1-version.log" 2>&1
    v="$(head -1 "$out_dir/env1-version.log")"
    if [ "$C8_RC" -ne 0 ]; then note ENV1 'FAIL: version probe failed'; failures=$((failures+1)); fi
    cat > "$fx/gdb_fixture.c" <<'EOF'
#include <stdio.h>
static int probe_var = 41;
int c8_probe(int x) { probe_var += 1; return probe_var + x; }
int main(void) { int r = c8_probe(1); printf("c8-fixture result=%d\n", r); return 0; }
EOF
    gcc_rc=0
    c8_run 20 5 gcc -g -O0 -o "$fx/gdb_fixture" "$fx/gdb_fixture.c" 2>"$out_dir/env1-gcc.log"
    gcc_rc="$C8_RC"
    if [ "$gcc_rc" -ne 0 ]; then
      if [ "$gcc_rc" -eq 124 ] || [ "$gcc_rc" -eq 137 ]; then
        note ENV1 "TIMEOUT: fixture compile exceeded 20s (rc=$gcc_rc)"
      else
        note ENV1 "FAIL: fixture compile failed rc=$gcc_rc (see $out_dir/env1-gcc.log)"
      fi
      failures=$((failures+1))
    else
      local v_res grc g0 g1 residual
      v_res="$v"
      g0=$(date +%s)
      c8_run 30 5 bash -c "cd '$fx' && exec timeout -k 5 30 gdb-batch \
        -ex 'target remote | gdbserver --once - ./gdb_fixture' \
        -ex 'break c8_probe' -ex 'continue' \
        -ex 'print probe_var' -ex 'next' -ex 'print probe_var' \
        -ex 'kill' -ex 'detach' -ex 'quit'" > "$out_dir/env1-last-run.log" 2>&1
      grc="$C8_RC"; gpid="$C8_PGID"
      g1=$(date +%s)
      sleep 0.3
      residual="$(c8_sweep "$gpid")"
      if [ "$grc" -eq 124 ] || [ "$grc" -eq 137 ]; then
        note ENV1 "TIMEOUT: exceeded 30s (entry=$v_res)"
        failures=$((failures+1))
      elif [ -n "$residual" ]; then
        note ENV1 "FAIL: residual processes in this check's process group: $residual"
        failures=$((failures+1))
      elif [ "$grc" -eq 0 ] \
        && grep -q 'Breakpoint 1, c8_probe' "$out_dir/env1-last-run.log" \
        && grep -qF '$1 = 41' "$out_dir/env1-last-run.log" \
        && grep -qF '$2 = 42' "$out_dir/env1-last-run.log"; then
        note ENV1 "PASS: version='$v_res' exit=$grc secs=$((g1-g0)) group reaped"
      else
        note ENV1 "FAIL: exit=$grc secs=$((g1-g0)) diag=$out_dir/env1-last-run.log"
        failures=$((failures+1))
      fi
    fi
  fi

  # ---------- ENV-3 JDumpSpider (budget 60s, heap 512MiB default) ----------
  note ENV3 "JDumpSpider functional check (synthetic HPROF markers, cap 60s)"
  if ! command -v jdumpspider >/dev/null 2>&1; then
    note ENV3 "MISSING: jdumpspider entry not found"
    failures=$((failures+1))
  else
    cat > "$fx/GenHprof.java" <<'EOF'
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Paths;
import com.sun.management.HotSpotDiagnosticMXBean;
public class GenHprof {
    static class C8User { String username = "c8user-marker-9aa2c4"; String pass = "c8pass-marker-5e77d0"; }
    static String KEEP_COOKIE = "Cookie: c8-cookie-marker-3b91f7";
    static C8User KEEP_USER = new C8User();
    public static void main(String[] a) throws Exception {
        if (KEEP_COOKIE.isEmpty() || KEEP_USER == null) System.err.println("unreachable");
        HotSpotDiagnosticMXBean h = ManagementFactory.newPlatformMXBeanProxy(
            ManagementFactory.getPlatformMBeanServer(),
            "com.sun.management:type=HotSpotDiagnostic", HotSpotDiagnosticMXBean.class);
        h.dumpHeap(a[0], true);
    }
}
EOF
      local j0 j1 jrc jresidual gen_rc
      j0=$(date +%s)
      # r5: fixture generation is bounded (javac 20s, java 30s) and classified.
      gen_rc=0
      c8_run 20 5 /usr/lib/jvm/java-8-openjdk-amd64/bin/javac "$fx/GenHprof.java" 2>>"$out_dir/env3-javac.log"
      gen_rc="$C8_RC"
      if [ "$gen_rc" -eq 0 ]; then
        c8_run 30 5 /usr/lib/jvm/java-8-openjdk-amd64/bin/java -Xmx256m -cp "$fx" GenHprof "$fx/fixture.hprof" 2>>"$out_dir/env3-javac.log"
        gen_rc="$C8_RC"
        [ "$gen_rc" -eq 0 ] || gen_rc=$((gen_rc + 1000))
        if [ "$gen_rc" -eq 0 ] && [ ! -s "$fx/fixture.hprof" ]; then gen_rc=200; fi
      fi
      if [ "$gen_rc" -eq 0 ]; then
        c8_run 60 5 jdumpspider "$fx/fixture.hprof" > "$out_dir/env3-last-run.log" 2>&1
        jrc="$C8_RC"; jpid="$C8_PGID"
        j1=$(date +%s)
        sleep 0.3
        jresidual="$(c8_sweep "$jpid")"
        if [ "$jrc" -eq 124 ] || [ "$jrc" -eq 137 ]; then
          note ENV3 "TIMEOUT: valid-fixture run exceeded 60s (rc=$jrc)"
          failures=$((failures+1))
        elif [ -n "$jresidual" ]; then
          note ENV3 "FAIL: residual JVM in this check's process group: $jresidual"
          failures=$((failures+1))
        elif [ "$jrc" -eq 0 ] \
          && grep -q 'c8-cookie-marker-3b91f7' "$out_dir/env3-last-run.log" \
          && grep -q 'c8user-marker-9aa2c4' "$out_dir/env3-last-run.log" \
          && grep -q 'c8pass-marker-5e77d0' "$out_dir/env3-last-run.log" \
          && ! grep -Eq 'Exception|Error:|file not exist!' "$out_dir/env3-last-run.log"; then
          note ENV3 "PASS: exit=$jrc secs=$((j1-j0)) cookie+userpass markers hit, group reaped"
        else
          note ENV3 "FAIL: exit=$jrc secs=$((j1-j0)) marker/text assertion failed, diag=$out_dir/env3-last-run.log"
          failures=$((failures+1))
        fi
      # bad-input paths: failures here also count into the overall verdict.
      # r5: judge the EXIT CODE first, then the text. A missing-file call that
      # returns 124 (timeout) / 137 (KILL) / any other abnormal status must not
      # pass just because the expected error text happened to be printed.
      local miss_txt miss_rc bad_rc bad_txt neg_ok=1
      miss_txt=""
      c8_run 15 5 jdumpspider "$fx/no-such.hprof" > "$fx/miss.out" 2>&1; miss_rc="$C8_RC"; c8_sweep "$C8_PGID" >/dev/null
      miss_txt="$(cat "$fx/miss.out" 2>/dev/null)"
      if [ "$miss_rc" -eq 124 ] || [ "$miss_rc" -eq 137 ]; then
        neg_ok=0
        note ENV3 "FAIL: missing-file run TIMEOUT (15s cap, rc=$miss_rc)"
      elif [ "$miss_rc" -ne 0 ]; then
        neg_ok=0
        note ENV3 "FAIL: missing-file exited $miss_rc (tool semantics: text + exit 0); got: $miss_txt"
      elif ! printf '%s' "$miss_txt" | grep -q 'file not exist!' \
        || printf '%s' "$miss_txt" | grep -Eq 'c8-cookie-marker|c8user-marker|c8pass-marker'; then
        neg_ok=0
        note ENV3 "FAIL: missing-file did not report expected error text (got: $miss_txt)"
      fi
      printf 'C8 invalid heap fixture\n' > "$fx/corrupt.hprof"
      bad_rc=0; bad_txt=""
      c8_run 30 5 jdumpspider "$fx/corrupt.hprof" > "$fx/corrupt.out" 2>&1; bad_rc="$C8_RC"; c8_sweep "$C8_PGID" >/dev/null
      bad_txt="$(cat "$fx/corrupt.out" 2>/dev/null)"
      if [ "$bad_rc" -eq 0 ]; then
        neg_ok=0
        note ENV3 "FAIL: corrupt heap parsed successfully (exit 0), expected failure"
      elif [ "$bad_rc" -eq 124 ] || [ "$bad_rc" -eq 137 ]; then
        neg_ok=0
        note ENV3 "FAIL: corrupt-file run TIMEOUT (30s cap, rc=$bad_rc)"
      elif [ "$bad_rc" -ne 1 ] || ! printf '%s' "$bad_txt" | grep -q 'java.lang.NumberFormatException' \
        || ! printf '%s' "$bad_txt" | grep -q 'cn.wanghw.Main.getFileVersion'; then
        neg_ok=0
        note ENV3 "FAIL: corrupt-file rc=$bad_rc lacks expected HPROF parsing diagnostic"
      fi
      if [ "$neg_ok" -eq 1 ]; then
        note ENV3 "negative-paths-ok: missing-file text (exit 0) + corrupt-exit=$bad_rc"
      else
        failures=$((failures+1))
      fi
      else
        case "$gen_rc" in
          124|137) note ENV3 "TIMEOUT: javac fixture compile exceeded 20s (rc=$gen_rc)" ;;
          1[0-9][0-9][0-9]) note ENV3 "TIMEOUT/FAIL: java HPROF generation failed (rc=$((gen_rc-1000)); 124/137=30s timeout) (see $out_dir/env3-javac.log)" ;;
          200) note ENV3 "FAIL: HPROF fixture empty after generation" ;;
          *) note ENV3 "FAIL: javac fixture compile failed rc=$gen_rc (see $out_dir/env3-javac.log)" ;;
        esac
        failures=$((failures+1))
      fi
  fi

  # ---------- ENV-2 ctf-decompile (budget 60s per invocation) ----------
  note ENV2 "ctf-decompile functional check (semantic pseudocode + negative paths)"
  if ! command -v ctf-decompile >/dev/null 2>&1; then
    note ENV2 "MISSING: ctf-decompile entry not found"
    failures=$((failures+1))
  else
    cat > "$fx/dec_fixture.c" <<'EOF'
#include <stdio.h>
int c8_transform(int a, int b) {
    int t = a * 7 + 13;
    if (t > b) { return t - b; }
    return b + t / 2;
}
int main(int argc, char **argv) { printf("%d\n", c8_transform(argc * 3, 11)); return 0; }
EOF
    gcc_rc=0
    c8_run 20 5 gcc -O0 -o "$fx/dec_fixture" "$fx/dec_fixture.c" 2>"$out_dir/env2-gcc.log"
    gcc_rc="$C8_RC"
    local d0 d1 drc addr ok=1 dpidd dresidual
    if [ "$gcc_rc" -ne 0 ]; then
      note ENV2 "FAIL: fixture compile rc=$gcc_rc (see $out_dir/env2-gcc.log)"
      C8_FINAL_RC=$((failures+1)); exit "$C8_FINAL_RC"
    fi
    d0=$(date +%s)
    c8_run 60 5 ctf-decompile "$fx/dec_fixture" c8_transform > "$out_dir/env2-named.out" 2> "$out_dir/env2-named.err"
    drc="$C8_RC"; dpidd="$C8_PGID"
    sleep 0.3
    dresidual="$(c8_sweep "$dpidd")"
    if [ "$drc" -eq 124 ] || [ "$drc" -eq 137 ]; then
      ok=0; note ENV2 "TIMEOUT: named-function decompile exceeded 60s"
    elif [ -n "$dresidual" ]; then
      ok=0; note ENV2 "FAIL: residual processes in this check's group: $dresidual"
    elif [ "$drc" -ne 0 ] || ! grep -q '{' "$out_dir/env2-named.out" \
       || ! grep -q 'if' "$out_dir/env2-named.out" \
       || ! grep -Eq '\* 7|7 \*' "$out_dir/env2-named.out" \
       || ! grep -Eq '\+ 0xd|\+ 13|13 \+' "$out_dir/env2-named.out" \
       || ! grep -q 'return' "$out_dir/env2-named.out"; then
      ok=0; note ENV2 "FAIL: named-function decompile exit=$drc diag=$out_dir/env2-named.err"
    fi
    if [ "$ok" -eq 1 ]; then
      c8_run 10 5 nm "$fx/dec_fixture" > "$fx/nm.out" 2>/dev/null
      addr="$(awk '/ c8_transform/{print $1; exit}' "$fx/nm.out")"
      [ "$C8_RC" -eq 0 ] || addr=""
      [ -n "$addr" ] || { ok=0; note ENV2 "FAIL: nm could not locate c8_transform"; }
    fi
    if [ "$ok" -eq 1 ]; then
      c8_run 60 5 ctf-decompile "$fx/dec_fixture" "0x$addr" > /dev/null 2>"$out_dir/env2-addr.err"
      arc="$C8_RC"; c8_sweep "$C8_PGID" >/dev/null
      if [ "$arc" -eq 124 ] || [ "$arc" -eq 137 ]; then
        ok=0; note ENV2 "TIMEOUT: address-mode decompile exceeded 60s"
      elif [ "$arc" -ne 0 ]; then
        ok=0; note ENV2 "FAIL: address-mode rc=$arc diag=$out_dir/env2-addr.err"
      fi
    fi
    if [ "$ok" -eq 1 ]; then
      echo "not elf" > "$fx/notelf.txt"
      local rc3 rc6 rcT
      c8_run 30 5 ctf-decompile "$fx/notelf.txt" main >/dev/null 2>&1; rc3="$C8_RC"; c8_sweep "$C8_PGID" >/dev/null
      [ "$rc3" -eq 3 ] || { ok=0; note ENV2 "FAIL: bad-ELF exited $rc3 instead of 3"; }
      c8_run 30 5 ctf-decompile "$fx/dec_fixture" definitely_not_here_xyz >/dev/null 2>&1; rc6="$C8_RC"; c8_sweep "$C8_PGID" >/dev/null
      [ "$rc6" -eq 6 ] || { ok=0; note ENV2 "FAIL: unknown-function exited $rc6 instead of 6"; }
    fi
    d1=$(date +%s)
    if [ "$ok" -eq 1 ]; then
      note ENV2 "PASS: named+address modes semantic, negatives distinct, secs=$((d1-d0)), group reaped"
    else
      failures=$((failures+1))
    fi
  fi

  # ---------- ENV-4 sagemath (budget 30s) ----------
  note ENV4 "sagemath functional check (factor + LLL, cap 30s)"
  if ! command -v sage >/dev/null 2>&1; then
    note ENV4 "MISSING: sage not found"
    failures=$((failures+1))
  else
    c8_run 30 5 sage -c 'print(factor(2^67-1)); print(matrix(ZZ, [[1,0],[3,2]]).LLL())' > "$out_dir/env4-sage.log" 2>&1
    c8_sweep "$C8_PGID" >/dev/null
    if [ "$C8_RC" -eq 124 ] || [ "$C8_RC" -eq 137 ]; then
      note ENV4 "TIMEOUT: sage exceeded 30s (rc=$C8_RC)"
      failures=$((failures+1))
    elif [ "$C8_RC" -ne 0 ] || ! grep -q '193707721' "$out_dir/env4-sage.log"; then
      note ENV4 "FAIL: sage check failed (rc=$C8_RC)"
      failures=$((failures+1))
    else
      note ENV4 "PASS: sage factor + LLL OK"
    fi
  fi

  # ---------- ENV-5 AI/ML + existing libs regression (budget 30s) ----------
  note ENV5 "AI/ML + existing python libs import check (cap 30s)"
  c8_run 30 5 "$MAIN_VENV/bin/python" -c "import torch, sklearn, xgboost, scipy, joblib, safetensors, pwn, ropper, ropgadget, unicorn, z3, Crypto, onnxruntime; assert '+cpu' in torch.__version__, torch.__version__; print('ok', torch.__version__)" > "$out_dir/env5-aiml.log" 2>&1
  c8_sweep "$C8_PGID" >/dev/null
  if [ "$C8_RC" -eq 124 ] || [ "$C8_RC" -eq 137 ]; then
    note ENV5 "TIMEOUT: python import check exceeded 30s (rc=$C8_RC)"
    failures=$((failures+1))
  elif [ "$C8_RC" -ne 0 ] || ! grep -q '^ok ' "$out_dir/env5-aiml.log"; then
    note ENV5 "FAIL: python AI/ML check failed (rc=$C8_RC): $(cat "$out_dir/env5-aiml.log" | tr '\n' ' ')"
    failures=$((failures+1))
  else
    note ENV5 "PASS: $(cat "$out_dir/env5-aiml.log")"
  fi

  # ---------- ENV-6 phpggc (budget 15s) ----------
  note ENV6 "phpggc functional check (list + payload gen, cap 15s)"
  if ! command -v phpggc >/dev/null 2>&1; then
    note ENV6 "MISSING: phpggc not found"
    failures=$((failures+1))
  else
    printf '<?php echo 1;\n' > "$fx/phpggc_in.php"
    c8_run 15 5 bash -c "out=\"\$(phpggc -l 2>&1)\" && echo \"\$out\" | grep -q 'Guzzle' && phpggc Guzzle/FW1 /tmp/a \"$fx/phpggc_in.php\" | grep -q 'FileCookieJar'" > "$out_dir/env6-phpggc.log" 2>&1
    c8_sweep "$C8_PGID" >/dev/null
    if [ "$C8_RC" -eq 124 ] || [ "$C8_RC" -eq 137 ]; then
      note ENV6 "TIMEOUT: phpggc exceeded 15s (rc=$C8_RC)"
      failures=$((failures+1))
    elif [ "$C8_RC" -ne 0 ]; then
      note ENV6 "FAIL: phpggc check failed (rc=$C8_RC)"
      failures=$((failures+1))
    else
      note ENV6 "PASS: phpggc -l and Guzzle/FW1 OK"
    fi
  fi

  # ---------- ENV-8 ctf-decompile PE support (budget 60s) ----------
  note ENV8 "ctf-decompile Windows PE fixture check (cap 60s)"
  if ! command -v ctf-decompile >/dev/null 2>&1; then
    note ENV8 "MISSING: ctf-decompile not found"
    failures=$((failures+1))
  else
    python3 - <<PYEOF > "$fx/tiny_pe.exe"
import struct
# Minimal valid PE32 (MZ + PE header + 1 .text section with ret)
dos = bytearray(0x80)
dos[0:2] = b"MZ"
struct.pack_into("<I", dos, 0x3C, 0x80)
pe = bytearray(b"PE\x00\x00")
# COFF header: Machine=i386(0x014c), NumberOfSections=1, SizeOfOptionalHeader=0xE0, Characteristics=0x0102
pe += struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)
# Optional Header PE32
opt = bytearray(0xE0)
struct.pack_into("<H", opt, 0, 0x010B)   # Magic PE32
struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
struct.pack_into("<I", opt, 20, 0x1000)  # BaseOfCode
struct.pack_into("<I", opt, 28, 0x400000)# ImageBase
struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
struct.pack_into("<I", opt, 36, 0x200)   # FileAlignment
struct.pack_into("<I", opt, 56, 0x2000)  # SizeOfImage
struct.pack_into("<I", opt, 60, 0x200)   # SizeOfHeaders
struct.pack_into("<H", opt, 68, 3)       # Subsystem=CUI
struct.pack_into("<I", opt, 92, 16)      # NumberOfRvaAndSizes
pe += opt
# Section header .text
sec = bytearray(40)
sec[0:5] = b".text"
struct.pack_into("<I", sec, 8, 0x10)     # VirtualSize
struct.pack_into("<I", sec, 12, 0x1000)  # VirtualAddress
struct.pack_into("<I", sec, 16, 0x200)   # SizeOfRawData
struct.pack_into("<I", sec, 20, 0x200)   # PointerToRawData
struct.pack_into("<I", sec, 36, 0x60000020) # CODE|EXEC|READ
pe += sec
hdr = bytes(dos + pe).ljust(0x200, b"\x00")
code = b"\x55\x89\xe5\xb8\x2a\x00\x00\x00\x5d\xc3"  # push ebp; mov ebp,esp; mov eax,42; pop ebp; ret
import sys
sys.stdout.buffer.write(hdr + code.ljust(0x200, b"\x00"))
PYEOF
    c8_run 60 5 ctf-decompile "$fx/tiny_pe.exe" entry0 > "$out_dir/env8-pe.c" 2>"$out_dir/env8-pe.err"
    c8_sweep "$C8_PGID" >/dev/null
    if [ "$C8_RC" -eq 124 ] || [ "$C8_RC" -eq 137 ]; then
      note ENV8 "TIMEOUT: ctf-decompile PE exceeded 60s (rc=$C8_RC)"
      failures=$((failures+1))
    elif [ "$C8_RC" -ne 0 ] || ! grep -q '{' "$out_dir/env8-pe.c"; then
      note ENV8 "FAIL: ctf-decompile PE failed (rc=$C8_RC): $(cat "$out_dir/env8-pe.err" | tr '\n' ' ')"
      failures=$((failures+1))
    else
      note ENV8 "PASS: ctf-decompile PE entry0 OK"
    fi
  fi

  # ---------- ENV-9 incremental Python libs functional check (budget 45s) ----------
  note ENV9 "ENV-9 Python libs functional check (cap 45s)"
  c8_run 45 5 "$MAIN_VENV/bin/python" -c "
import io, pickle, os
import numpy as np, pandas as pd, lightgbm as lgb
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
import onnx; from onnx import helper, TensorProto
import fickling; from fickling.fickle import Pickled
import dpkt, pypdf, pefile, lief, plyfile, soundfile
from Registry import Registry
import Evtx.Evtx
# ONNX minimal model check
g = helper.make_graph([helper.make_node('Identity', ['x'], ['y'])], 'g',
                      [helper.make_tensor_value_info('x', TensorProto.FLOAT, [1])],
                      [helper.make_tensor_value_info('y', TensorProto.FLOAT, [1])])
m = helper.make_model(g, opset_imports=[helper.make_opsetid('', 13)])
onnx.checker.check_model(m)
# fickling static check on malicious pickle (does NOT execute)
class Evil:
    def __reduce__(self): return (os.system, ('echo PWNED',))
p = Pickled.load(io.BytesIO(pickle.dumps(Evil())))
assert not fickling.analysis.check_safety(p).severity.name == 'LIKELY_SAFE'
# pandas / lightgbm / matplotlib smoke
df = pd.DataFrame({'a': [1, 2, 3, 4], 'b': [0, 1, 0, 1]})
ds = lgb.Dataset(df[['a']], label=df['b']); ds.construct()
fig, ax = plt.subplots(); ax.plot([1, 2], [3, 4]); plt.close(fig)
# soundfile libsndfile1 check
assert soundfile.__libsndfile_version__
# existing core libs regression
import torch, pwn
import google.protobuf
assert np.__version__ == '2.2.6', np.__version__
assert google.protobuf.__version__ == '7.36.2', google.protobuf.__version__
assert '+cpu' in torch.__version__, torch.__version__
print('ok env9', onnx.__version__, fickling.__version__, lgb.__version__, pd.__version__, soundfile.__libsndfile_version__)
" > "$out_dir/env9-py.log" 2>&1
  c8_sweep "$C8_PGID" >/dev/null
  if [ "$C8_RC" -eq 124 ] || [ "$C8_RC" -eq 137 ]; then
    note ENV9 "TIMEOUT: ENV-9 Python check exceeded 45s (rc=$C8_RC)"
    failures=$((failures+1))
  elif [ "$C8_RC" -ne 0 ] || ! grep -q '^ok env9 ' "$out_dir/env9-py.log"; then
    note ENV9 "FAIL: ENV-9 Python check failed (rc=$C8_RC): $(cat "$out_dir/env9-py.log" | tr '\n' ' ')"
    failures=$((failures+1))
  else
    note ENV9 "PASS: $(cat "$out_dir/env9-py.log")"
  fi

  # ---------- ENV-10 apt CLI functional check (budget 30s) ----------
  note ENV10 "ENV-10 DFIR/traffic/RE CLI bounded check (cap 30s)"
  c8_run 30 5 bash -c '
    set -e
    foremost -V >/dev/null 2>&1
    ewfinfo -V >/dev/null 2>&1
    tcpflow -V 2>&1 | grep -qi tcpflow
    ngrep -V >/dev/null 2>&1
    unrar >/dev/null 2>&1 || [ $? -eq 7 ]
    apktool --version >/dev/null 2>&1
    protoc --version >/dev/null 2>&1
    john >/dev/null 2>&1 || [ $? -eq 1 ]
    fcrackzip --help 2>&1 | grep -qi fcrackzip
    monodis --help 2>&1 | grep -qi monodis
    mmls -V >/dev/null 2>&1
    fls -i list 2>&1 | grep -q ewf
    wasm-decompile --version >/dev/null 2>&1
    wasm2wat --version >/dev/null 2>&1
    echo "ok env10"
  ' > "$out_dir/env10-cli.log" 2>&1
  c8_sweep "$C8_PGID" >/dev/null
  if [ "$C8_RC" -eq 124 ] || [ "$C8_RC" -eq 137 ]; then
    note ENV10 "TIMEOUT: ENV-10 CLI check exceeded 30s (rc=$C8_RC)"
    failures=$((failures+1))
  elif [ "$C8_RC" -ne 0 ] || ! grep -q '^ok env10' "$out_dir/env10-cli.log"; then
    note ENV10 "FAIL: ENV-10 CLI check failed (rc=$C8_RC): $(cat "$out_dir/env10-cli.log" | tr '\n' ' ')"
    failures=$((failures+1))
  else
    note ENV10 "PASS: all ENV-10 CLIs + tsk(ewf) + wabt OK"
  fi

  # r5: exit the subshell with the failure count; the EXIT trap reaps + cleans.
  C8_FINAL_RC="$failures"
  exit "$failures"
}

run_check() {
  echo "=== [C8-11] Verifying toolchain under CTF_STRIP_WIN_PATH=1 ==="
  CTF_STRIP_WIN_PATH=1 "$LOCAL_BIN/ctf-doctor"
  local brief_len
  brief_len=$(CTF_STRIP_WIN_PATH=1 "$LOCAL_BIN/ctf-doctor" --brief | wc -c)
  echo "[*] ctf-doctor --brief bytes: $brief_len (limit <= 800)"
  if [ "$brief_len" -gt 800 ]; then
    echo "[FAIL] ctf-doctor --brief exceeds 800 chars: $brief_len" >&2
    return 1
  fi
  CTF_STRIP_WIN_PATH=1 "$LOCAL_BIN/ctf-help" rizin >/dev/null
  CTF_STRIP_WIN_PATH=1 "$CAIRN_ROOT/tools/ctf-kb" ssti >/dev/null

  echo "[*] Executing live --version/--help checks for all core tools..."
  local check_cmds=(
    "tshark --version"
    "ruby --version"
    "one_gadget --version"
    "seccomp-tools --version"
    "zsteg --help"
    "steghide --version"
    "pngcheck -V"
    "zbarimg --version"
    "sqlite3 --version"
    "upx --version"
    "gdb-multiarch --version"
    "rizin -v"
    "rz-batch /bin/true 'i'"
    "jadx --version"
    "java8 -version"
    "javac8 -version"
    "bkcrack --help"
    "pyinstxtractor -h"
    "pycdc -h"
    "vol3 -h"
    "fd --no-require-git --version"
  )
  for c in "${check_cmds[@]}"; do
    if [[ "$c" == "pngcheck -V" ]]; then
      if CTF_STRIP_WIN_PATH=1 bash -c "export PATH=\"$LOCAL_BIN:$MAIN_VENV/bin:\$PATH\"; pngcheck -V 2>&1 | grep -qi pngcheck"; then
        continue
      fi
    fi
    # shellcheck disable=SC2086
    if ! CTF_STRIP_WIN_PATH=1 bash -c "export PATH=\"$LOCAL_BIN:$MAIN_VENV/bin:\$PATH\"; $c >/dev/null 2>&1"; then
      echo "[FAIL] runtime check failed: $c" >&2
      return 1
    fi
  done
  if ! CTF_STRIP_WIN_PATH=1 bash -c "export PATH=\"$LOCAL_BIN:$MAIN_VENV/bin:\$PATH\"; java -version 2>&1 | grep -qE 'version \"11\.'"; then
    echo "[FAIL] default java is not JDK 11" >&2
    return 1
  fi
  if ! CTF_STRIP_WIN_PATH=1 bash -c "export PATH=\"$LOCAL_BIN:$MAIN_VENV/bin:\$PATH\"; java8 -version 2>&1 | grep -qE 'version \"1\.8\.'"; then
    echo "[FAIL] java8 is not JDK 1.8" >&2
    return 1
  fi
  if ! CTF_STRIP_WIN_PATH=1 bash -c "export PATH=\"$LOCAL_BIN:$MAIN_VENV/bin:\$PATH\"; javac8 -version 2>&1 | grep -qE 'javac 1\.8\.'"; then
    echo "[FAIL] javac8 is not JDK 1.8" >&2
    return 1
  fi

  echo "[*] C8 ch8.6 bounded functional checks (gdbserver 30s / JDumpSpider 60s / ctf-decompile 60s)..."
  local c8_rc=0
  run_c8_functional_checks || c8_rc=$?
  if [ "$c8_rc" -ne 0 ]; then
    echo "[FAIL] C8 functional checks: $c8_rc failed item(s)" >&2
    return 1
  fi
  echo "[PASS] Toolchain & progressive discovery checks OK"
}

[ "$DO_CORE" -eq 1 ] && install_core
[ "$DO_KERNEL" -eq 1 ] && install_kernel
[ "$DO_CLEANUP" -eq 1 ] && run_cleanup
[ "$DO_CHECK" -eq 1 ] && run_check
