# Source from the antimw root in zsh or bash.
if [ ! -f crates/scanner/Cargo.toml ]; then
  echo 'Run from the antimw root.' >&2
  return 1
fi
export CARGO_HOME="$PWD/.local/cargo"
export CARGO_TARGET_DIR="$PWD/.local/target"
export TMPDIR="$PWD/.local/tmp"
export npm_config_cache="$PWD/.local/npm"
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$CARGO_HOME" "$CARGO_TARGET_DIR" "$TMPDIR"
export UV_CACHE_DIR="$PWD/.local/uv-cache"
export UV_PROJECT_ENVIRONMENT="$PWD/.local/venv"
export XDG_CACHE_HOME="$PWD/.local/cache"
