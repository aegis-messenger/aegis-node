#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  echo "Usage: bash install.sh [--standalone DIRECTORY] [--ref COMMIT_OR_TAG]"
  echo "Default: install and start aegis-node.service on Linux using systemd."
  echo "Standalone: install DIRECTORY/current/bin/aegis-node without a service."
}
prefix=/opt/aegis-node
standalone=false
ref=main
while (($#)); do
  case "$1" in
    --standalone) [[ -n ${2:-} ]] || { usage >&2; exit 2; }; prefix=$2; standalone=true; shift 2 ;;
    --ref) [[ -n ${2:-} ]] || { usage >&2; exit 2; }; ref=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done
[[ "$ref" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || { echo "Invalid revision" >&2; exit 2; }
[[ $(uname -s) == Linux ]] || { echo "This installer requires Linux." >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
if ! $standalone; then
  [[ -d /run/systemd/system ]] || { echo "systemd is required. Use --standalone DIRECTORY for a manual installation." >&2; exit 1; }
  if ((EUID != 0)); then
    # A process-substitution descriptor is not preserved by sudo.
    if [[ ${BASH_SOURCE[0]} == /dev/fd/* || ${BASH_SOURCE[0]} == /proc/*/fd/* ]]; then
      curl --proto '=https' -fsSL "https://raw.githubusercontent.com/aegis-messenger/aegis-node/$ref/install.sh" -o "$work/install.sh"
    else
      cp -- "${BASH_SOURCE[0]}" "$work/install.sh"
    fi
    sudo bash "$work/install.sh" --ref "$ref"
    exit $?
  fi
fi
has_runtime() {
  command -v flock >/dev/null && python3 -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3,10))' >/dev/null 2>&1
}
if ! has_runtime; then
  if ! $standalone && command -v apt-get >/dev/null; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv util-linux
  fi
  has_runtime || { echo "Install Python 3.10+ with venv and flock, then retry." >&2; exit 1; }
fi
umask 022
mkdir -p -- "$prefix/releases"
prefix=$(cd "$prefix" && pwd -P)
exec 9>"$prefix/.install.lock"
flock -w 120 9 || { echo "Another Aegis installation is in progress." >&2; exit 1; }

curl --proto '=https' -fLsS --retry 3 --connect-timeout 10 --max-time 120 \
  "https://codeload.github.com/aegis-messenger/aegis-node/tar.gz/$ref" -o "$work/source.tar.gz"

# Copy exactly the node, its packaging metadata and its service configuration.
python3 - "$work" <<'PY'
import pathlib, sys, tarfile
work = pathlib.Path(sys.argv[1])
updates = {"packaging/update-node.py", "packaging/aegis-node-update.service", "packaging/aegis-node-update.timer"}
optional = updates | {"install.sh"}
required = {"pyproject.toml", "requirements.txt", "packaging/aegis-node.service", "packaging/node.defaults",
            "node/__init__.py", "node/__main__.py", "node/storage.py", "node/ledger.py", "node/fund.py"}
with tarfile.open(work / "source.tar.gz") as archive:
    for m in archive:
        _, _, name = m.name.partition("/")
        if (name in required or name in optional) and m.isfile():
            target = work / "source" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.extractfile(m).read())
            required.discard(name)
            optional.discard(name)
if required or (updates - optional and optional):
    sys.exit("Incomplete Aegis source archive")
PY
digest=$(sha256sum "$work/source.tar.gz" | cut -d' ' -f1)
release="$prefix/releases/$digest"
if [[ ! -f "$release/.ready" ]]; then
  mkdir -p "$release"
  python3 -m venv "$release" || { echo "Install your distribution's Python venv package, then rerun the installer." >&2; exit 1; }
  "$release/bin/python" -m pip --disable-pip-version-check install "$work/source"
  "$release/bin/aegis-node" --help >/dev/null
  touch "$release/.ready"
fi
previous=$(readlink "$prefix/current" || true)
activate() {
  ln -sfn -- "$1" "$prefix/.current-next"
  mv -Tf -- "$prefix/.current-next" "$prefix/current"
}
activate "$release"
if $standalone; then
  echo "Installed: $prefix/current/bin/aegis-node"
  exit 0
fi
install -d /etc/default /usr/local/bin
if [[ ! -e /etc/default/aegis-node ]]; then
  install -m 0644 "$work/source/packaging/node.defaults" /etc/default/aegis-node
fi
install -m 0644 "$work/source/packaging/aegis-node.service" /etc/systemd/system/aegis-node.service
ln -sfn /opt/aegis-node/current/bin/aegis-node /usr/local/bin/aegis-node
if [[ -f "$work/source/packaging/update-node.py" ]]; then
  install -m 0644 "$work/source/install.sh" "$prefix/install.sh"
  install -m 0644 "$work/source/packaging/update-node.py" "$prefix/update-node.py"
  install -m 0644 "$work/source/packaging/aegis-node-update."{service,timer} /etc/systemd/system/
fi
systemctl daemon-reload
systemctl enable aegis-node.service
if ! systemctl restart aegis-node.service || ! sleep 1 || ! systemctl is-active --quiet aegis-node.service; then
  if [[ -n "$previous" && "$previous" != "$release" ]]; then
    activate "$previous"
    systemctl restart aegis-node.service || true
  fi
  echo "Startup failed. Inspect journalctl -u aegis-node, including port conflicts." >&2
  exit 1
fi
echo "Aegis node is running. Settings: /etc/default/aegis-node"
systemctl --no-pager status aegis-node.service
