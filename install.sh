#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C.UTF-8
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
release=v0.0.3
source_file=${BASH_SOURCE[0]:-}

if [[ ${1:-} = --version ]]; then
  echo "$release"
  exit
fi
if [[ -f $source_file && $source_file != /dev/* ]]; then
  cd "$(dirname "$source_file")"
fi
if [[ $source_file = /dev/* || -z $source_file || ( ! -e VERSION && ! -e deploy.py && ! -e aimili_minimal.py ) ]]; then
  work=$(mktemp -d /tmp/rivpn-source.XXXXXXXX)
  trap 'rm -rf "$work"' EXIT
  curl -fsSL --proto '=https' --retry 2 --max-time 120 \
    "https://github.com/diunigeaimiliya/RIVPN/archive/refs/tags/$release.tar.gz" \
    -o "$work/source.tar.gz"
  tar --no-same-owner -xzf "$work/source.tar.gz" --strip-components=1 -C "$work"
  [[ -f $work/VERSION && -f $work/deploy.py ]] || { echo "Incomplete download" >&2; exit 1; }
  bash "$work/install.sh" "$@"
  exit
fi
[[ -f deploy.py && -f VERSION && $release = "v$(cat VERSION)" ]] || { echo "Incomplete release" >&2; exit 1; }
case ${1:-} in
  --help|-h) exec python3 -B deploy.py --help ;;
esac
if [[ $EUID != 0 ]]; then
  command -v sudo >/dev/null || { echo "Run as root or install sudo" >&2; exit 1; }
  exec sudo -- bash ./install.sh "$@"
fi
preflight=false
for arg in "$@"; do
  case $arg in
    --rollback) exec python3 -B deploy.py "$@" ;;
    --preflight) preflight=true ;;
  esac
done
[[ -d /run/systemd/system && -c /dev/net/tun ]] || { echo "systemd and /dev/net/tun are required" >&2; exit 1; }
read -r _ systemd_version _ < <(systemctl --version)
[[ $systemd_version -ge 249 ]] || { echo "systemd 249+ required" >&2; exit 1; }
case $(dpkg --print-architecture) in
  amd64|arm64) ;;
  *) echo "Debian or Ubuntu on amd64 or arm64 required" >&2; exit 1 ;;
esac
tools=(python3 ip ss curl)
if [[ $preflight = false ]]; then
  tools+=(openvpn runuser flock)
fi
need_packages=false
for tool in "${tools[@]}"; do
  command -v "$tool" >/dev/null || need_packages=true
done
if [[ $need_packages = true || ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
  if [[ $preflight = true ]]; then
    echo "Preflight requires python3, iproute2, curl and ca-certificates." >&2
    exit 1
  fi
  apt-get -o Acquire::Retries=2 update
  DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get -o Acquire::Retries=2 install -y --no-install-recommends \
    python3 openvpn iproute2 curl ca-certificates util-linux
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3,10))' || { echo "Python 3.10+ required" >&2; exit 1; }
exec python3 -B -u deploy.py "$@"
