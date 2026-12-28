#!/usr/bin/env bash
set -euo pipefail

# Anbo Alert — 以 GitHub 为源的 Docker 一键安装/更新脚本 (Linux / macOS / WSL2)
#
# 一行安装:
#   curl -fsSL https://raw.githubusercontent.com/Francis-G-Liu/anbo-alert/main/deploy/install-github.sh | bash
#
# 指定版本 / 加速 / 私有仓库:
#   ANBO_REPO="你的用户名/anbo-alert" ANBO_REF="v1.0.0" GITHUB_TOKEN="ghp_xxx" \
#   curl -fsSL https://raw.githubusercontent.com/你的用户名/anbo-alert/v1.0.0/deploy/install-github.sh | bash
#
# 选项:
#   --repo <owner/repo>    GitHub 仓库（或环境变量 ANBO_REPO）
#   --ref <branch|tag>     分支或标签（默认 main）
#   --dir <path>           安装目录（默认 /opt/anbo-alert，非 root 默认 $HOME/anbo-alert）
#   --mirror <prefix>      GitHub 加速前缀（可选，例如 https://ghproxy.net/）
#   --mode <auto|image|source>  auto 优先拉 GHCR 镜像，失败回退源码构建
#   --action <install|update|status|logs|backup|uninstall>
#   --bind-ip <ip>         宿主机绑定 IP
#   --port <port>          宿主机端口
#   --public-url <url>     外部访问 URL
#   --docker-probe         启用只读 docker-socket-proxy
#   --no-tailscale         跳过自动配置 tailscale serve
#   -y, --yes              非交互模式

DEFAULT_REPO="Francis-G-Liu/anbo-alert"
REPO="${ANBO_REPO:-$DEFAULT_REPO}"
REF="${ANBO_REF:-main}"
MIRROR="${ANBO_MIRROR:-}"
TOKEN="${GITHUB_TOKEN:-}"
MODE="${ANBO_MODE:-auto}"
ACTION="${ANBO_ACTION:-install}"
if [[ "$(id -u)" -eq 0 ]]; then
  INSTALL_DIR="${ANBO_INSTALL_DIR:-/opt/anbo-alert}"
else
  INSTALL_DIR="${ANBO_INSTALL_DIR:-$HOME/anbo-alert}"
fi

PASS_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)         REPO="$2"; shift 2 ;;
    --ref)          REF="$2"; shift 2 ;;
    --dir)          INSTALL_DIR="$2"; shift 2 ;;
    --mirror)       MIRROR="$2"; shift 2 ;;
    --mode)         MODE="$2"; shift 2 ;;
    --action)       ACTION="$2"; shift 2 ;;
    --bind-ip|--port|--public-url)
                    PASS_ARGS+=("$1" "$2"); shift 2 ;;
    --docker-probe|--no-tailscale|-y|--yes)
                    PASS_ARGS+=("$1"); shift ;;
    -h|--help)
      sed -n '3,26p' "$0"
      exit 0
      ;;
    *)
      echo "[FAIL] 未知参数: $1" >&2
      exit 1
      ;;
  esac
done

info() { printf '\033[0;37m[INFO]\033[0m %s\n' "$*"; }
ok()   { printf '\033[0;32m[ OK ]\033[0m %s\n' "$*"; }
warn() { printf '\033[0;33m[WARN]\033[0m %s\n' "$*"; }
fail() { printf '\033[0;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || fail "未检测到 docker 命令，请先安装 Docker。"
docker info >/dev/null 2>&1 || fail "Docker 服务未运行，请先启动 Docker。"
docker compose version >/dev/null 2>&1 || fail "未检测到 docker compose v2 插件。"
ok "Docker Engine 就绪"

if [[ -z "$REPO" || ! "$REPO" =~ ^[^/[:space:]]+/[^/[:space:]]+$ ]]; then
  if [[ -r /dev/tty ]]; then
    read -r -p "请输入 GitHub 仓库（格式: owner/repo）: " REPO < /dev/tty || true
  fi
  [[ "$REPO" =~ ^[^/[:space:]]+/[^/[:space:]]+$ ]] || fail "请通过 --repo 或 ANBO_REPO 指定 GitHub 仓库（owner/repo）。"
fi

REPO_LOWER="$(printf '%s' "$REPO" | tr '[:upper:]' '[:lower:]')"
IMG_TAG="$REF"
if [[ "$REF" == "main" || "$REF" == "master" ]]; then
  IMG_TAG="latest"
fi
GHCR_IMAGE="ghcr.io/${REPO_LOWER}:${IMG_TAG}"

info "仓库: https://github.com/${REPO} (ref: ${REF})"
info "目录: ${INSTALL_DIR}"
info "模式: ${MODE} (优先 GHCR 镜像: ${GHCR_IMAGE})"

ENV_BACKUP=""
EXISTING_ENV="${INSTALL_DIR}/deploy/.env"
cleanup() {
  if [[ -n "$ENV_BACKUP" && -f "$ENV_BACKUP" ]]; then
    rm -f "$ENV_BACKUP"
  fi
}
trap cleanup EXIT

if [[ -f "$EXISTING_ENV" ]]; then
  ENV_BACKUP="$(mktemp)"
  cp "$EXISTING_ENV" "$ENV_BACKUP"
  info "已临时备份现有 deploy/.env（确保主密钥不会丢失）"
fi

sync_source() {
  mkdir -p "$(dirname "$INSTALL_DIR")"
  if command -v git >/dev/null 2>&1 && [[ -d "${INSTALL_DIR}/.git" ]]; then
    info "使用 git 更新本地仓库..."
    git -C "$INSTALL_DIR" fetch origin "$REF" --depth 1
    git -C "$INSTALL_DIR" checkout -f FETCH_HEAD
    ok "源码已更新到 ${REF}"
    return
  fi

  if command -v git >/dev/null 2>&1 && [[ ! -d "$INSTALL_DIR" && -z "$MIRROR" ]]; then
    local clone_url="https://github.com/${REPO}.git"
    if [[ -n "$TOKEN" ]]; then
      clone_url="https://x-access-token:${TOKEN}@github.com/${REPO}.git"
    fi
    info "使用 git clone 拉取仓库..."
    if git clone --depth 1 --branch "$REF" "$clone_url" "$INSTALL_DIR"; then
      if [[ -n "$TOKEN" ]]; then
        git -C "$INSTALL_DIR" remote set-url origin "https://github.com/${REPO}.git"
      fi
      ok "仓库克隆完成"
      return
    fi
    warn "git clone 失败，自动回退为 GitHub tar.gz 归档下载..."
  fi

  command -v curl >/dev/null 2>&1 || fail "未检测到 curl，请安装 curl 或 git。"
  command -v tar >/dev/null 2>&1 || fail "未检测到 tar。"
  local tmp_tar tmp_ext archive_url
  tmp_tar="$(mktemp)"
  tmp_ext="$(mktemp -d)"
  if [[ -n "$TOKEN" ]]; then
    archive_url="https://api.github.com/repos/${REPO}/tarball/${REF}"
    info "下载私有仓库归档..."
    curl -fsSL -H "Authorization: Bearer ${TOKEN}" -H "User-Agent: anbo-alert-installer/1.0" "$archive_url" -o "$tmp_tar"
  else
    archive_url="https://github.com/${REPO}/archive/${REF}.tar.gz"
    if [[ -n "$MIRROR" ]]; then
      archive_url="${MIRROR%/}/${archive_url}"
    fi
    info "下载 GitHub 归档: ${archive_url}"
    curl -fsSL "$archive_url" -o "$tmp_tar"
  fi
  tar -xzf "$tmp_tar" -C "$tmp_ext" --strip-components=1
  mkdir -p "$INSTALL_DIR"
  cp -a "${tmp_ext}/." "$INSTALL_DIR/"
  rm -rf "$tmp_tar" "$tmp_ext"
  ok "已从 GitHub 归档解压到 ${INSTALL_DIR}"
}

if [[ "$ACTION" == "install" || "$ACTION" == "update" ]]; then
  sync_source
elif [[ ! -d "$INSTALL_DIR" ]]; then
  fail "安装目录不存在: ${INSTALL_DIR}"
fi

if [[ -n "$ENV_BACKUP" && -f "$ENV_BACKUP" ]]; then
  mkdir -p "${INSTALL_DIR}/deploy"
  cp "$ENV_BACKUP" "$EXISTING_ENV"
  chmod 600 "$EXISTING_ENV"
  ok "已恢复现有 deploy/.env"
fi

OVERRIDE_FILE="${INSTALL_DIR}/deploy/docker-compose.override.yml"
if [[ ( "$ACTION" == "install" || "$ACTION" == "update" ) && ( "$MODE" == "image" || "$MODE" == "auto" ) ]]; then
  info "尝试拉取 GHCR 预构建镜像: ${GHCR_IMAGE} ..."
  if docker pull "$GHCR_IMAGE" >/dev/null 2>&1; then
    cat > "$OVERRIDE_FILE" <<EOF
services:
  anbo-alert:
    image: ${GHCR_IMAGE}
    pull_policy: missing
EOF
    export ANBO_PREBUILT_IMAGE="$GHCR_IMAGE"
    ok "已拉取预构建镜像 ${GHCR_IMAGE}（跳过源码编译！）"
  elif [[ "$MODE" == "image" ]]; then
    fail "拉取 ${GHCR_IMAGE} 失败；若尚未发布 GHCR 镜像请改用 --mode source。"
  else
    warn "未找到预构建镜像 ${GHCR_IMAGE}，自动回退为源码 docker compose build..."
    rm -f "$OVERRIDE_FILE"
  fi
elif [[ "$MODE" == "source" ]]; then
  rm -f "$OVERRIDE_FILE"
fi

INNER="${INSTALL_DIR}/deploy/install.sh"
[[ -f "$INNER" ]] || fail "未找到 ${INNER}"
chmod +x "$INNER"
if [[ -t 0 ]]; then
  exec bash "$INNER" "$ACTION" "${PASS_ARGS[@]}"
elif [[ -r /dev/tty && " ${PASS_ARGS[*]} " != *" -y "* && " ${PASS_ARGS[*]} " != *" --yes "* ]]; then
  exec bash "$INNER" "$ACTION" "${PASS_ARGS[@]}" < /dev/tty
else
  exec bash "$INNER" "$ACTION" -y "${PASS_ARGS[@]}"
fi
