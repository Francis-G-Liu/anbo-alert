#!/usr/bin/env bash
set -euo pipefail

# Anbo Alert — Linux / macOS / WSL2 Docker + Tailscale 一键安装与管理脚本
# 用法:
#   ./deploy/install.sh [install|update|status|logs|backup|uninstall] [选项]
# 选项:
#   --bind-ip <ip>         宿主机绑定 IP（默认 127.0.0.1）
#   --port <port>          宿主机端口（默认 8080）
#   --public-url <url>     外部访问 URL（用于 Bark 深链）
#   --docker-probe         启用只读 docker-socket-proxy
#   --no-tailscale         跳过自动配置 tailscale serve
#   -y, --yes              非交互模式（全部使用默认/参数值）

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/.env"
ENV_EXAMPLE="${SCRIPT_DIR}/.env.example"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
BACKUP_SCRIPT="${SCRIPT_DIR}/backup.sh"

ACTION="install"
BIND_IP=""
PORT=""
PUBLIC_URL=""
ENABLE_DOCKER_PROBE="false"
SKIP_TAILSCALE="false"
ASSUME_YES="false"

if [[ $# -gt 0 && "${1}" != -* ]]; then
  ACTION="$1"
  shift
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bind-ip)       BIND_IP="$2"; shift 2 ;;
    --port)          PORT="$2"; shift 2 ;;
    --public-url)    PUBLIC_URL="$2"; shift 2 ;;
    --docker-probe)  ENABLE_DOCKER_PROBE="true"; shift ;;
    --no-tailscale)  SKIP_TAILSCALE="true"; shift ;;
    -y|--yes)        ASSUME_YES="true"; shift ;;
    -h|--help)
      sed -n '3,14p' "$0"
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

rand_b64() {
  local n="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$n" | tr -d '\n'
  else
    head -c "$n" /dev/urandom | base64 | tr -d '\n'
  fi
}

rand_pass() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 24 | tr -d '/+=\n' | head -c 20
  else
    LC_ALL=C tr -dc 'A-Za-z0-9!@#_-' < /dev/urandom | head -c 20
  fi
}

get_env_val() {
  local key="$1"
  if [[ -f "$ENV_FILE" ]]; then
    grep -E "^${key}=" "$ENV_FILE" | tail -n 1 | cut -d'=' -f2- || true
  fi
}

set_env_val() {
  local key="$1" val="$2"
  touch "$ENV_FILE"
  if grep -qE "^[[:space:]]*${key}=" "$ENV_FILE"; then
    local tmp
    tmp="$(mktemp)"
    awk -v k="$key" -v v="$val" 'BEGIN{done=0} {if (!done && $0 ~ "^[[:space:]]*" k "=") {print k "=" v; done=1} else print}' "$ENV_FILE" > "$tmp"
    mv "$tmp" "$ENV_FILE"
  else
    printf '%s=%s\n' "$key" "$val" >> "$ENV_FILE"
  fi
}

check_docker() {
  command -v docker >/dev/null 2>&1 || fail "未检测到 docker 命令，请先安装 Docker。"
  docker info >/dev/null 2>&1 || fail "Docker 服务未运行，请先启动 Docker。"
  docker compose version >/dev/null 2>&1 || fail "未检测到 docker compose v2 插件。"
  ok "Docker 环境就绪 ($(docker compose version --short 2>/dev/null || echo 'v2'))"
}

detect_ts_dns() {
  command -v tailscale >/dev/null 2>&1 || return 0
  local json
  json="$(tailscale status --json 2>/dev/null || true)"
  [[ -n "$json" ]] || return 0
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$json" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("Self",{}).get("DNSName","").rstrip(".") if d.get("BackendState")=="Running" else "")' 2>/dev/null || true
  fi
}

prompt_default() {
  local label="$1" def="$2"
  if [[ "$ASSUME_YES" == "true" ]]; then
    printf '%s' "$def"
    return
  fi
  local ans
  read -r -p "${label} [${def}]: " ans || true
  printf '%s' "${ans:-$def}"
}

do_deploy() {
  local is_update="$1"
  check_docker
  local ts_dns
  ts_dns="$(detect_ts_dns)"
  [[ -n "$ts_dns" ]] && ok "检测到 Tailscale MagicDNS: ${ts_dns}"

  local created_env="false" gen_pass=""
  if [[ ! -f "$ENV_FILE" ]]; then
    [[ -f "$ENV_EXAMPLE" ]] || fail "缺少模板文件: ${ENV_EXAMPLE}"
    cp "$ENV_EXAMPLE" "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    created_env="true"
    info "已创建 deploy/.env"
  else
    info "检测到现有 deploy/.env，保留原有主密钥与 JWT 密钥。"
  fi

  local cur_bind cur_port cur_url
  cur_bind="${BIND_IP:-$(get_env_val ANBO_BIND_IP)}"
  cur_bind="${cur_bind:-127.0.0.1}"
  cur_port="${PORT:-$(get_env_val ANBO_PORT)}"
  cur_port="${cur_port:-8080}"
  cur_url="${PUBLIC_URL:-$(get_env_val ANBO_PUBLIC_BASE_URL)}"
  if [[ -z "$cur_url" || "$cur_url" == *"your-host"* ]]; then
    if [[ -n "$ts_dns" ]]; then
      cur_url="https://${ts_dns}"
    else
      cur_url="http://127.0.0.1:${cur_port}"
    fi
  fi

  if [[ "$created_env" == "true" || ( "$is_update" == "false" && "$ASSUME_YES" == "false" ) ]]; then
    cur_bind="$(prompt_default "宿主机绑定 IP (tailscale serve 推荐 127.0.0.1)" "$cur_bind")"
    cur_port="$(prompt_default "宿主机映射端口" "$cur_port")"
    cur_url="$(prompt_default "外部访问 URL" "$cur_url")"
    if [[ "$created_env" == "true" ]]; then
      local admin_user admin_email admin_pass
      admin_user="$(prompt_default "初始管理员用户名" "admin")"
      admin_email="$(prompt_default "初始管理员邮箱" "admin@local")"
      if [[ "$ASSUME_YES" == "true" ]]; then
        admin_pass="$(rand_pass)"
        gen_pass="$admin_pass"
      else
        read -r -p "初始管理员密码（留空自动生成随机密码）: " admin_pass || true
        if [[ -z "$admin_pass" ]]; then
          admin_pass="$(rand_pass)"
          gen_pass="$admin_pass"
        fi
      fi
      set_env_val ANBO_ADMIN_USERNAME "$admin_user"
      set_env_val ANBO_ADMIN_EMAIL "$admin_email"
      set_env_val ANBO_ADMIN_PASSWORD "$admin_pass"
    fi
  fi

  set_env_val ANBO_BIND_IP "$cur_bind"
  set_env_val ANBO_PORT "$cur_port"
  set_env_val ANBO_PUBLIC_BASE_URL "${cur_url%/}"
  if [[ "$ENABLE_DOCKER_PROBE" == "true" ]]; then
    set_env_val ANBO_ENABLE_DOCKER_PROBE "true"
  fi
  if [[ -z "$(get_env_val ANBO_MASTER_KEY)" ]]; then
    set_env_val ANBO_MASTER_KEY "$(rand_b64 32)"
    ok "已生成 32 字节加密主密钥 ANBO_MASTER_KEY"
  fi
  if [[ -z "$(get_env_val ANBO_JWT_SECRET)" ]]; then
    set_env_val ANBO_JWT_SECRET "$(rand_b64 48)"
    ok "已生成 48 字节 JWT 签名密钥 ANBO_JWT_SECRET"
  fi

  local probe_enabled up_flag
  probe_enabled="$(get_env_val ANBO_ENABLE_DOCKER_PROBE)"
  up_flag="--build"
  if [[ -n "${ANBO_PREBUILT_IMAGE:-}" ]]; then
    export ANBO_IMAGE="$ANBO_PREBUILT_IMAGE"
    info "使用预构建镜像启动容器 (${ANBO_PREBUILT_IMAGE})..."
    up_flag="--no-build"
  fi
  if [[ "$probe_enabled" == "true" ]]; then
    docker compose -f "$COMPOSE_FILE" --profile docker-probe up -d "$up_flag"
  else
    docker compose -f "$COMPOSE_FILE" up -d "$up_flag"
  fi

  info "等待服务就绪: http://127.0.0.1:${cur_port}/readyz ..."
  local ok_ready="false"
  for _ in $(seq 1 45); do
    if curl -fsS "http://127.0.0.1:${cur_port}/readyz" >/dev/null 2>&1; then
      ok_ready="true"
      break
    fi
    sleep 2
  done
  if [[ "$ok_ready" == "true" ]]; then
    ok "Anbo Alert 已就绪！"
  else
    warn "等待超时，请查看日志: docker compose -f ${COMPOSE_FILE} logs --tail=80"
  fi

  if [[ -n "$ts_dns" && "$SKIP_TAILSCALE" == "false" && "$cur_bind" == "127.0.0.1" ]]; then
    local do_ts="y"
    if [[ "$ASSUME_YES" != "true" ]]; then
      read -r -p "是否自动执行 'tailscale serve --bg http://127.0.0.1:${cur_port}'？(Y/n): " do_ts || true
      do_ts="${do_ts:-y}"
    fi
    local do_ts_lc
    do_ts_lc="$(printf '%s' "$do_ts" | tr '[:upper:]' '[:lower:]')"
    if [[ "$do_ts_lc" == y* ]]; then
      if tailscale serve --bg "http://127.0.0.1:${cur_port}"; then
        ok "Tailscale Serve HTTPS 已启用！"
      else
        warn "Tailscale Serve 启用失败，请先在 Tailscale 控制台开启 MagicDNS + HTTPS。"
      fi
    fi
  fi

  echo ""
  echo "=================================================================="
  echo "  本机地址 : http://127.0.0.1:${cur_port}"
  echo "  外部地址 : $(get_env_val ANBO_PUBLIC_BASE_URL)"
  if [[ "$created_env" == "true" ]]; then
    echo "  管理员   : $(get_env_val ANBO_ADMIN_USERNAME)"
    [[ -n "$gen_pass" ]] && echo "  随机密码 : ${gen_pass} （请立即登录并修改！）"
  fi
  echo "  请妥善备份 deploy/.env（丢失 ANBO_MASTER_KEY 将无法解密密钥）"
  echo "=================================================================="
}

case "$ACTION" in
  install) do_deploy "false" ;;
  update)  do_deploy "true" ;;
  status)
    check_docker
    docker compose -f "$COMPOSE_FILE" ps
    port="$(get_env_val ANBO_PORT)"
    curl -fsS "http://127.0.0.1:${port:-8080}/api/v1/meta" && echo ""
    ;;
  logs)
    check_docker
    docker compose -f "$COMPOSE_FILE" logs -f --tail=100
    ;;
  backup)
    bash "$BACKUP_SCRIPT"
    ;;
  uninstall)
    check_docker
    confirm="n"
    if [[ "$ASSUME_YES" == "true" ]]; then
      confirm="y"
    else
      read -r -p "确定移除 Anbo Alert 容器吗？（默认保留数据卷 anbo_data）(y/N): " confirm || true
    fi
    local confirm_lc
    confirm_lc="$(printf '%s' "$confirm" | tr '[:upper:]' '[:lower:]')"
    [[ "$confirm_lc" == y* ]] || { info "已取消。"; exit 0; }
    docker compose -f "$COMPOSE_FILE" --profile docker-probe down
    ok "容器已移除，数据卷 anbo_data 已安全保留。"
    ;;
  *)
    fail "不支持的操作: ${ACTION}（可选: install | update | status | logs | backup | uninstall）"
    ;;
esac
