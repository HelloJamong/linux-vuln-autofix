#!/bin/bash
#===============================================================================
# Rocky Linux 8.10/9.x 보안 취약점 자동 조치 스크립트
#
# 설명: 취약점 점검 결과를 바탕으로 자동으로 보안 조치를 수행합니다.
# 사용법: sudo ./linux_vuln_fix.sh [-f check_result_file]
# 출력: hostname_YYMMDD_hhmmss_fix_result.txt 형식의 조치 결과 파일
# 버전: 26.06.00
#===============================================================================

# 버전 정보
VERSION="26.06.00"
SCRIPT_NAME="Linux Vulnerability Auto-Fix Script"

# 색상 정의
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# 파일 경로
HOSTNAME=$(hostname)
DATE=$(date +%y%m%d)
TIME=$(date +%H%M%S)
FIX_RESULT_FILE="${HOSTNAME}_${DATE}_${TIME}_fix_result.txt"
IP_ADDR=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -nE 's/.* src ([0-9.]+).*/\1/p')  # 기본 경로의 IP (패킷 전송 없음)
IP_ADDR="${IP_ADDR:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
IP_ADDR="${IP_ADDR:-noip}"
CHECK_RESULT_FILE=""
SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
CHECK_SCRIPT="$SCRIPT_DIR/linux_vuln_check.sh"
QUIET=false
NO_COLOR=false
DRY_RUN=false

# OS capability profile
OS_ID="unknown"
OS_VERSION_ID="unknown"
OS_PRETTY_NAME="unknown"
OS_MAJOR_VERSION="unknown"
CAP_SYSTEMCTL="false"
CAP_SYSTEMD_RUNTIME="false"
CAP_AUTHSELECT="false"
CAP_FAILLOCK_CONF="none"
CAP_PAM_AUTH_FILES="none"
CAP_FIREWALL_BACKEND="none"
CAP_PACKAGE_MANAGER="unknown"
CAP_TIME_SYNC="none"
CAP_CRYPTO_POLICIES="false"
CAP_SELINUX="unknown"
CAP_NETWORK_TOOL="unknown"

# 백업 디렉토리
BACKUP_DIR="/var/backup/security_fix_${DATE}_${TIME}"

# 점검/조치 공통 기준 (linux_vuln_check.sh와 같은 값을 유지)
NOLOGIN_ACCOUNTS=(daemon bin sys adm listen nobody noaccess diag operator games gopher)
DOS_SERVICES=(echo echo-stream echo-dgram discard discard-stream discard-dgram daytime daytime-stream daytime-dgram chargen chargen-stream chargen-dgram)
UNSAFE_PATH_REGEX="^[[:space:]]*(export[[:space:]]+)?PATH=([\"']?\.?:|.*:\.?(:|[\"']?([[:space:];]|$)))"
SAMBA_GUEST_REGEX='^[[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*(yes|true|1)'
NFS_ANON_REGEX='^[^#]*anon[ug]id=[0-9]'
NFS_OPEN_REGEX='\*|everyone|(^|[[:space:]])(0\.0\.0\.0(/0(\.0\.0\.0)?)?|::/0)(\(|[[:space:]]|$)|[[:space:]]\(|^[[:space:]]*[^[:space:]]+([[:space:]]+-[^[:space:]]*)?[[:space:]]*$'

# 조치 통계
TOTAL_FIXES=0
SUCCESS_FIXES=0
FAILED_FIXES=0
SKIPPED_FIXES=0
PLANNED_FIXES=0
MANUAL_FIXES=0

#===============================================================================
# 기본 함수들
#===============================================================================

# 운영체제 환경 확인
check_os_environment() {
    [ "$QUIET" = true ] || echo -e "${BLUE}Checking operating system environment...${NC}"

    # /etc/os-release 파일 확인
    if [ ! -f /etc/os-release ]; then
        echo -e "${RED}[ERROR] /etc/os-release file not found.${NC}"
        echo -e "${RED}[ERROR] This script is designed for Rocky Linux 8.10 or 9.x.${NC}"
        exit 1
    fi

    # OS 정보 읽기
    source /etc/os-release

    # OS ID 확인 (rhel 또는 rocky)
    if [ "$ID" != "rhel" ] && [ "$ID" != "rocky" ]; then
        echo -e "${RED}[ERROR] Unsupported operating system: $ID${NC}"
        echo -e "${RED}[ERROR] This script is designed for Rocky Linux 8.10 or 9.x.${NC}"
        echo -e "${RED}Current OS: ${NAME:-Unknown}${NC}"
        echo ""
        exit 1
    fi

    # 버전 확인 (Rocky/RHEL 8.10 또는 9.x)
    local major_version=$(echo "$VERSION_ID" | cut -d. -f1)
    OS_ID="${ID:-unknown}"
    OS_VERSION_ID="${VERSION_ID:-unknown}"
    OS_PRETTY_NAME="${PRETTY_NAME:-${NAME:-unknown}}"
    OS_MAJOR_VERSION="$major_version"
    if [ "$major_version" = "8" ] && [ "$VERSION_ID" != "8.10" ]; then
        echo -e "${RED}[ERROR] Unsupported OS version: $VERSION_ID${NC}"
        echo -e "${RED}[ERROR] This script is designed for Rocky Linux 8.10 or 9.x.${NC}"
        echo -e "${RED}Current OS: ${PRETTY_NAME:-Unknown}${NC}"
        echo ""
        exit 1
    elif [ "$major_version" != "8" ] && [ "$major_version" != "9" ]; then
        echo -e "${RED}[ERROR] Unsupported OS version: $VERSION_ID${NC}"
        echo -e "${RED}[ERROR] This script is designed for Rocky Linux 8.10 or 9.x.${NC}"
        echo -e "${RED}Current OS: ${PRETTY_NAME:-Unknown}${NC}"
        echo ""
        exit 1
    fi

    [ "$QUIET" = true ] || echo -e "${GREEN}Operating system check passed: ${PRETTY_NAME:-$NAME $VERSION_ID}${NC}"
}

# OS 기능 감지
detect_os_capabilities() {
    if command -v systemctl >/dev/null 2>&1; then
        CAP_SYSTEMCTL="true"
    fi
    if [ -d /run/systemd/system ]; then
        CAP_SYSTEMD_RUNTIME="true"
    fi
    if command -v authselect >/dev/null 2>&1; then
        CAP_AUTHSELECT="true"
    fi
    if [ -f /etc/security/faillock.conf ]; then
        CAP_FAILLOCK_CONF="/etc/security/faillock.conf"
    fi

    local pam_files=()
    [ -f /etc/pam.d/system-auth ] && pam_files+=("/etc/pam.d/system-auth")
    [ -f /etc/pam.d/password-auth ] && pam_files+=("/etc/pam.d/password-auth")
    if [ ${#pam_files[@]} -gt 0 ]; then
        CAP_PAM_AUTH_FILES=$(IFS=,; echo "${pam_files[*]}")
    fi

    if command -v firewall-cmd >/dev/null 2>&1; then
        CAP_FIREWALL_BACKEND="firewalld"
    elif command -v nft >/dev/null 2>&1; then
        CAP_FIREWALL_BACKEND="nftables"
    elif command -v iptables >/dev/null 2>&1; then
        CAP_FIREWALL_BACKEND="iptables"
    fi

    if command -v dnf >/dev/null 2>&1; then
        CAP_PACKAGE_MANAGER="dnf"
    elif command -v yum >/dev/null 2>&1; then
        CAP_PACKAGE_MANAGER="yum"
    elif command -v rpm >/dev/null 2>&1; then
        CAP_PACKAGE_MANAGER="rpm"
    fi

    local time_services=()
    command -v chronyd >/dev/null 2>&1 || [ -f /usr/sbin/chronyd ] && time_services+=("chronyd")
    command -v ntpd >/dev/null 2>&1 || [ -f /usr/sbin/ntpd ] && time_services+=("ntpd")
    if command -v timedatectl >/dev/null 2>&1; then
        time_services+=("timedatectl")
    fi
    if [ ${#time_services[@]} -gt 0 ]; then
        CAP_TIME_SYNC=$(IFS=,; echo "${time_services[*]}")
    fi

    if command -v update-crypto-policies >/dev/null 2>&1; then
        CAP_CRYPTO_POLICIES="true"
    fi
    if command -v getenforce >/dev/null 2>&1; then
        CAP_SELINUX=$(getenforce 2>/dev/null || echo "unknown")
    fi
    if command -v ss >/dev/null 2>&1; then
        CAP_NETWORK_TOOL="ss"
    elif command -v netstat >/dev/null 2>&1; then
        CAP_NETWORK_TOOL="netstat"
    fi

    if [ "$QUIET" != true ]; then
        echo -e "${BLUE}Capability profile: systemctl=${CAP_SYSTEMCTL}, systemd_runtime=${CAP_SYSTEMD_RUNTIME}, authselect=${CAP_AUTHSELECT}, firewall=${CAP_FIREWALL_BACKEND}, package_manager=${CAP_PACKAGE_MANAGER}${NC}"
    fi
}

# Root 권한 확인
check_root() {
    if [ "$EUID" -ne 0 ]; then
        if [ "$DRY_RUN" = true ]; then
            [ "$QUIET" = true ] || echo -e "${YELLOW}[WARNING] Dry-run mode is running without root privileges.${NC}"
            return
        fi
        echo -e "${RED}[ERROR] This script must be run as root.${NC}"
        exit 1
    fi
}

# 사용법 출력
usage() {
    local exit_code="${1:-0}"
    cat << EOF
Usage: $0 [OPTIONS]

Options:
    -f, --file FILE     Use this check result file (default: latest
                        result_HOSTNAME_IP_*.txt in the current directory)
    -o, --output FILE   Write remediation result to FILE
    --dry-run           Show planned remediation without changing the system
    -q, --quiet         Suppress progress output
    --no-color          Disable colored terminal output
    -h, --help          Display this help message
    -v, --version       Show version information

Description:
    This script automatically remediates security vulnerabilities based on
    the vulnerability check results. Only items marked FAIL are changed.
    If no result file for this host exists, the check script runs first.

Examples:
    # Use the latest check result, or run a new check if there is none
    sudo $0

    # Use a specific check result
    sudo $0 -f result_web01_192.168.0.10_261217.txt

EOF
    exit "$exit_code"
}

# 버전 정보 출력
show_version() {
    echo "$SCRIPT_NAME v$VERSION"
    echo "Rocky Linux 8.10/9.x Security Vulnerability Auto-Remediation"
    echo ""
    echo "For more information, see CHANGELOG.md"
    exit 0
}

# 파라미터 파싱
parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            -f|--file)
                CHECK_RESULT_FILE="$2"
                shift 2
                ;;
            -o|--output)
                FIX_RESULT_FILE="$2"
                shift 2
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            -q|--quiet)
                QUIET=true
                shift
                ;;
            --no-color)
                NO_COLOR=true
                shift
                ;;
            -h|--help)
                usage 0
                ;;
            -v|--version)
                show_version
                ;;
            *)
                echo -e "${RED}Unknown option: $1${NC}"
                usage 1
                ;;
        esac
    done

    if [ "$NO_COLOR" = true ]; then
        RED=''
        GREEN=''
        YELLOW=''
        BLUE=''
        NC=''
    fi
}

# 백업 디렉토리 생성
create_backup_dir() {
    if [ "$DRY_RUN" = true ]; then
        [ "$QUIET" = true ] || echo -e "${BLUE}[DRY-RUN] Backup directory would be created: $BACKUP_DIR${NC}"
        return
    fi
    if [ ! -d "$BACKUP_DIR" ]; then
        mkdir -p -m 700 "$BACKUP_DIR" || { echo -e "${RED}[ERROR] Cannot create backup directory: $BACKUP_DIR${NC}"; exit 1; }
        [ "$QUIET" = true ] || echo -e "${BLUE}[INFO] Backup directory created: $BACKUP_DIR${NC}"
    fi
}

# 파일 백업
backup_file() {
    local file="$1"
    if [ "$DRY_RUN" = true ]; then
        [ "$QUIET" = true ] || echo -e "${BLUE}[DRY-RUN] Would back up $file${NC}"
        return
    fi
    # 원본 경로를 유지하고, 이미 백업한 파일은 덮어쓰지 않는다 (최초 원본 보존)
    local dest="${BACKUP_DIR}${file}"
    if [ -f "$file" ] && [ ! -e "$dest" ]; then
        if ! { mkdir -p "$(dirname "$dest")" && cp -p "$file" "$dest"; }; then
            echo -e "${RED}[ERROR] Backup failed, stopping before any change: $file${NC}"
            exit 1
        fi
        [ "$QUIET" = true ] || echo -e "${BLUE}[BACKUP] $file${NC}"
    fi
}

# 결과 파일 초기화
init_fix_result_file() {
    echo "================================================================================" > "$FIX_RESULT_FILE"
    echo "Security Vulnerability Auto-Remediation Report" >> "$FIX_RESULT_FILE"
    echo "================================================================================" >> "$FIX_RESULT_FILE"
    echo "Remediation Date: $(date '+%Y-%m-%d %H:%M:%S')" >> "$FIX_RESULT_FILE"
    echo "Hostname: $HOSTNAME" >> "$FIX_RESULT_FILE"
    echo "OS Version: $(cat /etc/redhat-release 2>/dev/null || echo 'Unknown')" >> "$FIX_RESULT_FILE"
    echo "OS ID: $OS_ID" >> "$FIX_RESULT_FILE"
    echo "OS VERSION_ID: $OS_VERSION_ID" >> "$FIX_RESULT_FILE"
    echo "OS Major Version: $OS_MAJOR_VERSION" >> "$FIX_RESULT_FILE"
    echo "Capability systemctl: $CAP_SYSTEMCTL" >> "$FIX_RESULT_FILE"
    echo "Capability systemd_runtime: $CAP_SYSTEMD_RUNTIME" >> "$FIX_RESULT_FILE"
    echo "Capability authselect: $CAP_AUTHSELECT" >> "$FIX_RESULT_FILE"
    echo "Capability faillock_conf: $CAP_FAILLOCK_CONF" >> "$FIX_RESULT_FILE"
    echo "Capability pam_auth_files: $CAP_PAM_AUTH_FILES" >> "$FIX_RESULT_FILE"
    echo "Capability firewall_backend: $CAP_FIREWALL_BACKEND" >> "$FIX_RESULT_FILE"
    echo "Capability package_manager: $CAP_PACKAGE_MANAGER" >> "$FIX_RESULT_FILE"
    echo "Capability time_sync: $CAP_TIME_SYNC" >> "$FIX_RESULT_FILE"
    echo "Capability crypto_policies: $CAP_CRYPTO_POLICIES" >> "$FIX_RESULT_FILE"
    echo "Capability selinux: $CAP_SELINUX" >> "$FIX_RESULT_FILE"
    echo "Capability network_tool: $CAP_NETWORK_TOOL" >> "$FIX_RESULT_FILE"
    echo "Backup Directory: $BACKUP_DIR" >> "$FIX_RESULT_FILE"
    echo "Mode: $([ "$DRY_RUN" = true ] && echo "DRY-RUN" || echo "APPLY")" >> "$FIX_RESULT_FILE"
    echo "================================================================================" >> "$FIX_RESULT_FILE"
    echo "" >> "$FIX_RESULT_FILE"
}

# 조치 결과 기록
log_fix_result() {
    local check_id="$1"
    local check_name="$2"
    local status="$3"  # SUCCESS, FAILED, SKIPPED
    local detail="$4"

    echo "[${check_id}] ${check_name}" >> "$FIX_RESULT_FILE"
    echo "Status: ${status}" >> "$FIX_RESULT_FILE"
    echo "Detail: ${detail}" >> "$FIX_RESULT_FILE"
    echo "--------------------------------------------------------------------------------" >> "$FIX_RESULT_FILE"

    # 화면 출력
    case "$status" in
        "SUCCESS")
            [ "$QUIET" = true ] || echo -e "${GREEN}[SUCCESS]${NC} [${check_id}] ${check_name}"
            ((SUCCESS_FIXES++))
            ;;
        "FAILED")
            [ "$QUIET" = true ] || echo -e "${RED}[FAILED]${NC} [${check_id}] ${check_name}"
            ((FAILED_FIXES++))
            ;;
        "SKIPPED")
            [ "$QUIET" = true ] || echo -e "${YELLOW}[SKIPPED]${NC} [${check_id}] ${check_name}"
            ((SKIPPED_FIXES++))
            ;;
        "PLANNED")
            [ "$QUIET" = true ] || echo -e "${BLUE}[PLANNED]${NC} [${check_id}] ${check_name}"
            ((PLANNED_FIXES++))
            ;;
        "MANUAL")
            [ "$QUIET" = true ] || echo -e "${YELLOW}[MANUAL]${NC} [${check_id}] ${check_name}"
            ((MANUAL_FIXES++))
            ;;
    esac
    ((TOTAL_FIXES++))
}


#===============================================================================
# 조치 공통 함수
#===============================================================================

latest_status_for() {
    grep -A 2 "^\[${1}\]" "$CHECK_RESULT_FILE" | grep -m1 '^Status:' | sed 's/^Status: //'
}

latest_is_failed() {
    [ "$(latest_status_for "$1")" = "FAIL" ]
}

# 현재 디렉토리에서 이 서버(호스트명+IP)의 가장 최근 점검 결과 파일 출력
find_check_result() {
    # shellcheck disable=SC2012
    ls -t "result_${HOSTNAME}_${IP_ADDR}_"*.txt 2>/dev/null | head -1
}

# 실제 조치가 필요할 때만 0을 반환. FAIL이 아니면 SKIPPED, dry-run이면 PLANNED를 기록한다.
need_fix() {
    local id="$1" name="$2" plan="$3"
    if ! latest_is_failed "$id"; then
        log_fix_result "$id" "$name" "SKIPPED" "Already passed or N/A"
        return 1
    fi
    if [ "$DRY_RUN" = true ]; then
        log_fix_result "$id" "$name" "PLANNED" "Dry-run: would ${plan}"
        return 1
    fi
}

latest_manual_fix() {
    local id="$1"
    local name="$2"
    local message="$3"
    if ! latest_is_failed "$id"; then
        log_fix_result "$id" "$name" "SKIPPED" "Already passed or N/A"
        return
    fi
    if [ "$DRY_RUN" = true ]; then
        log_fix_result "$id" "$name" "MANUAL" "Dry-run: manual intervention required. ${message}"
        return
    fi
    log_fix_result "$id" "$name" "FAILED" "Manual intervention required. ${message}"
}

# 소유자/권한 변경. 변경 전 값은 백업 디렉토리의 permissions.txt에 남긴다.
set_perm() {
    local file="$1" owner="$2" mode="$3"
    stat -c '%a %U:%G %n' "$file" >> "$BACKUP_DIR/permissions.txt" || return 1
    chown "$owner" "$file" && chmod "$mode" "$file"
}

# regex에 맞는 활성 설정 줄을 지우고 line을 파일 끝에 추가
set_line() {
    local file="$1" regex="$2" line="$3"
    backup_file "$file"
    sed -i -E "/${regex}/d" "$file" || return 1
    if [ -s "$file" ] && [ -n "$(tail -c 1 "$file")" ]; then
        echo "" >> "$file"
    fi
    printf '%s\n' "$line" >> "$file"
}

# key = value 형식 파일들에서 마지막 활성 값 출력
conf_value() {
    local key="$1" file files=()
    shift
    # awk는 없는 파일(짝이 없는 *.conf 등)을 만나면 중단하므로 먼저 제외한다
    for file in "$@"; do [ -f "$file" ] && files+=("$file"); done
    [ ${#files[@]} -gt 0 ] || return 0
    awk -F= -v key="$key" '
        /^[[:space:]]*#/ { next }
        { name=$1; gsub(/[[:space:]]/, "", name) }
        name == key { value=$2; sub(/#.*/, "", value); gsub(/[[:space:]]/, "", value); result=value }
        END { print result }
    ' "${files[@]}" 2>/dev/null
}

is_nologin_shell() {
    case "$1" in
        */nologin|*/false) return 0 ;;
        *) return 1 ;;
    esac
}

# authselect 프로파일이 선택된 경우에만 기능 추가 (프로파일을 새로 선택하면 기존 구성이 사라지므로 하지 않음)
enable_authselect_feature() {
    command -v authselect >/dev/null 2>&1 && authselect current >/dev/null 2>&1 || return 1
    backup_file /etc/pam.d/system-auth
    backup_file /etc/pam.d/password-auth
    authselect enable-feature "$1" >/dev/null 2>&1
}

# sshd -T 출력($1)의 목록 옵션($2)에 이름($3...)이 포함되면 0. USER@HOST 형식은 사용자만 비교한다.
sshd_list_has() {
    local conf="$1" key="$2" pattern name
    shift 2
    while IFS= read -r pattern; do
        for name in "$@"; do
            # shellcheck disable=SC2053
            [[ "$name" == ${pattern%%@*} ]] && return 0
        done
    done < <(awk -v k="$key" '$1 == k { for (i = 2; i <= NF; i++) print $i }' <<< "$conf")
    return 1
}

# sshd가 실제로 읽는 AuthorizedKeysFile에 주석이 아닌 키가 있으면 0
has_ssh_key() {
    local conf="$1" user="$2" home="$3" path
    while IFS= read -r path; do
        path="${path//%u/$user}"
        path="${path//%h/$home}"
        [[ "$path" == /* ]] || path="$home/$path"
        grep -Eqsv '^[[:space:]]*(#|$)' "$path" && return 0
    done < <(awk '$1 == "authorizedkeysfile" { for (i = 2; i <= NF; i++) print $i }' <<< "$conf")
    return 1
}

# SSH로 접속해 root 권한을 얻을 수 있는 wheel 계정이 있는지 확인 (U-01, U-06 적용 후 관리자 접속 차단 방지)
has_admin_account() {
    local gid user entry uid home shell hash conf groups usable lists list method ok
    gid=$(getent group wheel | cut -d: -f3)
    [ -n "$gid" ] || return 1
    while IFS= read -r user; do
        entry=$(getent passwd "$user") || continue
        IFS=: read -r _ _ uid _ _ home shell <<< "$entry"
        [ "$uid" -ne 0 ] || continue
        [ -n "$shell" ] && ! is_nologin_shell "$shell" || continue

        conf=$(sshd -T -C "user=$user,host=localhost,addr=127.0.0.1" 2>/dev/null) || continue
        read -r -a groups <<< "$(id -Gn "$user")"
        sshd_list_has "$conf" denyusers "$user" && continue
        sshd_list_has "$conf" denygroups "${groups[@]}" && continue
        if grep -q '^allowusers ' <<< "$conf"; then sshd_list_has "$conf" allowusers "$user" || continue; fi
        if grep -q '^allowgroups ' <<< "$conf"; then sshd_list_has "$conf" allowgroups "${groups[@]}" || continue; fi

        # 이 계정이 실제로 통과할 수 있는 인증 방식
        usable=" "
        grep -q '^pubkeyauthentication yes' <<< "$conf" && has_ssh_key "$conf" "$user" "$home" && usable+="publickey "
        # /etc/shadow에 없으면 SSSD 등 외부 계정
        hash=$(awk -F: -v u="$user" '$1 == u {print $2; found=1} END {if (!found) print "external"}' /etc/shadow)
        case "$hash" in
            ""|'!'*|'*'*) ;;
            *)
                grep -q '^passwordauthentication yes' <<< "$conf" && usable+="password "
                grep -Eq '^(kbdinteractiveauthentication|challengeresponseauthentication) yes' <<< "$conf" && usable+="keyboard-interactive "
                ;;
        esac
        [ "$usable" != " " ] || continue

        # AuthenticationMethods가 있으면 목록 중 하나의 모든 방식을 통과할 수 있어야 한다
        lists=$(awk '$1 == "authenticationmethods" {$1=""; print}' <<< "$conf")
        case "${lists// /}" in ""|any) return 0 ;; esac
        for list in $lists; do
            ok=true
            for method in ${list//,/ }; do
                [[ "$usable" == *" ${method%%:*} "* ]] || ok=false
            done
            [ "$ok" = true ] && return 0
        done
    done < <(getent group wheel | cut -d: -f4 | tr ',' '\n' | sed '/^$/d'
             awk -F: -v g="$gid" '$4 == g {print $1}' /etc/passwd)
    return 1
}

# system-auth와 password-auth(sshd가 사용) 모두 pam_faillock이 연결되고, 인라인 deny가 있으면 1-5인지 확인
pam_faillock_ok() {
    local file lines value
    for file in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
        lines=$(grep -Es '^[[:space:]]*auth.*pam_faillock\.so' "$file") || return 1
        while IFS= read -r value; do
            [[ "$value" =~ ^[1-5]$ ]] || return 1
        done < <(grep -oP '\bdeny=\K[0-9]+' <<< "$lines")
    done
}

# 그룹 제한용 pam_wheel(required/requisite, trust·deny 제외)이 활성화돼 있으면 0
pam_wheel_ok() {
    grep -Es '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so' /etc/pam.d/su | grep -Eqv '[[:space:]](trust|deny)([[:space:]]|$)'
}

# /etc/exports와 /etc/exports.d의 활성 공유 설정 출력
nfs_exports() {
    grep -hEv '^[[:space:]]*(#|$)' /etc/exports /etc/exports.d/*.exports 2>/dev/null
}

nis_in_use() {
    ypwhich >/dev/null 2>&1 || service_on ypserv
}

# sshd 옵션 설정. 활성 줄이 있으면 모두 교체하고, 없으면 먼저 읽히는 위치에 추가한다.
# 문법 검사에 실패하면 변경 전으로 되돌린다.
set_sshd_option() {
    local key="$1" value="$2"
    local main="/etc/ssh/sshd_config"
    local dropin="/etc/ssh/sshd_config.d/01-${key,,}.conf"
    local regex="^([[:space:]]*)${key}[[:space:]=].*"
    local tmp file found=false
    tmp=$(mktemp -d) || return 1
    cp -a /etc/ssh/sshd_config* "$tmp/" || { rm -rf "$tmp"; return 1; }

    for file in /etc/ssh/sshd_config.d/*.conf "$main"; do
        [ -f "$file" ] && grep -Eiq "$regex" "$file" || continue
        backup_file "$file"
        sed -i -E "s|${regex}|\1${key} ${value}|I" "$file"
        found=true
    done
    if [ "$found" = false ]; then
        if grep -Eiq '^[[:space:]]*Include[[:space:]].*sshd_config\.d' "$main"; then
            backup_file "$dropin"
            echo "${key} ${value}" >> "$dropin"
            chmod 600 "$dropin"
        else
            # 파일 끝의 Match 블록에 포함되지 않도록 맨 앞에 추가
            backup_file "$main"
            sed -i "1i ${key} ${value}" "$main"
        fi
    fi

    if ! sshd -t >/dev/null 2>&1; then
        rm -f "$dropin"
        cp -a "$tmp"/sshd_config* /etc/ssh/
        rm -rf "$tmp"
        return 1
    fi
    rm -rf "$tmp"
    systemctl try-reload-or-restart sshd >/dev/null 2>&1
}

# service/socket 유닛이나 xinetd 항목이 켜져 있으면 0
service_on() {
    systemctl is-active --quiet "$1.service" "$1.socket" 2>/dev/null && return 0
    systemctl is-enabled "$1.service" "$1.socket" 2>/dev/null | grep -q '^enabled' && return 0
    [ -f "/etc/xinetd.d/$1" ] && ! grep -Eq '^[[:space:]]*disable[[:space:]]*=[[:space:]]*yes' "/etc/xinetd.d/$1"
}

# 서비스 중지/비활성화 후 실제 상태를 확인해 결과 기록
fix_services() {
    local id="$1" name="$2"
    shift 2
    need_fix "$id" "$name" "stop and disable (service/socket/xinetd): $*" || return

    local svc unit remaining=""
    for svc in "$@"; do
        for unit in "$svc.socket" "$svc.service"; do
            systemctl stop "$unit" >/dev/null 2>&1
            systemctl disable "$unit" >/dev/null 2>&1
        done
        if [ -f "/etc/xinetd.d/$svc" ]; then
            backup_file "/etc/xinetd.d/$svc"
            sed -i -E 's/^([[:space:]]*disable[[:space:]]*=[[:space:]]*)no/\1yes/' "/etc/xinetd.d/$svc"
            systemctl try-restart xinetd >/dev/null 2>&1
        fi
        service_on "$svc" && remaining="${remaining}${svc} "
    done

    if [ -z "$remaining" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "Stopped and disabled: $*"
    else
        log_fix_result "$id" "$name" "FAILED" "Still active or enabled: ${remaining}"
    fi
}

# 단일 파일 소유자/권한 조치
fix_file_perm() {
    local id="$1" name="$2" mode="$3"
    shift 3
    need_fix "$id" "$name" "set owner root:root and mode ${mode} on: $*" || return

    local file changed="" failed=""
    for file in "$@"; do
        [ -f "$file" ] || continue
        if set_perm "$file" root:root "$mode"; then changed="${changed}${file} "; else failed="${failed}${file} "; fi
    done
    if [ -n "$failed" ] || [ -z "$changed" ]; then
        log_fix_result "$id" "$name" "FAILED" "Could not change owner/mode: ${failed:-no target file}"
    else
        log_fix_result "$id" "$name" "SUCCESS" "Set root:root ${mode} on: ${changed}"
    fi
}

#===============================================================================
# 조치 함수들 (2026 KISA UNIX/Linux U-01 ~ U-67)
#===============================================================================

latest_fix_u01() {
    local id="U-01" name="root 계정 원격 접속 제한"
    need_fix "$id" "$name" "set PermitRootLogin no, validate with sshd -t and reload sshd. Skipped as MANUAL when no wheel account can log in over SSH." || return

    if ! has_admin_account; then
        log_fix_result "$id" "$name" "MANUAL" "No wheel account can log in over SSH with the current sshd settings; blocking root SSH could lock out administrators. Create one (usermod -aG wheel USER) and run again."
        return
    fi
    if set_sshd_option PermitRootLogin no && [ "$(sshd -T 2>/dev/null | awk '$1 == "permitrootlogin" {print $2}')" = "no" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "PermitRootLogin set to no and sshd reloaded"
    else
        log_fix_result "$id" "$name" "FAILED" "Could not apply PermitRootLogin no; check sshd -t and sshd status"
    fi
}

latest_fix_u02() {
    local id="U-02" name="비밀번호 관리정책 설정"
    need_fix "$id" "$name" "set pwquality minlen=8 with digit/upper/lower/special classes and enforce_for_root, PASS_MAX_DAYS=90, PASS_MIN_DAYS=1, and password history remember=4. Stricter existing values are kept." || return

    local pwquality_conf="/etc/security/pwquality.conf"
    local pwhistory_conf="/etc/security/pwhistory.conf"
    local login_defs="/etc/login.defs"
    local files=(/etc/security/pwquality.conf.d/*.conf "$pwquality_conf")
    local key value

    [ -d /etc/security ] || { log_fix_result "$id" "$name" "FAILED" "/etc/security directory not found"; return; }
    [ -f "$login_defs" ] || { log_fix_result "$id" "$name" "FAILED" "$login_defs not found"; return; }
    [ -f "$pwquality_conf" ] || touch "$pwquality_conf"

    value=$(conf_value minlen "${files[@]}")
    [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -ge 8 ] || set_line "$pwquality_conf" '^[[:space:]]*minlen[[:space:]]*=' 'minlen = 8'
    for key in dcredit ucredit lcredit ocredit; do
        value=$(conf_value "$key" "${files[@]}")
        [[ "$value" =~ ^-[1-9][0-9]*$ ]] || set_line "$pwquality_conf" "^[[:space:]]*${key}[[:space:]]*=" "${key} = -1"
    done
    grep -Eqs '^[[:space:]]*enforce_for_root' "${files[@]}" || set_line "$pwquality_conf" '^[[:space:]]*enforce_for_root' 'enforce_for_root'

    value=$(awk '$1 == "PASS_MAX_DAYS" {print $2}' "$login_defs" | tail -1)
    [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -le 90 ] || set_line "$login_defs" '^[[:space:]]*PASS_MAX_DAYS[[:space:]]' 'PASS_MAX_DAYS 90'
    value=$(awk '$1 == "PASS_MIN_DAYS" {print $2}' "$login_defs" | tail -1)
    [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -ge 1 ] || set_line "$login_defs" '^[[:space:]]*PASS_MIN_DAYS[[:space:]]' 'PASS_MIN_DAYS 1'

    # 최근 비밀번호 기억: pwhistory.conf 값은 PAM에 pam_pwhistory가 연결돼 있어야 적용된다.
    if [ -f "$pwhistory_conf" ]; then
        value=$(conf_value remember "$pwhistory_conf")
        [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -ge 4 ] || set_line "$pwhistory_conf" '^[[:space:]]*remember[[:space:]]*=' 'remember = 4'
        grep -Eq '^[[:space:]]*enforce_for_root' "$pwhistory_conf" || set_line "$pwhistory_conf" '^[[:space:]]*enforce_for_root' 'enforce_for_root'
    fi
    grep -Eqs '^[[:space:]]*password.*pam_pwhistory\.so' /etc/pam.d/system-auth || enable_authselect_feature with-pwhistory

    # PAM 줄에 직접 쓴 remember 값은 pwhistory.conf보다 우선한다
    value=$(grep -Es '^[[:space:]]*password.*pam_pwhistory\.so' /etc/pam.d/system-auth)
    if [ -n "$value" ] && ! grep -Eq 'remember=[0-3]([^0-9]|$)' <<< "$value"; then
        log_fix_result "$id" "$name" "SUCCESS" "Configured password policy. Aging applies to new accounts only; use chage for existing accounts."
    else
        log_fix_result "$id" "$name" "MANUAL" "Configured pwquality/login.defs, but pam_pwhistory is missing or has an inline remember below 4 in /etc/pam.d/system-auth. Correct that line, or select an authselect profile and run: authselect enable-feature with-pwhistory"
    fi
}

latest_fix_u03() {
    local id="U-03" name="계정 잠금 임계값 설정"
    need_fix "$id" "$name" "configure /etc/security/faillock.conf with deny=5, unlock_time=600, remove even_deny_root, and enable authselect with-faillock when available. Stricter existing values are kept." || return

    local conf="/etc/security/faillock.conf" value
    [ -d /etc/security ] || { log_fix_result "$id" "$name" "FAILED" "/etc/security directory not found"; return; }
    [ -f "$conf" ] || touch "$conf"

    value=$(conf_value deny "$conf")
    [[ "$value" =~ ^[1-5]$ ]] || set_line "$conf" '^[[:space:]]*deny[[:space:]]*=' 'deny = 5'
    value=$(conf_value unlock_time "$conf")
    [[ "$value" =~ ^[1-9][0-9]*$ ]] || set_line "$conf" '^[[:space:]]*unlock_time[[:space:]]*=' 'unlock_time = 600'
    if grep -Eq '^[[:space:]]*even_deny_root' "$conf"; then
        backup_file "$conf"
        sed -i '/^[[:space:]]*even_deny_root/d' "$conf"
    fi

    pam_faillock_ok || enable_authselect_feature with-faillock

    if pam_faillock_ok; then
        log_fix_result "$id" "$name" "SUCCESS" "Configured faillock policy and verified PAM faillock binding"
    else
        log_fix_result "$id" "$name" "MANUAL" "faillock.conf configured, but pam_faillock is missing or has a weak inline deny in system-auth/password-auth. Select an authselect profile and run: authselect enable-feature with-faillock"
    fi
}

latest_fix_u04() {
    local id="U-04" name="비밀번호 파일 보호"
    need_fix "$id" "$name" "run pwconv to move passwords into /etc/shadow" || return

    backup_file /etc/passwd
    backup_file /etc/shadow
    if pwconv && [ -z "$(awk -F: '$2 != "x"' /etc/passwd)" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "Passwords moved to /etc/shadow with pwconv"
    else
        log_fix_result "$id" "$name" "FAILED" "pwconv failed or unshadowed accounts remain in /etc/passwd"
    fi
}

latest_fix_u05() { latest_manual_fix "U-05" "root 이외의 UID가 '0' 금지" "Change the UID of non-root UID 0 accounts or remove them."; }

latest_fix_u06() {
    local id="U-06" name="사용자 계정 su 기능 제한"
    need_fix "$id" "$name" "require pam_wheel.so use_uid in /etc/pam.d/su. Skipped as MANUAL when no wheel account can log in over SSH." || return

    local pam_su="/etc/pam.d/su"
    [ -f "$pam_su" ] || { log_fix_result "$id" "$name" "FAILED" "$pam_su not found"; return; }
    if ! has_admin_account; then
        log_fix_result "$id" "$name" "MANUAL" "No wheel account can log in over SSH with the current sshd settings; restricting su could lock out administrators. Create one (usermod -aG wheel USER) and run again."
        return
    fi

    backup_file "$pam_su"
    if grep -Eq '^#auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]]+use_uid' "$pam_su"; then
        sed -i -E 's/^#(auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]]+use_uid)/\1/' "$pam_su"
    else
        # root의 su가 막히지 않도록 pam_rootok 다음에 추가
        sed -i '/^auth.*pam_rootok\.so/a auth		required	pam_wheel.so use_uid' "$pam_su"
    fi

    if pam_wheel_ok; then
        log_fix_result "$id" "$name" "SUCCESS" "su restricted to the wheel group"
    else
        log_fix_result "$id" "$name" "MANUAL" "pam_rootok line not found in $pam_su; add pam_wheel.so manually"
    fi
}

latest_fix_u07() { latest_manual_fix "U-07" "불필요한 계정 제거" "Review and remove unnecessary accounts (userdel)."; }
latest_fix_u08() { latest_manual_fix "U-08" "관리자 그룹에 최소한의 계정 포함" "Remove unnecessary members from the root group (gpasswd -d USER root)."; }
latest_fix_u09() { latest_manual_fix "U-09" "계정이 존재하지 않는 GID 금지" "Fix accounts with a missing GID. Before removing a group, check files it owns (find / -xdev -group GROUP)."; }
latest_fix_u10() { latest_manual_fix "U-10" "동일한 UID 금지" "Assign a unique UID to each account (usermod -u)."; }

latest_fix_u11() {
    local id="U-11" name="사용자 Shell 점검"
    need_fix "$id" "$name" "set /sbin/nologin for service accounts: ${NOLOGIN_ACCOUNTS[*]}" || return

    local user shell failed="" invalid=""
    for user in "${NOLOGIN_ACCOUNTS[@]}"; do
        shell=$(awk -F: -v u="$user" '$1 == u {print $7}' /etc/passwd)
        [ -n "$shell" ] && ! is_nologin_shell "$shell" || continue
        backup_file /etc/passwd
        usermod -s /sbin/nologin "$user" >/dev/null 2>&1 || failed="${failed}${user} "
    done
    while IFS=: read -r user _ _ _ _ _ shell; do
        case "$user" in sync|shutdown|halt) continue ;; esac
        is_nologin_shell "$shell" || grep -Fxq "$shell" /etc/shells || invalid="${invalid}${user}(${shell}) "
    done < /etc/passwd

    if [ -n "$failed" ]; then
        log_fix_result "$id" "$name" "FAILED" "Could not change shell: ${failed}"
    elif [ -n "$invalid" ]; then
        log_fix_result "$id" "$name" "MANUAL" "Accounts with a shell not listed in /etc/shells need review: ${invalid}"
    else
        log_fix_result "$id" "$name" "SUCCESS" "Service accounts use /sbin/nologin"
    fi
}

latest_fix_u12() {
    local id="U-12" name="세션 종료 시간 설정"
    local tmout_file="/etc/profile.d/security_tmout.sh"
    need_fix "$id" "$name" "create/update $tmout_file with TMOUT=600 or the shorter existing value (readonly, export) and disable other TMOUT settings in /etc/profile, /etc/bashrc, /etc/profile.d" || return

    [ -d /etc/profile.d ] || { log_fix_result "$id" "$name" "FAILED" "/etc/profile.d not found"; return; }

    # readonly 변수 중복 설정은 로그인 오류를 만들므로 다른 설정은 비활성화한다.
    # if 블록 본문이 비지 않도록 주석 대신 ':' 명령으로 바꾼다.
    local file value regex='^([[:space:]]*)((export|readonly|declare[[:space:]]+-[a-z]+|typeset[[:space:]]+-[a-z]+)[[:space:]]+)?TMOUT([=;[:space:]].*)?$'
    # 이미 더 짧은 시간이 설정돼 있으면 그 값을 유지
    value=$(grep -hEs "$regex" /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh | grep -oE 'TMOUT=[0-9]+' | cut -d= -f2 | awk '$1 >= 1 && $1 <= 600' | sort -n | head -1)
    value="${value:-600}"
    for file in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh; do
        [ -f "$file" ] && [ "$file" != "$tmout_file" ] && grep -Eq "$regex" "$file" || continue
        backup_file "$file"
        sed -i -E "s/${regex}/\1: # disabled by linux_vuln_fix.sh: &/" "$file"
    done

    backup_file "$tmout_file"
    cat > "$tmout_file" << EOF
# Managed by linux_vuln_fix.sh for U-12
TMOUT=$value
readonly TMOUT
export TMOUT
EOF
    chown root:root "$tmout_file"
    chmod 644 "$tmout_file"
    log_fix_result "$id" "$name" "SUCCESS" "Configured shell session timeout (${value}s) in $tmout_file"
}

latest_fix_u13() {
    local id="U-13" name="안전한 비밀번호 암호화 알고리즘 사용"
    need_fix "$id" "$name" "set ENCRYPT_METHOD SHA512 in /etc/login.defs" || return

    if set_line /etc/login.defs '^[[:space:]]*ENCRYPT_METHOD[[:space:]]' 'ENCRYPT_METHOD SHA512'; then
        log_fix_result "$id" "$name" "SUCCESS" "ENCRYPT_METHOD set to SHA512. Existing weak hashes remain until those passwords are changed."
    else
        log_fix_result "$id" "$name" "FAILED" "Could not update /etc/login.defs"
    fi
}

latest_fix_u14() {
    local id="U-14" name="root 홈, 패스 디렉터리 권한 및 패스 설정"
    need_fix "$id" "$name" "remove group/other write on root home and delete '.' or empty entries from root PATH settings" || return

    local root_home file
    root_home=$(getent passwd root | cut -d: -f6)
    set_perm "$root_home" "" go-w
    for file in /etc/profile /root/.bash_profile /root/.bashrc /root/.profile; do
        [ -f "$file" ] && grep -Eq "$UNSAFE_PATH_REGEX" "$file" || continue
        backup_file "$file"
        # PATH= 줄에서 값이 정확히 '.' 이거나 빈 항목만 제거 (./dir, .local/bin 등은 유지)
        sed -i -E '/^[[:space:]]*(export[[:space:]]+)?PATH=/ {
            :a
            s/:\.?:/:/
            ta
            s/(PATH=["'\'']?)\.?:/\1/
            s/:\.?(["'\'']?([[:space:];]|$))/\1/
        }' "$file"
    done

    if grep -Eqs "$UNSAFE_PATH_REGEX" /etc/profile /root/.bash_profile /root/.bashrc /root/.profile; then
        log_fix_result "$id" "$name" "MANUAL" "Unsafe PATH entries remain; review root shell profiles"
    else
        log_fix_result "$id" "$name" "SUCCESS" "root home permission and PATH entries corrected"
    fi
}

latest_fix_u15() { latest_manual_fix "U-15" "파일 및 디렉터리 소유자 설정" "Review ownerless files; they may belong to container volumes or removed accounts. Assign the correct owner or delete them."; }
latest_fix_u16() { fix_file_perm "U-16" "/etc/passwd 파일 소유자 및 권한 설정" 644 /etc/passwd; }

latest_fix_u17() {
    local id="U-17" name="시스템 시작 스크립트 권한 설정"
    need_fix "$id" "$name" "set root owner and remove group/other write on files in /etc/rc.d/init.d and /etc/systemd/system" || return

    local file failed=""
    while IFS= read -r -d '' file; do
        set_perm "$file" root go-w || failed="${failed}${file} "
    done < <(find /etc/rc.d/init.d /etc/systemd/system -xdev -type f \( ! -user root -o -perm /022 \) -print0 2>/dev/null)
    if [ -z "$failed" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "Startup script owner/permissions corrected"
    else
        log_fix_result "$id" "$name" "FAILED" "Could not change: ${failed}"
    fi
}

latest_fix_u18() { fix_file_perm "U-18" "/etc/shadow 파일 소유자 및 권한 설정" 000 /etc/shadow; }
latest_fix_u19() { fix_file_perm "U-19" "/etc/hosts 파일 소유자 및 권한 설정" 644 /etc/hosts; }
latest_fix_u20() { fix_file_perm "U-20" "/etc/(x)inetd.conf 파일 소유자 및 권한 설정" 600 /etc/inetd.conf /etc/xinetd.conf; }
latest_fix_u21() { fix_file_perm "U-21" "/etc/(r)syslog.conf 파일 소유자 및 권한 설정" 640 /etc/syslog.conf /etc/rsyslog.conf /etc/syslog-ng/syslog-ng.conf; }
latest_fix_u22() { fix_file_perm "U-22" "/etc/services 파일 소유자 및 권한 설정" 644 /etc/services; }
latest_fix_u23() { latest_manual_fix "U-23" "SUID, SGID, Sticky bit 설정 파일 점검" "Review SUID/SGID files and remove unnecessary bits (chmod -s). Keep unix_chkpwd; PAM authentication needs it."; }

latest_fix_u24() {
    local id="U-24" name="사용자, 시스템 환경변수 파일 소유자 및 권한 설정"
    need_fix "$id" "$name" "fix owner and remove group/other write on shell startup files in user home directories" || return

    local user uid home env_file file owner skipped=""
    while IFS=: read -r user _ uid _ _ home _; do
        [ "$uid" -ge 1000 ] && [ -d "$home" ] || continue
        for env_file in .bashrc .bash_profile .profile .cshrc .login .kshrc .bash_login .zshrc; do
            file="$home/$env_file"
            [ -f "$file" ] || continue
            # 사용자가 만든 심볼릭 링크를 따라가 시스템 파일을 바꾸지 않도록 제외
            if [ -L "$file" ]; then skipped="${skipped}${file} "; continue; fi
            owner=$(stat -c %U "$file")
            if [ "$owner" = "root" ] || [ "$owner" = "$user" ]; then
                [ -n "$(find "$file" -perm /022)" ] || continue
                set_perm "$file" "" go-w || skipped="${skipped}${file} "
            else
                set_perm "$file" "$user" go-w || skipped="${skipped}${file} "
            fi
        done
    done < /etc/passwd

    if [ -z "$skipped" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "Startup file owner/permissions corrected"
    else
        log_fix_result "$id" "$name" "MANUAL" "Symbolic links or unchanged files need review: ${skipped}"
    fi
}

latest_fix_u25() { latest_manual_fix "U-25" "world writable 파일 점검" "Review world writable files and remove unnecessary write permission (chmod o-w)."; }
latest_fix_u26() { latest_manual_fix "U-26" "/dev에 존재하지 않는 device 파일 점검" "Review regular files in /dev and remove unnecessary ones."; }

latest_fix_u27() {
    local id="U-27" name="\$HOME/.rhosts, hosts.equiv 사용 금지"
    need_fix "$id" "$name" "back up and remove /etc/hosts.equiv and .rhosts files in home directories" || return

    local file home failed=""
    while IFS= read -r file; do
        [ -f "$file" ] || continue
        backup_file "$file"
        rm -f "$file" || failed="${failed}${file} "
    done < <(echo /etc/hosts.equiv; cut -d: -f6 /etc/passwd | sort -u | while IFS= read -r home; do echo "$home/.rhosts"; done)
    if [ -z "$failed" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "Removed .rhosts and hosts.equiv files"
    else
        log_fix_result "$id" "$name" "FAILED" "Could not remove: ${failed}"
    fi
}

latest_fix_u28() { latest_manual_fix "U-28" "접속 IP 및 포트 제한" "Allow required IPs/ports first, then enable firewalld. Keep net.ipv4.ip_forward=1 on routers and container hosts."; }
latest_fix_u29() { fix_file_perm "U-29" "hosts.lpd 파일 소유자 및 권한 설정" 600 /etc/hosts.lpd; }

latest_fix_u30() {
    local id="U-30" name="UMASK 설정 관리"
    need_fix "$id" "$name" "raise umask values weaker than 022 in shell profiles and /etc/login.defs to 022" || return

    local file value
    for file in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh; do
        [ -f "$file" ] || continue
        while IFS= read -r value; do
            [ $((8#$value & 8#022)) -eq $((8#022)) ] && continue
            backup_file "$file"
            sed -i -E "s/^([[:space:]]*umask[[:space:]]+)${value}([[:space:];]|$)/\1022\2/" "$file"
        done < <(sed -nE 's/^[[:space:]]*umask[[:space:]]+([0-7]+)([[:space:];].*)?$/\1/p' "$file" | sort -u)
    done
    if ! grep -Eqs '^[[:space:]]*umask[[:space:]]+[0-7]+' /etc/profile; then
        set_line /etc/profile '^[[:space:]]*umask[[:space:]]+[0-7]+' 'umask 022'
    fi
    value=$(awk '$1 == "UMASK" {print $2}' /etc/login.defs | tail -1)
    [[ "$value" =~ ^[0-7]+$ ]] && [ $((8#$value & 8#022)) -eq $((8#022)) ] || set_line /etc/login.defs '^[[:space:]]*UMASK[[:space:]]' 'UMASK 022'

    log_fix_result "$id" "$name" "SUCCESS" "UMASK is 022 or stricter in shell profiles and login.defs"
}

latest_fix_u31() {
    local id="U-31" name="홈디렉토리 소유자 및 권한 설정"
    need_fix "$id" "$name" "remove other write on home directories and fix the owner of directories under /home" || return

    local user uid home review=""
    while IFS=: read -r user _ uid _ _ home _; do
        [ "$uid" -ge 1000 ] && [ "$home" != "/" ] && [ -d "$home" ] || continue
        if [ "$(stat -c %U "$home")" != "$user" ]; then
            # root 소유(SFTP ChrootDirectory 등), 공유 디렉토리, /home 밖의 서비스 디렉토리는 자동 변경하지 않음
            if [[ "$home" == /home/* ]] && [ "$(stat -c %U "$home")" != "root" ] && [ ! -L "$home" ] && [ "$(awk -F: -v h="$home" '$6 == h' /etc/passwd | wc -l)" -eq 1 ]; then
                set_perm "$home" "$user" o-w
            else
                review="${review}${home}(${user}) "
            fi
        elif [ -n "$(find "$home" -maxdepth 0 -perm /002)" ]; then
            set_perm "$home" "" o-w
        fi
    done < /etc/passwd

    if [ -z "$review" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "Home directory owner/permissions corrected"
    else
        log_fix_result "$id" "$name" "MANUAL" "Home directory owner needs review: ${review}"
    fi
}

latest_fix_u32() { latest_manual_fix "U-32" "홈 디렉토리로 지정한 디렉토리의 존재 관리" "Create the missing home directories or remove the accounts."; }
latest_fix_u33() { latest_manual_fix "U-33" "숨겨진 파일 및 디렉토리 검색 및 제거" "Review the reported hidden files and remove unnecessary ones."; }
latest_fix_u34() { fix_services "U-34" "Finger 서비스 비활성화" finger; }

latest_fix_u35() {
    local id="U-35" name="공유 서비스에 대한 익명 접근 제한 설정"
    need_fix "$id" "$name" "set vsftpd anonymous_enable=NO and Samba guest ok = no, then restart active services. NFS anonuid/anongid needs manual review." || return

    local vsftpd_conf="/etc/vsftpd/vsftpd.conf" smb_conf="/etc/samba/smb.conf"
    if [ -f "$vsftpd_conf" ]; then
        set_line "$vsftpd_conf" '^[[:space:]]*anonymous_enable[[:space:]]*=' 'anonymous_enable=NO'
        systemctl try-restart vsftpd >/dev/null 2>&1
    fi
    if grep -Eiqs "$SAMBA_GUEST_REGEX" "$smb_conf"; then
        backup_file "$smb_conf"
        sed -i -E 's/^([[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*)(yes|true|1)/\1no/I' "$smb_conf"
        systemctl try-reload-or-restart smb >/dev/null 2>&1
    fi
    if nfs_exports | grep -Eq "$NFS_ANON_REGEX"; then
        log_fix_result "$id" "$name" "MANUAL" "FTP/Samba anonymous access restricted. Review anonuid/anongid mappings in /etc/exports and /etc/exports.d."
    else
        log_fix_result "$id" "$name" "SUCCESS" "Anonymous access restricted for FTP/Samba"
    fi
}

latest_fix_u36() { fix_services "U-36" "r 계열 서비스 비활성화" rlogin rsh rexec; }

latest_fix_u37() {
    local id="U-37" name="crontab 설정파일 권한 설정 미흡"
    need_fix "$id" "$name" "set cron/at files to root:root with mode 640 or stricter, and crontab/at commands to 750 (removes SUID; regular users can no longer use them)" || return

    local file failed=""
    # cron.hourly/daily/weekly/monthly의 스크립트는 실행 권한이 필요하므로 대상에서 제외
    for file in /etc/crontab /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny /etc/cron.d/* /var/spool/cron/*; do
        [ -f "$file" ] || continue
        backup_file "$file"
        set_perm "$file" root:root u-x,g-wx,o-rwx || failed="${failed}${file} "
    done
    for file in /usr/bin/crontab /usr/bin/at; do
        [ -f "$file" ] || continue
        set_perm "$file" root:root 750 || failed="${failed}${file} "
    done

    if [ -z "$failed" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "Adjusted owner/permission of cron and at files"
    else
        log_fix_result "$id" "$name" "FAILED" "Could not change: ${failed}"
    fi
}

latest_fix_u38() { fix_services "U-38" "DoS 공격에 취약한 서비스 비활성화" "${DOS_SERVICES[@]}"; }
latest_fix_u39() {
    if latest_is_failed "U-39" && [ -n "$(nfs_exports)" ]; then
        latest_manual_fix "U-39" "불필요한 NFS 서비스 비활성화" "NFS exports are configured; confirm no client uses them before disabling nfs-server."
        return
    fi
    fix_services "U-39" "불필요한 NFS 서비스 비활성화" nfs-server
}

latest_fix_u40() {
    local id="U-40" name="NFS 접근 통제"
    need_fix "$id" "$name" "set root owner and mode 644 or stricter on /etc/exports and /etc/exports.d. Exports open to everyone need manual review." || return

    local file
    for file in /etc/exports /etc/exports.d/*.exports; do
        [ -f "$file" ] && set_perm "$file" root:root u-x,go-wx
    done
    if nfs_exports | grep -Eq "$NFS_OPEN_REGEX"; then
        log_fix_result "$id" "$name" "MANUAL" "Exports file permissions corrected. Restrict exports open to everyone to specific hosts, then run exportfs -ra."
    else
        log_fix_result "$id" "$name" "SUCCESS" "Exports file owner/permissions corrected"
    fi
}

latest_fix_u41() {
    if latest_is_failed "U-41" && findmnt -n -t autofs -o TARGET 2>/dev/null | grep -qv '^/proc/'; then
        latest_manual_fix "U-41" "불필요한 automountd 제거" "autofs mount points are in use; confirm they are not needed before disabling autofs."
        return
    fi
    fix_services "U-41" "불필요한 automountd 제거" autofs
}

latest_fix_u42() {
    # rpcbind를 중지하면 의존하는 NIS와 NFSv3도 함께 중단된다
    if latest_is_failed "U-42" && { [ -n "$(findmnt -n -t nfs,nfs4 2>/dev/null)" ] || [ -n "$(nfs_exports)" ] || nis_in_use; }; then
        latest_manual_fix "U-42" "불필요한 RPC 서비스 비활성화" "NFS or NIS is in use and may depend on rpcbind; check the dependency before disabling it."
        return
    fi
    fix_services "U-42" "불필요한 RPC 서비스 비활성화" rpcbind
}

latest_fix_u43() {
    if latest_is_failed "U-43" && nis_in_use; then
        latest_manual_fix "U-43" "NIS, NIS+ 점검" "NIS is in use; migrate accounts to local or SSSD authentication before disabling it."
        return
    fi
    fix_services "U-43" "NIS, NIS+ 점검" ypserv ypbind ypxfrd
}
latest_fix_u44() { fix_services "U-44" "tftp, talk 서비스 비활성화" tftp talk ntalk; }
latest_fix_u45() { latest_manual_fix "U-45" "메일 서비스 버전 점검" "Check the mail server version and apply vendor updates."; }

# sendmail.cf PrivacyOptions에 빠진 옵션 추가
add_sendmail_privacy() {
    local cf="/etc/mail/sendmail.cf" opt
    backup_file "$cf"
    grep -q '^O PrivacyOptions=' "$cf" || set_line "$cf" '^O PrivacyOptions=' 'O PrivacyOptions=authwarnings'
    for opt in "$@"; do
        grep -Eq "^O PrivacyOptions=.*${opt}" "$cf" || sed -i "/^O PrivacyOptions=/ s/[[:space:]]*\$/,${opt}/" "$cf"
    done
    systemctl try-restart sendmail >/dev/null 2>&1
}

latest_fix_u46() {
    local id="U-46" name="일반 사용자의 메일 서비스 실행 방지"
    need_fix "$id" "$name" "remove other-execute from postsuper/exiqgrep and add restrictqrun to sendmail.cf" || return

    local file failed=""
    for file in /usr/sbin/postsuper /usr/sbin/exiqgrep; do
        [ -f "$file" ] || continue
        set_perm "$file" "" o-x || failed="${failed}${file} "
    done
    [ -f /etc/mail/sendmail.cf ] && add_sendmail_privacy restrictqrun
    if [ -z "$failed" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "Mail queue commands restricted. If sendmail.cf is generated from sendmail.mc, update sendmail.mc too."
    else
        log_fix_result "$id" "$name" "FAILED" "Could not change: ${failed}"
    fi
}

latest_fix_u47() {
    local id="U-47" name="스팸 메일 릴레이 제한"
    need_fix "$id" "$name" "set Postfix smtpd_relay_restrictions to reject unauthorized destinations. Sendmail and open mynetworks need manual review." || return

    if [ ! -f /etc/postfix/main.cf ] || postconf -xh mynetworks 2>/dev/null | grep -Eq '(^|[[:space:],])(0\.0\.0\.0/0|\[?::\]?/0)'; then
        log_fix_result "$id" "$name" "MANUAL" "Restrict mail relay to approved hosts (Sendmail access map or Postfix mynetworks)."
        return
    fi
    backup_file /etc/postfix/main.cf
    if postconf -e 'smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination'; then
        systemctl try-reload-or-restart postfix >/dev/null 2>&1
        log_fix_result "$id" "$name" "SUCCESS" "Postfix relay restricted with reject_unauth_destination"
    else
        log_fix_result "$id" "$name" "FAILED" "postconf could not update /etc/postfix/main.cf"
    fi
}

latest_fix_u48() {
    local id="U-48" name="expn, vrfy 명령어 제한"
    need_fix "$id" "$name" "set Postfix disable_vrfy_command=yes and add noexpn/novrfy to sendmail.cf" || return

    if [ -f /etc/postfix/main.cf ]; then
        backup_file /etc/postfix/main.cf
        postconf -e 'disable_vrfy_command = yes' || { log_fix_result "$id" "$name" "FAILED" "postconf could not update /etc/postfix/main.cf"; return; }
        systemctl try-reload-or-restart postfix >/dev/null 2>&1
    fi
    [ -f /etc/mail/sendmail.cf ] && add_sendmail_privacy noexpn novrfy
    log_fix_result "$id" "$name" "SUCCESS" "EXPN/VRFY restricted. If sendmail.cf is generated from sendmail.mc, update sendmail.mc too."
}

latest_fix_u49() { latest_manual_fix "U-49" "DNS 보안 버전 패치" "Check the BIND version and apply vendor updates."; }
latest_fix_u50() { latest_manual_fix "U-50" "DNS Zone Transfer 설정" "Set BIND allow-transfer to none or to the secondary DNS servers, then run named-checkconf and reload named."; }
latest_fix_u51() { latest_manual_fix "U-51" "DNS 서비스의 취약한 동적 업데이트 설정 금지" "Set BIND allow-update to none or restrict it to authenticated/approved hosts."; }

latest_fix_u52() {
    if latest_is_failed "U-52" && ! systemctl is-active --quiet sshd 2>/dev/null; then
        latest_manual_fix "U-52" "Telnet 서비스 비활성화" "sshd is not running; start SSH before disabling Telnet to keep remote access."
        return
    fi
    fix_services "U-52" "Telnet 서비스 비활성화" telnet
}

latest_fix_u53() {
    local id="U-53" name="FTP 서비스 정보 노출 제한"
    need_fix "$id" "$name" "set a vsftpd ftpd_banner without product information. Other FTP servers need manual review." || return

    if [ ! -f /etc/vsftpd/vsftpd.conf ]; then
        log_fix_result "$id" "$name" "MANUAL" "Configure the FTP banner to hide product/version information."
        return
    fi
    set_line /etc/vsftpd/vsftpd.conf '^[[:space:]]*ftpd_banner[[:space:]]*=' 'ftpd_banner=Authorized users only. Unauthorized access is prohibited.'
    systemctl try-restart vsftpd >/dev/null 2>&1
    log_fix_result "$id" "$name" "SUCCESS" "vsftpd banner configured"
}

latest_fix_u54() { fix_services "U-54" "암호화되지 않는 FTP 서비스 비활성화" vsftpd proftpd pure-ftpd; }

latest_fix_u55() {
    local id="U-55" name="FTP 계정 Shell 제한"
    need_fix "$id" "$name" "set the ftp account shell to /sbin/nologin" || return

    backup_file /etc/passwd
    if usermod -s /sbin/nologin ftp >/dev/null 2>&1; then
        log_fix_result "$id" "$name" "SUCCESS" "ftp account shell set to /sbin/nologin"
    else
        log_fix_result "$id" "$name" "FAILED" "Could not change the ftp account shell"
    fi
}

latest_fix_u56() { latest_manual_fix "U-56" "FTP 서비스 접근 제어 설정" "Restrict FTP access by approved users, groups, and source addresses."; }

latest_fix_u57() {
    local id="U-57" name="Ftpusers 파일 설정"
    need_fix "$id" "$name" "add root to the ftpusers files" || return

    local file
    for file in /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.ftpusers; do
        [ -f "$file" ] || continue
        set_line "$file" '^[[:space:]]*#?[[:space:]]*root[[:space:]]*$' 'root'
    done
    log_fix_result "$id" "$name" "SUCCESS" "root blocked in ftpusers"
}

latest_fix_u58() { fix_services "U-58" "불필요한 SNMP 서비스 구동 점검" snmpd; }
latest_fix_u59() { latest_manual_fix "U-59" "안전한 SNMP 버전 사용" "Migrate SNMP to v3 and remove v1/v2 community settings."; }
latest_fix_u60() { latest_manual_fix "U-60" "SNMP Community String 복잡성 설정" "Replace default/weak SNMP community strings with site-approved non-default values of length >= 10, or migrate to SNMPv3. Backup /etc/snmp/snmpd.conf before editing."; }
latest_fix_u61() { latest_manual_fix "U-61" "SNMP Access Control 설정" "Restrict SNMP users/communities to approved managers and views."; }

latest_fix_u62() {
    local id="U-62" name="로그인 시 경고 메시지 설정"
    need_fix "$id" "$name" "write a warning message to /etc/motd, /etc/issue, /etc/issue.net and set the sshd Banner if none is configured" || return

    local file
    for file in /etc/motd /etc/issue /etc/issue.net; do
        backup_file "$file"
        echo "Authorized users only. Unauthorized access is strictly prohibited and may be subject to legal action." > "$file"
    done
    # 이미 지정된 SSH Banner는 유지
    if [ ! -f /etc/ssh/sshd_config ] || ! sshd -T 2>/dev/null | grep -qx 'banner none' || set_sshd_option Banner /etc/issue.net; then
        log_fix_result "$id" "$name" "SUCCESS" "Login warning message configured"
    else
        log_fix_result "$id" "$name" "FAILED" "Warning message files written, but the sshd Banner could not be applied"
    fi
}

latest_fix_u63() {
    local id="U-63" name="sudo 명령어 접근 관리"
    need_fix "$id" "$name" "back up sudoers files, set sudoers ownership to root:root, enforce mode 440 on sudoers files, and flag NOPASSWD rules for manual review." || return

    [ -f /etc/sudoers ] || { log_fix_result "$id" "$name" "FAILED" "/etc/sudoers not found"; return; }
    local files=(/etc/sudoers) file nopasswd=false
    if [ -d /etc/sudoers.d ]; then
        set_perm /etc/sudoers.d root:root go-w
        while IFS= read -r file; do files+=("$file"); done < <(find /etc/sudoers.d -maxdepth 1 -type f ! -name '*~' ! -name '*.bak' 2>/dev/null | sort)
    fi

    for file in "${files[@]}"; do
        backup_file "$file"
        set_perm "$file" root:root 440
        grep -Eq '^[[:space:]]*[^#[:space:]].*NOPASSWD[[:space:]]*:' "$file" && nopasswd=true
    done

    if [ "$nopasswd" = true ]; then
        log_fix_result "$id" "$name" "MANUAL" "sudoers owner/mode remediated; NOPASSWD sudo rules require policy review and manual removal"
    else
        log_fix_result "$id" "$name" "SUCCESS" "sudoers files protected with root ownership and restrictive permissions"
    fi
}

latest_fix_u64() { latest_manual_fix "U-64" "주기적 보안 패치 및 벤더 권고사항 적용" "Review vendor advisories and apply security updates through a controlled change window, for example dnf update --security on Rocky/RHEL systems."; }

latest_fix_u65() {
    local id="U-65" name="NTP 및 시각 동기화 설정"
    need_fix "$id" "$name" "enable and start chronyd with its current time sources" || return

    if systemctl enable --now chronyd >/dev/null 2>&1; then
        log_fix_result "$id" "$name" "SUCCESS" "chronyd enabled with its current time sources"
    else
        log_fix_result "$id" "$name" "MANUAL" "chronyd could not be started. Install chrony and configure approved time sources."
    fi
}

latest_fix_u66() {
    local id="U-66" name="정책에 따른 시스템 로깅 설정"
    need_fix "$id" "$name" "enable and start rsyslog. Missing logging rules need manual review." || return

    if ! systemctl enable --now rsyslog >/dev/null 2>&1; then
        log_fix_result "$id" "$name" "MANUAL" "rsyslog could not be started. Install rsyslog and check its configuration."
    elif ! grep -v '^#' /etc/rsyslog.conf | grep -Eq '\*\.\*|auth|authpriv|daemon|kern|mail'; then
        log_fix_result "$id" "$name" "MANUAL" "rsyslog is running, but /etc/rsyslog.conf has no logging rules. Restore them according to policy."
    else
        log_fix_result "$id" "$name" "SUCCESS" "rsyslog enabled and running"
    fi
}

latest_fix_u67() {
    local id="U-67" name="로그 디렉터리 소유자 및 권한 설정"
    need_fix "$id" "$name" "set /var/log to root:root and remove excess permissions from its top-level log files. Files owned by service accounts need manual review." || return

    local file review
    set_perm /var/log root:root go-w
    # 권한을 빼기만 하므로 640 파일이 644로 완화되지 않는다.
    while IFS= read -r -d '' file; do
        set_perm "$file" "" u-x,go-wx
    done < <(find /var/log -maxdepth 1 -type f \( -perm /002 -o \( -perm /133 ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog*' \) \) -print0 2>/dev/null)
    review=$(find /var/log -maxdepth 1 -type f ! -user root -print 2>/dev/null | tr '\n' ' ')

    if [ -z "$review" ]; then
        log_fix_result "$id" "$name" "SUCCESS" "Log directory owner/permissions corrected"
    else
        log_fix_result "$id" "$name" "MANUAL" "Permissions corrected. Files owned by service accounts need review (changing the owner can stop logging): ${review}"
    fi
}

#===============================================================================
# 메인 실행 로직
#===============================================================================

main() {
    # 파라미터 파싱 (--version, --help는 여기서 처리)
    parse_args "$@"

    # -f로 지정한 파일이 없으면 다른 결과로 조치하지 않고 중단
    if [ -n "$CHECK_RESULT_FILE" ] && [ ! -f "$CHECK_RESULT_FILE" ]; then
        echo -e "${RED}[ERROR] Check result file not found: $CHECK_RESULT_FILE${NC}"
        exit 1
    fi
    [ -n "$CHECK_RESULT_FILE" ] || CHECK_RESULT_FILE=$(find_check_result)

    if [ "$QUIET" != true ]; then
        echo -e "${BLUE}================================================================================${NC}"
        echo -e "${BLUE}Rocky Linux 8.10/9.x Security Vulnerability Auto-Remediation Script${NC}"
        echo -e "${BLUE}================================================================================${NC}"
        echo ""
    fi

    if [ "$DRY_RUN" = true ] && [ -n "$CHECK_RESULT_FILE" ] && [ -f "$CHECK_RESULT_FILE" ]; then
        [ "$QUIET" = true ] || echo -e "${BLUE}[DRY-RUN] Using provided result file without OS/root preflight.${NC}"
    else
        # Root 권한 확인
        check_root

        # 운영체제 환경 확인
        check_os_environment

        # OS 기능 감지
        detect_os_capabilities
    fi

    # 백업 디렉토리 생성
    create_backup_dir

    # 점검 결과 파일이 없으면 점검 스크립트 실행
    if [ -z "$CHECK_RESULT_FILE" ] || [ ! -f "$CHECK_RESULT_FILE" ]; then
        [ "$QUIET" = true ] || echo -e "${YELLOW}[INFO] No check result file for this host. Running vulnerability check first...${NC}"

        if [ ! -f "$CHECK_SCRIPT" ]; then
            echo -e "${RED}[ERROR] Check script not found: $CHECK_SCRIPT${NC}"
            exit 1
        fi

        # 점검 스크립트 실행
        check_args=()
        [ "$QUIET" = true ] && check_args+=(--quiet)
        [ "$NO_COLOR" = true ] && check_args+=(--no-color)
        bash "$CHECK_SCRIPT" "${check_args[@]}"
        CHECK_RESULT_FILE=$(find_check_result)

        if [ ! -f "$CHECK_RESULT_FILE" ]; then
            echo -e "${RED}[ERROR] Failed to create check result file${NC}"
            exit 1
        fi

        if [ "$QUIET" != true ]; then
            echo -e "${GREEN}[SUCCESS] Vulnerability check completed: $CHECK_RESULT_FILE${NC}"
            echo ""
        fi
    else
        if [ "$QUIET" != true ]; then
            echo -e "${BLUE}[INFO] Using existing check result file: $CHECK_RESULT_FILE ($(date -r "$CHECK_RESULT_FILE" '+%Y-%m-%d %H:%M:%S'))${NC}"
            echo ""
        fi
    fi

    # v26.05.01 이전 결과는 항목 번호의 의미가 달라 잘못된 조치로 이어지므로 거부
    if grep -Eq '^\[U-(68|69|70|71|72|73|74)\]' "$CHECK_RESULT_FILE"; then
        echo -e "${RED}[ERROR] $CHECK_RESULT_FILE uses the old item numbering. Run linux_vuln_check.sh again.${NC}"
        exit 1
    fi

    # 중단된 점검 결과에는 빠진 항목이 있어 취약한 항목을 건너뛰게 되므로 거부
    if ! grep -q '^Assessment Completed:' "$CHECK_RESULT_FILE"; then
        echo -e "${RED}[ERROR] $CHECK_RESULT_FILE is incomplete (the check did not finish). Run linux_vuln_check.sh again.${NC}"
        exit 1
    fi

    # 조치 결과 파일 초기화
    init_fix_result_file

    if [ "$QUIET" != true ]; then
        echo -e "${BLUE}[INFO] Starting vulnerability remediation...${NC}"
        echo ""
    fi

    # 최신 2026 UNIX/Linux 기준 모든 조치 함수 실행 (U-01 ~ U-67)
    latest_fix_u01
    latest_fix_u02
    latest_fix_u03
    latest_fix_u04
    latest_fix_u05
    latest_fix_u06
    latest_fix_u07
    latest_fix_u08
    latest_fix_u09
    latest_fix_u10
    latest_fix_u11
    latest_fix_u12
    latest_fix_u13
    latest_fix_u14
    latest_fix_u15
    latest_fix_u16
    latest_fix_u17
    latest_fix_u18
    latest_fix_u19
    latest_fix_u20
    latest_fix_u21
    latest_fix_u22
    latest_fix_u23
    latest_fix_u24
    latest_fix_u25
    latest_fix_u26
    latest_fix_u27
    latest_fix_u28
    latest_fix_u29
    latest_fix_u30
    latest_fix_u31
    latest_fix_u32
    latest_fix_u33
    latest_fix_u34
    latest_fix_u35
    latest_fix_u36
    latest_fix_u37
    latest_fix_u38
    latest_fix_u39
    latest_fix_u40
    latest_fix_u41
    latest_fix_u42
    latest_fix_u43
    latest_fix_u44
    latest_fix_u45
    latest_fix_u46
    latest_fix_u47
    latest_fix_u48
    latest_fix_u49
    latest_fix_u50
    latest_fix_u51
    latest_fix_u52
    latest_fix_u53
    latest_fix_u54
    latest_fix_u55
    latest_fix_u56
    latest_fix_u57
    latest_fix_u58
    latest_fix_u59
    latest_fix_u60
    latest_fix_u61
    latest_fix_u62
    latest_fix_u63
    latest_fix_u64
    latest_fix_u65
    latest_fix_u66
    latest_fix_u67

    # 최종 통계 출력
    if [ "$QUIET" != true ]; then
        echo ""
        echo -e "${BLUE}================================================================================${NC}"
        echo -e "${BLUE}Remediation Summary${NC}"
        echo -e "${BLUE}================================================================================${NC}"
        echo -e "Total fixes attempted: ${TOTAL_FIXES}"
        echo -e "${GREEN}Successful fixes: ${SUCCESS_FIXES}${NC}"
        echo -e "${RED}Failed fixes: ${FAILED_FIXES}${NC}"
        echo -e "${YELLOW}Skipped fixes: ${SKIPPED_FIXES}${NC}"
        echo -e "${BLUE}Planned fixes: ${PLANNED_FIXES}${NC}"
        echo -e "${YELLOW}Manual fixes: ${MANUAL_FIXES}${NC}"
        echo -e "${BLUE}================================================================================${NC}"
        echo ""
        echo -e "${BLUE}[INFO] Remediation result saved to: $FIX_RESULT_FILE${NC}"
        echo -e "${BLUE}[INFO] Backup files saved to: $BACKUP_DIR${NC}"
        echo ""
    fi

    # 최종 통계를 결과 파일에도 기록
    {
        echo ""
        echo "================================================================================"
        echo "Remediation Summary"
        echo "================================================================================"
        echo "Total fixes attempted: ${TOTAL_FIXES}"
        echo "Successful fixes: ${SUCCESS_FIXES}"
        echo "Failed fixes: ${FAILED_FIXES}"
        echo "Skipped fixes: ${SKIPPED_FIXES}"
        echo "Planned fixes: ${PLANNED_FIXES}"
        echo "Manual fixes: ${MANUAL_FIXES}"
        echo "================================================================================"
    } >> "$FIX_RESULT_FILE"
}

# 메인 함수 실행
main "$@"
