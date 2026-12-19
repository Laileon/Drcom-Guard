#!/bin/sh
# 在 Linux 安装 drcom-guard，只准备 Linux 安装文件。
set +x
set -eu
umask 077

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

need_value() {
    [ "$#" -ge 2 ] && [ -n "$2" ] || fail "选项缺少值 / Missing option value: $1"
}

portal_host=
interface=
interface_set=no
suffix=
suffix_set=no
password_file=
config_file=
destdir=
dry_run=no
systemd=yes

while [ "$#" -gt 0 ]; do
    case "$1" in
        --portal-host) need_value "$@"; portal_host=$2; shift ;;
        --interface) [ "$#" -ge 2 ] || fail '缺少网卡值 / Missing interface'; interface=$2; interface_set=yes; shift ;;
        --account-suffix) [ "$#" -ge 2 ] || fail '缺少后缀值 / Missing account suffix'; suffix=$2; suffix_set=yes; shift ;;
        --password-file) need_value "$@"; password_file=$2; shift ;;
        --config-file) need_value "$@"; config_file=$2; shift ;;
        --destdir) need_value "$@"; destdir=$2; shift ;;
        --dry-run) dry_run=yes ;;
        --no-systemd) systemd=no ;;
        --help)
            printf '%s\n' '用法 / Usage: install.sh [--portal-host HOST] [--interface IFACE] [--account-suffix SUFFIX]' \
                '        [--password-file PATH] [--dry-run] [--destdir DIR] [--no-systemd]' \
                '        install.sh --config-file PATH --password-file PATH [--destdir DIR] [--no-systemd]'
            exit 0 ;;
        *) fail '未知安装选项，使用 --help 查看用法 / Unknown option; see --help';;
    esac
    shift
done

if [ -n "$config_file" ]; then
    [ -z "$portal_host" ] && [ "$interface_set" = no ] && [ "$suffix_set" = no ] && [ -n "$password_file" ] ||
        fail '--config-file 须与 --password-file 一起用 / Use --config-file with --password-file only'
fi

if [ -n "$destdir" ]; then
    destdir=$(realpath -m -- "$destdir")
    [ "$destdir" != / ] || fail '--destdir 必须指向独立的暂存目录 / Use a separate staging directory'
    systemd=no
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
package_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
source_dir=$package_root/src
if [ ! -d "$source_dir/drcom_guard" ]; then
    source_dir=$package_root
fi
config_dir=$destdir/etc/drcom-guard
state_dir=$destdir/var/lib/drcom-guard
log_dir=$destdir/var/log/drcom-guard
lib_dir=$destdir/usr/local/lib/drcom-guard
bin_dir=$destdir/usr/local/bin
unit_dir=$destdir/etc/systemd/system

if [ "$dry_run" = yes ]; then
    printf '检查与备份 / Validate Python and config, back up existing files under %s.\n' "$config_dir"
    printf '安装程序与入口 / Install program and entry point under %s and %s. 写入配置与凭据 / Write config and 0600 credentials.\n' "$lib_dir" "$bin_dir"
    printf '创建私有目录并写单元 / Create 0700 directories %s and %s and place units under %s.\n' "$state_dir" "$log_dir" "$unit_dir"
    if [ -z "$destdir" ]; then
        printf '%s\n' '系统用户 / Create the drcom-guard system user if absent.'
        printf '调整属主 / chown %s, %s and %s to drcom-guard.\n' "$state_dir" "$log_dir" "$config_dir/credentials.env"
    else
        printf '%s\n' '暂存跳过账号创建与属主迁移 / DESTDIR skips system user creation and chown.'
    fi
    printf '%s\n' '安装只写文件，登录与启用 timer 分开执行。 / Files only; login and timer activation are separate.'
    exit 0
fi

command -v python3 >/dev/null 2>&1 || fail '需要 Python 3.10 或更新版本 / Python 3.10 or later required'
python3 -B -c 'import sys; sys.exit(sys.platform != "linux" or sys.version_info < (3, 10))' ||
    fail '需要 Linux 和 Python 3.10 或更新版本 / Linux and Python 3.10 or later required'
# 厂商可能回移植非 root 网卡绑定，版本号只能用来提示排查。
if python3 -I -B -c '
import re
import sys

release = re.match(r"([0-9]+)\.([0-9]+)", sys.argv[1])
sys.exit(not release or tuple(map(int, release.groups())) >= (5, 7))
' "$(uname -r)"; then
    printf '%s\n' '内核早于 5.7，专用用户可能无法绑定网卡。请查看失败手册。 / Linux kernel older than 5.7: the service user may be unable to bind the interface. See troubleshooting.' >&2
fi
if [ -z "$destdir" ]; then
    /usr/bin/python3 -B -c 'import sys; sys.exit(sys.version_info < (3, 10))' ||
        fail '系统入口需要 Python 3.10 或更新版本 / /usr/bin/python3 must be 3.10 or later'
fi
if [ -z "$destdir" ] && [ "$(id -u)" != 0 ]; then
    fail '系统安装需要 root / Use sudo for a system install'
fi
if [ "$systemd" = yes ]; then
    command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] &&
        systemctl show --property=Version --value >/dev/null 2>&1 ||
        fail '需要运行中的 systemd / Running systemd required. 仅落文件 / Files only: sudo ./packaging/linux/install.sh --no-systemd --portal-host HOST --password-file PATH'
fi

if [ -z "$password_file" ]; then
    [ -t 0 ] || fail '非交互安装需要 --password-file / Noninteractive installation requires --password-file'
    if [ -z "$portal_host" ]; then
        printf '官方核实的门户主机（必填） / Officially verified portal host (required): '
        IFS= read -r portal_host || fail '无法读取门户主机 / Cannot read portal host'
    fi
    if [ "$interface_set" = no ]; then
        route=$(PYTHONPATH="$source_dir" python3 -B - <<'PY'
from drcom_guard.platforms import LinuxPlatform

routes = LinuxPlatform().default_interfaces()
print(routes[0] if routes else "")
PY
        )
        printf '网卡（留空自动） / Interface (blank for default %s): ' "${route:-无}"
        IFS= read -r interface || fail '无法读取网卡 / Cannot read interface'
        # 留空由每次运行重新读取默认路由，接口变化时无需改配置。
    fi
    if [ "$suffix_set" = no ]; then
        printf '运营商后缀（可留空） / Account suffix (optional): '
        IFS= read -r suffix || fail '无法读取运营商后缀 / Cannot read account suffix'
    fi
fi
[ -n "$portal_host" ] || [ -n "$config_file" ] || fail '需要核实门户主机并提供 --portal-host / Provide a verified --portal-host'

stage=
target_stage=
backup=
upgrade_state=
tty_settings=
cleanup() {
    result=$?
    if [ "$result" != 0 ] && [ -n "$upgrade_state" ]; then
        printf '升级失败 / Upgrade failed. %s\n' "$upgrade_state" >&2
        printf '备份 / Backup: %s\n' "${backup:-未创建 / not created}" >&2
        printf '%s\n' '按 README 恢复备份和原版本文件，复核后由用户决定是否重启旧 timer。 / Restore the backup and previous files as documented before deciding whether to restart the old timer.' >&2
    fi
    if [ -n "$tty_settings" ]; then
        stty "$tty_settings" < /dev/tty
    fi
    [ -z "$stage" ] || rm -rf -- "$stage"
    [ -z "$target_stage" ] || rm -rf -- "$target_stage"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
stage=$(mktemp -d "${TMPDIR:-/tmp}/drcom-guard-install.XXXXXXXX")
PYTHONPATH="$source_dir" python3 -B - "$stage/config.env" "$portal_host" "$interface" "$suffix" "$config_file" <<'PY'
import re
import sys
from pathlib import Path
from drcom_guard.config import CONFIG_VERSION, ConfigError, config_from_values, read_env
from drcom_guard.probe import validate_readonly_probes

values = dict(zip(("PORTAL_HOST", "INTERFACE", "ACCOUNT_SUFFIX"), sys.argv[2:5]))
values.update(PROFILE="drcom-eportal", CONFIG_VERSION=str(CONFIG_VERSION), HTTP_RISK_ACCEPTED="no")
try:
    if sys.argv[5]:
        values = read_env(Path(sys.argv[5]))
        validate_readonly_probes(config_from_values(values))
    for key, value in values.items():
        if re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", value):
            raise ConfigError(f"invalid_{key}")
    config_from_values(values)
except ConfigError as error:
    sys.exit(str(error))
Path(sys.argv[1]).write_text("".join(f'{key}="{value}"\n' for key, value in values.items()), encoding="utf-8")
PY

if [ -n "$password_file" ]; then
    python3 -B - "$password_file" "$stage/credentials.env" <<'PY'
import os
import stat
import sys

try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError
        contents = source.read(4097)
    if len(contents) > 4096:
        raise ValueError
    with open(sys.argv[2], "xb") as target:
        target.write(contents)
except (OSError, ValueError):
    sys.exit("凭据必须为 0600 普通文件，至多 4096 字节 / Credentials must be a 0600 regular file of at most 4096 bytes")
PY
else
    # 清除继承属性，确保读取的账号与密码仅留在当前 shell 内存。
    unset campus_user campus_password
    printf '校园网账号 / Campus account: '
    IFS= read -r campus_user || fail '无法读取账号 / Cannot read campus account'
    tty_settings=$(stty -g < /dev/tty)
    stty -echo < /dev/tty
    printf '校园网密码 / Campus password: '
    IFS= read -r campus_password < /dev/tty || fail '无法读取密码 / Cannot read password'
    stty "$tty_settings" < /dev/tty
    tty_settings=
    printf '\n'
    printf 'CAMPUS_USER="%s"\nCAMPUS_PASS="%s"\n' "$campus_user" "$campus_password" > "$stage/credentials.env"
    unset campus_user campus_password
fi

PYTHONPATH="$source_dir" python3 -B - "$stage" <<'PY'
import sys
from pathlib import Path
from drcom_guard.config import ConfigError, load_credentials

stage = Path(sys.argv[1])
try:
    load_credentials(stage / "credentials.env")
except ConfigError as error:
    sys.exit(str(error))
PY

# 先完成验证和备份，避免错误输入覆盖原配置或打断正在工作的调度。
install -d -m 0755 -- "$config_dir"
if [ -e "$config_dir/config.env" ] || [ -L "$config_dir/config.env" ] ||
    [ -e "$config_dir/credentials.env" ] || [ -L "$config_dir/credentials.env" ]; then
    upgrade_state='未操作旧单元 / Old units were not changed.'
    if [ -z "$destdir" ] && [ -d /run/systemd/system ]; then
        command -v systemctl >/dev/null 2>&1 || fail '无法检查旧调度 / Cannot inspect existing units'
        for unit in drcom-guard.timer drcom-guard.service; do
            unit_state=$(systemctl show --property=ActiveState --value "$unit")
            [ "$unit_state" = inactive ] || fail '升级前请先停用旧 timer 和 service / Stop the old timer and service before upgrading'
        done
        timer_state=$(systemctl show --property=UnitFileState --value drcom-guard.timer)
        case "$timer_state" in
            disabled|masked|'') ;;
            *) fail '升级前请先禁用旧 timer / Disable the old timer before upgrading';;
        esac
        upgrade_state='已核对旧单元停止、timer 未启用 / Old units are inactive and the timer is disabled.'
    elif [ -n "$destdir" ]; then
        upgrade_state='暂存模式，未调用 systemd / Staging mode, systemd untouched.'
    else
        upgrade_state='未检测到运行中的 systemd / No running systemd detected.'
    fi
    backup=$(mktemp -d "$config_dir/backup-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")
    for name in config.env credentials.env; do
        existing=$config_dir/$name
        if [ -e "$existing" ] || [ -L "$existing" ]; then
            [ -f "$existing" ] && [ ! -L "$existing" ] || fail '现有配置或凭据并非普通文件 / Existing config or credentials must be regular files'
            install -m 0600 -- "$existing" "$backup/$name"
        fi
    done
    printf '备份位置 / Backup path: %s\n' "$backup"
fi

if [ -z "$destdir" ]; then
    if ! id drcom-guard >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --shell /usr/sbin/nologin drcom-guard
    fi
    [ "$(id -u drcom-guard)" != 0 ] || fail '专用账号必须非 root / A non-root service account is required'
fi

install -d -m 0700 -- "$state_dir" "$log_dir"
install -d -m 0755 -- "$bin_dir" "$unit_dir" "$lib_dir/drcom_guard/profiles"
if [ "$source_dir" != "$lib_dir" ]; then
    install -m 0644 -- "$source_dir"/drcom_guard/*.py "$lib_dir/drcom_guard/"
    install -m 0644 -- "$source_dir"/drcom_guard/profiles/*.json "$lib_dir/drcom_guard/profiles/"
    install -d -m 0755 -- "$lib_dir/packaging/linux"
    install -m 0644 -- "$script_dir"/install.sh "$script_dir"/enable-timer.sh \
        "$script_dir"/drcom-guard.service "$script_dir"/drcom-guard.timer "$lib_dir/packaging/linux/"
fi
install -m 0644 -- "$script_dir/drcom-guard.service" "$script_dir/drcom-guard.timer" "$unit_dir/"
cat > "$stage/drcom-guard" <<'WRAPPER'
#!/bin/sh
# 从固定安装目录启动 Python 入口。
exec /usr/bin/python3 -I -B -c 'import sys; sys.path.insert(0, "/usr/local/lib/drcom-guard"); from drcom_guard.cli import main; sys.exit(main())' "$@"
WRAPPER
install -m 0755 -- "$stage/drcom-guard" "$bin_dir/drcom-guard"
target_stage=$(mktemp -d "$config_dir/.install.XXXXXXXX")
install -m 0644 -- "$stage/config.env" "$target_stage/config.env"
install -m 0600 -- "$stage/credentials.env" "$target_stage/credentials.env"
if [ -z "$destdir" ]; then
    chown drcom-guard:drcom-guard -- "$target_stage/credentials.env"
    chown -hRP drcom-guard:drcom-guard -- "$state_dir" "$log_dir"
fi
/usr/bin/python3 -I -B - "$target_stage" "$config_dir" <<'PY'
import os
from pathlib import Path
import sys

stage, directory = map(Path, sys.argv[1:])
names = ("config.env", "credentials.env")
previous = {}
committed = []
try:
    # 保留原文件的属主和模式，第二次替换失败时能完整恢复第一份。
    for name in names:
        saved = stage / (name + ".previous")
        try:
            os.link(directory / name, saved, follow_symlinks=False)
        except FileNotFoundError:
            saved = None
        previous[name] = saved
    for name in names:
        os.replace(stage / name, directory / name)
        committed.append(name)
except OSError:
    for name in reversed(committed):
        if previous[name] is None:
            (directory / name).unlink()
        else:
            os.replace(previous[name], directory / name)
    sys.exit("配置与凭据写入失败 / Configuration and credentials could not be written")
PY

if [ -z "$config_file" ]; then
    printf '%s\n' '文件安装完成。请按 README 分别验证和启用调度。 / Files installed. See the README for separate verification and timer activation.'
fi
