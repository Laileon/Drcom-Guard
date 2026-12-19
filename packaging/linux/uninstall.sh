#!/bin/sh
# 移除 Linux 程序和调度入口，按需清除本地数据。
set -eu
destdir=
purge=no
dry_run=no

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --purge) purge=yes ;;
        --dry-run) dry_run=yes ;;
        --destdir)
            [ "$#" -ge 2 ] && [ -n "$2" ] || fail '需要 --destdir 路径 / Missing --destdir path'
            destdir=$2
            shift ;;
        --help)
            printf '%s\n' '用法 / Usage: uninstall.sh [--purge] [--dry-run] [--destdir DIR]'
            exit 0 ;;
        *) fail '未知卸载选项，使用 --help 查看用法 / Unknown option; see --help';;
    esac
    shift
done
if [ -n "$destdir" ]; then
    destdir=$(realpath -m -- "$destdir")
    [ "$destdir" != / ] || fail '--destdir 必须指向独立的暂存目录 / Use a separate staging directory'
fi

unit_dir=$destdir/etc/systemd/system
config_dir=$destdir/etc/drcom-guard
state_dir=$destdir/var/lib/drcom-guard
log_dir=$destdir/var/log/drcom-guard
lib_dir=$destdir/usr/local/lib/drcom-guard
wrapper=$destdir/usr/local/bin/drcom-guard

if [ "$dry_run" = yes ]; then
    printf '移除文件 / Remove units from %s, wrapper %s and program %s.\n' "$unit_dir" "$wrapper" "$lib_dir"
    if [ -z "$destdir" ]; then
        printf '%s\n' '停用旧调度 / If systemd is running, disable the timer and stop the service first.'
    fi
    if [ "$purge" = yes ]; then
        printf '清除默认位置 / Purge %s, %s and %s.\n' "$config_dir" "$state_dir" "$log_dir"
    fi
    exit 0
fi
if [ -z "$destdir" ] && [ "$(id -u)" != 0 ]; then
    fail '系统卸载需要 root / Use sudo for a system uninstall'
fi

systemd=no
if [ -z "$destdir" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemd=yes
    if [ -f "$unit_dir/drcom-guard.timer" ]; then
        systemctl disable --now drcom-guard.timer
    fi
    if [ -f "$unit_dir/drcom-guard.service" ]; then
        systemctl stop drcom-guard.service
    fi
fi

rm -f -- "$unit_dir/drcom-guard.timer" "$unit_dir/drcom-guard.service" "$wrapper"
rm -rf -- "$lib_dir"
if [ "$systemd" = yes ]; then
    systemctl daemon-reload
fi
if [ "$purge" = yes ]; then
    rm -rf -- "$config_dir" "$state_dir" "$log_dir"
fi
printf '%s\n' '卸载完成。/ Uninstall complete.'
