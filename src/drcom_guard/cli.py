"""分派诊断、单轮认证、状态查询与证据导出命令。"""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass, replace
import ipaddress
import json
from pathlib import Path
import shlex
import signal
import sys
import threading
import time

from .config import ConfigError, DEFAULT_CONFIG, DEFAULT_CREDENTIALS, load_config, load_credentials
from .evidence import export_bundle
from .platforms import LinuxPlatform, PlatformError
from .portal import OFFLINE, Portal, mac_hex
from .probe import probe, validate_readonly_probes
from .state import (FAILURE_LIMIT, MIGRATION, PROBE_LABELS, RESULT_CODES, TRIGGER_SOURCES, Attempts, LockBusy,
                    Recorder, Retry, State, StateError, Summary, utc_time)
from .transport import HTTPTransport

RUN_TIMEOUT = 145


class RunTimedOut(Exception):
    """中断已经达到整轮上限的工作。"""


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        # argparse 默认会将未识别的 argv 内容原样写入 stderr。
        self.exit(24, "drcom-guard: invalid_arguments · 参数无效 / Invalid arguments\n")


@dataclass
class Progress:
    retry: Retry = Retry()
    submitted: int = 0
    warning: str | None = None
    detail: str | None = None
    attempts: Attempts | None = None
    trigger_source: str = "manual"

    def summary(self, clock, result, verdict):
        now = clock()
        return Summary(utc_time(now), result, verdict, self.submitted, self.retry.remaining(now), self.warning,
                       self.detail, trigger_source=self.trigger_source)


def safe_label(error, fallback):
    if error.args and isinstance(error.args[0], str) and error.args[0] in PROBE_LABELS:
        return error.args[0]
    return fallback


@contextmanager
def runtime_alarm(seconds):
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "setitimer"):
        yield
        return

    def expire(_signal, _frame):
        raise RunTimedOut

    # 绝对截止检查也用于测试。信号负责打断 Linux 入口里的阻塞文件操作和等待。
    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def run_round(args, config, platform, state, recorder, progress, transport_factory, clock, sleep, check_time):
    network = platform.network(config.interface)
    check_time()
    if not network.default_route or not network.ipv4:
        return "network_not_ready", "interface_route_mismatch" if network.route_mismatch else "not_probed"
    try:
        ipv4 = str(ipaddress.IPv4Address(network.ipv4))
    except ValueError:
        return "config_error", "invalid_interface_ipv4"
    progress.retry = state.retry()
    retry_active = progress.retry.remaining(clock()) > 0
    mac = mac_hex(network.mac) if not args.dry_run else None
    stopped = state.stop()
    credentials = None
    credential_error = None
    # 普通运行用凭据过滤回显，试跑可在用户填写凭据前核验离线判定。
    if not args.dry_run:
        try:
            credentials = load_credentials(args.credentials or DEFAULT_CREDENTIALS)
        except ConfigError as error:
            credential_error = safe_label(error, "invalid_credentials_file")
    if credentials is not None and credentials.legacy_names:
        progress.warning = MIGRATION
        if recorder is not None:
            recorder.record("configuration", {"warning": MIGRATION})
    transport = transport_factory(ipv4, config.connect_timeout, config.request_timeout, interface=network.interface)
    portal = Portal(config, credentials, network, transport, recorder)
    network_meta = {
        "ipv4_present": True, "mac_present": mac is not None, "default_route": network.default_route,
    }
    if recorder is not None:
        recorder.record("network", network_meta)
    diagnosis = portal.diagnose()
    check_time()
    verdict = diagnosis.verdict
    if verdict == "online":
        if not args.dry_run and not (retry_active and progress.retry.reason == "flapping"):
            state.write_retry(Retry())
            progress.retry = Retry()
        return "online", verdict
    if stopped:
        return "stopped", verdict
    if verdict not in OFFLINE:
        if not retry_active and not args.dry_run:
            paused = progress.retry.pause(clock())
            state.write_retry(paused)
            progress.retry = paused
        progress.detail = diagnosis.detail
        return "uncertain", verdict
    if retry_active:
        progress.detail = progress.retry.reason
        return "login_deferred", verdict
    attempts = state.attempts()
    if attempts.consecutive_failures() >= FAILURE_LIMIT:
        progress.detail = "stop_repeated_failures"
        if not args.dry_run:
            state.write_stop(progress.detail, clock())
            recorder.record("protection", {"reason": progress.detail})
        return "stopped", verdict
    if args.dry_run:
        return "dry_run_offline", verdict
    if not config.http_risk_accepted:
        return "config_error", "http_risk_unconfirmed"
    if not args.yes:
        return "config_error", "confirmation_required"
    if credential_error is not None:
        return "config_error", credential_error
    if mac is None:
        return "config_error", "invalid_interface_mac"

    recorder.start_evidence(clock())
    portal.capture(diagnosis, network_meta)
    check_time()
    if platform.network(config.interface) != network:
        return "uncertain", "network_changed"
    verified = portal.diagnose()
    check_time()
    if platform.network(config.interface) != network or verified.verdict == "online":
        return "uncertain", "network_changed"
    if verified.verdict not in OFFLINE:
        progress.detail = verified.detail
        return "uncertain", "uncertain"
    # 将退避持久化放在唯一密码提交点之前，进程被打断后下一轮仍受约束。
    advanced = progress.retry.advance(clock())
    state.write_retry(advanced)
    progress.retry = advanced
    progress.attempts = attempts.start(clock())
    state.write_attempts(progress.attempts)
    check_time()
    progress.submitted = 1
    try:
        outcome, metadata = portal.login()
    except (OSError, ValueError, RecursionError):
        return "login_failed", verdict
    if metadata["transport_error"] == "route_unverified":
        # 如果最后一个套接字绑定失败，HTTP 请求尚未写出，不能算作提交。
        progress.submitted = 0
        state.write_attempts(attempts)
        progress.detail = "route_unverified"
        return "uncertain", "route_unverified"
    if outcome in {"stop_password", "stop_account"}:
        state.write_stop(outcome, clock())
        progress.detail = outcome
        recorder.record("protection", {"reason": outcome})
    try:
        recorder.record("login", metadata)
        recorder.save("login.json", metadata)
        check_time()
        sleep(config.settle_seconds)
        check_time()
        confirmed = portal.recheck()
        check_time()
    except (OSError, ValueError, RecursionError):
        return ("authenticated_unreachable" if outcome == "result_success" else "login_failed"), verdict
    if outcome == "result_success" and confirmed:
        progress.attempts = progress.attempts.confirm()
        if progress.attempts.recent_successes(clock(), config.flap_window) >= config.flap_threshold:
            progress.retry = progress.retry.flap(clock())
            state.write_retry(progress.retry)
            state.write_attempts(progress.attempts)
            progress.detail = "flapping"
            recorder.record("protection", {"reason": "flapping", "remaining_seconds": progress.retry.remaining(clock()),
                                           "message": "短期反复掉线并重登，暂停提交 / Repeated reconnects; login paused"})
        else:
            state.write_attempts(progress.attempts)
            progress.retry = Retry()
            state.write_retry(progress.retry)
        return "login_success", verdict
    if outcome == "result_success":
        return "authenticated_unreachable", verdict
    return "login_failed", verdict


def execute_run(args, platform, transport_factory, clock, monotonic, sleep, runtime_limit):
    progress = Progress(trigger_source=args.trigger_source)
    end = monotonic() + runtime_limit

    def check_time():
        if monotonic() >= end:
            raise RunTimedOut

    def timeout_summary():
        return progress.summary(clock, "config_error", "runtime_timeout")

    try:
        with runtime_alarm(runtime_limit):
            config = load_config(args.config or DEFAULT_CONFIG)
            validate_readonly_probes(config)
            state = State(args.state_dir or config.state_dir or platform.config_state_dir)
            if args.dry_run:
                # 试跑与提交无关，因此连创建锁文件和准备日志都跳过。
                result, verdict = run_round(args, config, platform, state, None, progress,
                                            transport_factory, clock, sleep, check_time)
                check_time()
                return progress.summary(clock, result, verdict)
            with state.lock():
                recorder = Recorder(args.log_dir or config.log_dir or platform.config_log_dir, clock())
                ready = False
                try:
                    recorder.prepare()
                    ready = True
                    result, verdict = run_round(args, config, platform, state, recorder, progress,
                                                transport_factory, clock, sleep, check_time)
                    check_time()
                    summary = progress.summary(clock, result, verdict)
                except RunTimedOut:
                    summary = timeout_summary()
                except (ConfigError, StateError, PlatformError) as error:
                    summary = progress.summary(clock, "config_error", safe_label(error, "state_io"))
                except (OSError, ValueError, RecursionError):
                    summary = progress.summary(clock, "config_error", "diagnostics_io")
                try:
                    if ready:
                        if (progress.submitted and progress.attempts.consecutive_failures() >= FAILURE_LIMIT
                                and state.stop() is None):
                            state.write_stop("stop_repeated_failures", clock())
                            progress.detail = "stop_repeated_failures"
                            recorder.record("protection", {"reason": progress.detail})
                            summary = progress.summary(clock, summary.result, summary.probe)
                        recorder.append(summary.line())
                    if summary.result in {"online", "login_success"}:
                        # 核验与摘要使用同一份内存配置，避免把途中改写的配置记成已核验。
                        summary = replace(summary, config_fingerprint=config.fingerprint())
                    state.write_summary(summary)
                    if summary.result == "login_success":
                        # 后续在线轮次会覆盖摘要，只有门户接受且复探通过才更新验登记录。
                        state.write_login_verification(summary.time, summary.config_fingerprint)
                except (OSError, ValueError):
                    summary = progress.summary(clock, "config_error", "state_io")
                return summary
    except RunTimedOut:
        return timeout_summary()
    except LockBusy:
        return progress.summary(clock, "already_running", "skipped")
    except (ConfigError, StateError, OSError, ValueError) as error:
        return progress.summary(clock, "config_error", safe_label(error, "state_io"))


def optional_config(path):
    if path is None and DEFAULT_CONFIG.exists():
        path = DEFAULT_CONFIG
    return load_config(path) if path is not None else None


def status(args, platform, clock, output):
    config = optional_config(args.config)
    directory = args.state_dir or (config.state_dir if config else None) or platform.config_state_dir
    data, summary = State(directory).snapshot(clock(), config=config)
    stopped = data["stop"]
    if args.json:
        print(json.dumps(data, ensure_ascii=False), file=output)
    else:
        print(f"stopped={int(data['stopped'])} backoff_stage={data['backoff_stage']} "
              f"backoff_seconds={data['backoff_seconds']}", file=output)
        if stopped:
            print(f"stop_reason={stopped['reason']} stop_time={stopped['time']}", file=output)
            files = ["stop"]
            if stopped["reason"] == "stop_repeated_failures":
                # 先移除失败历史，避免只移除停止标记就再次触发熔断。
                files.insert(0, "attempts.json")
            command = shlex.join(["rm", "--", *(str(directory / name) for name in files)])
            print("修正原因、停用调度并获确认后，可由运行用户恢复。保留 retry 并等待退避到期。", file=output)
            print(f"恢复命令：{command}", file=output)
        if data["backoff_reason"]:
            print(f"backoff_reason={data['backoff_reason']} / 短期反复重登，暂停提交 / Repeated reconnects; login paused",
                  file=output)
        if summary:
            print(summary.line(), file=output)
    return 0


def main(argv=None, *, platform=None, transport_factory=HTTPTransport, clock=time.time,
         monotonic=time.monotonic, sleep=time.sleep, output=None, errors=None, runtime_limit=RUN_TIMEOUT):
    output = sys.stdout if output is None else output
    errors = sys.stderr if errors is None else errors
    parser = Parser(prog="drcom-guard", description="保守判定 Dr.COM eportal 认证状态 / Conservative eportal guard")
    commands = parser.add_subparsers(dest="command", required=True)
    setup_command = commands.add_parser("setup", allow_abbrev=False, help="本地交互安装 / Interactive installation")
    setup_command.add_argument("--allow-external-portal", action="store_true",
                               help="允许域名或公网 IPv4 / Allow DNS names or public IPv4")
    for name, help_text in (("run", "探测与认证 / Diagnose and authenticate"), ("status", "读取本地状态 / Read local state"),
                            ("probe", "只读诊断 / Read-only diagnosis"), ("evidence", "导出记录 / Export diagnostics")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--config", type=Path, help="配置 / Configuration file")
        if name in {"run", "status"}:
            command.add_argument("--credentials", type=Path, help="凭据路径 / Credentials file for run")
        command.add_argument("--state-dir", type=Path, help="状态目录 / State directory")
        command.add_argument("--log-dir", type=Path, help="日志目录 / Log directory")
        if name in {"status", "probe"}:
            command.add_argument("--json", action="store_true", help="输出 JSON / Output JSON")
        if name == "run":
            command.epilog = ("证据不足时查看日志的 probe 和 chkstatus 段，按失败手册核对门户和网卡。 / "
                              "For insufficient evidence, review probe and chkstatus log phases and the troubleshooting guide.")
            command.add_argument("--dry-run", action="store_true", help="只判定 / Check without writing or submitting")
            command.add_argument("--yes", action="store_true", help="确认本轮可能提交明文 HTTP 登录 / Allow one HTTP login")
            # 来源只进日志与状态，命令行参数无法借此改变登录许可。
            command.add_argument("--trigger-source", choices=TRIGGER_SOURCES, default="manual",
                                 help="仅标记触发来源 / Label the trigger source only")
        if name == "evidence":
            command.add_argument("--bundle", type=Path, help="新建归档 / New tar.gz archive")
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        return error.code

    try:
        if args.command == "setup":
            from .setup import setup

            return setup(args, platform, transport_factory, monotonic, sleep, output, errors)
        if platform is None:
            platform = LinuxPlatform()
        if args.command == "status":
            return status(args, platform, clock, output)
        if args.command == "probe":
            return probe(args, platform, transport_factory, output, errors)
        if args.command == "evidence":
            config = optional_config(args.config)
            state_dir = args.state_dir or (config.state_dir if config else None) or platform.config_state_dir
            log_dir = args.log_dir or (config.log_dir if config else None) or platform.config_log_dir
            return export_bundle(args.bundle, State(state_dir), log_dir, clock(), output, config=config)
        summary = execute_run(args, platform, transport_factory, clock, monotonic, sleep, runtime_limit)
    except (ConfigError, OSError, ValueError, RecursionError) as error:
        label = safe_label(error, "state_io")
        if args.command != "run":
            print(f"drcom-guard: {label} · 命令失败，请查失败手册 / Command failed; see troubleshooting", file=errors)
            return 24
        summary = Progress(trigger_source=args.trigger_source).summary(clock, "config_error", label)
    print(summary.line(), file=output)
    return RESULT_CODES[summary.result]
