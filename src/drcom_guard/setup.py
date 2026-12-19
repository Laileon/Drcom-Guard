"""引导本地用户核对门户、写入配置，再分别决定验登与调度。"""

from contextlib import contextmanager
from getpass import GetPassWarning, getpass
import json
import re
from secrets import token_hex
import sys
import warnings

from .cli import RunTimedOut, runtime_alarm
from .config import CONFIG_VERSION, ConfigError, Credentials, config_from_values
from .platforms import LinuxPlatform
from .probe import validate_readonly_probes
from .setup_discovery import Candidate, Discovery, address_result, available_routes, discover
from .setup_system import SetupError, SetupSystem
from .state import RESULT_CODES

WAIT_SECONDS = 120
POLL_SECONDS = 5
RISK = "ACCEPT HTTP RISK"
WRITE = "WRITE CONFIG"
SUBMIT = "SUBMIT ONCE"
ENABLE = "ENABLE TIMER"
EXTERNAL_NOTE = ("离线时 DNS 可能被门户劫持，请优先使用学校独立核实的 IP。 / "
                 "Captive networks can hijack DNS. Prefer an IP independently verified with your school.")
ONLINE_NOTE = ("双探针在线，无法自动发现门户，也无法验证登录。 / Both probes are online. "
               "Discovery and login verification are unavailable.")
TIMER_NOTE = ("首次断网时才会第一次用到这些值。工具不做通知，请在断网后用 status 查看。 / "
              "The first offline run will use these settings for the first time. There are no notifications. "
              "Check status after going offline.")
MANUAL = ("请查 README 的手动安装流程。 / See the manual installation steps in the README.")
LOGIN_OVERRIDES = {"LOGIN_METHOD", "JS_VERSION", "TERMINAL_TYPE", "AC_IP", "AC_NAME"}
DISPLAY_KEYS = {"PORTAL_HOST", "LOGIN_PORT", "LOGIN_PATH", "INTERFACE", "ACCOUNT_SUFFIX", "HTTP_RISK_ACCEPTED"}
ENV_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


class Terminal:
    def __init__(self, output):
        self.output = output

    def interactive(self):
        return sys.stdin.isatty() and self.output.isatty()

    def say(self, message):
        print(message, file=self.output, flush=True)

    def ask(self, prompt):
        print(prompt + " ", end="", file=self.output, flush=True)
        answer = sys.stdin.readline()
        if not answer:
            raise EOFError
        return answer.removesuffix("\n")

    def secret(self, prompt):
        # 终端不可用时 getpass 默认会退回到可见输入，向导必须直接退出。
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            try:
                return getpass(prompt + " ", stream=self.output)
            except GetPassWarning:
                raise SetupError("无法关闭终端回显。 / Cannot disable terminal echo.") from None


def check_address(host, allow_external):
    result = address_result(host, allow_external)
    if result == "external_address":
        raise SetupError("域名或公网 IPv4 需显式指定 --allow-external-portal。 / "
                         "DNS names and public IPv4 require --allow-external-portal. " + EXTERNAL_NOTE)
    if result != "allowed":
        raise SetupError("门户地址不在允许范围或格式无效。 / Portal address is invalid or outside the allowed ranges.")


def show_candidate(terminal, candidate, routes, discovered):
    terminal.say(f"门户页面 / Portal page {candidate.browser_url}")
    terminal.say(f"登录主机、端口和路径 / Login host, port and path "
                 f"{candidate.host}:{candidate.login_port}{candidate.login_path}")
    terminal.say("出口网卡 / Egress interfaces " + ", ".join(routes))
    if candidate.title:
        terminal.say(f"页面标题 / Page title «{candidate.title}»")
    if discovered:
        terminal.say("识别为 Dr.COM 只表示格式匹配，不能证明来源可信。 / "
                     "The Dr.COM format match does not authenticate the portal.")


def select_interface(terminal, routes):
    if len(routes) == 1:
        return routes[0]
    selected = terminal.ask("请键入要使用的出口网卡全名 / Type the full egress interface name")
    if selected != routes[0]:
        raise SetupError("未确认当前默认出口。请先切换默认路由或使用手动安装。 / "
                         "The current default egress was not confirmed. Change the default route or install manually.")
    return selected


def manual_candidate(terminal, platform, allow_external):
    routes = available_routes(platform)
    if not routes:
        raise SetupError("无法核实出口网卡。 / Cannot determine an egress interface.")
    host = terminal.ask("学校官方核实的门户主机 / Officially verified portal host")
    check_address(host, allow_external)
    values = {"PORTAL_HOST": host, "LOGIN_PORT": terminal.ask("登录端口 / Login port"),
              "LOGIN_PATH": terminal.ask("登录路径 / Login path")}
    config = config_from_values(values)
    validate_readonly_probes(config)
    candidate = Candidate(config.portal_host, config.profile.login_port, config.profile.login_path)
    show_candidate(terminal, candidate, routes, False)
    return candidate, routes


def select_portal(terminal, platform, transport_factory, allow_external, monotonic, sleep):
    def scan():
        try:
            return discover(platform, transport_factory, allow_external)
        except (OSError, ValueError):
            return Discovery("uncertain")

    first = scan()
    manual = False
    if first.result == "online":
        terminal.say(ONLINE_NOTE)
        choice = terminal.ask("[W] 等下线 / Wait   [M] 手动填地址，仅配置 / Configure manually   [Q] 退出 / Quit")
        if choice.upper() == "M":
            manual = True
        elif choice.upper() == "W":
            terminal.say("请自行从学校自助页登出。向导只读等待，最长 120 秒。 / "
                         "Log out via your school's self-service page. Setup will only poll for up to 120 seconds.")
            deadline = monotonic() + WAIT_SECONDS
            while first.result == "online" and (remaining := deadline - monotonic()) > 0:
                sleep(min(POLL_SECONDS, remaining))
                remaining = deadline - monotonic()
                if remaining <= 0:
                    break
                try:
                    with runtime_alarm(remaining):
                        first = scan()
                except RunTimedOut:
                    break
            if first.result == "online":
                raise SetupError("等待下线超时。 / Timed out waiting for an offline portal.")
        else:
            return None

    if manual:
        candidate, routes = manual_candidate(terminal, platform, allow_external)
    else:
        if first.result == "external_address":
            raise SetupError("候选为域名或公网 IPv4，已拦截。 / DNS name or public IPv4 blocked. " + EXTERNAL_NOTE)
        if first.result != "offline" or first.candidate is None:
            raise SetupError("门户证据不足或各出口不一致（uncertain）。 / Portal evidence is insufficient or routes disagree.")
        candidate = first.candidate
        routes = tuple(network.interface for network in first.networks)
        show_candidate(terminal, candidate, routes, True)

    terminal.say("请用浏览器打开上面的门户页面，核对学校名称，并向学校官方渠道独立核对登录主机、端口和路径。"
                 "程序无法代做。 / Open the portal page in your browser and verify the school name. Confirm the login "
                 "host, port and path independently with your school. Setup cannot do this for you.")
    if terminal.ask("核对后键入 REVIEWED / Type REVIEWED when checked") != "REVIEWED":
        return None
    # 浏览器核对可能持续几分钟，确认主机前重新读取接口和双探针证据。
    if (not manual and scan() != first) or (manual and routes != available_routes(platform)):
        raise SetupError("复测结果变化（uncertain）。 / Independent recheck changed.")
    if terminal.ask("请重新键入完整门户主机 / Retype the complete portal host") != candidate.host:
        raise SetupError("门户主机未确认。 / Portal host was not confirmed.")
    return candidate, select_interface(terminal, routes), manual


def collect_credentials(terminal):
    suffix = terminal.ask("按学校说明键入完整运营商后缀（含 @），无后缀请键入 NONE / "
                          "Type the exact carrier suffix including @, or NONE")
    if suffix == "NONE":
        suffix = ""
    elif not re.fullmatch(r"@[^@\s]{1,63}", suffix) or not suffix.isprintable():
        raise SetupError("运营商后缀未确认。 / Carrier suffix was not confirmed.")
    account = terminal.secret("学号或校园账号（与后缀分开填写） / Campus account without suffix")
    if not account or not account.isprintable() or re.search(r"[@\s]", account):
        raise SetupError("账号或后缀有歧义。 / Account or carrier suffix is ambiguous.")
    if terminal.secret("再输一遍学号或校园账号 / Retype campus account") != account:
        raise SetupError("两次输入的账号不一致。 / The two account entries differ.")
    terminal.say(f"将以此账号登录 / Login account {account}{suffix}")
    if terminal.ask("核对账号和后缀后键入 ACCOUNT / Type ACCOUNT to confirm the account and suffix") != "ACCOUNT":
        raise SetupError("账号或后缀未确认。 / Account or carrier suffix was not confirmed.")
    password = terminal.secret("校园网密码 / Campus password")
    repeated = terminal.secret("再输一遍密码 / Retype campus password")
    if password != repeated or not password.strip() or ENV_CONTROLS.search(password):
        raise SetupError("密码两次输入不一致或格式无效。 / Passwords differ or have an invalid format.")
    # 留出字面量文件的键名和引号，避免先写到目标位置才发现超出读取上限。
    if len(f'CAMPUS_USER="{account}"\nCAMPUS_PASS="{password}"\n'.encode("utf-8")) > 4096:
        raise SetupError("凭据过长。 / Credentials exceed the supported length.")
    return suffix, Credentials(account, password, False)


def configure(terminal, system, candidate, interface):
    previous = system.configuration()
    old_credentials = system.credentials()
    suffix, credentials = collect_credentials(terminal)
    terminal.say("门户登录使用明文 HTTP。同网段观察者或门户服务器日志可能读到凭据。 / "
                 "Portal login uses plaintext HTTP. Local observers or portal server logs can expose credentials.")
    risk = terminal.ask(f"接受风险请键入 {RISK}，回车保留登录禁用 / Type {RISK} to accept, or Enter") == RISK
    current = dict(previous or {}, CONFIG_VERSION=str(CONFIG_VERSION), PROFILE="drcom-eportal",
                   PORTAL_HOST=candidate.host, LOGIN_PORT=str(candidate.login_port), LOGIN_PATH=candidate.login_path,
                   INTERFACE=interface, ACCOUNT_SUFFIX=suffix, HTTP_RISK_ACCEPTED="yes" if risk else "no")
    replaced = old_credentials is None or (credentials.user, credentials.password) != (
        old_credentials.user, old_credentials.password
    )
    if replaced:
        # 版本标识独立于凭据，换密码后旧验登记录不再匹配。
        current["CREDENTIAL_REVISION"] = token_hex(16)
    config = config_from_values(current)
    validate_readonly_probes(config)
    # 比较生效配置，手动配置省略默认值时也能幂等。
    same_config = previous is not None and config == config_from_values(previous)
    if not (same_config and not replaced and system.installed()):
        if previous is not None or old_credentials is not None:
            old = previous or {}
            terminal.say("配置差异与备份 / Configuration changes and backup")
            for key in sorted(DISPLAY_KEYS):
                if current.get(key) != old.get(key):
                    terminal.say(f"{key} {json.dumps(old.get(key))} → {json.dumps(current.get(key))}")
            if replaced:
                terminal.say("将替换凭据文件。 / Credentials file will be replaced.")
            terminal.say("写入前备份原配置与凭据。 / Existing files will be backed up before replacement.")
        terminal.say("写入配置、0600 凭据、程序和 systemd 单元。 / Write configuration, 0600 credentials, program and units.")
        if terminal.ask(f"确认写入请键入 {WRITE} / Type {WRITE} to write these files") != WRITE:
            return None
        system.install(current, credentials, terminal.say)
    return config, bool(current.keys() & LOGIN_OVERRIDES)


def report(terminal, online, verified):
    terminal.say("上网正常（双探针在线） / Internet reachable (both probes passed)." if online
                 else "上网状态未确认。 / Internet connectivity is unconfirmed.")
    terminal.say("登录链路已验证。 / Login chain verified." if verified
                 else "登录链路未验证。 / Login chain unverified.")


def timer_ready(status):
    summary = status.get("last_summary")
    return (status.get("stopped") is False and status.get("config_fingerprint_match") is True
            and status.get("summary_expired") is False and isinstance(summary, dict)
            and summary.get("result") in {"online", "login_success"})


def offer_timer(terminal, system, status):
    if status.get("login_chain_verified") is not True:
        terminal.say(TIMER_NOTE)
    if terminal.ask("启用 timer？ / Enable timer? [y/N]").lower() != "y":
        return 0
    if terminal.ask(f"确认启用请键入 {ENABLE} / Type {ENABLE} to enable the timer") != ENABLE:
        return 0
    # 启用脚本会再核对摘要，向导还需在最后一次确认后复查外网。
    if not system.online() or not system.enable():
        terminal.say("未通过 timer 启用核验，请查看 status。 / Timer activation checks did not pass. Check status.")
        return 24
    terminal.say("timer 已启用。 / Timer enabled.")
    return 0


def verify(terminal, system, config, configure_only):
    if not config.http_risk_accepted:
        report(terminal, system.online(), False)
        return 0
    status = system.status()
    if timer_ready(status) and system.online():
        report(terminal, True, status.get("login_chain_verified") is True)
        return offer_timer(terminal, system, status)
    if status.get("stopped") is not False or status.get("backoff_seconds") != 0:
        report(terminal, system.online(), status.get("login_chain_verified") is True)
        result = "stopped" if status.get("stopped") is not False else "login_deferred"
        terminal.say(f"{result} · 请查看 status。 / Check status.")
        return RESULT_CODES[result]
    result = system.run("--dry-run")
    if result.result == "online":
        # 配置模式可以留下在线摘要。无 --yes 的轮次即使突然掉线也不能提交。
        result = system.run()
    elif result.result == "dry_run_offline":
        if configure_only or terminal.ask(f"确认只提交一次请键入 {SUBMIT} / Type {SUBMIT} for one login") != SUBMIT:
            report(terminal, False, False)
            return 0
        result = system.run("--yes")

    if result.result not in {"online", "login_success"}:
        report(terminal, False, False)
        detail = result.detail
        if result.result == "login_failed":
            detail = {"stop_password": "password", "stop_account": "account"}.get(detail, "unknown")
        terminal.say(f"{result.result} {detail} · 请查看 status 和失败手册。 / Check status and troubleshooting.")
        return RESULT_CODES[result.result]
    status = system.status()
    online = system.online()
    report(terminal, online, status.get("login_chain_verified") is True)
    if online and timer_ready(status):
        return offer_timer(terminal, system, status)
    return 0


def setup(args, platform, transport_factory, monotonic, sleep, output, errors):
    terminal = Terminal(output)
    if not terminal.interactive():
        print("setup 需要本地交互式 TTY。 / setup requires an interactive terminal.", file=errors)
        return 24
    terminal.say("请在需要认证的校园网内运行。 / Run setup on the campus network that requires authentication.")
    if args.allow_external_portal:
        terminal.say("已放宽地址范围，允许域名和公网 IPv4。 / DNS names and public IPv4 are allowed. " + EXTERNAL_NOTE)
    try:
        system = SetupSystem()
        platform = LinuxPlatform() if platform is None else platform
        terminal.say("第 1 步 核对门户 / Step 1 Verify the portal")
        selection = select_portal(terminal, platform, transport_factory, args.allow_external_portal, monotonic, sleep)
        if selection is None:
            return 0
        candidate, interface, manual = selection
        terminal.say("第 2 步 设置凭据与核验 / Step 2 Set credentials and check connectivity")
        with system.locked():
            configuration = configure(terminal, system, candidate, interface)
            if configuration is None:
                return 0
            config, custom_parameters = configuration
            if custom_parameters:
                terminal.say("检测到自定义登录参数，请通过手动流程核对。 / Check custom login parameters manually.")
            return verify(terminal, system, config, configure_only=manual or custom_parameters)
    except (KeyboardInterrupt, EOFError):
        terminal.say("已退出向导。 / Setup cancelled.")
        return 130
    except SetupError as error:
        terminal.say(f"{error} {MANUAL}")
    except (ConfigError, OSError, KeyError, ValueError, RecursionError):
        terminal.say("无法读取或核验系统配置。 / Cannot read or verify the system configuration. " + MANUAL)
    return 24
