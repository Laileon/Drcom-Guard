"""在不读取凭据的情况下识别门户并输出可核对的配置候选。"""

from dataclasses import replace
from ipaddress import IPv4Address
import json
import re
from urllib.parse import parse_qsl, unquote

from .config import ConfigError, DEFAULT_CONFIG, config_from_values, load_config
from .portal import OFFLINE, Portal, mac_hex, page_text, root_field_values
from .transport import parse_url

PROFILE = "drcom-eportal"
LOGIN_PATH = "/eportal/portal/login"
LABELS = {
    "online": (0, "双探针均在线。 / Both probes are online.", "已有配置时可继续安装前核对。 / Review the portal configuration before installing."),
    "drcom_eportal_offline": (0, "识别到离线的 Dr.COM eportal。 / Offline Dr.COM eportal identified.", "核对门户配置再试跑。 / Verify the portal settings before a dry run."),
    "not_drcom_or_unknown": (21, "尚未识别为 Dr.COM eportal。 / Dr.COM eportal not identified.", "核对认证类型。 / Confirm the network authentication type."),
    "uncertain": (21, "探针或门户证据不足。 / Probe or portal evidence is insufficient.", "检查 JSON 和失败手册，再复测。 / Review the JSON and troubleshooting guide before retrying."),
    "network_not_ready": (20, "网卡 IPv4 或默认路由尚未就绪。 / IPv4 or the default route is unavailable.", "检查网线、接口地址和默认路由。 / Check cabling, interface addressing and the default route."),
}


def validate_readonly_probes(config):
    # 配置可自定义探针，仍要在请求之前拦住已知登录端点及凭据参数。
    login_paths = {LOGIN_PATH, config.profile.login_path}
    if config.profile.chkstatus_path in login_paths:
        raise ConfigError("invalid_LOGIN_PATH")
    for probe in config.probes:
        url = parse_url(probe.url)
        params = [(key.lower(), value.lower()) for key, value in parse_qsl(url.query)]
        if (unquote(url.path or "/") in login_paths or ("a", "login") in params
                or any(key in {"ddddd", "upass", "user_account", "user_password"} for key, _ in params)):
            raise ConfigError("unsafe_probe_url")


def empty_report():
    return {
        "schema_version": 1, "conclusion": "uncertain", "confidence": "low", "basis": [],
        "portal_host": None, "configured_portal_host": None, "discovered_portal_host": None,
        "chkstatus": {"checked": False, "format_valid": None, "result": None},
        "root_fields": {"matched": [], "unrecognized": [], "missing": []}, "root_checked": False,
        "network": {"interface": None, "ipv4": None, "mac_present": False,
                    "default_route": False},
        "probes": [], "profile_differences": [], "suggested_config": {},
        "configuration_notes": ["INTERFACE 可留空跟随默认路由 / Leave INTERFACE blank to follow the default route."],
    }


def read_root(portal):
    # 根路径可能是自定义登录端点，诊断也不能请求它。
    if portal.profile.login_path == "/":
        return False, "", ()
    response, _, _, private, _ = portal.request(portal.root)
    return True, page_text(response.body) if response.status == 200 and response.complete else "", private


def inspect_root(portal, report):
    profile = portal.profile
    expected = {**profile.root_fields, "authsuccess": profile.success_marker, "authfail": profile.failure_marker}
    # 不跟随根页跳转，旧表单路径也不能作为现代 JSONP 登录路径。
    report["root_checked"], text, private = read_root(portal)
    values = root_field_values(text, expected)
    for key, value in expected.items():
        group = "missing" if key not in values else "matched" if values[key] == {value} else "unrecognized"
        report["root_fields"][group].append(key)
        if group != "matched":
            report["profile_differences"].append({"field": key, "status": group})
    override = {}
    ports = values.get("authloginport", set())
    if len(ports) == 1:
        port = next(iter(ports))
        if re.fullmatch(r"[0-9]{1,5}", port) and 1 <= int(port) <= 65535 and port not in private:
            override["LOGIN_PORT"] = int(port)
    signature = {"authsuccess", "authfail", "authuserfield", "authpassfield"}
    return override, signature <= set(report["root_fields"]["matched"])


def inspect(config, platform, transport_factory, report):
    validate_readonly_probes(config)
    report["configured_portal_host"] = report["portal_host"] = config.portal_host or None
    network = platform.network(config.interface)
    ip = str(IPv4Address(network.ipv4)) if network.ipv4 else None
    mac = mac_hex(network.mac)
    report["network"] = {"interface": network.interface or None, "ipv4": ip, "mac_present": mac is not None,
                         "default_route": network.default_route}
    if not network.default_route or not ip:
        return "network_not_ready", "high", ["interface_route_mismatch" if network.route_mismatch
                                             else "no_ipv4_or_default_route"]

    transport = transport_factory(ip, config.connect_timeout, config.request_timeout, interface=network.interface)
    portal = Portal(config, None, network, transport, None)
    rows = portal.probes("probe")
    report["probes"] = [{key: meta[key] for key in
                         ("target", "conclusion", "http_status", "transport_error", "time_total", "body_complete")}
                        for meta, _ in rows]
    outcomes = [meta["conclusion"] for meta, _ in rows]
    targets = set()
    for meta, location in rows:
        if location and meta["conclusion"] in {"portal_redirect", "other_redirect"}:
            parts = parse_url(location)
            host = parts.hostname.removesuffix(".")
            if parts.scheme == "http" and not any(form in host for form in portal.mac_forms):
                targets.add(host)
    if len(targets) == 1:
        report["discovered_portal_host"] = next(iter(targets))
    host = config.portal_host or report["discovered_portal_host"]
    if not host:
        if outcomes == ["online", "online"]:
            return "online", "high", ["both_probes_match"]
        if len(targets) > 1:
            return "uncertain", "low", ["conflicting_portal_hosts"]
        if "online" in outcomes:
            return "uncertain", "low", ["single_probe_match"]
        if outcomes == ["timeout", "timeout"]:
            return "uncertain", "low", ["both_probes_timeout"]
        return "not_drcom_or_unknown", "low", ["no_http_portal_candidate"]

    report["portal_host"] = host
    if not config.portal_host:
        portal = Portal(replace(config, portal_host=host), None, network, transport, None)
    status = portal.chkstatus()
    report["chkstatus"] = {"checked": True, "format_valid": status["result"] is not None, "result": status["result"]}
    if status["result"] is None:
        report["profile_differences"].append({"field": "chkstatus", "status": "format_invalid"})
    override, fingerprint = inspect_root(portal, report)
    identified = status["result"] is not None or fingerprint
    if not config.portal_host and identified:
        # 发现阶段只取主机。路径和端口仍需符合档案或根页明确给出的端口。
        ports = portal.portal_ports | {override.get("LOGIN_PORT")}
        rows = [
            ({**meta, "conclusion": "portal_redirect"}, location)
            if (meta["conclusion"] == "other_redirect" and location
                and (parts := parse_url(location)).scheme == "http"
                and parts.hostname.removesuffix(".") == host and (parts.port or 80) in ports)
            else (meta, location)
            for meta, location in rows
        ]
        for public, (meta, _) in zip(report["probes"], rows):
            public["conclusion"] = meta["conclusion"]
    diagnosis = portal.diagnose(rows, status)
    verdict = diagnosis.verdict
    if identified or config.portal_host:
        report["suggested_config"] = suggested(host, network.interface, override)
    basis = ["both_probes_match" if verdict == "online" else verdict]
    if diagnosis.detail:
        basis.append(diagnosis.detail)
    if fingerprint:
        basis.append("root_profile_fingerprint")
    if status["result"] is not None:
        basis.append(f"chkstatus_result_{status['result']}")
    else:
        basis.append("chkstatus_format_invalid")
    # 双探针已确认在线时，门户响应仅作为装机前的格式诊断。
    if verdict == "online":
        return "online", "high", basis
    if verdict in OFFLINE and (identified or config.portal_host):
        return "drcom_eportal_offline", "high" if status["result"] == 0 else "medium", basis
    if not identified and not config.portal_host and "online" not in outcomes:
        return "not_drcom_or_unknown", "low", [*basis, "portal_fingerprint_missing"]
    return "uncertain", "low", basis


def suggested(host, interface, overrides=None):
    values = {"PORTAL_HOST": host, "PROFILE": PROFILE}
    if re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
        values["INTERFACE"] = interface
    values.update(overrides or {})
    return values


def probe(args, platform, transport_factory, output, errors):
    report = empty_report()
    try:
        path = args.config
        if path is None and DEFAULT_CONFIG.exists():
            path = DEFAULT_CONFIG
        config = load_config(path, allow_missing_host=True) if path is not None else config_from_values(
            {}, allow_missing_host=True
        )
        conclusion, confidence, basis = inspect(config, platform, transport_factory, report)
    except (OSError, ValueError, RecursionError) as error:
        code = str(error) if isinstance(error, ConfigError) else "diagnostics_io"
        report.update(basis=[code], error=code)
        if args.json:
            print(json.dumps(report, ensure_ascii=False), file=output)
        else:
            print(f"drcom-guard: {code} · 诊断失败，请检查配置 / Diagnosis failed; check configuration", file=errors)
        return 24
    report.update(conclusion=conclusion, confidence=confidence, basis=basis)
    code, sentence, advice = LABELS[conclusion]
    if args.json:
        print(json.dumps(report, ensure_ascii=False), file=output)
    else:
        print(f"{sentence} 置信度 / Confidence {confidence}", file=output)
        print(f"依据 / Basis {', '.join(basis)}", file=output)
        interface = report["network"]["interface"] or "未就绪"
        print(f"网卡 / Interface {interface}，门户 / Portal {report['portal_host'] or '未识别'}", file=output)
        if report["probes"]:
            results = "，".join(f"{row['target']}={row['conclusion']}" for row in report["probes"])
            print(f"探针 / Probes {results}", file=output)
        status = report["chkstatus"]
        if status["checked"]:
            status_text = f"result={status['result']}" if status["format_valid"] else "格式不合规 / Invalid format"
            print(f"chkstatus {status_text}", file=output)
        if report["profile_differences"]:
            fields = ", ".join(delta["field"] for delta in report["profile_differences"])
            print(f"门户待核对字段 / Review portal fields: {fields}", file=output)
        print(advice, file=output)
    return code
