"""按旧版证据顺序判定门户状态、发起登录并生成脱敏证据。"""

from dataclasses import dataclass, field
import hmac
from html.parser import HTMLParser
import ipaddress
import json
import re
from secrets import randbelow, token_bytes
from urllib.parse import unquote_plus, urlencode, urljoin, urlunsplit

from .transport import parse_url, valid_reference

REDIRECTS = {301, 302, 303, 307, 308}
OFFLINE = {"portal_redirect", "chkstatus_offline"}
HEADER_NAMES = {
    "server", "content-type", "content-length", "content-encoding", "location",
    "set-cookie", "cache-control", "expires", "pragma", "date", "connection",
    "transfer-encoding", "vary", "www-authenticate",
}
MIME_TYPES = {"text/html", "text/plain", "application/json", "application/javascript", "application/x-javascript"}
# 混合消息中的凭据错误优先，避免对可能出错的账号继续提交。
MESSAGE_PATTERNS = (
    ("password", r"密码(?:输入)?错误|密码不正确|密码不匹配|错误密码|口令错误|"
                 r"\b(?:wrong|incorrect|invalid) password\b|\bpassword (?:is )?incorrect\b"),
    ("account", r"(?:账号|帐号|账户|用户|用户名)(?:不存在|错误|不正确|无效|已锁定|已停用|已禁用|欠费)|"
                r"\b(?:unknown|disabled|locked|invalid) (?:user|account)\b"),
    ("captcha", r"验证码(?:错误|校验失败|必填)|请输入验证码|\bcaptcha (?:is )?(?:required|incorrect|invalid)\b"),
)


def mac_hex(value):
    if value and re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}|[a-fA-F0-9]{12}", value):
        return value.replace(":", "").upper()
    return None


def page_text(body):
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return body.decode("gb18030", errors="replace")


def root_field_values(text, keys):
    values = {}
    for key in keys:
        pattern = rf"""(?<![\w.]){re.escape(key)}\s*=\s*(?:'([^']*)'|"([^"]*)"|(\d+)(?![\w.]))"""
        matches = re.findall(pattern, text)
        if matches:
            values[key] = {next((part for part in match if part), "") for match in matches}
    return values


def reject_constant(_):
    raise ValueError("invalid JSON constant")


def jsonp(response, callback, decision_keys):
    if response.status != 200 or not response.complete:
        return {}, ()
    pairs = []

    def parse_object(items):
        nonlocal pairs
        # 由内向外解码，保留最后一组键值对供顶层判定和脱敏检查。
        pairs = items
        return dict(items)

    try:
        try:
            text = response.body.decode("utf-8")
        except UnicodeDecodeError:
            text = response.body.decode("gb18030")
        envelope = re.fullmatch(rf"{re.escape(callback)}\(\s*(\{{.*\}})\s*\)\s*;?", text.strip(), re.S)
        if envelope:
            fields = json.loads(envelope[1], object_pairs_hook=parse_object, parse_constant=reject_constant)
            # 脱敏也要覆盖被后值替换的令牌，它们可能回显在其他字段中。
            private_values = tuple(value for key, value in pairs
                                   if key in {"ss5", "uid"} and isinstance(value, str) and value)
            for key, value in pairs:
                # 比较 JSON 值以区分 false、0 等在 Python 中相等的值。
                if (key in decision_keys
                        and json.dumps(value, sort_keys=True) != json.dumps(fields[key], sort_keys=True)):
                    return {}, private_values
            return fields, private_values
    except (ValueError, RecursionError):
        pass
    return {}, ()


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.title = []
        self.fields = set()
        self.form = False

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.in_title = True
        elif tag == "form":
            self.form = True
        elif tag in {"input", "select", "textarea"}:
            name = dict(attrs).get("name")
            if name:
                self.fields.add(name)

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title.append(data)


@dataclass(frozen=True)
class Diagnosis:
    verdict: str
    probes: list[dict]
    status: dict | None = None
    start: str = field(default="", repr=False)
    detail: str | None = None


class Portal:
    def __init__(self, config, credentials, network, transport, recorder, *, nonce=randbelow):
        self.config = config
        self.profile = config.profile
        self.credentials = credentials
        self.network = network
        self.transport = transport
        self.recorder = recorder
        self.nonce = nonce
        self.redaction_key = token_bytes(32)
        self.root = f"http://{config.portal_host}/"
        self.account = None
        self.secrets = []
        if credentials is not None:
            self.account = credentials.user
            # 账号已有运营商后缀时保留用户的选择。
            if config.account_suffix and "@" not in self.account:
                self.account += config.account_suffix
            secrets = {credentials.user, credentials.password, self.account}
            # 原始值中若有加号或百分号，也要覆盖相同字面量经过 URL 解码后的形态。
            decoded = {value for secret in secrets if (value := unquote_plus(secret))}
            self.secrets = sorted(secrets | decoded, key=len, reverse=True)
        mac = mac_hex(network.mac)
        self.mac_forms = (mac.lower(), bytes.fromhex(mac).hex(":")) if mac is not None else ()
        self.portal_ports = {80, self.profile.login_port}
        self.paths = set(self.profile.known_paths)
        self.diagnostic_paths = self.paths - {self.profile.login_path}

    def sensitive(self, value, extra=()):
        # 凭据不可读时，无法确认动态字段没有回显凭据。
        if self.credentials is None:
            return True
        for _ in range(4):
            if any(mac in value.lower() for mac in self.mac_forms):
                return True
            if any(secret and secret in value for secret in (*self.secrets, *extra)):
                return True
            decoded = unquote_plus(value)
            if decoded == value:
                break
            value = decoded
        return False

    def is_portal(self, parts):
        return (parts.scheme == "http"
                and parts.hostname.removesuffix(".") == self.config.portal_host
                and (parts.port or 80) in self.portal_ports)

    def safe_url(self, url, extra=()):
        if not url:
            return None
        try:
            parts = parse_url(url)
        except ValueError:
            return {"kind": "invalid_or_redacted"}
        kind = "portal" if self.is_portal(parts) else "external"
        path = parts.path or "/"
        if path not in self.paths or self.sensitive(path, extra) or "?" in path or "#" in path:
            path = "/[redacted]"
        return {
            "kind": kind, "url": f"{kind}:{self.redacted_id(parts.netloc.lower())}{path}",
            "query_or_fragment_omitted": bool(parts.query or parts.fragment),
        }

    def redacted_id(self, value):
        # 低熵主机与字段名可以被枚举，临时密钥不随证据导出。
        return hmac.new(self.redaction_key, (value.encode("utf-8") if isinstance(value, str) else value), "sha256").hexdigest()

    def request(self, url, callback=None, *, decision_keys=("result",)):
        response = self.transport.get(url)
        fields, opaque_values = jsonp(response, callback, decision_keys) if callback else ({}, ())
        headers = response.headers
        locations = headers.get("location", ())
        location = ""
        if len(locations) == 1 and len(locations[0]) <= 4096 and valid_reference(locations[0]):
            try:
                candidate = urljoin(url, locations[0])
                parse_url(candidate)
                location = candidate
            except ValueError:
                pass

        cookies = [header.partition(";")[0].partition("=") for header in headers.get("set-cookie", ())]
        private_values = tuple(value.strip(' "') for _, separator, value in cookies if separator and value)
        private_values += opaque_values
        names = set()
        for name, separator, _ in cookies[:128]:
            # 含点号的名称可能伪装成外部域名。保留普通名称，其余只记头数量。
            if (separator and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name)
                    and not self.sensitive(name, private_values)):
                names.add(name)
            if len(names) >= 32:
                break

        safe_headers = {name: "[redacted]" for name in sorted(headers.keys() & HEADER_NAMES)}
        content_type = headers.get("content-type", ("",))[0].split(";")[0].strip().lower()
        if content_type in MIME_TYPES and not self.sensitive(content_type, private_values):
            safe_headers["content-type"] = content_type
        lengths = headers.get("content-length", ())
        if len(lengths) == 1 and re.fullmatch(r"[0-9]{1,10}", lengths[0]) and not self.sensitive(lengths[0], private_values):
            safe_headers["content-length"] = int(lengths[0])
        meta = {
            "http_status": f"{response.status or 0:03d}", "transport_error": response.error,
            "time_total": round(response.elapsed, 6), "location": self.safe_url(location, private_values),
            "location_count": len(locations), "set_cookie_count": len(headers.get("set-cookie", ())),
            "body_bytes": len(response.body), "body_id": self.redacted_id(response.body),
            "body_complete": response.complete, "response_headers": safe_headers, "cookie_names": sorted(names),
        }
        return response, location, meta, private_values, fields

    def probes(self, phase):
        results = []
        for probe in self.config.probes:
            response, location, meta, _, _ = self.request(probe.url)
            if response.error == "timeout":
                conclusion = "timeout"
            elif response.complete and response.status == probe.status and response.body == probe.body:
                conclusion = "online"
            elif response.complete and response.status in REDIRECTS:
                conclusion = "portal_redirect" if location and self.is_portal(parse_url(location)) else "other_redirect"
            else:
                conclusion = "unexpected"
            meta.update(target=probe.name, expected_status=probe.status, conclusion=conclusion)
            if self.recorder is not None:
                self.recorder.record(phase, meta)
            results.append((meta, location))
        return results

    def chkstatus(self):
        query = urlencode({"callback": self.profile.chkstatus_callback})
        _, _, meta, private_values, fields = self.request(
            f"{self.root[:-1]}{self.profile.chkstatus_path}?{query}", self.profile.chkstatus_callback
        )
        result = fields.get("result")
        result = result if type(result) is int and result in {0, 1} else None
        terminal = {}
        for key in ("v46ip", "v4ip", "v6ip", "wlanuserip", "wlanacip", "mac", "wlanusermac"):
            value = fields.get(key)
            if not isinstance(value, str) or not value.isascii():
                continue
            if key in {"mac", "wlanusermac"}:
                terminal[f"{key}_present"] = mac_hex(value) is not None
            elif "%" not in value:
                try:
                    terminal[f"{key}_version"] = ipaddress.ip_address(value).version
                except ValueError:
                    pass
        identity = fields.get("terminalidentity")
        if type(identity) is int and identity in {0, 1}:
            terminal["terminalidentity"] = identity
        meta.update(result=result, conclusion={0: "offline", 1: "online"}.get(result, "unknown"),
                    terminal_fields=terminal)
        if self.recorder is not None:
            self.recorder.record("chkstatus", meta)
        return meta

    def diagnose(self, probes=None, status=None):
        if probes is None:
            probes = self.probes("probe")
        metadata = [meta for meta, _ in probes]
        outcomes = [meta["conclusion"] for meta in metadata]
        if outcomes == ["online", "online"]:
            return Diagnosis("online", metadata)
        if status is None:
            status = self.chkstatus()
        for error in ("route_unverified", "tls_certificate"):
            if any(row["transport_error"] == error for row in (*metadata, status)):
                return Diagnosis("uncertain", metadata, status, detail=error)
        # 矛盾信号一定优先于任意单条离线线索。
        if ("online" in outcomes or outcomes == ["timeout", "timeout"]
                or "other_redirect" in outcomes or status["conclusion"] == "online"):
            return Diagnosis("uncertain", metadata, status)
        start = next((url for meta, url in probes if meta["conclusion"] == "portal_redirect"), "")
        if start and status["conclusion"] == "offline":
            return Diagnosis("portal_redirect", metadata, status, start)
        detail = "missing_chkstatus_offline" if start else "missing_portal_redirect"
        return Diagnosis("uncertain", metadata, status, detail=detail)

    def describe_page(self, text, cookie_values):
        page = Page()
        page.feed(text)
        page.close()
        title = "".join(page.title).strip()
        known, other = [], []
        for name in sorted(page.fields):
            if name in self.profile.known_fields and not self.sensitive(name, cookie_values):
                known.append(name)
            elif len(other) < 24:
                other.append(self.redacted_id(name))
        return {
            "title": title if title in self.profile.known_titles and not self.sensitive(title, cookie_values) else None,
            "title_length": len(title), "title_id": self.redacted_id(title), "field_names": known,
            "other_field_ids": sorted(other), "form_present": page.form,
        }

    def diagnostic_url(self, url):
        parts = parse_url(url)
        path = parts.path or "/"
        if not self.is_portal(parts) or path not in self.diagnostic_paths:
            return None
        # 门户可能在 Location 回显账号或携带动作参数。证据请求只访问已知页面路径。
        return urlunsplit((parts.scheme, parts.netloc, path, "", ""))

    def capture(self, diagnosis, network_meta):
        self.recorder.save("initial.json", {"probes": diagnosis.probes, "chkstatus": diagnosis.status})
        self.recorder.save("network.json", network_meta)
        chain = []
        next_url = self.diagnostic_url(diagnosis.start) if diagnosis.start else self.root
        end = "outside_diagnostic_paths" if not next_url else "hop_limit"
        for _ in range(4):
            if not next_url:
                break
            response, location, meta, cookie_values, _ = self.request(next_url)
            meta.update(url=self.safe_url(next_url, cookie_values),
                        page=self.describe_page(page_text(response.body), cookie_values))
            chain.append(meta)
            self.recorder.record("portal_hop", meta)
            if not response.complete or response.status not in REDIRECTS:
                end = "response" if response.complete else "incomplete"
                break
            next_url = self.diagnostic_url(location) if location else None
            if not next_url:
                end = "outside_diagnostic_paths"
                break
        self.recorder.save("portal.json", {"hops": chain, "final_url": chain[-1]["url"] if chain else None, "end": end})

        response, _, meta, cookie_values, _ = self.request(self.root)
        text = page_text(response.body)
        expected_fields = dict(self.profile.root_fields)
        expected_fields["authsuccess"] = self.profile.success_marker
        expected_fields["authfail"] = self.profile.failure_marker
        config = {}
        for key, values in root_field_values(text, expected_fields).items():
            config[key] = "matched" if values == {expected_fields[key]} else "unrecognized"
        meta.update(url=self.safe_url(self.root, cookie_values), config=config,
                    page=self.describe_page(text, cookie_values))
        self.recorder.record("root_config", meta)
        self.recorder.save("root-config.json", meta)

    def login(self):
        profile = self.profile
        params = {
            "callback": profile.login_callback, "login_method": profile.login_method,
            "user_account": self.account, "user_password": self.credentials.password,
            "wlan_user_ip": self.network.ipv4, "wlan_user_ipv6": "", "wlan_user_mac": mac_hex(self.network.mac),
            "wlan_ac_ip": self.config.ac_ip, "wlan_ac_name": self.config.ac_name, "jsVersion": profile.js_version,
            "terminal_type": profile.terminal_type, "lang": profile.lang, "v": str(self.nonce(10**9)),
        }
        url = f"http://{self.config.portal_host}:{profile.login_port}{profile.login_path}?{urlencode(params)}"
        _, _, meta, private_values, fields = self.request(
            url, profile.login_callback, decision_keys=("result", "ret_code")
        )
        result = fields.get("result")
        success = (type(result) is int and result == 1) or result == "ok"
        ret_code = fields.get("ret_code")
        if isinstance(ret_code, str) and re.fullmatch(r"-?[0-9]{1,10}", ret_code):
            ret_code = int(ret_code)
        if type(ret_code) is not int or not -10**10 < ret_code < 10**10:
            ret_code = None

        message = fields.get("msg")
        category = "missing"
        if isinstance(message, str):
            # 先去掉回显的凭据，避免密码本身含错误关键词而触发停机。
            decoded = message
            for secret in self.secrets:
                decoded = decoded.replace(secret, "[redacted]")
            decoded = unquote_plus(decoded)
            for secret in self.secrets:
                decoded = decoded.replace(secret, "[redacted]")
            category = next((label for label, pattern in MESSAGE_PATTERNS
                             if re.search(pattern, decoded, re.I)), "other")
        outcome = "result_success" if success else "rejected" if fields else "unknown"
        if not success and ret_code in {1, 4} and category in {"password", "account"}:
            outcome = f"stop_{category}"
        meta.update(parameter_names=list(params), result_success=success, conclusion=outcome,
                    ret_code=ret_code if ret_code is not None and not self.sensitive(str(ret_code), private_values) else None,
                    msg_summary={"category": category, "length": len(message) if isinstance(message, str) else None})
        return outcome, meta

    def recheck(self):
        results = [meta for meta, _ in self.probes("recheck")]
        self.recorder.save("recheck.json", results)
        return all(meta["conclusion"] == "online" for meta in results)
