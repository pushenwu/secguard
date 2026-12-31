"""最小 HTTP 客户端（urllib 封装），供 Web 安全与渗透验证模块复用。"""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import Message

USER_AGENT = "secguard/0.2 (+authorized-security-audit)"


@dataclass
class HttpResponse:
    status: int
    headers: Message
    body: str
    url: str

    def header(self, name: str) -> str:
        value = self.headers.get(name)
        return value or ""

    def header_all(self, name: str) -> list[str]:
        return list(self.headers.get_all(name) or [])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _opener(follow: bool, insecure: bool):
    handlers: list = [urllib.request.HTTPRedirectHandler() if follow else _NoRedirect()]
    if insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


def fetch(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_bytes: int = 400_000,
    follow: bool = False,
    insecure: bool = False,
    data: bytes | None = None,
) -> HttpResponse:
    """发起请求并返回状态码、响应头与响应体。网络错误会抛出 OSError / urllib.error.URLError。"""
    request = urllib.request.Request(
        url,
        method=method,
        data=data,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})},
    )
    opener = _opener(follow, insecure)
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            resp_headers = response.headers
            body = response.read(max_bytes)
    except urllib.error.HTTPError as exc:
        status = exc.code
        resp_headers = exc.headers
        body = exc.read(max_bytes) if exc.fp is not None else b""
    return HttpResponse(
        status=status,
        headers=resp_headers,
        body=body.decode("utf-8", errors="replace"),
        url=url,
    )
