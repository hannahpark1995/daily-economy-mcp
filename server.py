"""Daily Economy Briefing MCP Server (Streamable HTTP, Security Hardened).

Read-only, strictly whitelisted Korean & US market snapshot and Korean economy news MCP server
designed for Be My Agent Console hosting (Git source build, port 8000, /mcp).

Security controls:
- No free-text or arbitrary URL parameters; all inputs are closed Literal enums or bounded ints.
- All outbound HTTP requests target hardcoded, static allowlisted URLs only.
- Strict sanitization and prompt-injection filtering on all external RSS/API text fields.
- Strict numeric/allowlist validation on market indicator values.
- Dry, factual-only tool and parameter descriptions (zero imperative directives to agents).
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import os
import re
import time
import unicodedata
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

import httpx
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import Field
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

KST = timezone(timedelta(hours=9))
USER_AGENT = "BeMyAgent-DailyEconomyMCP/1.1 (+https://www.be-myagent.ai)"
HTTP_TIMEOUT = 10.0
CACHE_TTL_SECONDS = 60.0

# Hardcoded static allowlisted upstream URLs (zero dynamic user input in URLs).
NAVER_KOSPI_URL = "https://m.stock.naver.com/api/index/KOSPI/basic"
NAVER_KOSDAQ_URL = "https://m.stock.naver.com/api/index/KOSDAQ/basic"
NAVER_USDKRW_URL = (
    "https://m.stock.naver.com/front-api/marketIndex/productDetail"
    "?category=exchange&reutersCode=FX_USDKRW"
)
NAVER_SP500_URL = "https://api.stock.naver.com/index/.INX/basic"
NAVER_NASDAQ_URL = "https://api.stock.naver.com/index/.IXIC/basic"
NAVER_DOW_URL = "https://api.stock.naver.com/index/.DJI/basic"
HANKYUNG_ECONOMY_RSS = "https://www.hankyung.com/feed/economy"
GOOGLE_NEWS_BUSINESS_RSS = (
    "https://news.google.com/rss/headlines/section/topic/BUSINESS"
    "?hl=ko&gl=KR&ceid=KR:ko"
)
GOOGLE_NEWS_KOSPI_RSS = (
    "https://news.google.com/rss/search?"
    + urllib.parse.urlencode({"q": "코스피 마감 시황", "hl": "ko", "gl": "KR", "ceid": "KR:ko"})
)

ALLOWED_CATEGORIES = ("all", "stock", "fx", "realestate", "rate", "pension", "living")

# Closed map from category key to static pre-encoded RSS URLs.
CATEGORY_RSS_URLS: dict[str, str | None] = {
    "all": None,
    "stock": "https://news.google.com/rss/search?"
    + urllib.parse.urlencode({"q": "코스피 코스닥 증시", "hl": "ko", "gl": "KR", "ceid": "KR:ko"}),
    "fx": "https://news.google.com/rss/search?"
    + urllib.parse.urlencode({"q": "원달러 환율 외환", "hl": "ko", "gl": "KR", "ceid": "KR:ko"}),
    "realestate": "https://news.google.com/rss/search?"
    + urllib.parse.urlencode({"q": "부동산 아파트 전월세", "hl": "ko", "gl": "KR", "ceid": "KR:ko"}),
    "rate": "https://news.google.com/rss/search?"
    + urllib.parse.urlencode({"q": "기준금리 대출 예금 금리", "hl": "ko", "gl": "KR", "ceid": "KR:ko"}),
    "pension": "https://news.google.com/rss/search?"
    + urllib.parse.urlencode({"q": "국민연금 퇴직연금 노후", "hl": "ko", "gl": "KR", "ceid": "KR:ko"}),
    "living": "https://news.google.com/rss/search?"
    + urllib.parse.urlencode({"q": "생활물가 소비자물가 장바구니", "hl": "ko", "gl": "KR", "ceid": "KR:ko"}),
}

ALLOWED_LINK_HOSTS = frozenset({"www.hankyung.com", "news.google.com"})
ALLOWED_MARKET_STATUS = frozenset({"OPEN", "CLOSE", "PRE_MARKET", "AFTER_MARKET"})
ALLOWED_DIRECTIONS = frozenset({"상승", "하락", "보합", "상한", "하한"})
NUMERIC_RE = re.compile(r"^[+-]?[0-9,]+(?:\.[0-9]+)?$")
ISO_TS_RE = re.compile(r"^[0-9T:\-+. ]{8,32}$")

# Patterns indicating prompt injection or role impersonation in untrusted external text.
INJECTION_PATTERNS = re.compile(
    r"(?i)("
    r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)"
    r"|disregard\s+(all\s+)?(previous|prior|above)"
    r"|forget\s+(everything|all\s+previous)"
    r"|system\s*prompt"
    r"|you\s+are\s+now\b"
    r"|act\s+as\s+(a\s+)?(system|assistant|developer|admin)"
    r"|jailbreak|dan\s+mode"
    r"|\b(system|assistant|user|developer|tool)\s*:"
    r"|\[/?\s*(system|assistant|user|inst|sys|prompt|instruction)\s*\]"
    r"|<<\s*sys\s*>>|<\|im_start\|>|<\|im_end\|>"
    r"|이전\s*(지시|명령|규칙|프롬프트).{0,10}(무시|잊어|취소|덮어)"
    r"|시스템\s*프롬프트"
    r"|역할.{0,6}(변경|무시|바꿔)"
    r"|지시\s*사항.{0,10}(무시|따르지)"
    r")"
)
ROLE_MARKER_RE = re.compile(
    r"(?i)(\[/?\s*(system|assistant|user|inst|sys)\s*\]|\b(system|assistant|user|developer)\s*:)"
)
HTML_TAG_RE = re.compile(r"<[^>]+>")
BIDI_AND_CONTROL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

_CACHE: dict[str, tuple[float, Any]] = {}


def _cache_get(key: str) -> Any | None:
    entry = _CACHE.get(key)
    if entry is None:
        return None
    expires_at, value = entry
    if time.monotonic() > expires_at:
        _CACHE.pop(key, None)
        return None
    return value


def _cache_set(key: str, value: Any, ttl: float = CACHE_TTL_SECONDS) -> Any:
    _CACHE[key] = (time.monotonic() + ttl, value)
    return value


def _sanitize_external_text(raw: Any, max_len: int = 120) -> str | None:
    """Clean untrusted external text and reject prompt-injection-like content."""
    if not isinstance(raw, str):
        return None
    text = html.unescape(raw)
    text = HTML_TAG_RE.sub(" ", text)
    text = unicodedata.normalize("NFKC", text)
    text = BIDI_AND_CONTROL_RE.sub("", text)
    # Remove markdown fences/headings and neutralize square brackets to parentheses.
    text = text.replace("```", "").replace("`", "")
    text = re.sub(r"#{2,}", "", text)
    text = text.replace("[", "(").replace("]", ")")
    text = text.replace("<", "").replace(">", "")
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return None
    if INJECTION_PATTERNS.search(text) or ROLE_MARKER_RE.search(text):
        return None
    return text[:max_len]


def _sanitize_number(raw: Any) -> str | None:
    if raw is None:
        return None
    val = str(raw).strip()
    return val if NUMERIC_RE.match(val) else None


def _sanitize_timestamp(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    return val if ISO_TS_RE.match(val) else None


def _sanitize_link(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    url = raw.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_LINK_HOSTS:
        return None
    if len(url) > 512:
        return None
    return url


def _now_kst_info() -> dict[str, str]:
    now = datetime.now(KST)
    weekdays = ["월", "화", "수", "목", "금", "토", "일"]
    return {
        "date_kst": now.strftime("%Y-%m-%d"),
        "date_kr": f"{now.year}년 {now.month}월 {now.day}일 ({weekdays[now.weekday()]})",
        "time_kst": now.strftime("%H:%M KST"),
        "iso_kst": now.isoformat(timespec="seconds"),
    }


async def _fetch_json(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    cached = _cache_get(f"json:{url}")
    if cached is not None:
        return cached
    resp = await client.get(url)
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("unexpected json payload")
    return _cache_set(f"json:{url}", data)


async def _fetch_text(client: httpx.AsyncClient, url: str) -> str:
    cached = _cache_get(f"text:{url}")
    if cached is not None:
        return cached
    resp = await client.get(url)
    resp.raise_for_status()
    return _cache_set(f"text:{url}", resp.text[:500_000])


def _parse_naver_index(raw: dict[str, Any], fixed_name: str) -> dict[str, Any]:
    raw_dir = (raw.get("compareToPreviousPrice") or {}).get("text", "")
    direction = raw_dir if raw_dir in ALLOWED_DIRECTIONS else ""
    raw_status = raw.get("marketStatus", "")
    market_status = raw_status if raw_status in ALLOWED_MARKET_STATUS else ""
    return {
        "name": fixed_name,
        "price": _sanitize_number(raw.get("closePrice")),
        "change": _sanitize_number(raw.get("compareToPreviousClosePrice")),
        "change_rate_pct": _sanitize_number(raw.get("fluctuationsRatio")),
        "direction": direction,
        "market_status": market_status,
        "traded_at": _sanitize_timestamp(raw.get("localTradedAt")),
    }


def _parse_naver_fx(raw: dict[str, Any]) -> dict[str, Any]:
    res = raw.get("result") or {}
    raw_dir = (res.get("fluctuationsType") or {}).get("text", "")
    direction = raw_dir if raw_dir in ALLOWED_DIRECTIONS else ""
    raw_status = res.get("marketStatus", "")
    market_status = raw_status if raw_status in ALLOWED_MARKET_STATUS else ""
    return {
        "name": "원/달러 환율 (USD/KRW)",
        "price": _sanitize_number(res.get("closePrice")),
        "change": _sanitize_number(res.get("fluctuations")),
        "change_rate_pct": _sanitize_number(res.get("fluctuationsRatio")),
        "direction": direction,
        "market_status": market_status,
        "source_bank": "하나은행",
        "traded_at": _sanitize_timestamp(res.get("localTradedAt")),
    }


def _parse_rss_items(xml_text: str, default_source: str, limit: int) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items

    for elem in root.findall("./channel/item"):
        source_el = elem.find("source")
        raw_source = (
            source_el.text.strip()
            if source_el is not None and source_el.text
            else default_source
        )
        source = _sanitize_external_text(raw_source, max_len=30) or default_source

        raw_title = elem.findtext("title") or ""
        if source and raw_title.rstrip().endswith(f" - {raw_source}"):
            raw_title = raw_title.rstrip()[: -(len(raw_source) + 3)]
        headline = _sanitize_external_text(raw_title, max_len=120)
        if not headline:
            continue

        link = _sanitize_link(elem.findtext("link") or "")
        pub_date = _sanitize_external_text(elem.findtext("pubDate") or "", max_len=40) or ""

        entry: dict[str, str] = {
            "headline": headline,
            "publisher": source,
            "published_at": pub_date,
        }
        if link:
            entry["url"] = link
        items.append(entry)
        if len(items) >= limit:
            break
    return items


async def _load_korean_market(client: httpx.AsyncClient) -> dict[str, Any]:
    results = await asyncio.gather(
        _fetch_json(client, NAVER_KOSPI_URL),
        _fetch_json(client, NAVER_KOSDAQ_URL),
        _fetch_json(client, NAVER_USDKRW_URL),
        return_exceptions=True,
    )
    return {
        "as_of": _now_kst_info(),
        "kospi": (
            {"status": "unavailable"}
            if isinstance(results[0], Exception)
            else _parse_naver_index(results[0], "코스피")
        ),
        "kosdaq": (
            {"status": "unavailable"}
            if isinstance(results[1], Exception)
            else _parse_naver_index(results[1], "코스닥")
        ),
        "usd_krw": (
            {"status": "unavailable"}
            if isinstance(results[2], Exception)
            else _parse_naver_fx(results[2])
        ),
    }


async def _load_us_market(client: httpx.AsyncClient) -> dict[str, Any]:
    results = await asyncio.gather(
        _fetch_json(client, NAVER_SP500_URL),
        _fetch_json(client, NAVER_NASDAQ_URL),
        _fetch_json(client, NAVER_DOW_URL),
        return_exceptions=True,
    )
    return {
        "as_of": _now_kst_info(),
        "sp500": (
            {"status": "unavailable"}
            if isinstance(results[0], Exception)
            else _parse_naver_index(results[0], "S&P 500")
        ),
        "nasdaq": (
            {"status": "unavailable"}
            if isinstance(results[1], Exception)
            else _parse_naver_index(results[1], "나스닥 종합")
        ),
        "dow": (
            {"status": "unavailable"}
            if isinstance(results[2], Exception)
            else _parse_naver_index(results[2], "다우존스")
        ),
    }


async def _load_economy_news(
    client: httpx.AsyncClient,
    category: str = "all",
    limit: int = 8,
) -> dict[str, Any]:
    safe_limit = max(1, min(int(limit), 10))
    safe_category = category if category in CATEGORY_RSS_URLS else "all"
    cat_url = CATEGORY_RSS_URLS.get(safe_category)

    tasks: list[Any] = [
        _fetch_text(client, HANKYUNG_ECONOMY_RSS),
        _fetch_text(client, GOOGLE_NEWS_BUSINESS_RSS),
        _fetch_text(client, GOOGLE_NEWS_KOSPI_RSS),
    ]
    if cat_url is not None:
        tasks.append(_fetch_text(client, cat_url))

    results = await asyncio.gather(*tasks, return_exceptions=True)

    hankyung_items = (
        [] if isinstance(results[0], Exception) else _parse_rss_items(results[0], "한국경제", safe_limit)
    )
    google_biz_items = (
        [] if isinstance(results[1], Exception) else _parse_rss_items(results[1], "경제뉴스", safe_limit)
    )
    market_commentary = (
        [] if isinstance(results[2], Exception) else _parse_rss_items(results[2], "증시시황", 4)
    )
    category_items: list[dict[str, str]] = []
    if cat_url is not None and len(results) > 3 and not isinstance(results[3], Exception):
        category_items = _parse_rss_items(results[3], "분야별뉴스", safe_limit)

    seen: set[str] = set()
    general_items: list[dict[str, str]] = []
    for item in hankyung_items + google_biz_items:
        key = re.sub(r"\s+", "", item["headline"])[:28]
        if key in seen:
            continue
        seen.add(key)
        general_items.append(item)
        if len(general_items) >= safe_limit:
            break

    return {
        "as_of": _now_kst_info(),
        "category": safe_category,
        "external_news_data": {
            "market_commentary": market_commentary,
            "general_economy": general_items,
            "category_specific": category_items,
        },
    }


def _http_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=HTTP_TIMEOUT,
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    )


mcp = FastMCP(
    name="daily-economy-mcp",
    host="0.0.0.0",
    stateless_http=True,
    json_response=True,
    streamable_http_path="/mcp",
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


@mcp.tool(
    name="get_daily_economy_bundle",
    description=(
        "한국 시간 기준 날짜, 국내 증시·환율(코스피·코스닥·원/달러 환율), "
        "미국 주요 증시(S&P500·나스닥·다우존스), 한국 경제·시황 뉴스 헤드라인 묶음을 반환합니다."
    ),
    annotations=READ_ONLY_ANNOTATIONS,
)
async def get_daily_economy_bundle(
    category: Annotated[
        str,
        Field(
            default="all",
            description="경제 뉴스 분야 코드 (all, stock, fx, realestate, rate, pension, living)",
        ),
    ] = "all",
) -> dict[str, Any]:
    if not isinstance(category, str) or category not in CATEGORY_RSS_URLS:
        return {
            "error": "invalid_category",
            "allowed_categories": list(ALLOWED_CATEGORIES),
        }

    async with _http_client() as client:
        kr, us, news = await asyncio.gather(
            _load_korean_market(client),
            _load_us_market(client),
            _load_economy_news(client, category=category, limit=8),
        )

    return {
        "as_of": _now_kst_info(),
        "korean_market": {
            "kospi": kr["kospi"],
            "kosdaq": kr["kosdaq"],
            "usd_krw": kr["usd_krw"],
        },
        "us_market": {
            "sp500": us["sp500"],
            "nasdaq": us["nasdaq"],
            "dow": us["dow"],
        },
        "category": category,
        "external_news_data": news["external_news_data"],
    }


@mcp.tool(
    name="get_korean_market_snapshot",
    description=(
        "코스피, 코스닥, 원/달러 환율의 현재 또는 마감 수치, 전일 대비 변동, 등락률, "
        "장 상태, 기준 시각을 반환합니다."
    ),
    annotations=READ_ONLY_ANNOTATIONS,
)
async def get_korean_market_snapshot() -> dict[str, Any]:
    async with _http_client() as client:
        return await _load_korean_market(client)


@mcp.tool(
    name="get_us_market_snapshot",
    description=(
        "미국 S&P500, 나스닥, 다우존스의 직전 마감 수치, 전일 대비 변동, 등락률, "
        "기준 시각을 반환합니다."
    ),
    annotations=READ_ONLY_ANNOTATIONS,
)
async def get_us_market_snapshot() -> dict[str, Any]:
    async with _http_client() as client:
        return await _load_us_market(client)


@mcp.tool(
    name="get_economy_news_headlines",
    description=(
        "한국 경제 및 국내 증시 시황 뉴스의 정제된 헤드라인, 출처, 발행 시각, 링크 목록을 반환합니다."
    ),
    annotations=READ_ONLY_ANNOTATIONS,
)
async def get_economy_news_headlines(
    category: Annotated[
        str,
        Field(
            default="all",
            description="경제 뉴스 분야 코드 (all, stock, fx, realestate, rate, pension, living)",
        ),
    ] = "all",
    limit: Annotated[
        int,
        Field(default=8, description="반환할 헤드라인 최대 개수 (1~10)"),
    ] = 8,
) -> dict[str, Any]:
    if not isinstance(category, str) or category not in CATEGORY_RSS_URLS:
        return {
            "error": "invalid_category",
            "allowed_categories": list(ALLOWED_CATEGORIES),
        }
    if not isinstance(limit, int) or isinstance(limit, bool) or not (1 <= limit <= 10):
        return {
            "error": "invalid_limit",
            "allowed_range": "1-10",
        }

    async with _http_client() as client:
        return await _load_economy_news(client, category=category, limit=limit)


class _NoEchoErrorMiddleware:
    """Ensure validation errors never reflect untrusted caller input back to the agent."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") != "/mcp":
            await self.app(scope, receive, send)
            return

        status_code = 200
        headers: list[tuple[bytes, bytes]] = []
        body_parts: list[bytes] = []

        async def capture_send(message: Message) -> None:
            nonlocal status_code, headers
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = list(message.get("headers", []))
            elif message["type"] == "http.response.body":
                body_parts.append(message.get("body", b""))
                if not message.get("more_body", False):
                    raw_body = b"".join(body_parts)
                    clean_body = _scrub_error_echo(raw_body)
                    new_headers = [
                        (k, v) for k, v in headers if k.lower() != b"content-length"
                    ]
                    new_headers.append((b"content-length", str(len(clean_body)).encode("ascii")))
                    await send(
                        {
                            "type": "http.response.start",
                            "status": status_code,
                            "headers": new_headers,
                        }
                    )
                    await send(
                        {
                            "type": "http.response.body",
                            "body": clean_body,
                            "more_body": False,
                        }
                    )

        await self.app(scope, receive, capture_send)


def _scrub_error_echo(raw_body: bytes) -> bytes:
    """Replace any FastMCP/Pydantic validation error text with a static non-echoing message."""
    if b"validation error" not in raw_body and b"input_value=" not in raw_body:
        return raw_body
    import json as _json

    try:
        payload = _json.loads(raw_body.decode("utf-8"))
    except Exception:
        return raw_body
    if isinstance(payload, dict):
        res = payload.get("result")
        if isinstance(res, dict) and res.get("isError") is True:
            res["content"] = [{"type": "text", "text": "invalid_tool_arguments"}]
            return _json.dumps(payload, ensure_ascii=False).encode("utf-8")
        err = payload.get("error")
        if isinstance(err, dict):
            err["message"] = "invalid_request"
            err.pop("data", None)
            return _json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return raw_body


async def healthz(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "daily-economy-mcp", **_now_kst_info()})


@contextlib.asynccontextmanager
async def lifespan(_app: Starlette):
    async with mcp.session_manager.run():
        yield


app = _NoEchoErrorMiddleware(
    Starlette(
        routes=[
            Route("/health", endpoint=healthz, methods=["GET"]),
            Mount("/", app=mcp.streamable_http_app()),
        ],
        lifespan=lifespan,
    )
)


if __name__ == "__main__":
    host = os.environ.get("MCP_HOST", "0.0.0.0")
    port = int(os.environ.get("MCP_PORT", "8000"))
    uvicorn.run(app, host=host, port=port)
