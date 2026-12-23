"""Daily Economy Briefing MCP Server (Streamable HTTP).

Read-only, strictly whitelisted Korean & US market snapshot and Korean economy news MCP server
designed for Be My Agent Console hosting (Git source build, port 8000, /mcp).
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import os
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

KST = timezone(timedelta(hours=9))
USER_AGENT = "BeMyAgent-DailyEconomyMCP/1.0 (+https://www.be-myagent.ai)"
HTTP_TIMEOUT = 10.0
CACHE_TTL_SECONDS = 60.0

# Hardcoded allowlisted upstream endpoints (no arbitrary user-supplied URLs permitted).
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
GOOGLE_NEWS_SEARCH_BASE = "https://news.google.com/rss/search"

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

# Simple in-memory TTL cache to avoid redundant upstream hits.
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


def _sanitize_topic(topic: str) -> str:
    """Allow only Korean, English, digits, and whitespace (max 30 chars)."""
    cleaned = re.sub(r"[^0-9A-Za-z가-힣\s]", " ", topic or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:30]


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
    return _cache_set(f"json:{url}", resp.json())


async def _fetch_text(client: httpx.AsyncClient, url: str) -> str:
    cached = _cache_get(f"text:{url}")
    if cached is not None:
        return cached
    resp = await client.get(url)
    resp.raise_for_status()
    return _cache_set(f"text:{url}", resp.text)


def _parse_naver_index(raw: dict[str, Any], fallback_name: str) -> dict[str, Any]:
    direction = (raw.get("compareToPreviousPrice") or {}).get("text", "")
    return {
        "name": raw.get("stockName") or raw.get("indexName") or fallback_name,
        "price": raw.get("closePrice"),
        "change": raw.get("compareToPreviousClosePrice"),
        "change_rate_pct": raw.get("fluctuationsRatio"),
        "direction": direction,
        "market_status": raw.get("marketStatus"),
        "traded_at": raw.get("localTradedAt"),
    }


def _parse_naver_fx(raw: dict[str, Any]) -> dict[str, Any]:
    res = raw.get("result") or {}
    direction = (res.get("fluctuationsType") or {}).get("text", "")
    return {
        "name": res.get("name") or "원/달러 환율 (USD/KRW)",
        "price": res.get("closePrice"),
        "change": res.get("fluctuations"),
        "change_rate_pct": res.get("fluctuationsRatio"),
        "direction": direction,
        "market_status": res.get("marketStatus"),
        "source_bank": (res.get("stockExchangeType") or {}).get("nameKor") or "하나은행",
        "traded_at": res.get("localTradedAt"),
    }


def _parse_rss_items(xml_text: str, default_source: str, limit: int) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items

    for elem in root.findall("./channel/item"):
        title = html.unescape((elem.findtext("title") or "").strip())
        link = (elem.findtext("link") or "").strip()
        pub_date = (elem.findtext("pubDate") or "").strip()
        source_el = elem.find("source")
        source = (
            html.unescape(source_el.text.strip())
            if source_el is not None and source_el.text
            else default_source
        )
        # Strip trailing " - 언론사" from Google News titles if source is already captured.
        if source and title.endswith(f" - {source}"):
            title = title[: -(len(source) + 3)].strip()
        if not title:
            continue
        items.append(
            {
                "title": title,
                "source": source,
                "published_at": pub_date,
                "link": link,
            }
        )
        if len(items) >= limit:
            break
    return items


async def _load_korean_market(client: httpx.AsyncClient) -> dict[str, Any]:
    kospi_task = _fetch_json(client, NAVER_KOSPI_URL)
    kosdaq_task = _fetch_json(client, NAVER_KOSDAQ_URL)
    fx_task = _fetch_json(client, NAVER_USDKRW_URL)
    results = await asyncio.gather(kospi_task, kosdaq_task, fx_task, return_exceptions=True)

    out: dict[str, Any] = {"as_of": _now_kst_info()}
    out["kospi"] = (
        {"error": "코스피 조회 실패"}
        if isinstance(results[0], Exception)
        else _parse_naver_index(results[0], "코스피")
    )
    out["kosdaq"] = (
        {"error": "코스닥 조회 실패"}
        if isinstance(results[1], Exception)
        else _parse_naver_index(results[1], "코스닥")
    )
    out["usd_krw"] = (
        {"error": "원/달러 환율 조회 실패"}
        if isinstance(results[2], Exception)
        else _parse_naver_fx(results[2])
    )
    return out


async def _load_us_market(client: httpx.AsyncClient) -> dict[str, Any]:
    sp_task = _fetch_json(client, NAVER_SP500_URL)
    nq_task = _fetch_json(client, NAVER_NASDAQ_URL)
    dow_task = _fetch_json(client, NAVER_DOW_URL)
    results = await asyncio.gather(sp_task, nq_task, dow_task, return_exceptions=True)

    out: dict[str, Any] = {"as_of": _now_kst_info()}
    out["sp500"] = (
        {"error": "S&P500 조회 실패"}
        if isinstance(results[0], Exception)
        else _parse_naver_index(results[0], "S&P 500")
    )
    out["nasdaq"] = (
        {"error": "나스닥 조회 실패"}
        if isinstance(results[1], Exception)
        else _parse_naver_index(results[1], "나스닥 종합")
    )
    out["dow"] = (
        {"error": "다우존스 조회 실패"}
        if isinstance(results[2], Exception)
        else _parse_naver_index(results[2], "다우존스")
    )
    return out


async def _load_economy_news(
    client: httpx.AsyncClient,
    topic: str = "",
    limit: int = 8,
) -> dict[str, Any]:
    safe_limit = max(1, min(int(limit), 15))
    clean_topic = _sanitize_topic(topic)

    tasks: list[Any] = [
        _fetch_text(client, HANKYUNG_ECONOMY_RSS),
        _fetch_text(client, GOOGLE_NEWS_BUSINESS_RSS),
    ]
    market_reason_url = (
        f"{GOOGLE_NEWS_SEARCH_BASE}?"
        + urllib.parse.urlencode(
            {"q": "코스피 마감 시황", "hl": "ko", "gl": "KR", "ceid": "KR:ko"}
        )
    )
    tasks.append(_fetch_text(client, market_reason_url))

    topic_url: str | None = None
    if clean_topic:
        topic_url = (
            f"{GOOGLE_NEWS_SEARCH_BASE}?"
            + urllib.parse.urlencode(
                {"q": f"{clean_topic} 경제", "hl": "ko", "gl": "KR", "ceid": "KR:ko"}
            )
        )
        tasks.append(_fetch_text(client, topic_url))

    results = await asyncio.gather(*tasks, return_exceptions=True)

    hankyung_items = (
        [] if isinstance(results[0], Exception) else _parse_rss_items(results[0], "한국경제", safe_limit)
    )
    google_biz_items = (
        [] if isinstance(results[1], Exception) else _parse_rss_items(results[1], "구글뉴스", safe_limit)
    )
    market_reason_items = (
        [] if isinstance(results[2], Exception) else _parse_rss_items(results[2], "구글뉴스", 4)
    )
    topic_items: list[dict[str, str]] = []
    if topic_url is not None and len(results) > 3 and not isinstance(results[3], Exception):
        topic_items = _parse_rss_items(results[3], "구글뉴스", safe_limit)

    # Merge general headlines with simple title deduplication.
    seen: set[str] = set()
    general_headlines: list[dict[str, str]] = []
    for item in hankyung_items + google_biz_items:
        key = re.sub(r"\s+", "", item["title"])[:28]
        if key in seen:
            continue
        seen.add(key)
        general_headlines.append(item)
        if len(general_headlines) >= safe_limit:
            break

    payload: dict[str, Any] = {
        "as_of": _now_kst_info(),
        "market_commentary_headlines": market_reason_items,
        "general_economy_headlines": general_headlines,
    }
    if clean_topic:
        payload["topic"] = clean_topic
        payload["topic_headlines"] = topic_items
    return payload


def _http_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=HTTP_TIMEOUT,
        follow_redirects=True,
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
        "오늘 날짜(한국 시간 KST), 국내 증시·환율(코스피·코스닥·원/달러 환율), "
        "미국 주요 증시(S&P500·나스닥·다우존스), 코스피 시황 해설 헤드라인, "
        "최신 한국 경제 뉴스를 한 번에 병렬 조회합니다. "
        "데일리 경제 브리핑 요청 시 이 도구를 가장 먼저 호출하세요. "
        "사용자가 특정 주제(예: 부동산, 금리, 환율, 삼성전자)를 함께 요청하면 topic에 넣어주세요."
    ),
    annotations=READ_ONLY_ANNOTATIONS,
)
async def get_daily_economy_bundle(topic: str = "") -> dict[str, Any]:
    async with _http_client() as client:
        kr_task = _load_korean_market(client)
        us_task = _load_us_market(client)
        news_task = _load_economy_news(client, topic=topic, limit=8)
        kr, us, news = await asyncio.gather(kr_task, us_task, news_task)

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
        "news": {
            "topic": news.get("topic", ""),
            "topic_headlines": news.get("topic_headlines", []),
            "market_commentary_headlines": news["market_commentary_headlines"],
            "general_economy_headlines": news["general_economy_headlines"],
        },
    }


@mcp.tool(
    name="get_korean_market_snapshot",
    description=(
        "코스피, 코스닥, 원/달러 환율의 최신 수치와 전일 대비 등락, 등락률, 장 상태, "
        "기준 시각(KST)을 조회합니다. 읽기 전용이며 외부로 데이터를 저장하지 않습니다."
    ),
    annotations=READ_ONLY_ANNOTATIONS,
)
async def get_korean_market_snapshot() -> dict[str, Any]:
    async with _http_client() as client:
        return await _load_korean_market(client)


@mcp.tool(
    name="get_us_market_snapshot",
    description=(
        "미국 주요 증시(S&P500, 나스닥, 다우존스)의 직전 마감 수치, 전일 대비 등락, "
        "등락률, 기준 시각을 조회합니다. 읽기 전용이며 외부로 데이터를 저장하지 않습니다."
    ),
    annotations=READ_ONLY_ANNOTATIONS,
)
async def get_us_market_snapshot() -> dict[str, Any]:
    async with _http_client() as client:
        return await _load_us_market(client)


@mcp.tool(
    name="get_economy_news_headlines",
    description=(
        "최신 한국 경제 뉴스 헤드라인과 국내 증시 시황 뉴스 제목·출처·발행시각·링크를 조회합니다. "
        "특정 관심 키워드(예: 부동산, 금리, 환율, 연금)가 있으면 topic에 넣으세요."
    ),
    annotations=READ_ONLY_ANNOTATIONS,
)
async def get_economy_news_headlines(topic: str = "", limit: int = 8) -> dict[str, Any]:
    async with _http_client() as client:
        return await _load_economy_news(client, topic=topic, limit=limit)


async def healthz(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "daily-economy-mcp", **_now_kst_info()})


@contextlib.asynccontextmanager
async def lifespan(_app: Starlette):
    async with mcp.session_manager.run():
        yield


app = Starlette(
    routes=[
        Route("/health", endpoint=healthz, methods=["GET"]),
        Mount("/", app=mcp.streamable_http_app()),
    ],
    lifespan=lifespan,
)


if __name__ == "__main__":
    host = os.environ.get("MCP_HOST", "0.0.0.0")
    port = int(os.environ.get("MCP_PORT", "8000"))
    uvicorn.run(app, host=host, port=port)
