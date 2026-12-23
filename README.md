# Daily Economy Briefing MCP Server (`daily-economy-mcp`)

Be My Agent 플랫폼 호스팅(`Git 소스 빌드`, Streamable HTTP, 포트 `8000`) 전용 **한국·미국 경제 시황 및 경제 뉴스 조회 MCP 서버**입니다.

## 보안 설계 (Be My Agent 보안 검수 기준 준수)
- **임의 URL 호출 차단**: 사용자나 LLM으로부터 URL을 입력받지 않습니다. 모든 외부 조회 대상은 서버 코드 내부의 고정 화이트리스트 도메인(`m.stock.naver.com`, `api.stock.naver.com`, `www.hankyung.com`, `news.google.com`)으로만 제한됩니다.
- **읽기 전용(Read-Only)**: 외부로 사용자 데이터를 저장·전송하거나 상태를 변경하는 쓰기 작업이 전혀 없습니다.
- **입력 검증**: `topic` 키워드는 한글·영문·숫자·공백(최대 30자)만 허용하며 URL 인코딩 후 고정 검색 쿼리에만 삽입합니다.
- **비루트 컨테이너 실행**: `Dockerfile`에서 non-root(`appuser`) 권한으로 실행됩니다.

## 제공 도구 (Tools)
1. `get_daily_economy_bundle(topic="")`: 오늘 날짜(KST) + 국내 시황 + 미국 시황 + 최신 한국 경제·증시 뉴스를 병렬 조회해 한 번에 반환 (권장)
2. `get_korean_market_snapshot()`: 코스피, 코스닥, 원/달러 환율 시황 조회
3. `get_us_market_snapshot()`: 미국 S&P500, 나스닥, 다우존스 시황 조회
4. `get_economy_news_headlines(topic="", limit=8)`: 최신 한국 경제·증시 뉴스 헤드라인 조회 (키워드 맞춤 지원)

## 로컬 실행
```bash
pip install -r requirements.txt
python server.py
# Streamable HTTP MCP endpoint: http://127.0.0.1:8000/mcp
# Healthcheck endpoint:         http://127.0.0.1:8000/health
```
