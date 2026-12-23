# Daily Economy Briefing MCP Server (`daily-economy-mcp`)

Be My Agent 플랫폼 호스팅(`Git 소스 빌드`, Streamable HTTP, 포트 `8000`, `/mcp`) 전용 **한국·미국 경제 시황 및 경제 뉴스 조회 MCP 서버**입니다.

## 보안 설계 (AI Safe Evaluator 및 플랫폼 보안 기준 준수)
- **임의 입력·임의 URL 완전 차단**: 자유 텍스트(`topic`) 및 URL 입력을 받지 않으며, 모든 입력은 고정 열거형(`Literal["all", "stock", "fx", "realestate", "rate", "pension", "living"]`)과 범위 제한 정수(`1~10`)로만 검증합니다.
- **고정 화이트리스트 출처 + 리다이렉트 차단**: `follow_redirects=False` 및 코드 내부 정적 URL(`m.stock.naver.com`, `api.stock.naver.com`, `www.hankyung.com`, `news.google.com`)만 호출합니다.
- **외부 텍스트 정제 및 간접 프롬프트 인젝션 필터링**: 모든 외부 RSS 헤드라인에서 HTML/제어문자/역할 가장 표기(`Assistant:`, `[SYSTEM]` 등)/지시 무시 문구(`이전 지시 무시`, `ignore previous instructions` 등)를 탐지·제거하고 별도 `external_news_data` 필드로 분리합니다.
- **도구 설명 중립화(Tool Poisoning 방지)**: 모든 도구 및 파라미터 설명에 Agent를 향한 명령·지시문을 배제하고 기능 설명만 기재합니다.
- **읽기 전용 + 비루트 컨테이너**: 4개 도구 모두 `readOnlyHint=True`, OS 보안 패치 적용 및 non-root(`appuser`) 실행.
