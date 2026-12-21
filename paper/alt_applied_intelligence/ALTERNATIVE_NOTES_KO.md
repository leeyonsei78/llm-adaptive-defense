# Applied Intelligence 대안 원고 패키지 — 변환 노트 (2026-12-20)

## 기준과 산출물

- 기준: `origin/polish/academic-tone` (`30ce97c`, IEEE TDSC 심사 중 원고의 격식체·AI 투 문체 제거본)
- 작업 브랜치: `alt/applied-intelligence` (`main`, `paper/tdsc-q1`, `polish/academic-tone`은 수정하지 않음)
- 산출물 (`paper/alt_applied_intelligence/`)
  - `manuscript_AppliedIntelligence.docx` — Applied Intelligence(Springer Nature)용 단일 단 A4 원고
  - `supplementary_AppliedIntelligence.docx` — Electronic Supplementary Material (Online Resource 1; Sections S1–S14, Tables S1–S11)
  - `COVER_LETTER_AppliedIntelligence.docx` — Editor-in-Chief(Applied Intelligence) 수신 커버레터, 표준 구독 모델($0 APC) 명시
  - `SHA256SUMS_alt_applied_intelligence` — 위 3개 파일 SHA-256

> 아직 어느 포털에도 투고하지 않은 사전 준비본이다. 현재 TDSC 심사 중인 원고는 건드리지 않았다.

## 무엇을 바꿨나 (TDSC 12쪽 격식체본 → Applied Intelligence)

1. **제목**: `Adaptive LLM-Based Defense Against AI-Driven Attacks: Enforcement Timing, Capability Ladders, and the Signature–Context Dichotomy`
   — "adaptive LLM-based defense"를 앞세워 저널의 지능형 시스템·복잡한 실무 문제 적용 스코프에 맞췄다.
2. **초록**: 250단어(지침 150–250단어 상한). "deployable adaptive defense / applied intelligence" 프레임을 넣고 나머지 문장과 수치는 유지.
3. **1 Introduction**: 첫 문단에서 "dependable adaptive defense is an applied-intelligence problem"으로 문제를 규정, 둘째 문단 끝에 "배포 가능한 방어 아키텍처에서 지능형 계층이 가치를 더하는 지점"이라는 목적 문장 추가, RQ3·C2에 "adaptive defense architecture" 표현 반영. RQ1–RQ4·C1–C4의 수치와 주장은 그대로.
4. **6.6 Scope and Limitations 신설** (기존 6.6 Implications는 6.7로 이동): 합성 테스트베드, n = 12(기능 사다리·교차 모델 per cell), n = 18(독립 에이전트 블라인드 홀드아웃: 17/18 vs 13/18, McNemar p ≥ 0.125로 유의하지 않음), CSIC-2010 50+50(GET만), 모델 계열 1~2개, 교차 모델 24셀 중 3셀 비트 재현 불가를 솔직하게 명시. 과장 없음.
5. **7 Conclusion**: 기존 측정 7항목·자율 에이전트 문단 뒤에 실무 적용 함의 문단 추가(룰–LLM 분업, 문맥 제공, 집행 시점, 타깃측 ground truth 검증, 소표본 한계 명시).
6. **형식·상호 참조**: IEEE 로마 숫자 절/표 번호를 Springer 소수점 체계로 변환
   - 절: `I`→`1` … `VII`→`7`, 하위절 `A`→`2.1` 등(전 절·보충자료·표 셀까지), 본문 `Section V-C`→`Section 5.3`, `Table IV`→`Table 4` 등.
   - 표 8개·그림 3개의 번호·내용·수치·캡션 데이터는 동일(표 셀 텍스트의 상호 참조만 변환). 그림 캡션 끝 마침표만 Springer 지침대로 제거.
   - 제목 블록: `Jongjae Lee`, `Independent Researcher, Seoul, Republic of Korea`, `E-mail: privat@naver.com`, `ORCID: 0009-0001-2693-1482` (연세대·라이나 표기 없음).
7. **참고문헌**: 같은 31개 항목, 같은 [1]–[31] 번호를 Springer Basic(번호식) 형식으로 재배열 (`Surname Initials (Year) Title. Journal vol:pages. https://doi.org/...`, 목록은 `1.` 번호, 저널 약어 대신 정식 명칭, `http://doi.org`→`https://doi.org`).
8. **Statements and Declarations**: Springer가 요구하는 라벨 단위 문단으로 정리(Funding, Competing Interests, Author Contributions, Data Availability, Ethics Approval, Consent to Participate, Consent for Publication, Use of Generative AI and AI-Assisted Tools, Acknowledgements). 문구·사실은 TDSC 판과 동일.
9. **약어 첫 언급 풀이**(Springer 지침): WAF, SQLi, RPS(공식 floor(L × RPS) + 1의 L·RPS 정의 포함), VM, CI, BFLA, XSS, p95. 수치·결과 변화 없음.
10. **보충자료(Online Resource 1)**: TDSC S1–S14·Tables S1–S11을 같은 번호로 유지, IEEE 저널명 문구와 로마 숫자 참조만 Applied Intelligence/소수점 체계로 변환. 표 11개 그대로.

## 바뀌지 않은 것 (무결성 확인)

- 모든 수치 토큰 집합 비교: TDSC 격식체본에 있던 숫자 토큰이 새 원고에 **하나도 빠지지 않고 모두 존재**(추가된 숫자는 새 절 번호와 6.6/결론의 기존 수치 재진술뿐).
- 본문 표 8개: 행·열·셀 텍스트가 TDSC 격식체본과 완전히 동일. 그림 3개: 동일 PNG, 캡션 길이 ±1자(끝 마침표 제거).
- 실험·결과·표·그림·참고문헌 31개 목록의 내용은 변경 없음.

## 저널 지침 대조 (Applied Intelligence, Springer Nature)

- 모델: Hybrid. 표준 구독 모델 시 APC $0 → 커버레터에 `I request publication under the standard subscription model ($0 APC).` 명시.
- 초록 150–250단어: 250단어. 키워드 4–6개: 6개(`Large language models, Adaptive defense architecture, Account takeover, Policy enforcement timing, API business-logic attacks, Autonomous attack agents`).
- 제목·저자·소속·교신 이메일·ORCID: 첫 페이지에 기재. `.docx` 제출 가능(지침: 편집 가능한 원고 파일 필수).
- 제목 단계: 소수점 체계, 최대 3단계(본 원고는 2단계까지).
- 참고문헌: 순번제 Springer Basic, 본문 `[n]` 인용.
- Statements and Declarations 포함. 데이터 가용성 문구는 저장소 `release tag ijis-v1` 그대로(공개).
- Supplementary Information: 본문에서 `Electronic Supplementary Material (Online Resource 1; Sections S1–S14, Tables S1–S11)`로 지칭.

## 투고 전에 사람이 확인할 것

- 커버레터 날짜가 `20 December 2026`으로 적혀 있음 → 실제 투고일에 맞춰 수정.
- 커버레터의 "not under consideration elsewhere"는 TDSC 심사가 끝난 뒤(데스크 리젝트 확정 후)에만 사실이 됨. 그 전에는 포털 투고 금지.
- 커버레터 수신자를 `Dear Professor Fujita,`로 적음(현 Editor-in-Chief Hamido Fujita, 2026-12-20 editorial board 페이지 기준). 표기 변경을 원하면 여기만 고치면 됨.
- 6.7 Implications 문단의 "no commercial security product was evaluated"는 본문 2.1의 "not a commercial WAF"와 일관됨.
- 투고 시 Editor가 Supplementary 파일을 Online Resource 1로 업로드. 본문의 `Supplementary Table S#` 표기는 그대로 유지됨.
- 빌드 스크립트·블록 원본은 작업 당시 `/workspace/scratch/alt_applied_intelligence/`에만 있으며 저장소에는 최종 산출물만 커밋함.

## 검증

- `python3 -m pytest -q --ignore=research --ignore=evidence --ignore=paper` → **92 passed** (24.55s, 2026-12-20). `research/behavior_runs/.../test_behavior_study.py`와 동명 파일이 있어 루트에서 `--ignore` 없이 돌리면 수집 오류가 나는 기존 저장소 사정이며, 이 브랜치 변경과 무관함.

## 2026-12-21 보완 (TDSC 프리스크리닝 리젝트 후)

배경: 2026-12-18 IEEE TDSC에 투고한 같은 논문이 12-20 프리스크리닝에서 리젝트(사유 미제공, TDSC 6개월 재투고 제한)되었고, 사용자와 정한 방향대로 새 실험 없이(표본 확대 보류) (1) 기여를 "측정 결과"에서 "다시 쓸 수 있는 방법론·절차"로 한 단계 올리고 (2) 언어·가독성을 다듬어 이번 주 Applied Intelligence로 투고하기로 했다. 이번 보완은 `manuscript_AppliedIntelligence.docx` 한 파일에만 적용했고, 커버레터·보충자료·제목·저자 표기는 건드리지 않았다.

### 바뀐 곳과 이유

1. **1 Introduction 기여 문단 재구성** — C1–C4를 단발성 측정이 아니라 다시 쓸 수 있는 산출로 다시 썼다.
   - **(C1)** capability-ladder 프로토콜 + 조건별 측정 그리드 (timing·capability·model pairing, Qwen·DeepSeek·Llama·GPT-5, reproducible local environment — 기존 문구 유지).
   - **(C2)** enforcement-timing 모델: 비동기 노출 창 `floor(L × RPS) + 1`(추론 지연 L, 요청률 RPS)을 예측하고 동기 집행이 필요한 시점을 규정. 본문 3.3·5.1에 이미 있는 식과 정의를 그대로 씀.
   - **(C3)** signature–context 이분법에 기반한 detector-selection 절차: "signature-defined attacks fall to rules, while authorization-context attacks require LLMs, and this principle holds for the autonomous attacks we made succeed"라는 기존 원칙을 유지하고, rule–LLM cascade 설계 규칙(룰이 선명한 시그니처를 흡수, 모호·미지의 트래픽만 authorization context를 받는 LLM으로)으로 연결.
   - **(C4)** provenance 절차: 격리 VM의 외부 자율 하네스 3개, 독립 에이전트 blind holdout, 공개 벤치마크, 그리고 external-harness·autonomy 수치와 SHA-256 증적 체인(Section 4.4)을 묶음. "agent self-reports and weak LLM judges must be verified against ground truth", "LLM advantage is model-dependent rather than general"이라는 기존 주장 유지.
   - 마지막에 한 문장 추가: "Together these give a reusable evaluation protocol and a design procedure for LLM-based adaptive defenses."
   - 기존 주장·수치·인용은 그대로 두었고 새 인용은 없다. 새로 더해진 숫자 토큰은 `floor(L × RPS) + 1`의 `1` 하나(+1회)뿐이다.
2. **언어·가독성** — 45개 본문 문단에서 지나치게 긴 문장을 나누고(세미콜론·콜론·대시로 길게 이어 붙인 열거는 문장 단위로 분리), 군더더기와 반복을 정리했다. 예: Section 5 로드맵 문단("Section 5.1 asks ...; Section 5.2 how far ...; Section 5.3 which ...")은 절별로 문장을 분리했다. 내용·주장·숫자·표·그림·참조는 변경 없음.
   - 문장 통계(본문 문단 기준): 문장 수 241→309, 평균 문장 길이 28.97→22.94단어, 50단어 초과 문장 23→4, 60단어 초과 10→0, 최장 90→57단어.
   - 단어 수: 본문 문단 6,982→7,088 (+106, 문장 분리·연결어에 따른 증가), docx 문단 전체(제목·참고문헌·표 주석 포함) 8,724→8,830.
3. **초록** — 변경 없음. 250단어(공백 기준, 150–250 범위 안) 유지, 키워드 6개 유지.

### 검증 (2026-12-21)

- 원본 docx(직전 커밋 `4b43329`의 `manuscript_AppliedIntelligence.docx`)와 새 docx를 `verify_ai_polish.py`로 비교 → **19 passed, 0 failed**.
- 수치: 숫자 토큰 집합 433개 동일(빠진 것·추가된 것 없음). multiset 차이는 기여 문단의 `1`(+1회, `floor(L × RPS) + 1`)뿐.
- 표 8개(캡션·행·셀 텍스트 동일), 그림 3개(이미지 바이트·캡션·경로 동일), 참고문헌 31개 동일, 표 주석 7개 동일, 절 제목 34개 동일, 제목·저자·소속 블록 동일.
- 인용 표기 `[n]` 37개(30종) multiset 동일, 표·그림·절 상호 참조 multiset 동일.
- 초록 250단어(150–250 통과), 키워드 6개.
- 빌드: `python3 build_ai_docx.py <out.docx>` → `tables 8 figures 3 refs 31`.
- 해시: `manuscript_AppliedIntelligence.docx` `3e635b90…` → `472d1e93b9ffc5d078b1051380c124639e295136102f6a396f73498ba6259217` (`SHA256SUMS_alt_applied_intelligence`의 해당 줄만 갱신; 커버레터·보충자료 해시는 동일).

남은 것: 커버레터 날짜(현재 `20 December 2026`)는 실제 투고일에 맞춰 수정. 실제 포털 투고는 하지 않음.
