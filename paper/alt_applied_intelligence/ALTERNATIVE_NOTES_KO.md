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
