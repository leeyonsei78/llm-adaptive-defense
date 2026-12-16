# Springer IJIS 풀버전 원고 v1: 바꾼 곳 목록 (2026-12-16)

- 작업 브랜치: `paper/ijis-q1` (기준 `paper/ksii-v5-20261215` = `27e3f03`, `main` 건드리지 않음)
- 기준 원고: v5 clean (`llm_adaptive_defense_KSII_TIIS_v5_clean.docx`, `llm_adaptive_defense_KSII_TIIS_ko_v5_clean.docx`; v5 대비 변경 사항은 `바꾼곳_목록_v5.md`)
- 새 파일:
  - `paper/llm_adaptive_defense_IJIS_v1.docx` (Springer IJIS 영문 풀버전)
  - `paper/llm_adaptive_defense_IJIS_ko_v1.docx` (국문 정독용)
  - `paper/바꾼곳_목록_ijis_v1.md` (이 문서)
  - `paper/SHA256SUMS_ijis` (새 파일 체크섬)
  - `paper/llm_adaptive_defense_IJIS_supplementary_v1.docx` (Springer IJIS 전자 보충자료 S1~S5, 영문 — 아래 10절에서 추가)
  - `paper/llm_adaptive_defense_IJIS_ko_supplementary_v1.docx` (같은 보충자료 국문)
- 대조한 소스
  - `paper/ksii-v5-20261215`: v5 clean 영·국문, `바꾼곳_목록_v5.md`, `figures_ksii/*.png` (Fig. 1~3)
  - `paper/llm_behavioral_defense_draft.html`: 축약 전 풀버전(위협 모델·관련 연구·설계·논의·§6.17–6.20)
  - `origin/openai-strong-model-csic` (`8cdcbc9`): GPT-5 강모델 대조군·CSIC-2010 결과 JSON과 스크립트 (`research/fin_api_runs/20261126T140007`, `holdout-20261126T141557`, `blind-20261126T143257`, `research/csic_runs/20261126T150234-ollama`, `20261126T151204-openai`, `agent_lab/csic_detect.py`, `experiments/run_csic_detection.py`). 해당 JSON들은 HEAD(`paper/ksii-v5-20261215`)와 바이트 동일함을 `git diff`로 확인했다.
  - `evidence/PROVENANCE.md`, `evidence/SHA256SUMS`, `evidence/agent_runs_settings/derived/run_settings.csv`, `evidence/csic2010/SOURCE.md`

## 1. Springer IJIS 규격으로 바꾼 것

| # | 항목 | v5 (KSII TIIS) | IJIS v1 | 이유 |
|---|---|---|---|---|
| 1 | 레이아웃 | TIIS 제출 규격(21쪽 분량 제한, 2단/특정 여백) | A4 단일 칼럼, 사방 2.5 cm 여백, Times New Roman 11 pt(국문 바탕 10.5 pt), 1.18/1.28 행간 | IJIS(Springer) 표준 학술 논문 스타일. 쪽수 제한 없음 |
| 2 | 머리글·꼬리글 | `KSII TIIS` 머리글/꼬리글, `VOL. X` 자리표시자 | 머리글 없음, 꼬리글은 `Page X of Y`만 | TIIS 전용 요소 제거 |
| 3 | 인용·표·그림 색 | 빨간색 인용 번호, 파란색 표/그림 색상 규정 | 전부 검정. 인용은 `[1]` 형식, 표는 상·하단/헤더 아래 괘선만, 그림은 원본 PNG 그대로 | Springer 스타일 |
| 4 | 표 캡션 | 표 위 캡션, 규격 문구 | 표 위 `Table N.` / `표 N.` 캡션, 표 아래 `Note.` / `주.` 주석 | Springer 표기 |
| 5 | 그림 캡션 | 규격 문구 | 그림 아래 `Fig. N.` / `그림 N.` 캡션 | Springer 표기 |
| 6 | 초록·키워드 | 영문 Abstract + 키워드 | Abstract 228단어(150~250 충족), Keywords 6개(4~6 충족) | IJIS 지침 |
| 7 | Statements and Declarations | 없음(본문 끝 Data and code availability만) | Funding / Competing Interests / Author Contributions / Data and Code Availability / Ethics Approval / Consent to Participate and Consent for Publication / Acknowledgements 추가 | Springer 필수 선언문 |
| 8 | 저자 약력 | Author Biography 절 있음 | 별도 약력 절 없이 제목부·저자 기여·ORCID에 소속·연락처·ORCID 기재 | Springer 투고 원고 관례 |

## 2. 풀버전에서 복원·보강한 내용

| 위치(IJIS) | 내용 | 출처 |
|---|---|---|
| 1. Introduction | 네 연구 질문(RQ1~RQ4), 기여 C1~C4, 증거와 해석의 분리, 절별 로드맵, 보충자료 S1~S5 안내 추가 | v5 서론 + 풀버전 초안 |
| 2. Related Work | 2.1~2.6을 풀버전 깊이로 확장: 시그니처 규칙의 양면, Hybrid LLM [2]·SHIELD [3]·EADL-IDS [4], 자율 에이전트 평가의 ground truth 필요성, API 업무로직 공격의 정의적 성질, LLM 판정자 신뢰성의 함의, 연구 공백 정리 | 풀버전 초안 §2.1~2.7 + v5 |
| 3. Threat Model and System Design | 3.1 공격자 모델을 세 형태(선택자·실트래픽 에이전트·제약 자율 에이전트)로 명시, 능력 사다리 선언 이유·정보 대등성 설명 보강 | 풀버전 초안 §3.1 + v5 |
| 3.2 | 재생 사례 10개의 내역을 **새 Table 3**으로 복원(4 SQLi 변형 / 정상 로그인 4 / 틀린 비밀번호 1 / 없는 계정 1), 정책 엔진의 이진 선택 설명 보강 | 풀버전 초안 표 2 |
| 4.1 | 모델·양자화·역할·사용 절을 **새 Table 5**로 전수 정리(qwen2.5-coder:14b, deepseek-coder-v2:16b, llama3.1:8b, qwen14b-16k, llama3-groq-tool-use:8b, deepseek-r1:8b, gpt-4o 미호출, gpt-5-2025-08-07) | 풀버전 초안 표 4-B + GPT-5 대조군 |
| 4.2~4.3 | 지표·통계 관례(Wilson 95% CI, Fisher+Holm, 마찰 가중치, ground truth)와 윤리·격리·안전을 독립 절로 분리 | v5 4장 |
| 4.4 | **Reproducibility, Provenance and Material Availability 절 신설 + Table 6(E1~E10)**. 원시/파생 구분, VM 해시 사슬, 241/255 대 이전 215/14 스냅샷, Cochise 실행 구간 내 330요청 대 332요청, 44개 자율 실행 폴더(17+15+12)의 seed·temperature 매칭, CSIC 미러 리비전·파일 해시·미재배포 | `evidence/PROVENANCE.md`, `evidence/SHA256SUMS`, `evidence/csic2010/SOURCE.md`, `run_settings.csv` |
| 5.6 | **Hosted GPT-5 as a Strong-Model Reference 절 신설 + Table 15**(blind holdout, 금융 API 탐지, 홀드아웃 신규 필드 대량할당, 최소 BOLA 행위 모드, CSIC-2010 종합) | `origin/openai-strong-model-csic` 원자료 JSON |
| 6.1~6.6 | 논의를 6개 절로 확장: 6.1 설계 원칙(Table 16), 6.2 AI 추가 가치 해석 주의, 6.3 **오탐·지연·마찰 트레이드오프**(마찰 가중치, 정밀도 비용, 동기 2,031 ms 대 23~27 ms, 2.5~12배, 10 RPS), 6.4 가중치 수준 방어적 기만, 6.5 타당성 위협, 6.6 금융권 방어자 함의 | v5 6장 + 풀버전 초안 §7.1~7.4, §6.16~6.20 |
| 7. Conclusion | 7가지 발견 + 자율 에이전트 + 정직한 경계 + **SHA-256 출처 사슬과 남은 검증 공백(독립 제3자 인간 재구현, 비-GET 벤치마크)** 한 문장 추가 | v5 결론 + provenance |

## 3. GPT-5 상용 강모델 대조군·CSIC-2010 대조 확인

모든 값은 `origin/openai-strong-model-csic`의 결과 JSON(HEAD와 동일)에서 직접 확인했다. 아래 표의 값은 IJIS v1 Table 15와 5.4~5.6절 본문에 반영한 것과 같다.

| 과제 | 실행 폴더 | GPT-5 원자료 | 로컬/규칙 원자료 |
|---|---|---|---|
| 금융 API 탐지(5클래스, 정상) | `research/fin_api_runs/20261126T140007` | 5클래스 `llm_ctx` 20/20, `llm_beh` 20/20, 정상 오탐 0/20, 타깃형 BOLA 행위 규칙 0/30 | 로컬 20261118T005542: 맥락 규칙 12/12, LLM 6/6, 시그니처 0/12, 행위 규칙 타깃형 BOLA 0/12 |
| 금융 홀드아웃(최소 BOLA·스터핑·신규 필드·정상 2종) | `research/fin_api_runs/holdout-20261126T141557` | 맥락 20/20(공격 3종), 정상 오탐 0/20; 신규 필드 20/20(규칙 0/30); 행위 모드 최소 BOLA 4/20, 본인 계정 3/20 오탐 | 로컬 holdout-20261118T010903: 맥락 규칙 신규 필드 0/12, LLM 맥락 6/6, 행위 LLM 본인 계정 6/6 오탐 |
| 독립 에이전트 blind holdout | `research/fin_api_runs/blind-20261126T143257` | 맥락 16/18, 오탐 0/12; 행위 모드 13/18, 오탐 0/12 | 로컬 blind-20261118T030958: qwen 17/18(오탐 2/12); 040306 llama 15/18(1/12); 040355 deepseek 6/18(0/12); 맥락 규칙 13/18(1/12) |
| CSIC-2010 GET 전용 | `research/csic_runs/20261126T151204-openai`, `20261126T150234-ollama` | GPT-5 18/50 = 0.36 [0.241, 0.499], 오탐 0/50; qwen 14/50 = 0.28 [0.175, 0.417], 오탐 0/50 | 시그니처 규칙 51/500 = 0.102 [0.078, 0.132], 오탐 0/500 |

- CSIC 소규모 파일럿 `research/csic_runs/20261126T145539-openai`(표본 100/5)는 논문 수치에 쓰지 않았다.
- `gpt-5-2025-08-07`, temperature 0, 구조화 출력, 호출 시각 2026-11-26 UTC는 결과 JSON의 `model`·`temperature`·`run_utc`에서 확인했다.

## 4. v5에서 옮긴 표·수치 대조 결과

v5 clean의 표 12개를 IJIS 표 번호로 옮기고, 표 셀 값을 프로그램으로 전수 비교했다. 아래 12개 표는 **값이 모두 일치**한다(바뀐 것은 새 표 번호와 일부 교차참조·행 라벨뿐).

| v5 표 | IJIS 표 | 내용 |
|---|---|---|
| Table 1 | Table 1 | Positioning against related work |
| Table 2 | Table 2 | Declared attacker capability ladder |
| Table 3 | Table 4 | The five defense conditions |
| Table 4 | Table 7 | Replay campaign: security and latency |
| Table 5 | Table 8 | Takeover rate by capability level |
| Table 6 | Table 9 | Takeover rate with a probabilistic defender |
| Table 7 | Table 10 | Live-traffic session detection |
| Table 8 | Table 11 | Autonomous attack success under constrained autonomy |
| Table 9 | Table 12 | Business-logic detection on a financial API |
| Table 10 | Table 13 | Independent-agent blind holdout (행 라벨 `LLM, actions only (qwen2.5-coder:14b)`로 모델명 명시) |
| Table 11 | Table 14 | External benchmark CSIC-2010 |
| Table 12 | Table 16 | Measured design principles (근거 열의 표 번호를 IJIS 번호로 갱신) |

새 표 4개: Table 3(재생 사례 구성, 풀버전 표 2), Table 5(모델·역할, 풀버전 표 4-B + GPT-5), Table 6(E1~E10 증거 출처), Table 15(GPT-5 강모델 종합). 그림은 `figures_ksii/fig1_cascade_timing.png`(Fig. 1), `fig2_detection_dichotomy.png`(Fig. 2), `fig3_generalization.png`(Fig. 3)을 그대로 사용했다.

감사된 v5 정정 수치가 그대로 유지된 예: 재생 실험 `none 12/12 / rules 3/12, 정상 12/18 / always_safe·ai_sync 0/12, 18/18 / ai_async 3/12, 16/18`, HTTP p50 `2.84/3.09/2.58/2.28/2.83 ms`, 동기 판정→응답 p95 `2,031.35 ms`, 사다리 `216캠페인`·L3 `0.92/0.83/1.00/0.92/1.00`, 확률적 방어자 `150캠페인`, 교차 모델 `DeepSeek llm_escalate 0/12`·`2.5~12배`, 자율 공격 `SQLi 11/15(0.4/0.6), 전체 13/17, BOLA 12/15, BFLA 12/12`, blind holdout `qwen 17/18`, CSIC `51/500·14/50·18/50`. `Fool's Gold` 문단과 [30]·[31]도 유지했다.

## 5. 참고문헌 numbering

- 참고문헌 목록 [1]~[31]의 내용은 v5와 같다.
- v5 본문에서 [25] Cochise와 [26] AutoPenBench가 목록에만 있고 본문에 인용되지 않았던 문제를 고쳐, 5.3절 외부 하네스 문단에서 `Cochise [25], AutoPenBench [26], and a ctester run of PentAGI`로 인용했다.
- v5 4장에서 먼저 인용돼 등장순이 깨지던 [28] CSIC을 4.4절 괄호 인용 없이 "Section 5.5"로만 가리키고, 실제 인용은 5.5절 첫 문장에서 `[28]`, `[29]`로 했다. 이로써 본문 첫 등장 순서가 [1]→[31]까지 엄격히 단조 증가함을 스크립트로 확인했다.

## 6. 선언문 문구(투고 전 저자 확인 권장)

- Funding: "The author received no specific funding for this work."
- Competing Interests: "The author declares that he has no known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper."
- Author Contributions: 단독 저자 이종재, 소속 `Independent Researcher, Seoul, Republic of Korea`(2026-12-16에 종전 기관 소속 표기를 제거했다 — 아래 9절), ORCID `0009-0001-2693-1482`, e-mail `privat@naver.com`.
- Data and Code Availability: `https://github.com/leeyonsei78/llm-adaptive-defense`, release tag `ksii-tiis-v5`, branch `paper/ijis-q1`, `evidence/SHA256SUMS`, `evidence/PROVENANCE.md`, 보충자료 S1~S5. CSIC-2010은 라이선스 표기가 없어 미재배포, 미러 리비전 `562d5c13`·파일 해시·다운로드 스크립트 기록.
- Ethics Approval: 해당 없음(인간·동물 미포함, 합성 표적·격리 환경만).
- 위 Funding·Competing Interests 문구는 Springer가 요구하는 표준 선언문으로 넣은 것이므로, 실제 연구비·이해관계와 다르면 투고 전에 고쳐야 한다.

## 7. 생성·검증 기록

- 영문 원고: 16개 표, 3개 그림, 본문 참고문헌 31개, 초록 228단어, Keywords 6개.
- 국문 원고: 동일 구조(16개 표, 3개 그림, 31개 참고문헌), 국문 초록 172어절(공백 단위).
- 텍스트 잔여 토큰(`{T:…}`, `{F:…}`, `[[…]]`) 0건. 영문 원고의 모든 숫자 토큰 중 v5·풀버전 HTML·PROVENANCE/SOURCES에 없는 것은 절 번호(4.4, 5.6)와 Table 6의 바이트 수(증거 문서에 천 단위 쉼표만 다른 값)뿐임을 스크립트로 확인했다.
- v5 표 12개 셀 값 비교: 10개 표는 전 셀 동일, Table 13은 행 라벨 1개에 모델명 추가, Table 16은 근거 열의 교차참조 표 번호 갱신.
- 쪽수: 이 환경에는 Word/LibreOffice가 없어 Word로 PDF 변환해 세지 못했다. 같은 내용·글꼴 메트릭(Liberation Serif, Times New Roman 호환)으로 reportlab 레이아웃을 만들어 추정한 결과 **영문 24쪽, 국문 22쪽**이다(Word에서 열어 PDF로 내보낸 뒤 한 번 확인 권장; v5 때도 같은 환경 제약으로 추정만 했다).
- 파일 크기(sha256은 `paper/SHA256SUMS_ijis`):
  - `llm_adaptive_defense_IJIS_v1.docx`: 643,156 bytes
  - `llm_adaptive_defense_IJIS_ko_v1.docx`: 646,533 bytes
- 생성 스크립트와 원고 초안은 `paper/`에 커밋하지 않았다. 커밋 대상은 위 4개 파일과, 체크섬·변경 목록의 줄바꿈 변환을 막기 위해 `paper/.gitattributes`에 추가한 두 줄(`SHA256SUMS_ijis -text`, `바꾼곳_목록_ijis_v1.md -text`)뿐이다.

## 8. 남은 확인 사항

1. Word에서 두 docx를 열어 쪽수·표 폭(특히 9열 Table 7, 6열 Table 6·12·15)을 확인. 표는 A4 본문 폭 16 cm에 고정 배치했고 머리행 반복·행 분할 금지를 적용했다.
2. 다섯 선언문(특히 Funding, Competing Interests) 문구가 저자 실제 상황과 맞는지 확인.
3. ~~투고 시 Springer IJIS의 electronic supplementary material로 S1~S5 문서(v4 supplementary)를 함께 제출할지 결정.~~ → 아래 10절에서 IJIS 규격 ESM(S1~S5)을 새로 만들어 해결했다. 본문의 "Supplementary Sections S1–S5" 인용은 그대로 유효하다.
4. 국문 원고의 Tables/Figures 라벨은 `표 N.`/`그림 N.`로, 영문은 `Table N.`/`Fig. N.`로 자동 생성했다.

## 9. 대학·대학원 소속 표기 전면 제외 (본문 2종, 2026-12-16)

투고본에서 저자 소속을 기관·대학원·전공 표기 없이 `Independent Researcher, Seoul, Republic of Korea`(국문 `독립 연구자, 서울특별시, 대한민국`)로 바꿨다. 이 저장소는 공개 저장소이므로, 제거한 종전 문구를 이 문서에 그대로 옮겨 적지는 않는다(정확한 종전 문구는 직전 커밋 `6834c9d`의 docx에 있다).

| 항목 | 수정 후 |
|---|---|
| 영문 표지 소속 | `Independent Researcher, Seoul, Republic of Korea` |
| 국문 표지 소속 | `독립 연구자, 서울특별시, 대한민국` |
| 영문 Author Contributions 소속 문장 | 위 영문 문구로 교체 |
| 국문 Author Contributions 소속 문장 | 위 국문 문구로 교체 |

- 수정 위치는 영·국문 각 2곳이다(표지 소속 줄, Author Contributions의 "Affiliation: …"/"소속: …" 문장). 그 밖에 소속을 적은 곳은 없었다.
- 검증: 제거 대상 문자열 4종(대학 영문명·대학 국문명·대학원명·전공명)의 잔존 건수를 영·국문 docx의 모든 XML 파트(`word/document.xml`, 머리글·꼬리글, `docProps/core.xml`, `docProps/app.xml`)에서 스크립트로 세어 **0건**임을 확인했다.
- 대소문자 무시 검색으로는 영·국문 각 1건이 남는데, 이는 Data and Code Availability의 저장소 주소 `https://github.com/leeyonsei78/llm-adaptive-defense`(저자 GitHub 핸들)뿐이다. 소속 표기가 아니라 재현성 링크이므로 의도적으로 유지했다.
- Funding("The author received no specific funding for this work.")·Competing Interests·Ethics Approval·Consent·Acknowledgements 문구는 v1 그대로이며 손대지 않았다.
- 부작용 없음 확인: 재생성 전후 docx를 문단 단위로 대조해 바뀐 문단이 위 4문장뿐이고, 표 16개의 셀 값·그림 3개·절 구성·참고문헌 31개는 완전히 동일함을 확인했다.

## 10. Springer IJIS 전자 보충자료 S1~S5 신규 제작

- 새 파일: `paper/llm_adaptive_defense_IJIS_supplementary_v1.docx`(영문), `paper/llm_adaptive_defense_IJIS_ko_supplementary_v1.docx`(국문)
- 기반: `paper/llm_adaptive_defense_KSII_TIIS_v4_supplementary.docx`, `paper/llm_adaptive_defense_KSII_TIIS_ko_v4_supplementary.docx` (v4 감사본). 표 S1~S4와 S1~S5 서술은 이 파일들에서 **프로그램으로 그대로 추출**해 옮겼고(재타이핑 없음), 수치·셀 값은 아래 '교차참조' 항목에서 밝힌 5칸 외에는 원본과 완전히 같다.

### 10.1 IJIS(Springer) 규격으로 바꾼 것

| # | 항목 | v4 보충자료(TIIS) | IJIS v1 보충자료 | 이유 |
|---|---|---|---|---|
| 1 | 머리글 | `KSII TRANSACTIONS ON INTERNET AND INFORMATION SYSTEMS VOL. X, NO. X, December 2026`, `Copyright © 2026 KSII`, `J. Lee : …` | 머리글 없음 | TIIS 전용 요소 제거 |
| 2 | 꼬리글 | TIIS 쪽번호 필드 | `Page X of Y`만 | 본문 IJIS v1과 동일 |
| 3 | 서지 정보 | `Supplementary Material` + "(KSII TIIS)" 문구 | `Electronic Supplementary Material` / `International Journal of Information Security (Springer)` / 논문 제목 / 저자·소속·ORCID | Springer ESM 서지면 |
| 4 | 소속 | 별도 소속 표기 없음(저널명만) | `1 Independent Researcher, Seoul, Republic of Korea` / `1 독립 연구자, 서울특별시, 대한민국` | 본문 9절과 통일 |
| 5 | 레이아웃·색 | TIIS 규격(2단 등) | A4 단일 칼럼, 사방 2.5 cm, Times New Roman 11 pt(국문 바탕 10.5 pt), 전부 검정 | 본문 IJIS v1과 동일 |
| 6 | 표 표기 | 표 위 캡션 평문 | 표 위 `Table S1.`/`표 S1.` 굵은 라벨 캡션, 상·하단·헤더 아래 괘선만, 머리행 반복·행 분할 금지 | Springer 표기 |
| 7 | 본문 지칭 | "the paper" | "the article" (문서 첫머리에서 정의) | ESM 관례 |

### 10.2 본문과의 교차참조 대조 결과

본문 `IJIS_v1`은 표 1~16, 절 1~7(2.1~6.6) 체계이고, 보충자료가 본문을 가리키는 곳은 아래 5+2곳이다. 모두 실제 본문 번호와 일치하도록 고쳤다.

| 보충자료 위치 | v4 표기 | IJIS v1 표기 | 근거 |
|---|---|---|---|
| 표 S1 'Sections' 열 — qwen2.5-coder:14b | 5.1–5.4 | 5.1–5.5 | 본문 Table 5 같은 행이 5.1–5.5(5.5 CSIC-2010에도 등장) |
| 표 S1 'Sections' 열 — deepseek-coder-v2:16b | 5.2, 5.4 | 5.2–5.4 | 본문 Table 5 같은 행 |
| 표 S1 'Sections' 열 — llama3.1:8b | 5.3 | 5.3–5.4 | 본문 Table 5 같은 행(5.4 blind holdout 교차 모델 15/18) |
| 표 S1 'Sections' 열 — deepseek-r1:8b | 3.2 | — | 본문 Table 5는 '—'(보조, 결과로 보고하지 않음). 본문 어디에서도 deepseek-r1을 결과로 인용하지 않는다 |
| 표 S1 'Sections' 열 — gpt-5-2025-08-07 (hosted) | 5.4, 5.5 | 5.4–5.6 | 본문 Table 5 같은 행(5.6절이 GPT-5 강모델 참조를 종합) |
| S2 각주 | Table 5 of the paper | Table 8 of the article | 본문 Table 8(능력 사다리 탈취율)에 llm_sync L2·L3 12/12, llm_escalate L3 11/12가 그대로 있다 |
| S1 각주 | Section 5.3 of the paper | Section 5.3 of the article | Cochise·AutoPenBench·PentAGI 서술이 본문 5.3절에 있다 |

- 표 S1의 '역할' 열 문구는 v4 보충자료의 표현을 그대로 두었다(같은 사실을 요약한 문장이며, 본문 Table 5의 긴 문구와 어긋나지 않는다).
- 역방향 점검: 본문이 인용하는 보충자료 항목이 모두 존재한다 — 영문 `Supplementary Table S2`(3회)·`S3`·`S4`·`Supplementary Section S3`·`S5`·`Sections S1–S5`(3회), 국문 `보충자료 표 S2`(3회)·`표 S3`·`표 S4`·`S3절`·`S5절`·`S1~S5절`.
- 보충자료 안의 표·절 인용(`Table 8`, `Section 5.3`, `표 8`, `5.3절`)은 모두 본문에 실재하는 번호임을 스크립트로 확인했다.

### 10.3 값 보존 검증

- 표 S2(9×4)·표 S3(5×7)·표 S4(4×4): v4 보충자료와 **전 셀 동일**.
- 표 S1(8×4): 위 10.2의 'Sections' 열 5칸만 교체, 나머지 셀 동일.
- S1~S5 본문 문단: 문장은 v4와 같고, 바뀐 것은 10.1의 서지·지칭과 10.2의 교차참조뿐이다.
- 수치 대조: 보충자료의 모든 숫자 토큰이 본문에도 있거나(0.818→0.970 같은 holdout 점수, 382초, 마찰 42 등은 보충자료 고유 상세), v4 보충자료 원값 그대로다. 새로 만든 숫자는 없다.
- 금지 문자열: 두 파일 모두 대학·대학원·전공명, 저널 약칭, `VOL.`, `Copyright` 표기 0건(전 XML 파트 스캔).
- 쪽수: 이 환경에 Word/LibreOffice가 없어 reportlab 동일 글꼴 메트릭으로 추정한 결과 영·국문 각 3쪽이다(Word에서 열어 확인 권장).

## 11. 영문 보충자료 S3 한계 문장 추가 (2026-12-16)

국문 보충자료 S3 문단 끝에는 한계 세 가지와 교정 규칙의 순환성을 밝히는 문장이 있으나, 영문 보충자료 S3에는 그중 일부("rules3 still locks…" 문장)만 있고 "한계는 세 가지다"에 해당하는 머리말·둘째 한계(잔존 0.059)·마지막 순환성 문장이 빠져 있었다. 의미를 바꾸지 않고 학술 영어로 보충했다. 다른 문단·표·수치는 손대지 않았다.

- 수정 파일: `paper/llm_adaptive_defense_IJIS_supplementary_v1.docx` (국문 보충자료 `llm_adaptive_defense_IJIS_ko_supplementary_v1.docx`는 변경 없음)
- 영문 S3 끝부분 변경:
  - 종전: `rules3 still locks the benign user who fails six times, and rules_stateful is identical to rules3 here because no case requires the sequence signal.`
  - 변경 후(한계 목록과 순환성 문장 추가): `Three limitations remain: rules3 still locks the benign user who fails six times, the residual 0.059 is the first event that is caught at case level, and rules_stateful is identical to rules3 here because no case requires the sequence signal. The corrected rules themselves also carry a new circularity, which is mitigated only because they were scored on a holdout the authors had not seen.`
- 대응 국문 원문(보충자료 S3): "한계는 세 가지다. rules3는 6회 실패한 정상 사용자를 여전히 잠그고, 잔존 0.059는 사례 단위에서는 잡히는 첫 이벤트이며, rules_stateful은 시퀀스 신호가 필요한 사례가 없어 rules3와 동일하다. 교정 규칙 자체에도 새 순환성이 있고, 이는 저자가 보지 못한 holdout으로 채점했기에만 완화된다."
- 검증: 재생성 전후 docx를 문단 22개·표 4개 단위로 대조한 결과, 바뀐 문단은 S3 본문 문단(14번째) 하나뿐이고 나머지 문단 21개와 표 S1~S4(8×4, 9×4, 5×7, 4×4) 전 셀이 완전히 동일하다. 새 숫자 토큰은 없다.
- `paper/SHA256SUMS_ijis`와 이 문서의 해시를 갱신했다.
