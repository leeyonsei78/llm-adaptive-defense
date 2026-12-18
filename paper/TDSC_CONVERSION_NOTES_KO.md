# llm-adaptive-defense — IEEE TDSC 투고용 변환 노트 (2026-12-18)

## 원본과 산출물

- 원본 (변경하지 않음): `paper/ijis-q1-r2` 브랜치의 `llm_adaptive_defense_IJIS_r2_clean.docx` (본문 11,952단어, 표 16개, 그림 3개, 참고문헌 31개)와 `llm_adaptive_defense_IJIS_supplementary_r2_clean.docx`
- 작업 브랜치: `paper/tdsc-q1` (`main`, `paper/ijis-q1-r2`는 수정하지 않음)
- 산출물
  - `paper/llm_adaptive_defense_TDSC.docx` — IEEE TDSC Regular Paper용 2단 원고
  - `paper/llm_adaptive_defense_TDSC_supplementary.docx` — Electronic Supplementary Material (Sections S1–S14, Tables S1–S11)
  - `paper/cover_letter_tdsc.docx` — Editor-in-Chief, IEEE TDSC 수신 cover letter (구독형 모델 명시)
  - `paper/SHA256SUMS_tdsc` — 위 3개 파일 SHA-256

## 형식

- US Letter, 좌우 0.62 in, 상하 0.75 in, 2단(단 간격 0.25 in), Times New Roman 9.5 pt / 11.5 pt
- 제목 블록 + Abstract + Index Terms 다음에 2단 본문. 폭이 넓은 표 8개와 그림 3개는 연속 1단 섹션 밴드(전체 폭)로 배치
- 저자 정보: Jongjae Lee, Independent Researcher, Seoul, Republic of Korea, e-mail: privat@naver.com, ORCID: 0009-0001-2693-1482 (연세대 표기 없음)
- References: IEEE numbered citations [1]–[31], 첫 등장 순서 1→31 확인. 참고문헌 31개 항목은 IJIS r2 clean과 동일
- Author Biography: 짧은 약력 1문단 추가 (Jongjae Lee is an Independent Researcher in Seoul, Republic of Korea…)
- GitHub 스냅샷 URL `https://github.com/leeyonsei78/llm-adaptive-defense/tree/ijis-v1` 및 `paper/analysis/ijis_r1_paired_stats.py` 경로 그대로 유지

## 압축 결과

| 항목 | IJIS r2 clean | TDSC 원고 |
|---|---:|---:|
| 본문 단어(본문·표 캡션·표·주·참고문헌·제목 포함) | 13,519 (문서 전체) | 8,865 (블록 집계) / 8,910 (docx 텍스트 집계) |
| 표 | 16 | 8 (Tables I–VIII) |
| 그림 | 3 | 3 (Figs. 1–3) |
| 참고문헌 | 31 | 31 |
| 예상 쪽수 (2단 9.5/11.5 pt) | — (Springer A4 단단 원고) | 11쪽 (레이아웃 시뮬레이터 기준) |

쪽수 산출 근거: 원고 DOCX와 같은 조판(Letter, 여백 0.75/0.62 in, 0.25 in gutter, Times 계열 Liberation Serif 9.5/11.5 pt, 2단 균형 열 + 전체 폭 표·그림 밴드)을 그대로 재현한 두 단 레이아웃 시뮬레이터로 렌더링해 **11쪽**을 얻었다(마지막 쪽은 참고문헌 [29]–[31]과 약력으로 716/738 pt 사용). Word에서 글꼴 치환·행 나눔 차이로 ±1쪽 변동할 수 있으나 12쪽 한도 안에 들어올 여유가 있다.

## 표 번호 매핑 (IJIS r2 → TDSC)

### 본문 유지 (8개)

| IJIS | TDSC | 내용 |
|---|---|---|
| Table 1 | Table I | Positioning against related work |
| Table 4 | Table II | The five defense conditions |
| Table 7 | Table III | Replay campaign: security and latency |
| Table 8 | Table IV | Takeover rate by capability level |
| Table 10 | Table V | Live-traffic session detection |
| Table 11 | Table VI | Autonomous attack success under constrained autonomy |
| Table 13 | Table VII | Independent-agent blind holdout across LLM models |
| Table 14 | Table VIII | External benchmark CSIC-2010 |

### 보충자료로 이동 (8개)

| IJIS | TDSC 보충 | 보충 섹션 |
|---|---|---|
| Table 2 (attacker capability ladder) | Table S5 | S6. Capability Ladder Definition |
| Table 3 (replay case composition) | Table S6 | S7. Replay Campaign Details |
| Table 5 (models, quantisation, roles) | Table S1에 병합 | S1. Model Roster |
| Table 6 (evidence provenance E1–E10) | Table S10 | S11. Reproducibility, Provenance and Material Availability |
| Table 9 (probabilistic defender) | Table S7 | S8. Capability-Ladder Robustness and Deception Details |
| Table 12 (financial API breakdown) | Table S8 | S9. Financial-API Business-Logic Breakdown |
| Table 15 (hosted GPT-5 reference) | Table S9 | S10. Hosted GPT-5 Strong-Model Reference |
| Table 16 (measured design principles) | Table S11 | S12. Measured Design Principles |

기존 IJIS 보충자료의 S1–S5(모델 로스터, 교차 모델 짝짓기 Table S2, 독립 ATO 홀드아웃 Table S3, 외부 하네스 Table S4, 예비 ATO 시뮬레이션)는 번호를 유지했고, 새 섹션 S6–S14를 뒤에 붙였다.

### 보충자료로 옮긴 서술

- IJIS §4.4 전체 (evidence folder, E1–E10, SHA-256 체인, PentAGI/Cochise/44 runs, blind-holdout 작성자, CSIC mirror revision·file hashes) → S11
- IJIS §4.1–§4.3 전체 문장 → S11 "Full setup detail"
- IJIS §5.1 상세 (도착률 실험 원문) → S7
- IJIS §5.2 상세 (확률적 defender, 교차 모델, deception, prompt injection 원문) → S8
- IJIS §5.3 상세 (홀드아웃, pivot testbed, 외부 하네스, constrained autonomy, replay 원문과 Table VI full note) → S13
- IJIS §5.4 상세 (financial API blind holdout 원문) → S9
- IJIS §5.5 원문과 Table VIII full note → S13
- IJIS §5.6 원문 → S10
- IJIS §6.1 → S12, §6.2–§6.6 → S13, IJIS §7 결론 원문 → S13
- IJIS Statements and Declarations 전체 → S14

## 교차 참조

- 본문에서 `Supplementary Section S…` / `Supplementary Table S…` 로 정확히 지칭 (예: 모델 로스터 Supplementary Table S1, ATO 홀드아웃 Supplementary Table S3, 하네스 Supplementary Table S4, 확률적 defender Supplementary Table S7, financial API breakdown Supplementary Table S8, GPT-5 Supplementary Table S9, E1–E10 Supplementary Table S10, design principles Supplementary Table S11).
- 보충자료 안에서는 본문을 "Table IV of the article", "Section V-B" 등 새 번호로 지칭하도록 치환(구 번호 잔존 없음).

## 무결성 점검 (자동 감사)

- IJIS r2 clean 본문+보충자료에서 추출한 수치 토큰 472종 중 TDSC 본문+보충자료에서 없는 것은 21종이며, 모두 구 절 번호(2.2, 2.3, …, 6.6)였다(새 로마자 절 번호로 치환됨). 실험 수치·비율·CI·p-value·해시·시드·모델명은 누락 0.
- 비율(`x/y`) 45종, Wilson 95% CI 구간 26종, 백분율 19종, p-value, 배수(×) 모두 일치.
- SHA-256 해시(전체 파일 해시 포함), E1–E10 접두 해시, 모델 태그(qwen2.5-coder:14b, deepseek-coder-v2:16b, llama3.1:8b, qwen14b-16k, llama3-groq-tool-use:8b, deepseek-r1:8b, gpt-5-2025-08-07, gpt-4o), seed(20261116, 20261120, seed 110, seed 1000) 모두 존재.
- 참고문헌 31개 항목은 원본과 문자열 단위로 동일하며, 본문 인용은 [1]→[31] 첫 등장 순서를 만족(IEEE numbered style, 범위 표기 [2]–[4], [13]–[15] 포함).
