# Security Watch

KISA 보호나라 보안공지 RSS와 상세 본문을 주기적으로 수집하고, 시스템별로 등록한 기술·버전과 매칭해 조치 대상과 진행 현황을 관리하는 로컬 웹 대시보드입니다.

변경 내역은 [패치노트(CHANGELOG.md)](CHANGELOG.md)에서 볼 수 있습니다.

---
<img width="1245" height="763" alt="image" src="https://github.com/user-attachments/assets/4bf8408f-aa7d-4955-adb9-6aa13a50cd37" />

## 주요 기능

- **이슈 현황**: 조치가 필요한 시스템·기술을 **심각도 등급 → CVSS 점수 내림차순**으로 정렬해 표시합니다.
  - 상단 요약 카드(`이슈 시스템`, `업데이트 필요`, `미처리 관련 공지`, `등록 기술`) 클릭 시 해당 조건 필터링 또는 관련 탭으로 이동합니다.
  - **CVSS 단계별 현황**(`긴급`, `높음`, `중간`, `낮음`, `미분류`) 칩으로 미처리 공지 분포를 한눈에 확인합니다.
  - 줄마다 `업데이트 완료` / `조치 완료` / `영향 없음` / `공지 N건` 버튼을 제공하며, 업데이트 완료 시 해결된 관련 공지가 해당 시스템에서만 자동으로 `조치 완료` 처리됩니다.
  - **최근 처리(30일)** 내역에서 잘못 처리한 업데이트·공지 정리를 바로 **되돌리기**할 수 있으며, `↻ 갱신` 버튼으로 매칭·심각도를 즉시 재계산합니다.
- **시스템 관리**: 기술 이름과 현재 버전만 입력하면 검색 키워드와 업데이트할 버전이 자동 계산됩니다.
  - 기본 시스템으로 **`Security Watch (현재 실행 환경)`**이 포함되어 실행 중인 `Node.js`·`SQLite` 버전을 자동 반영합니다.
  - 변경 내용은 **자동 저장**됩니다. 시스템을 접어 두어도 기술별 `현재 버전 → 업데이트할 버전`이 헤더에 요약됩니다.
  - 기술마다 **버전 확인 명령과 KISA 공지 표기 예**를 보여 주고, 형식이 다르면(예: Windows Server를 `2022`로 입력) 경고합니다. Windows Server·IIS는 OS 빌드 번호(예: `20348.2849`)로 입력합니다.
  - `버전 자동 수집`: 시스템별 PowerShell/Bash 점검 스크립트를 서버에서 한 번 실행하고 결과를 붙여넣으면 모든 기술의 현재 버전이 KISA 형식으로 한꺼번에 채워집니다.
  - 각 기술 행의 `설정 ▾`에서 추가 검색 키워드와 업데이트할 버전 직접 지정을 선택적으로 관리할 수 있습니다. (보고서 참고 링크는 관련 KISA 공지 링크가 자동으로 쓰입니다)
  - `일괄 등록 ▾` 메뉴에서 **CSV 양식 받기 / 불러오기**, **텍스트·GPT 결과로 등록**, **KISA 추천 목록 갱신**을 지원합니다. (예시: `config/systems.example.csv`)
- **보안공지**: 수집된 KISA 보호나라 공지와 상세 본문·CVE·권고 버전을 검색하고, 관련 여부·처리 상태·심각도별로 필터링합니다.
  - Node.js처럼 같은 제목으로 반복되는 공지는 최신 1건만 보이고 지난 공지는 그 아래에 접히며, 지난 공지의 미처리 건은 한 번에 `조치 완료`로 정리할 수 있습니다.
  - 등록된 기술 이름·키워드는 파란색(`내 키워드 강조`), 검색어는 노란색으로 강조 표시됩니다.
  - 우측 상단 `알림 점검 ▾`에서 알림 테스트 및 신규 공지 시뮬레이션을 실행할 수 있습니다.
- **보고서 · 내보내기 (`보고서 · 내보내기 ▾`)**:
  - 포함 기간(7일 / 30일 / 90일 / 전체)을 선택해 **GPT 프롬프트 복사**, **데이터만 복사**, **Markdown(`.md`)**, **Excel 호환 CSV(`.csv`)** 저장을 지원합니다.
  - `보고서 양식 설정`에서 작성자명과 템플릿을 브라우저 로컬에 저장할 수 있습니다.
- **심각도 분류**: 공지 내 CVE로 NVD(`services.nvd.nist.gov`) CVSS 점수를 조회해 긴급(9.0+)·높음(7.0+)·중간(4.0+)·낮음으로 분류합니다. CVE 점수가 없으면 KISA 본문 CVSS 점수, 그것도 없으면 취약점 유형 키워드로 추정(점선 배지, `?` 표시)합니다.
- **Windows 백그라운드 알림 & 이메일(SMTP)**:
  - 대시보드 창이 열려 있을 때는 우하단 토스트 및 브라우저 알림이 표시됩니다.
  - `Security-Watch.exe` 트레이 실행 시 **창을 닫아 두어도 백그라운드에서 신규 관련 공지를 감지해 Windows 트레이 알림**을 띄우며, 알림 클릭 시 대시보드가 열립니다.
  - `.env`에 SMTP 정보를 설정하면 신규 관련 공지 발견 시 이메일 알림을 자동 발송합니다.

<!--
스크린샷 추가 후 주석(이 줄과 마지막 줄)을 제거하세요. 사내 서버명/IP가 없는 예시 데이터로 캡처하세요.

## 화면 미리보기

### 이슈 현황
![이슈 현황](docs/issues.png)

### 시스템 관리
![시스템 관리](docs/systems.png)

### KISA 보안공지
![보안공지](docs/posts.png)
-->

---

## 다운로드 (Windows 단독 실행)

Node.js 설치 없이 실행 가능한 단일 실행 파일(`Security-Watch.exe`)은 GitHub Releases에서 받을 수 있습니다.

- **[최신 버전 다운로드 (GitHub Releases)](https://github.com/borayeon/security-watch/releases/latest)**

1. 원하는 폴더에 `Security-Watch.exe`를 두고 더블클릭합니다. (실행 위치에 `config/`, `data/`, `logs/` 자동 생성)
2. 코드 서명이 없는 오픈소스 빌드이므로 최초 실행 시 Windows SmartScreen 경고가 뜨면 `추가 정보` → `실행`을 선택하세요.
3. 브라우저 자동 실행 없이 트레이만 백그라운드로 띄우려면 `--no-browser` 인자를 전달해 실행합니다.

---

## 요구사항 (소스코드 실행 시)

- Windows 10/11 또는 Windows Server (웹 서버 단독 실행은 Node.js 지원 OS 가능)
- Node.js **22.13 이상**
- 인터넷 연결 (KISA RSS·상세 페이지 및 NVD CVSS 조회)
- (선택) 이메일 알림 사용 시 SMTP 발송 계정/서버 정보

---

## 설치 및 설정

```powershell
npm install
Copy-Item .env.example .env
```

- `config/systems.json`이 없으면 최초 실행 시 `config/systems.example.json`을 복사해 자동 생성합니다.
- `.env` 설정 없이도 RSS 수집·대시보드·Windows 알림은 정상 동작합니다.
- KISA RSS에는 최신 공지 10건만 올라오므로, 처음 실행할 때 최근 90일 공지를 게시판 목록에서 한 번 가져옵니다. 새 기술을 등록하면 해당 기술명으로 지난 2년 공지를 검색해 가져오며, 보안공지 탭의 '지난 공지 가져오기'로 직접 실행할 수도 있습니다. (지난 공지는 메일을 보내지 않습니다)

### 주요 `.env` 옵션

| 변수 | 기본값 | 설명 |
|---|---|---|
| `PORT` / `HOST` | `3080` / `127.0.0.1` | 대시보드 바인딩 포트 및 호스트 |
| `ALLOWED_HOSTS` | (비어 있음) | `0.0.0.0` 등 외부 바인딩 시 허용할 접속 호스트/IP 쉼표 구분 목록 |
| `EDITION` | `1` | (소스 실행 전용, 실행 파일은 빌드 때 고정) 제품 단계. 1 단독(공지 알림·직접 입력·메일), 2 사이트별(+이 PC 매일 자체 점검), 3 중앙 수집(+다른 서버 보고 받기) |
| `AGENT_RECEIVER` | `off` | 3단계에서 `on`일 때만 다른 서버의 보고를 받음 |
| `AGENT_PORT` / `AGENT_HOST` | `3081` / `0.0.0.0` | 보고 전용 포트. 이 포트로는 보고 1개 경로만 열리고 대시보드는 계속 `HOST`(기본 127.0.0.1)에서만 열림 |
| `AGENT_ALLOW_IPS` | (비어 있음) | 보고를 받을 서버 IP 목록(쉼표, CIDR 가능). 채우는 것을 권장 |
| `POLL_CRON` | `*/5 * * * *` | KISA RSS 자동 수집 주기 |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM`, `MAIL_TO` | (비어 있음) | 이메일 알림 발송용 SMTP 설정 |
| `DUE_DAYS` | `7,14,30,60` | 조치 기한(일): 긴급, 높음, 중간, 낮음·미분류 |
| `DIGEST_CRON` | `0 9 * * *` | 조치 기한 요약 메일 발송 시각 (SMTP 설정 시) |
| `NOTIFY_EXISTING_ON_FIRST_RUN` | `false` | 최초 실행 시 기존 RSS 글 메일 발송 여부 |
| `KISA_BACKFILL_DAYS` | `90` | 최초 실행 시 KISA 게시판에서 가져올 지난 공지 기간(일, 7~365) |
| `NVD_API_KEY` / `NVD_LOOKUP` | (비어 있음) / `true` | NVD API 키 및 외부 CVSS 조회 활성화 여부 |

---

## 실행 및 자동 시작

### 일반 실행

```powershell
npm start
```

또는 `start.bat`을 실행한 뒤 브라우저에서 `http://127.0.0.1:3080`으로 접속합니다.

### Windows UI / 트레이 실행

- 소스코드 환경: `Security-Watch.vbs` 더블클릭 (콘솔 창 없이 백그라운드 서버 + 트레이 아이콘 + Edge 앱 창 실행)
- 패키징 환경: `Security-Watch.exe` 더블클릭

### Windows 시작프로그램 등록 / 해제

- 등록: `scripts/startup-register.bat`
- 해제: `scripts/startup-unregister.bat`

---

## 테스트 및 실행 파일 빌드

```powershell
npm run check
npm test
npm run build:exe
```

- `npm run build:exe`는 `esbuild` + Node.js SEA + .NET WinForms 트레이 래퍼를 결합해 **단계별 실행 파일 3개**를 만듭니다. (Windows + Node.js 22.13 이상 필요)
  - `dist/Security-Watch-1-Standalone.exe` 1단계 · 단독: KISA 공지 알림, 시스템 직접 입력, 메일 수신
  - `dist/Security-Watch-2-Site.exe` 2단계 · 사이트별: 1단계 + 이 PC 자체 점검 (네트워크 수신 없음)
  - `dist/Security-Watch-3-Hub.exe` 3단계 · 중앙 수집: 2단계 + 다른 서버 보고 받기 (`AGENT_RECEIVER=on`일 때만)
  - 소스는 하나입니다. 빌드할 때 단계 번호(`__SW_EDITION__`)를 상수로 넣어, 그 단계에 없는 기능 모듈(`src/localcheck.js`, `src/receiver.js`)은 실행 파일에서 아예 빠집니다. 빌드 스크립트가 다른 단계 전용 코드가 섞이지 않았는지 검사합니다. 실행 파일의 단계는 `.env`로 바꿀 수 없습니다.
  - 한 단계만 만들려면 `node scripts/build-exe.mjs 3`처럼 번호를 붙입니다.
  - 소스로 실행할 때(`npm start`, `Security-Watch.vbs`)는 `.env`의 `EDITION`(기본 1)을 따릅니다. 개발할 때 단계를 바꿔 가며 확인하세요.
- `dist/`, `build/`, `node_modules/`, `.env`, `config/systems.json`, `data/*.sqlite`, `logs/*.log`는 `.gitignore`로 제외됩니다.

---

## 보안 및 유의사항

- 본 프로그램은 기본적으로 로컬(`127.0.0.1`)에서 사용하는 대시보드입니다.
- 별도의 인증/HTTPS 구성 없이 외부 네트워크에 공개하지 마세요.
- 서버는 허용 목록(`127.0.0.1`, `localhost`, `ALLOWED_HOSTS`) 외 `Host` 헤더를 차단하고(DNS 리바인딩 방지), 상태 변경 요청(`POST`/`PUT`/`PATCH`)은 동일 출처(`Origin`)만 허용합니다(CSRF 방지).
- KISA 보안공지 키워드 매칭과 자동 버전 계산은 참고용이며, 실제 취약 여부 및 패치 적용 범위는 원문과 제조사 권고사항을 함께 확인해야 합니다.

---

## 라이선스

[MIT License](LICENSE)
