# Security Watch 개발자 안내

소스로 실행하거나 직접 빌드할 때 보는 문서입니다. 프로그램 사용법은 [사용 안내](guide.md)에 있습니다.

| 하고 싶은 일 | 볼 곳 |
|---|---|
| 소스로 실행하기 | [소스로 실행하기](#소스로-실행하기) |
| 설정 바꾸기 | [`.env` 옵션](#env-옵션) |
| 시험하고 실행 파일 만들기 | [테스트와 빌드](#테스트와-빌드) |
| 2단계, 3단계 시험하기 | [2단계와 3단계](#2단계와-3단계-검증-중) |
| 저장과 보안 구조 보기 | [내부 동작](#내부-동작), [보안 구조](#보안-구조) |

## 소스로 실행하기

**필요한 것**

- Windows 10/11 또는 Windows Server (웹 서버만 실행하면 Node.js를 지원하는 다른 OS도 가능)
- Node.js **22.13 이상**
- 인터넷 연결

**설치와 실행**

```powershell
npm install
Copy-Item .env.example .env
npm start
```

브라우저에서 `http://127.0.0.1:3080`을 엽니다. `.env` 없이도 수집, 대시보드, Windows 알림이 동작합니다. `config/systems.json`이 없으면 처음 실행할 때 `config/systems.example.json`을 복사해 만듭니다.

| 실행 방법 | 파일 |
|---|---|
| 콘솔 창 없이 트레이와 앱 창으로 실행 | `Security-Watch.vbs` |
| 서버만 실행 | `start.bat` 또는 `npm start` |
| 실행 파일을 트레이만 띄워 실행 | `Security-Watch-*.exe --no-browser` |
| 실행 파일의 자동 시작 (트레이 메뉴로 켜고 끔, `scripts/AutoStart.cs`) | `Security-Watch-*.exe --autostart` |
| 시작프로그램 등록 (소스로 실행할 때) | `scripts/startup-register.bat` |
| 시작프로그램 해제 (소스로 실행할 때) | `scripts/startup-unregister.bat` |

## `.env` 옵션

실행 파일로 쓸 때도 실행 파일 옆에 `.env`를 두면 적용됩니다. 바꾼 뒤에는 트레이에서 `서버 재시작`을 누르세요.

**기본**

| 변수 | 기본값 | 설명 |
|---|---|---|
| `PORT` / `HOST` | `3080` / `127.0.0.1` | 대시보드 주소. `HOST`를 바꾸면 같은 네트워크에서 로그인 없이 들어올 수 있음 |
| `ALLOWED_HOSTS` | (비어 있음) | 외부에 열 때 허용할 접속 호스트와 IP (쉼표 구분) |
| `POLL_CRON` | `*/5 * * * *` | KISA 공지 수집 주기 |
| `KISA_BACKFILL_DAYS` | `90` | 처음 실행할 때 가져올 지난 공지 기간 (일, 7~365) |
| `STATUS_XLSX` | (켜짐) | `off`면 `Security-Watch-현황.xlsx`를 자동 저장하지 않음 |
| `UPDATE_CHECK` | `true` | 프로그램에 든 구성 요소에 해당하는 공지가 있을 때 GitHub에서 새 버전 확인 |
| `NVD_LOOKUP` / `NVD_API_KEY` | `true` / (비어 있음) | CVSS 점수 조회 여부와 API 키 |

**메일**: 화면의 `메일 설정`을 쓰는 것이 안전합니다. `SMTP_PASS`는 암호화되지 않습니다.

| 변수 | 기본값 | 설명 |
|---|---|---|
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM`, `MAIL_TO` | (비어 있음) | 메일 발송 설정 |
| `WEBHOOK_URL` | (비어 있음) | Discord 형식 웹훅 주소 (쉼표로 여러 개, https만). `추가 기능`에서 Discord 알림을 켜야 보냄. 화면에 넣은 주소가 우선이고 암호화해 저장 |
| `WEBHOOK_USERNAME` | `Security Watch` | 웹훅 메시지에 표시할 보낸 사람 이름 |
| `NOTIFY_EXISTING_ON_FIRST_RUN` | `false` | 처음 실행할 때 이미 있던 공지도 메일로 보낼지 |

**공용 폴더**

| 변수 | 기본값 | 설명 |
|---|---|---|
| `SHARED_MODE` | `auto` | `auto`는 `\\서버\공유` 경로에서 실행하면 켜짐. `on`, `off`로 직접 지정 |
| `LOCAL_DATA_DIR` | `%LOCALAPPDATA%\SecurityWatch` | PC별 설정(메일 등)을 둘 곳 |

**2단계와 3단계**

| 변수 | 기본값 | 설명 |
|---|---|---|
| `EDITION` | `1` | 소스로 실행할 때의 단계 (1, 2, 3). 실행 파일은 빌드할 때 정해짐 |
| `LOCAL_CHECK_CRON` | `5 9 * * *` | 이 PC 자체 점검 시각 |
| `AGENT_RECEIVER` | `off` | 3단계에서 `on`일 때만 다른 서버의 보고를 받음 |
| `AGENT_PORT` / `AGENT_HOST` | `3081` / `0.0.0.0` | 보고 전용 포트. 보고 경로 하나만 열림 |
| `AGENT_ALLOW_IPS` | (비어 있음) | 보고를 받을 서버 IP (쉼표, CIDR 가능). 꼭 채우는 것을 권장 |

## 테스트와 빌드

```powershell
npm run check
npm test
npm run build:exe
```

`npm run build:exe`는 `dist/`에 단계별 실행 파일 3개를 만듭니다. 한 단계만 만들려면 `node scripts/build-exe.mjs 1`처럼 번호를 붙입니다.

- `esbuild`, Node.js SEA, .NET WinForms 트레이를 묶어 만듭니다. Windows와 Node.js 22.13 이상이 필요합니다.
- 빌드에 쓴 Node.js가 그대로 exe에 들어갑니다. 배포하기 전에 KISA 공지와 [Node.js 릴리스](https://nodejs.org/en/about/previous-releases)를 보고 보안 업데이트가 반영된 버전으로 빌드하세요.
- 소스는 하나입니다. 빌드할 때 단계 번호(`__SW_EDITION__`)를 넣어, 그 단계에 없는 모듈(`src/localcheck.js`, `src/receiver.js`)은 실행 파일에서 빠집니다. 다른 단계의 코드가 섞이지 않았는지도 빌드할 때 검사합니다.
- `dist/`, `build/`, `node_modules/`, `.env`, `config/systems.json`, `data/*.sqlite`, `logs/*.log`는 `.gitignore`로 제외됩니다.

## 2단계와 3단계 (검증 중)

> 배포하는 실행 파일은 1단계 하나입니다. 2단계와 3단계는 직접 빌드해 시험하는 용도이며, 운영 환경에서는 쓰지 마세요.

위 단계는 아래 단계의 기능을 모두 포함합니다. 데이터 형식은 같아서 같은 폴더에서 실행 파일만 바꿔도 이어집니다.

| | 1단계 · 단독 | 2단계 · 사이트별 | 3단계 · 중앙 수집 |
|---|---|---|---|
| 실행 파일 | `Security-Watch-1-Standalone.exe` | `Security-Watch-2-Site.exe` | `Security-Watch-3-Hub.exe` |
| 버전 확인 | 직접 입력 | + 이 PC를 매일 자동 점검 | + 다른 서버의 보고를 매일 받음 |
| 네트워크로 받는 것 | 없음 | 없음 | 보고 전용 포트 하나 |

### 2단계 · 사이트별

1. `node scripts/build-exe.mjs 2`로 만든 실행 파일을 점검할 PC에서 실행합니다.
2. `시스템 관리`에서 이 PC에 해당하는 시스템을 펼쳐 `이 PC로 지정`을 누릅니다.
3. `지금 점검`으로 확인합니다. 이후 매일 09:05에 자동으로 확인합니다.

매일 이 PC에서 버전 확인 명령을 실행합니다. 버전이 낮아지거나 메이저 버전이 바뀐 결과는 `버전 변경 확인`으로 보류하니 직접 확인한 뒤 적용하세요.

### 3단계 · 중앙 수집

1. `node scripts/build-exe.mjs 3`으로 만든 실행 파일을 보고를 모을 **전용 PC**에서 실행합니다.
2. 실행 파일 옆 `.env`에 아래처럼 적고 트레이에서 `서버 재시작`을 누릅니다.
   ```
   AGENT_RECEIVER=on
   AGENT_PORT=3081
   AGENT_ALLOW_IPS=10.0.0.11, 10.0.0.12
   ```
3. Windows 방화벽에서 `AGENT_PORT`를 **보고할 서버 IP에만** 엽니다. 대시보드는 계속 그 PC 안에서만 열립니다.
4. `시스템 관리`에서 시스템마다 설치 스크립트를 만들고, 그 서버에서 관리자 권한으로 한 번 실행합니다. 이후 매일 09:00에 보고하며, 처음 보고한 IP에 고정됩니다.
5. 시스템 카드의 `자동 보고 · 날짜` 표시로 확인합니다. 끊기면 `자동 보고 끊김`으로 바뀝니다.

**지킬 것**

- 보고는 암호화되지 않으니(HTTP) 사내망에서만 쓰세요.
- 설치 스크립트에 그 서버의 토큰이 들어 있습니다. 메신저나 메일로 보내지 말고, 유출이 의심되거나 서버를 바꾸면 `새 설치 스크립트 만들기`로 바꾸세요.
- 훔친 토큰으로 가짜 버전을 보낼 수 있습니다. 보류된 보고는 그 서버에서 실제 버전을 확인한 뒤 적용하세요.
- 공용 폴더로 쓸 때는 보고 받는 PC 한 대에서만 켜세요.

## 내부 동작

![시스템 구성도: KISA 보호나라, MSRC, NVD에서 정보를 받아 PC의 로컬 서버가 처리하고, 공용 폴더에 저장하고, 메일과 Discord로 알립니다](images/architecture.png)

**수집과 판정**

- KISA RSS에는 최신 10건만 올라옵니다. 처음 실행할 때 최근 90일 공지를 게시판에서 가져오고, 새 기술을 등록하면 그 이름으로 지난 2년 공지를 찾습니다. 지난 공지는 메일로 보내지 않습니다.
- 심각도는 공지의 CVE로 NVD에서 CVSS 점수를 찾아 정합니다. 없으면 KISA 본문의 점수를, 그것도 없으면 취약점 유형으로 추정합니다.
- 공지의 버전 표를 확실히 읽지 못하면 `해당 없음`으로 두지 않고 `확인 필요`로 둡니다. 실제 공지 표로 확인한 사례는 `test/kisa-cases.json`에 있습니다.
- 알림 메일은 `src/alerts.js`가 DB의 대기열(`alert_pending:`)에 넣고 메일 담당 PC가 30초마다 확인해 보냅니다. 실패하면 5분에서 6시간까지 간격을 늘립니다. Discord 알림은 대기열(`webhook_pending:`)과 재시도, 보내는 PC(`webhookSender`)가 따로 있습니다.
- KISA의 MS 정기 업데이트 공지에는 빌드 번호가 없어, MSRC에서 SQL Server 빌드와 KB 번호를 가져옵니다.

**공용 폴더 저장**

- 저장할 때 `data/.lock` 파일을 만들어 한 번에 한 PC만 씁니다. 꺼진 PC가 남긴 잠금은 30초 뒤 치웁니다.
- 저장 직전에 최신 파일을 다시 읽고 바꾼 것만 반영합니다. 같은 칸을 동시에 고치면 나중에 저장한 값이 남습니다.
- 정기 수집은 다른 PC가 방금 했으면 건너뜁니다. 로그는 `logs/server-PC이름.log`에 PC별로 남습니다.

## 보안 구조

- 대시보드는 `127.0.0.1`에서만 엽니다. 로그인과 HTTPS가 없으니 외부 네트워크에 공개하지 마세요.
- 허용 목록(`127.0.0.1`, `localhost`, `ALLOWED_HOSTS`)에 없는 `Host`는 막습니다(DNS 리바인딩 방지). 상태를 바꾸는 요청은 같은 출처만 받습니다(CSRF 방지).
- `X-Frame-Options`, `frame-ancestors`, `nosniff`, `Referrer-Policy` 헤더를 붙입니다.
- 점검 스크립트와 설치 스크립트에 들어가는 이름은 안전하게 감싸 명령 주입을 막습니다. Windows 자동 보고 폴더는 SYSTEM과 관리자만 접근하게 잠급니다.
- 메일 비밀번호와 웹훅 주소는 Windows DPAPI로 암호화하고, 백업 파일과 로그에 남기지 않습니다. 3단계 보고 토큰은 해시로만 저장합니다.
