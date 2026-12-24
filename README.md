![Security Watch: 보안 공지를 대신 확인하고, 무엇을 어떤 버전으로 올릴지 알려 줍니다](docs/images/hero.png)

# Security Watch

KISA 보호나라에 새 보안공지가 올라오면 우리 시스템에 해당하는지 확인하고, 업데이트할 버전을 계산해 알려 주는 Windows 프로그램입니다.

[![Release](https://img.shields.io/github/v/release/borayeon/security-watch?label=release&color=1f56e8)](https://github.com/borayeon/security-watch/releases/latest)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011%20%7C%20Server-1f56e8)
[![License](https://img.shields.io/badge/license-MIT-1f56e8)](LICENSE)

**[다운로드](https://github.com/borayeon/security-watch/releases/latest)** · [시작하기](#시작하기) · [자세한 사용 안내](docs/guide.md) · [패치노트](CHANGELOG.md)

## 왜 필요한가요

보안공지를 읽고 나면 매번 같은 일이 남습니다. 우리가 그 제품을 쓰는지, 지금 버전이 해당되는지, 몇 버전으로 올려야 하는지 찾아보는 일입니다.

Security Watch에는 쓰고 있는 기술과 현재 버전만 적어 두면 됩니다. 공지를 5분마다 확인해서 등록한 버전과 비교하고, 급한 것부터 보여 줍니다.

## 주요 기능

### 무엇부터 올려야 하는지 보여 줍니다

첫 화면에 조치할 항목이 심각도 순서로 나옵니다. 항목마다 `현재 버전 → 업데이트할 버전`이 붙고, 업데이트한 뒤 `업데이트 완료`를 누르면 해결된 공지까지 함께 정리됩니다. 잘못 눌렀다면 되돌릴 수 있습니다.

### 공지를 읽기 전에 해당 여부를 알 수 있습니다

![보안공지 화면: 공지마다 심각도, 등록한 버전과 해결 버전, CVE 번호가 보입니다](docs/images/posts.png)

공지의 영향 버전과 해결 버전을 읽어 `취약`, `해당 없음`, `확인 필요`로 나눕니다. 심각도는 NVD의 CVSS 점수로 정하고, 점수가 없으면 공지에 적힌 점수나 취약점 유형으로 추정합니다.

### 알림은 확인할 때까지 남습니다

대시보드 창을 닫아도 트레이에서 계속 동작합니다. 새 관련 공지가 올라오면 카드마다 심각도, 기술과 시스템, 공지 제목, 할 일을 담은 알림 창이 뜹니다.

대시보드에서 작업 중이면 다른 창으로 옮긴 뒤에 뜨고, 여러 알림을 한 창에 모으며, 확인하지 않고 닫으면 30분 뒤 다시 뜹니다. 메일을 설정하면 새 관련 공지를 메일로도 받습니다.

### 버전 기록이 저절로 쌓입니다

![버전 대장 화면: 시스템별 기술, 현재 버전, 업데이트할 버전, 상태를 한 표로 봅니다](docs/images/ledger.png)

모든 시스템의 버전을 한 표로 보고, 언제 무엇에서 무엇으로 바뀌었는지 이력을 남깁니다. 같은 내용이 `Security-Watch-현황.xlsx`에도 자동으로 저장되어, 프로그램을 열지 않고도 엑셀로 확인할 수 있습니다.

<sub>화면 속 시스템 이름과 사용 버전은 예시입니다.</sub>

## 시작하기

1. [Releases](https://github.com/borayeon/security-watch/releases/latest)에서 `Security-Watch-1-Standalone.exe`를 받아 원하는 폴더에 두고 실행합니다. 설치 과정은 없습니다.
2. `시스템 관리`에서 시스템을 만들고 기술 이름과 현재 버전을 적습니다. 예: `Nginx`, `1.30.5`
3. `이슈 현황`에서 업데이트할 버전을 확인합니다.

처음 실행하면 최근 90일 공지를 가져옵니다. 데이터는 실행 파일 옆의 `config`, `data` 폴더에 저장됩니다.

> [!NOTE]
> 코드 서명이 없어서 처음 실행할 때 Windows SmartScreen 경고가 나올 수 있습니다. 이 저장소의 Releases에서 받은 파일인지 확인한 뒤 `추가 정보` → `실행`을 누르세요.

### 어떤 파일을 받나요

지금 받을 수 있는 실행 파일은 `Security-Watch-1-Standalone.exe` 하나입니다. 버전을 직접 적어 관리하는 기능이 모두 들어 있습니다.

> [!IMPORTANT]
> 2단계(이 PC 버전 자동 점검)와 3단계(다른 서버의 버전 보고 받기)는 아직 검증 중이라 실행 파일을 제공하지 않습니다. 소스 코드에는 들어 있어 직접 빌드해 시험해 볼 수는 있지만, 운영 환경에서는 쓰지 마세요. 내용은 [자세한 사용 안내](docs/guide.md#단계별-안내-1--2--3단계)에 있습니다.

## 팀이 함께 쓰기

프로그램 폴더를 사내 공유 폴더에 두고 각자 PC에서 실행하면 같은 목록과 처리 상태를 봅니다. 별도 서버는 필요 없습니다. `\\서버\공유` 경로로 실행하면 자동으로 켜집니다.

![공용 폴더 저장 방식: 사내 공유 폴더는 잠금과 병합으로 함께 저장할 수 있고, 동기화 클라우드 폴더는 변경이 사라질 수 있습니다](docs/images/shared-folder.png)

> [!WARNING]
> OneDrive, Google Drive, Dropbox 같은 동기화 폴더에서는 함께 쓰지 마세요. PC마다 사본이 따로 있어 한쪽 변경이 사라질 수 있습니다.

## 쓰기 전에 알아 두세요

- **판정은 참고용입니다.** 공지의 제품명과 버전 표를 읽어 계산하므로 틀리거나 놓칠 수 있습니다. 적용하기 전에 공지 원문과 제조사 안내를 확인하세요.
- **KISA 보호나라 공지만 봅니다.** 공지로 나오지 않은 취약점은 알 수 없습니다.
- **로그인이 없습니다.** 대시보드는 실행한 PC 안(`127.0.0.1`)에서만 열립니다. 여러 사람이 쓰는 PC에는 설치하지 말고, 외부에 공개하지 마세요.
- **저장된 데이터는 보안 자료입니다.** 어느 시스템이 취약한지 담겨 있으니 폴더 권한은 담당자에게만 주세요.

## 동작 방식

![시스템 구성도: KISA 보호나라, MSRC, NVD에서 정보를 받아 PC의 로컬 서버가 처리하고 폴더에 저장합니다](docs/images/architecture.png)

시스템 목록과 처리 상태는 실행한 폴더에 저장하고, 개발자나 별도 서버로 보내지 않습니다. 밖으로 나가는 요청은 다음과 같습니다.

| 연결하는 곳 | 하는 일 | 보내는 값 |
|---|---|---|
| KISA 보호나라 | 공지 수집, 지난 공지 검색 | 새로 등록한 기술 이름(검색어) |
| NVD | CVSS 점수 조회 | CVE 번호 |
| Microsoft MSRC | SQL Server 빌드와 KB 번호 조회 | 조회할 달 |
| 직접 설정한 메일 서버 | 알림 메일 | 관련 공지, 시스템 이름, 등록한 버전 |

NVD 조회는 `.env`의 `NVD_LOOKUP=false`로 끌 수 있고, 메일은 설정했을 때만 보냅니다.

## 개발

Node.js 22.13 이상이 필요합니다.

```powershell
git clone https://github.com/borayeon/security-watch.git
cd security-watch
npm install
npm start
```

브라우저에서 `http://127.0.0.1:3080`을 엽니다.

```powershell
npm run check       # 문법 검사
npm test            # 테스트
npm run build:exe   # 실행 파일 만들기 (Windows, 2·3단계는 시험용)
```

서버는 Node.js와 Express, 저장은 SQLite(sql.js)와 JSON, 화면은 프레임워크 없는 JavaScript, 트레이는 C# Windows Forms로 만들었습니다. `.env` 옵션과 빌드 방식은 [자세한 사용 안내](docs/guide.md#주요-env-옵션)를 보세요.

버그와 제안은 [Issues](https://github.com/borayeon/security-watch/issues)에 남겨 주세요. 시스템 이름, 버전, 화면 캡처를 올릴 때는 사내 정보를 먼저 지워 주세요.

## 라이선스

[MIT License](LICENSE)
