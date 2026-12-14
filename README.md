# Security Watch

KISA 보호나라 보안공지 RSS 및 게시물 상세 본문을 주기적으로 수집하고, 시스템별로 등록한 기술·버전과 매칭하여 조치 대상과 진행 현황을 관리하는 로컬 웹 대시보드입니다.

## 주요 기능

- **이슈 탭**: 업데이트할 버전이 남아 있거나 미처리 관련 KISA 공지가 있는 시스템·기술만 모아 확인합니다. 추출된 CVE와 영향/해결 버전 힌트를 함께 표시합니다.
- **시스템 탭**: 시스템(서버/클라우드/환경) 하위에 기술, 검색 키워드, 현재 버전, 업데이트할 버전, 조치 일자, KISA 링크를 등록하고 관리합니다. KISA 공지 이력을 바탕으로 한 **기술 자동 추천(`KISA 추천 갱신`)**을 지원합니다.
- **보안공지 탭**: 수집된 KISA 보호나라 보안공지와 상세 본문·권고 버전을 검색·필터링하고 처리 상태(`미확인`, `확인 중`, `조치 필요`, `조치 완료`, `영향 없음`)를 갱신합니다.
- **보고서 설정 및 복사 (`⚙ 설정`, `GPT 프롬프트 복사`)**: 작성자명과 보고서 템플릿을 브라우저에 저장하고, 현재 이슈와 지정 기간(7일/30일/90일/전체)의 업데이트 완료 내역을 복사해 GPT에 바로 붙여넣을 수 있습니다.
- **CSV 일괄 등록 (`CSV 양식 받기`, `CSV 불러오기`)**: 시스템 탭에서 양식을 받아 엑셀로 `시스템, 기술, 검색키워드, 현재버전, 업데이트버전, KISA링크`를 한 줄에 하나씩 입력한 뒤 불러오면 시스템·기술이 추가/수정됩니다. 예시는 `config/systems.example.csv`입니다.
- **마지막 수집 시각**: 상단에 KISA 공지를 마지막으로 성공적으로 수집한 시각을 표시하고, 이후 수집이 실패하면 주황색으로 오류 내용을 알려 줍니다.
- **이력 내보내기 (`MD 저장`, `CSV 저장`)**: 조치 현황과 업데이트 완료 이력을 Markdown(`.md`) 및 Excel 호환 CSV(`.csv`) 파일로 다운로드합니다.
- **알림 및 트레이 실행**: 신규 관련 공지 발견 시 대시보드 우하단 토스트/브라우저 알림 및 선택적 이메일(SMTP) 발송을 지원합니다. Windows에서는 cmd 창 없이 트레이 아이콘으로 백그라운드 실행할 수 있습니다.

<!--
스크린샷 추가 후 주석(이 줄과 마지막 줄)을 제거하세요. 사내 서버명/IP가 없는 예시 데이터로 캡처하세요.

## 화면 미리보기

### 이슈 대시보드
![이슈 대시보드](docs/issues.png)

### 시스템 / 기술 관리
![시스템 관리](docs/systems.png)

### KISA 보안공지 및 상세 본문
![보안공지](docs/posts.png)
-->

## 다운로드

Windows 실행파일은 GitHub Releases에서 다운로드할 수 있습니다.

**[최신 버전 다운로드 (GitHub Releases)](https://github.com/borayeon/security-watch/releases/latest)**

- 다운로드한 `Security-Watch.exe`를 실행합니다.
- 코드 서명이 적용되지 않은 경우 Windows SmartScreen 경고가 표시될 수 있습니다.
- 실행파일은 신뢰할 수 있는 배포 경로에서 다운로드한 후 사용하세요.

## 요구사항

- Windows 10/11 또는 Windows Server
- Node.js 22.13 이상 (소스코드 실행 시)
- 인터넷 연결 (KISA RSS 및 상세 페이지 조회)
- (선택) 이메일 알림 사용 시 SMTP 발송 계정/서버 정보

## 설치 및 설정

프로젝트를 내려받고 의존성을 설치합니다.

```powershell
npm install
```

환경 설정 파일을 생성합니다.

```powershell
Copy-Item .env.example .env
```

시스템 설정 파일은 최초 실행 시 자동 생성됩니다. 필요한 경우 직접 복사할 수도 있습니다.

```powershell
Copy-Item config\systems.example.json config\systems.json
```

- `.env`에 SMTP 정보를 입력하면 이메일 알림을 사용할 수 있습니다.
- SMTP를 설정하지 않아도 RSS 수집과 대시보드는 정상 동작합니다.
- `config/systems.json`에는 관리할 시스템과 기술 정보를 등록합니다.
- `config/systems.json`과 시스템 정보 CSV(`*.csv`, 예시 파일 제외)는 `.gitignore`에 포함되어 Git에 올라가지 않습니다.
- 개인 설정, 인증정보, 데이터베이스 및 로그 파일은 GitHub에 업로드하지 않도록 `.gitignore`에서 관리합니다.

## 실행 및 자동 시작

### 일반 실행

```powershell
npm start
```

또는 `start.bat`을 실행합니다.

### Windows UI / 트레이 실행

`Security-Watch.vbs`를 더블클릭합니다.

- cmd 창 없이 백그라운드 서버 실행
- 트레이 아이콘 실행
- Edge 앱 창 실행

### Windows 시작프로그램 등록 / 해제

다음 스크립트를 실행합니다.

- 등록: `scripts/startup-register.bat`
- 해제: `scripts/startup-unregister.bat`

브라우저에서 다음 주소로 접속합니다.

http://127.0.0.1:3080

## 빌드 및 릴리스

테스트 후 Windows 실행파일(`Security-Watch.exe`)을 빌드합니다. (Windows, Node.js 22.13 이상 필요)

```powershell
npm install
npm test
npm run build:exe
```

- 빌드 결과는 `dist/` 폴더에 생성되며 Git에는 포함되지 않습니다.
- 배포는 저장소에 exe를 커밋하지 말고 GitHub Releases에 `Security-Watch.exe`를 첨부해 주세요.

## 보안 및 유의사항

- 본 프로그램은 로컬 환경에서 사용하는 대시보드입니다.
- 인증 및 접근 제어가 별도로 구성되지 않은 환경에서는 외부 네트워크에 서비스를 공개하지 마세요.
- 서버는 `127.0.0.1`/`localhost`로 들어온 요청만 받습니다(DNS 리바인딩 방지). 다른 이름이나 IP로 접속해야 한다면 `.env`의 `ALLOWED_HOSTS`에 추가하세요.
- 상태를 바꾸는 요청(POST/PUT/PATCH)은 대시보드와 같은 출처에서 온 것만 허용합니다(CSRF 방지).
- 실제 SMTP 인증정보와 개인 시스템 설정 파일은 GitHub에 업로드하지 마세요.
- KISA 보안공지 수집 결과는 참고 자료이며, 실제 시스템의 취약점 영향 여부는 운영 환경과 제조사 권고사항을 함께 확인해야 합니다.

## 라이선스

[MIT License](LICENSE)