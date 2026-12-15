// 메일·웹훅 설정 확인용 테스트 알림 발송: npm run notify:test
import "../src/env.js";
import { alertConfigured, sendAlert } from "../src/notifier.js";

if (!alertConfigured()) {
  console.error(".env에 WEBHOOK_URL 또는 SMTP 설정(SMTP_HOST, MAIL_FROM, MAIL_TO)이 없습니다.");
  process.exit(1);
}

const sample = {
  title: "[테스트] Security Watch 알림 연결 확인",
  link: "https://www.boho.or.kr/kr/bbs/list.do?bbsId=B0000133&menuNo=205020",
  publishedAt: new Date().toISOString(),
  content: "",
  cves: [],
  matches: [{ name: "테스트 기술", version: "1.0.0" }]
};

try {
  await sendAlert(sample);
  console.log("테스트 알림을 보냈습니다. 채널(또는 메일함)에서 확인하세요.");
} catch (error) {
  console.error(`테스트 알림 실패: ${error.message}`);
  process.exit(1);
}
