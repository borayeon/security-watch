// 이슈 현황 KPI·요약 수치의 단일 계산 모듈 (Single Source of Truth)
//
// [관계 및 수식]
// 1. 조치 항목(I) = 시스템 × 기술 중 (needsUpdate || posts.length > 0) 인 항목
//    상호 배타 분할: |I| = updateCount + checkCount + noverCount + patchedCount
// 2. 이슈 시스템(S_issue) = 조치 항목을 1개 이상 가진 시스템 집합
//    |S_issue| <= |I|, |S_issue| <= totalSystems
// 3. 미처리 관련 공지(P) = 모든 조치 항목에 연결된 미처리 관련 공지의 고유 집합 (중복 제거)
//    심각도 분할: |P| = criticalPostCount + highPostCount + mediumPostCount + lowPostCount + nonePostCount
// 4. 긴급·높음 공지(P_urgent) = { p ∈ P | p.severity ∈ {critical, high} }
//    |P_urgent| = criticalPostCount + highPostCount <= |P|
// 5. 업데이트 필요(I_update) = { t ∈ I | t.needsUpdate === true }
//    |I_update| = autoUpdateCount + manualUpdateCount <= |I|

export function classifyItemKind(t) {
  if (t.needsUpdate) return "update";
  if (!String(t.currentVersion || "").trim()) return "nover";
  if (t.patched) return "patched";
  return "check";
}

export function summarizeOverview(systems = []) {
  const list = Array.isArray(systems) ? systems : [];
  let totalTechs = 0;
  let issueSystemCount = 0;
  let issueItemCount = 0;
  let updateCount = 0;
  let autoUpdateCount = 0;
  let manualUpdateCount = 0;
  let manualOnlyUpdateCount = 0;
  let checkCount = 0;
  let noverCount = 0;
  let patchedCount = 0;

  const itemBySeverity = { critical: 0, high: 0, medium: 0, low: 0, none: 0 };
  const openPosts = new Map();

  for (const s of list) {
    const techs = s.techs || [];
    totalTechs += techs.length;
    let sysHasIssue = false;

    for (const t of techs) {
      const posts = t.posts || [];
      const isIssue = Boolean(t.issue ?? (t.needsUpdate || posts.length > 0));
      if (!isIssue) continue;

      sysHasIssue = true;
      issueItemCount++;

      const kind = classifyItemKind(t);
      if (kind === "update") {
        updateCount++;
        if (t.targetSource === "manual") manualUpdateCount++;
        else autoUpdateCount++;
        if (!posts.length) manualOnlyUpdateCount++;
      } else if (kind === "check") {
        checkCount++;
      } else if (kind === "nover") {
        noverCount++;
      } else if (kind === "patched") {
        patchedCount++;
      }

      const sevKey = t.maxSeverity || "none";
      itemBySeverity[sevKey in itemBySeverity ? sevKey : "none"]++;

      for (const p of posts) {
        if (!openPosts.has(p.id)) openPosts.set(p.id, p);
      }
    }

    if (sysHasIssue) issueSystemCount++;
  }

  const postBySeverity = { critical: 0, high: 0, medium: 0, low: 0, none: 0 };
  for (const p of openPosts.values()) {
    const k = p.severity || "none";
    postBySeverity[k in postBySeverity ? k : "none"]++;
  }

  const openPostCount = openPosts.size;
  const criticalPostCount = postBySeverity.critical;
  const highPostCount = postBySeverity.high;
  const urgentPostCount = criticalPostCount + highPostCount;

  return {
    totalSystems: list.length,
    totalTechs,
    issueSystemCount,
    issueItemCount,
    updateCount,
    autoUpdateCount,
    manualUpdateCount,
    manualOnlyUpdateCount,
    checkCount,
    noverCount,
    patchedCount,
    openPostCount,
    urgentPostCount,
    criticalPostCount,
    highPostCount,
    mediumPostCount: postBySeverity.medium,
    lowPostCount: postBySeverity.low,
    nonePostCount: postBySeverity.none,
    itemBySeverity,
    postBySeverity
  };
}
