using System;
using System.IO;
using System.Threading;
using Microsoft.Win32;

namespace SecurityWatchLauncher
{
    // 트레이 아이콘을 '^' 안이 아니라 시계 옆에 보이게 함 (Windows 11)
    // Windows 11은 아이콘마다 HKCU\Control Panel\NotifyIconSettings\<번호>에 exe 경로와 표시 여부(IsPromoted)를 기억함
    // - 값이 없음: 사용자가 아직 고르지 않음 → 이때만 1로 정함. 0이나 1이 있으면 사용자가 고른 것이므로 그대로 둠
    // - 경로마다 따로 기억하므로 exe를 다른 폴더로 옮기면 새 항목이 생기고, 그때 다시 한 번 정함
    // - Windows 10에는 이 키가 없어 아무 일도 하지 않음. 공식 설정 방법이 아니므로 실패해도 조용히 넘어감
    internal static class TrayPin
    {
        private const string Root = @"Control Panel\NotifyIconSettings";

        // 아이콘을 띄운 뒤에 부름. 새 항목은 탐색기가 조금 늦게 만들므로 잠시 기다리며 찾음
        public static void ShowOnce(string exePath)
        {
            var t = new Thread(() =>
            {
                for (int i = 0; i < 20; i++)
                {
                    try { if (TryShow(exePath)) return; } catch { return; }
                    Thread.Sleep(500);
                }
            }) { IsBackground = true };
            t.Start();
        }

        // 이 exe의 항목을 찾았으면 true
        private static bool TryShow(string exePath)
        {
            using (var root = Registry.CurrentUser.OpenSubKey(Root))
            {
                if (root == null) return true;
                bool found = false;
                foreach (var name in root.GetSubKeyNames())
                {
                    using (var key = root.OpenSubKey(name))
                    {
                        if (key == null || !SamePath(key.GetValue("ExecutablePath") as string, exePath)) continue;
                        found = true;
                        if (key.GetValue("IsPromoted") != null) continue;
                    }
                    using (var key = root.OpenSubKey(name, true))
                    {
                        if (key != null) key.SetValue("IsPromoted", 1, RegistryValueKind.DWord);
                    }
                }
                return found;
            }
        }

        // Program Files 같은 폴더는 '{GUID}\...'로 적히므로 그 뒤만 비교
        private static bool SamePath(string saved, string exePath)
        {
            if (string.IsNullOrEmpty(saved)) return false;
            if (saved[0] == '{')
            {
                int i = saved.IndexOf('}');
                return i > 0 && i + 1 < saved.Length && exePath.EndsWith(saved.Substring(i + 1), StringComparison.OrdinalIgnoreCase);
            }
            return string.Equals(saved, exePath, StringComparison.OrdinalIgnoreCase);
        }
    }
}
