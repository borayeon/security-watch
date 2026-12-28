using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace SecurityWatchLauncher
{
    // Windows에 로그인하면 트레이로 조용히 켜기 (PC·Windows 계정마다 따로, 기본은 꺼짐, 관리자 권한 필요 없음)
    // - 이 PC에 있는 exe: HKCU의 Run에 exe를 바로 등록
    // - 공용 폴더(네트워크)의 exe: 로그인 직후에는 네트워크가 아직 없을 수 있어 바로 등록하면 그날은 켜지지 않음
    //   → 이 exe의 복사본을 이 PC에 두고 그것을 등록. 복사본은 공용 폴더가 보일 때까지 기다렸다가 공용 폴더의 exe를 켜고 끝남
    internal static class AutoStart
    {
        public const string QuietArg = "--autostart";
        public const string WaitArg = "--autostart-wait";
        private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        // 작업 관리자 '시작 앱'에서 끈 기록. 첫 바이트가 홀수면 꺼짐
        private const string ApprovedKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
        private const string ValueName = "Security Watch";
        private const string WaitMutex = "Local\\SecurityWatchAutoStartWait";
        private const int MaxRunLength = 260; // Windows가 Run에서 읽는 명령 길이 한도
        private static readonly object Gate = new object();

        private static string HelperDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecurityWatch", "autostart"); }
        }
        private static string HelperExe { get { return Path.Combine(HelperDir, "Security-Watch-AutoStart.exe"); } }
        private static string TargetFile { get { return Path.Combine(HelperDir, "target.txt"); } }

        public static bool IsOnFor(string exePath)
        {
            try { return IsOn() && Same(GetTarget(), exePath); } catch { return false; }
        }

        public static void Enable(string exePath)
        {
            lock (Gate)
            {
                string command;
                if (IsNetworkPath(exePath))
                {
                    Directory.CreateDirectory(HelperDir);
                    CopyHelper(exePath);
                    File.WriteAllText(TargetFile, exePath, Encoding.UTF8);
                    command = "\"" + HelperExe + "\" " + WaitArg;
                }
                else command = "\"" + exePath + "\" " + QuietArg;
                if (command.Length > MaxRunLength) throw new InvalidOperationException("프로그램 폴더의 경로가 너무 깁니다. 더 짧은 경로로 옮긴 뒤 다시 켜 주세요.");

                using (var run = Registry.CurrentUser.CreateSubKey(RunKey)) run.SetValue(ValueName, command, RegistryValueKind.String);
                // 작업 관리자에서 꺼 둔 적이 있어도, 지금 직접 켰으므로 그 기록을 지움
                using (var ap = Registry.CurrentUser.OpenSubKey(ApprovedKey, true)) if (ap != null) ap.DeleteValue(ValueName, false);
                if (!IsNetworkPath(exePath)) RemoveHelper();
            }
        }

        public static void Disable()
        {
            lock (Gate)
            {
                using (var run = Registry.CurrentUser.OpenSubKey(RunKey, true)) if (run != null) run.DeleteValue(ValueName, false);
                using (var ap = Registry.CurrentUser.OpenSubKey(ApprovedKey, true)) if (ap != null) ap.DeleteValue(ValueName, false);
                RemoveHelper();
            }
        }

        // 프로그램이 켜질 때 뒤에서 한 번: 공용 폴더의 exe가 새 버전이면 복사본도 맞추고, exe를 옮겼으면 새 위치로 다시 등록
        public static void Refresh(string exePath)
        {
            try
            {
                if (!IsOn()) return;
                string target = GetTarget();
                if (target == null) return;
                if (Same(target, exePath))
                {
                    if (IsNetworkPath(exePath)) lock (Gate) { if (IsOn()) CopyHelper(exePath); }
                    return;
                }
                // 등록된 exe가 정말 없어졌을 때만 (네트워크가 끊겨 안 보이는 것과 구분: 드라이브나 공유 폴더는 보여야 함)
                string root = Path.GetPathRoot(target);
                if (!string.IsNullOrEmpty(root) && Directory.Exists(root) && !File.Exists(target)) Enable(exePath);
            }
            catch { }
        }

        // 복사본이 하는 일: 공용 폴더의 exe가 보일 때까지 기다렸다가 켬
        public static void WaitAndLaunch(string trayMutexName)
        {
            bool created;
            using (var mutex = new Mutex(true, WaitMutex, out created))
            {
                if (!created) return;
                var sw = Stopwatch.StartNew();
                while (true)
                {
                    try
                    {
                        if (!IsOn()) return; // 기다리는 동안 자동 시작을 끔
                        string target = GetTarget();
                        if (target == null || Same(target, HelperExe)) return;
                        if (IsTrayRunning(trayMutexName)) return; // 그사이 직접 켬
                        if (File.Exists(target))
                        {
                            var psi = new ProcessStartInfo(target, QuietArg) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(target) };
                            using (Process.Start(psi)) { }
                            return;
                        }
                    }
                    catch (Win32Exception) { } // 막 연결된 네트워크에서 읽지 못함: 잠시 뒤 다시
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                    // 처음 5분은 5초마다, 그 뒤(VPN을 나중에 켜는 PC 등)에는 30초마다
                    Thread.Sleep(sw.Elapsed.TotalMinutes < 5 ? 5000 : 30000);
                }
            }
        }

        // 시작프로그램 폴더에 직접 넣어 둔 바로 가기 (자동 시작을 꺼도 이것이 있으면 계속 켜지므로 알려 줌)
        public static string FindStartupShortcut()
        {
            try
            {
                foreach (var f in Directory.GetFiles(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "*.lnk"))
                    if (Regex.IsMatch(Path.GetFileName(f), @"Security[\s_-]*Watch", RegexOptions.IgnoreCase)) return f;
            }
            catch { }
            return null;
        }

        private static string GetCommand()
        {
            using (var run = Registry.CurrentUser.OpenSubKey(RunKey)) return run == null ? null : run.GetValue(ValueName) as string;
        }

        private static bool IsOn()
        {
            if (string.IsNullOrEmpty(GetCommand())) return false;
            using (var ap = Registry.CurrentUser.OpenSubKey(ApprovedKey))
            {
                var flag = ap == null ? null : ap.GetValue(ValueName) as byte[];
                return flag == null || flag.Length == 0 || (flag[0] & 1) == 0;
            }
        }

        // 자동 시작으로 켜질 프로그램 exe의 경로
        private static string GetTarget()
        {
            var m = Regex.Match(GetCommand() ?? "", "^\"([^\"]+)\"");
            if (!m.Success) return null;
            string exe = m.Groups[1].Value;
            if (!Same(exe, HelperExe)) return exe;
            if (!File.Exists(TargetFile)) return null;
            string target = File.ReadAllText(TargetFile, Encoding.UTF8).Trim();
            return target.Length == 0 ? null : target;
        }

        private static bool IsTrayRunning(string name)
        {
            try
            {
                Mutex m;
                if (!Mutex.TryOpenExisting(name, out m)) return false;
                m.Dispose();
                return true;
            }
            catch (UnauthorizedAccessException) { return true; } // 다른 Windows 계정이 실행 중
        }

        private static void CopyHelper(string exePath)
        {
            var src = new FileInfo(exePath);
            var dst = new FileInfo(HelperExe);
            if (dst.Exists && dst.Length == src.Length && dst.LastWriteTimeUtc == src.LastWriteTimeUtc) return;
            string temp = HelperExe + ".tmp";
            try
            {
                File.Copy(exePath, temp, true);
                if (File.Exists(HelperExe)) File.Delete(HelperExe);
                File.Move(temp, HelperExe);
            }
            catch (Exception)
            {
                // 예전 복사본이 아직 실행 중이면 그대로 써도 됨 (하는 일이 같음). 다음에 켤 때 다시 맞춤
                if (!File.Exists(HelperExe)) throw;
            }
            finally
            {
                try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            }
        }

        private static void RemoveHelper()
        {
            try { if (File.Exists(TargetFile)) File.Delete(TargetFile); } catch { }
            try { if (Directory.Exists(HelperDir)) Directory.Delete(HelperDir, true); } catch { }
        }

        private static bool IsNetworkPath(string path)
        {
            if (path.StartsWith(@"\\")) return true;
            try { return new DriveInfo(Path.GetPathRoot(path)).DriveType == DriveType.Network; } catch { return false; }
        }

        private static bool Same(string a, string b)
        {
            return a != null && b != null && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }
    }
}
