using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SecurityWatchLauncher
{
    internal static class Program
    {
        private const string ResourceName = "server.exe.gz";
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;
        private const int JobObjectExtendedLimitInformation = 9;

        private static string _exeDir;
        private static string _serverExePath;
        private static string _logPath;
        private static string _sharedMode = "auto";
        private static string _host = "127.0.0.1";
        private static int _port = 3080;
        private static string _url;

        private static IntPtr _jobHandle = IntPtr.Zero;
        private static Process _serverProc;
        private static readonly object _procLock = new object();
        private static readonly object _logLock = new object();

        private static Control _ui;
        private static NotifyIcon _notify;
        private static ToolStripMenuItem _statusItem;
        private static ToolStripMenuItem _autoItem;
        private const string TrayMutexName = "Global\\SecurityWatchTray";
        private static Icon _iconOn;
        private static Icon _iconOff;
        private static Icon _iconAlert;
        // 확인 안 한 알림 (확인 버튼을 누를 때까지 남김, PC별 파일에 보관해 다시 켜도 유지)
        private static readonly List<string[]> _pendingAlerts = new List<string[]>();
        private static string _pendingFilePath;
        private static AlertWindow _alertForm;
        private static DateTime _remindAt = DateTime.MaxValue;
        private const int RemindMinutes = 30;
        private static EventWaitHandle _showSignal;
        private static System.Windows.Forms.Timer _timer;
        private static bool? _lastState;
        private static int _checking;
        private static int _tickCount;
        private static int _failCount; // 연속 응답 실패 횟수 (잠깐 늦은 것을 '중지됨'으로 보지 않기 위해)
        private static int _checkingAlerts;
        private static bool _alertsInitialized;
        // 처음 보인 알림은 다음 확인(1분 뒤)에도 그대로 있어야 알림으로 띄움 (버전을 고치는 도중의 값으로 잠깐 생긴 항목은 무시)
        private static HashSet<string> _alertCandidates = new HashSet<string>();
        // 대시보드에서 작업 중이면 알림 창을 미뤄 두었다가 대시보드에서 벗어나면 띄움
        private static bool _alertDeferred;
        private static readonly HashSet<string> _seenPostIds = new HashSet<string>();
        private static string _seenFilePath;
        private static volatile bool _restarting;
        private static volatile bool _exiting;

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [STAThread]
        private static void Main(string[] args)
        {
            // 자동 시작용 복사본: 공용 폴더가 연결되면 그곳의 exe를 켜고 끝냄
            if (HasArg(args, AutoStart.WaitArg)) { AutoStart.WaitAndLaunch(TrayMutexName); return; }

            try { SetProcessDPIAware(); } catch { } // 화면 배율 125%·150%에서 글자가 흐리지 않게
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            _exeDir = Path.GetDirectoryName(Application.ExecutablePath);
            LoadEnvConfig(Path.Combine(_exeDir, ".env"));
            // 공용 폴더 모드(공유 폴더에서 여러 PC가 실행): 로그와 알림 확인 기록은 PC별 파일로
            bool shared = _sharedMode == "on" || (_sharedMode != "off" && _exeDir.StartsWith(@"\\"));
            string pcTag = shared ? "-" + Environment.MachineName : "";
            _logPath = Path.Combine(_exeDir, "logs", "server" + pcTag + ".log");
            _seenFilePath = Path.Combine(_exeDir, "data", "tray-seen" + pcTag + ".txt");
            _pendingFilePath = Path.Combine(_exeDir, "data", "tray-pending" + pcTag + ".txt");
            LoadSeenPostIds();
            LoadPendingAlerts();
            bool quiet = HasArg(args, AutoStart.QuietArg); // 로그인할 때 자동으로 켜짐: 대시보드와 안내 풍선 없이 트레이만
            bool noBrowser = quiet || HasArg(args, "--no-browser");
            string connectHost = (_host == "0.0.0.0" || _host == "::") ? "127.0.0.1" : _host;
            _url = "http://" + connectHost + ":" + _port;

            // 이 PC에서는 한 개만 실행 (폴더·단계·포트가 달라도). 이미 실행 중이면 그쪽 대시보드를 앞으로 띄우고 끝냄
            bool createdNew;
            Mutex mutex;
            try { mutex = new Mutex(true, TrayMutexName, out createdNew); }
            catch (UnauthorizedAccessException) { mutex = null; createdNew = false; } // 다른 Windows 계정이 실행 중
            using (mutex)
            {
                if (!createdNew)
                {
                    if (quiet) return; // 이미 켜져 있으면 자동 시작은 조용히 끝냄
                    bool signaled = false;
                    try
                    {
                        EventWaitHandle ev;
                        if (EventWaitHandle.TryOpenExisting("Global\\SecurityWatchShow", out ev)) { ev.Set(); ev.Dispose(); signaled = true; }
                    }
                    catch { }
                    if (!signaled)
                    {
                        MessageBox.Show("Security Watch가 이 PC에서 이미 실행 중입니다.\n작업 표시줄 오른쪽 트레이의 Security Watch 아이콘을 확인하세요.",
                            "Security Watch", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    return;
                }

                try
                {
                    _serverExePath = EnsureServerBinary();
                }
                catch (Exception ex)
                {
                    MessageBox.Show(
                        "실행 바이너리 준비에 실패했습니다.\n" + ex.Message,
                        "Security Watch",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Error
                    );
                    return;
                }

                InitJobObject();

                _ui = new Control();
                var unused = _ui.Handle;

                _iconOn = CreateStatusIcon(Color.FromArgb(46, 204, 113));
                _iconOff = CreateStatusIcon(Color.FromArgb(231, 76, 60));
                _iconAlert = CreateAlertIcon();

                // 두 번째로 실행하면 이 신호를 받아 대시보드를 앞으로 띄움
                try
                {
                    _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, "Global\\SecurityWatchShow");
                    var sig = _showSignal;
                    var t = new Thread(() =>
                    {
                        while (!_exiting)
                        {
                            try { if (!sig.WaitOne()) break; } catch { break; }
                            if (_exiting) break;
                            RunOnUi(() =>
                            {
                                OpenDashboard();
                                if (_notify != null) _notify.ShowBalloonTip(3000, "Security Watch", "이미 실행 중입니다. 열려 있는 대시보드를 앞으로 띄웠습니다.", ToolTipIcon.Info);
                            });
                        }
                    }) { IsBackground = true };
                    t.Start();
                }
                catch { }

                _notify = new NotifyIcon
                {
                    Icon = _iconOff,
                    Text = "Security Watch v" + AppInfo.Version + ": 시작 중",
                    Visible = true
                };
                TrayPin.ShowOnce(Application.ExecutablePath);
                ThreadPool.QueueUserWorkItem(_ => AutoStart.Refresh(Application.ExecutablePath));

                var menu = new ContextMenuStrip();
                _statusItem = new ToolStripMenuItem("상태: 확인 중") { Enabled = false };
                menu.Items.Add(_statusItem);
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add("대시보드 열기", null, (s, e) => OpenDashboard());
                menu.Items.Add("확인 안 한 알림 보기", null, (s, e) => ShowAlertWindow(true));
                menu.Items.Add("폴더 열기", null, (s, e) => OpenFolder());
                menu.Items.Add("알림 테스트", null, (s, e) => ShowTestAlert());
                menu.Items.Add("서버 재시작", null, (s, e) => RestartServerAsync());
                _autoItem = new ToolStripMenuItem("자동 시작 켜기", null, (s, e) => ToggleAutoStart());
                menu.Items.Add(_autoItem);
                menu.Opening += (s, e) => _autoItem.Text = AutoStart.IsOnFor(Application.ExecutablePath) ? "자동 시작 끄기" : "자동 시작 켜기";
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add("종료 (서버 중지)", null, (s, e) => ExitApp());

                _notify.ContextMenuStrip = menu;
                _notify.DoubleClick += (s, e) => OpenDashboard();
                // 확인 안 한 알림이 있으면 아이콘을 한 번 눌러도 알림 창을 띄움
                _notify.MouseClick += (s, e) => { if (e.Button == MouseButtons.Left && _pendingAlerts.Count > 0) ShowAlertWindow(true); };
                _notify.BalloonTipClicked += (s, e) => OpenDashboard();

                _timer = new System.Windows.Forms.Timer { Interval = 5000 };
                _timer.Tick += (s, e) => RefreshStatusAsync();

                SystemEvents.SessionEnding += OnSessionEnding;
                Application.ApplicationExit += (s, e) => Cleanup();

                StartServer();
                _timer.Start();

                ThreadPool.QueueUserWorkItem(_ =>
                {
                    bool ready = WaitForHealth(12000);
                    if (_exiting) return;
                    RunOnUi(() =>
                    {
                        if (_exiting) return;
                        ApplyHealthState(ready, announceChange: false);
                        if (ready)
                        {
                            if (!noBrowser) OpenDashboard();
                            if (!quiet) _notify.ShowBalloonTip(3000, "Security Watch", "백그라운드에서 구동 중입니다. 신규 보안공지가 감지되면 확인할 때까지 알림 창으로 알려드립니다.", ToolTipIcon.Info);
                            if (_pendingAlerts.Count > 0) ShowAlertWindow(false);
                            CheckNewAlertsAsync();
                        }
                    });
                });

                Application.Run();
            }
        }

        private static bool HasArg(string[] args, string name)
        {
            return Array.Exists(args, a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
        }

        // 공용 폴더에서는 켤 때 exe를 이 PC로 복사하느라 몇 초 걸릴 수 있어 뒤에서 처리
        private static void ToggleAutoStart()
        {
            string exe = Application.ExecutablePath;
            bool turnOn = !AutoStart.IsOnFor(exe);
            _autoItem.Enabled = false;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string error = null;
                try { if (turnOn) AutoStart.Enable(exe); else AutoStart.Disable(); }
                catch (Exception ex) { error = ex.Message; }
                RunOnUi(() =>
                {
                    _autoItem.Enabled = true;
                    if (error != null)
                        _notify.ShowBalloonTip(5000, "Security Watch", "자동 시작을 " + (turnOn ? "켜지" : "끄지") + " 못했습니다. " + error, ToolTipIcon.Warning);
                    else if (turnOn)
                        _notify.ShowBalloonTip(4000, "Security Watch", "자동 시작을 켰습니다. 이 PC에서 Windows에 로그인하면 트레이로 켜집니다.", ToolTipIcon.Info);
                    else if (AutoStart.FindStartupShortcut() != null)
                        _notify.ShowBalloonTip(8000, "Security Watch", "자동 시작을 껐습니다. 시작프로그램 폴더에 직접 넣은 바로 가기가 남아 있어 계속 켜질 수 있습니다. Win+R에서 shell:startup을 열어 지워 주세요.", ToolTipIcon.Warning);
                    else
                        _notify.ShowBalloonTip(4000, "Security Watch", "자동 시작을 껐습니다. 지금 켜져 있는 프로그램은 그대로 둡니다.", ToolTipIcon.Info);
                });
            });
        }

        private static void OnSessionEnding(object sender, SessionEndingEventArgs e)
        {
            Cleanup();
        }

        private static void InitJobObject()
        {
            try
            {
                IntPtr job = CreateJobObject(IntPtr.Zero, null);
                if (job == IntPtr.Zero) return;

                var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                int size = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
                IntPtr ptr = Marshal.AllocHGlobal(size);
                try
                {
                    Marshal.StructureToPtr(info, ptr, false);
                    if (SetInformationJobObject(job, JobObjectExtendedLimitInformation, ptr, (uint)size))
                    {
                        _jobHandle = job;
                    }
                    else
                    {
                        CloseHandle(job);
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(ptr);
                }
            }
            catch { }
        }

        private static void RunOnUi(Action action)
        {
            if (_exiting || _ui == null || _ui.IsDisposed || !_ui.IsHandleCreated) return;
            try
            {
                if (_ui.InvokeRequired) _ui.BeginInvoke(action);
                else action();
            }
            catch { }
        }

        private static void LoadEnvConfig(string envFile)
        {
            if (!File.Exists(envFile)) return;
            try
            {
                foreach (var raw in File.ReadAllLines(envFile, Encoding.UTF8))
                {
                    var line = raw.Trim();
                    if (string.IsNullOrEmpty(line) || line.StartsWith("#")) continue;
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = line.Substring(0, eq).Trim();
                    string val = line.Substring(eq + 1).Trim().Trim('"', '\'');
                    if (key == "PORT")
                    {
                        int p;
                        if (int.TryParse(val, out p) && p > 0 && p <= 65535) _port = p;
                    }
                    else if (key == "HOST" && !string.IsNullOrEmpty(val))
                    {
                        _host = val;
                    }
                    else if (key == "SHARED_MODE")
                    {
                        string v = val.ToLowerInvariant();
                        _sharedMode = (v == "on" || v == "true" || v == "1" || v == "yes") ? "on" : (v == "off" || v == "false" || v == "0" || v == "no") ? "off" : "auto";
                    }
                }
            }
            catch { }
        }

        // 실행 중 서버 exe가 바뀌지 않도록 쓰기/삭제를 막는 핸들 (프로그램 종료 시 해제)
        private static FileStream _serverExeLock;

        private static string Sha256Hex(Stream stream)
        {
            using (var sha = new SHA256CryptoServiceProvider()) // 운영체제 내장 구현 (관리 코드 구현보다 몇 배 빠름)
            {
                byte[] hash = sha.ComputeHash(stream);
                var sb = new StringBuilder(64);
                foreach (byte b in hash) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        private static string EnsureServerBinary()
        {
            // 해시는 빌드할 때 박아 둠: 이미 풀어 둔 서버가 맞으면 내장 리소스(35MB)를 아예 읽지 않음
            // (공용 폴더에서 실행할 때 네트워크로 exe 전체를 읽고 압축을 풀어 해시를 내던 몇 초를 줄임)
            string hashHex = AppInfo.ServerDir;
            string expectedHash = AppInfo.ServerSha256;

            string binRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SecurityWatch", "bin"
            );
            string binDir = Path.Combine(binRoot, hashHex);
            string targetExe = Path.Combine(binDir, "security-watch-server.exe");

            // 이미 풀려 있는 exe는 내장 리소스와 SHA-256이 같을 때만 사용하고, 다르면 다시 풀어 씀
            for (int attempt = 0; attempt < 2; attempt++)
            {
                if (File.Exists(targetExe))
                {
                    FileStream fs = null;
                    try
                    {
                        fs = new FileStream(targetExe, FileMode.Open, FileAccess.Read, FileShare.Read);
                        if (string.Equals(Sha256Hex(fs), expectedHash, StringComparison.OrdinalIgnoreCase))
                        {
                            _serverExeLock = fs;
                            fs = null;
                            CleanupOldBins(binRoot, hashHex);
                            return targetExe;
                        }
                    }
                    catch (IOException) { }
                    finally
                    {
                        if (fs != null) fs.Dispose();
                    }
                    try { File.Delete(targetExe); } catch { }
                }

                Directory.CreateDirectory(binDir);
                string tempExe = targetExe + ".tmp." + Process.GetCurrentProcess().Id;
                try
                {
                    using (var stream = OpenServerResource())
                    {
                        using (var gz = new GZipStream(stream, CompressionMode.Decompress))
                        using (var outFs = File.Create(tempExe))
                        {
                            gz.CopyTo(outFs, 1 << 20);
                        }
                    }
                    if (!File.Exists(targetExe)) File.Move(tempExe, targetExe);
                }
                finally
                {
                    try { if (File.Exists(tempExe)) File.Delete(tempExe); } catch { }
                }
            }
            throw new InvalidOperationException("서버 실행 파일의 무결성을 확인하지 못했습니다: " + targetExe);
        }

        // 내장 서버(압축) 읽기: 공용 폴더에서 실행하면 리소스를 그냥 읽을 때 네트워크로 4KB씩 나눠 읽어 10초 넘게 걸림
        // → exe 파일을 한 번에 크게 읽은 뒤 그 안에서 리소스 위치(길이 4바이트 + gzip 머리)를 찾아 씀. 못 찾으면 원래 방식
        private static Stream OpenServerResource()
        {
            try
            {
                byte[] all = File.ReadAllBytes(Assembly.GetExecutingAssembly().Location);
                int len = AppInfo.ServerGzLength;
                byte[] head = BitConverter.GetBytes(len);
                for (int i = 0; i + 6 + len <= all.Length; i++)
                {
                    if (all[i] == head[0] && all[i + 1] == head[1] && all[i + 2] == head[2] && all[i + 3] == head[3]
                        && all[i + 4] == 0x1f && all[i + 5] == 0x8b)
                        return new MemoryStream(all, i + 4, len, false);
                }
            }
            catch { }
            var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName);
            if (s == null) throw new InvalidOperationException("내장 서버 리소스를 찾을 수 없습니다: " + ResourceName);
            return s;
        }

        private static void CleanupOldBins(string binRoot, string currentHash)
        {
            try
            {
                if (!Directory.Exists(binRoot)) return;
                foreach (var dir in Directory.GetDirectories(binRoot))
                {
                    if (string.Equals(Path.GetFileName(dir), currentHash, StringComparison.OrdinalIgnoreCase)) continue;
                    try { Directory.Delete(dir, true); } catch { }
                }
            }
            catch { }
        }

        private static bool TestServer(int timeoutMs = 2000)
        {
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(_url + "/api/health");
                req.Method = "GET";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                using (var res = (HttpWebResponse)req.GetResponse())
                {
                    return (int)res.StatusCode == 200;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool WaitForHealth(int timeoutMs)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs && !_exiting)
            {
                if (TestServer()) return true;
                lock (_procLock)
                {
                    if (_serverProc != null && _serverProc.HasExited) return false;
                }
                Thread.Sleep(250);
            }
            return TestServer();
        }

        private static void AppendLog(string line)
        {
            if (line == null) return;
            try
            {
                lock (_logLock)
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(_logPath));
                    File.AppendAllText(_logPath, line + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }

        private static void RotateLogIfLarge()
        {
            try
            {
                if (File.Exists(_logPath) && new FileInfo(_logPath).Length > 5 * 1024 * 1024)
                {
                    string backup = _logPath + ".old";
                    if (File.Exists(backup)) File.Delete(backup);
                    File.Move(_logPath, backup);
                }
            }
            catch { }
        }

        private static void StartServer()
        {
            if (TestServer()) return;
            lock (_procLock)
            {
                if (_serverProc != null && !_serverProc.HasExited) return;

                RotateLogIfLarge();
                Directory.CreateDirectory(Path.GetDirectoryName(_logPath));

                var psi = new ProcessStartInfo
                {
                    FileName = _serverExePath,
                    WorkingDirectory = _exeDir,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8
                };
                psi.EnvironmentVariables["SECURITY_WATCH_HOME"] = _exeDir;

                var startedAt = DateTime.UtcNow;
                var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
                proc.OutputDataReceived += (s, e) => AppendLog(e.Data);
                proc.ErrorDataReceived += (s, e) => AppendLog(e.Data);
                proc.Exited += (s, e) =>
                {
                    if (_exiting || _restarting) return;
                    bool earlyExit = (DateTime.UtcNow - startedAt).TotalSeconds < 5;
                    RunOnUi(() =>
                    {
                        ApplyHealthState(false, announceChange: false);
                        if (earlyExit && _notify != null)
                        {
                            _notify.ShowBalloonTip(
                                4000,
                                "Security Watch",
                                "서버를 시작하지 못했습니다. 포트 충돌 여부를 " + _logPath + "에서 확인하세요.",
                                ToolTipIcon.Warning
                            );
                        }
                    });
                };

                proc.Start();
                if (_jobHandle != IntPtr.Zero)
                {
                    try { AssignProcessToJobObject(_jobHandle, proc.Handle); } catch { }
                }
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                _serverProc = proc;
            }
        }

        private static void StopServer()
        {
            Process proc;
            lock (_procLock)
            {
                proc = _serverProc;
                _serverProc = null;
            }
            if (proc == null) return;
            // 끄기 전에 서버가 모아 둔 변경을 저장하게 함 (실패해도 그냥 끔)
            try
            {
                if (!proc.HasExited)
                {
                    var req = (HttpWebRequest)WebRequest.Create(_url + "/api/flush");
                    req.Method = "POST";
                    req.ContentType = "application/json";
                    req.ContentLength = 2;
                    req.Timeout = 6000;
                    req.ReadWriteTimeout = 6000;
                    using (var rs = req.GetRequestStream()) rs.Write(new byte[] { 123, 125 }, 0, 2);
                    using (req.GetResponse()) { }
                }
            }
            catch { }
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill();
                    proc.WaitForExit(3000);
                }
            }
            catch { }
            finally
            {
                try { proc.Dispose(); } catch { }
            }
        }

        private static void RestartServerAsync()
        {
            if (_restarting || _exiting) return;
            _restarting = true;
            _notify.Text = "Security Watch v" + AppInfo.Version + ": 재시작 중";
            _statusItem.Text = "상태: 재시작 중";
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    StopServer();
                    Thread.Sleep(400);
                    StartServer();
                    bool ok = WaitForHealth(10000);
                    RunOnUi(() => ApplyHealthState(ok, announceChange: false));
                }
                finally
                {
                    _restarting = false;
                }
            });
        }

        private static void RefreshStatusAsync()
        {
            if (_exiting || _restarting) return;
            int tick = Interlocked.Increment(ref _tickCount);
            if (tick % 12 == 0) CheckNewAlertsAsync();
            // 알림 창을 확인 없이 닫았으면 30분 뒤 다시 띄움 · 대시보드 작업 때문에 미룬 알림은 대시보드에서 벗어나면 띄움
            if (_pendingAlerts.Count > 0 && (_alertDeferred || DateTime.Now >= _remindAt) && (_alertForm == null || !_alertForm.Visible)) ShowAlertWindow(false);
            if (Interlocked.CompareExchange(ref _checking, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    // 수집·계산 중 잠깐 늦을 수 있으므로 5초 기다리고, 3번 연속 실패해야 '중지됨'으로 표시
                    bool alive = TestServer(5000);
                    int fails = 0;
                    if (alive) Interlocked.Exchange(ref _failCount, 0);
                    else fails = Interlocked.Increment(ref _failCount);
                    bool ok = alive || fails < 3;
                    RunOnUi(() => ApplyHealthState(ok, announceChange: true));
                }
                finally
                {
                    Interlocked.Exchange(ref _checking, 0);
                }
            });
        }

        private static void LoadSeenPostIds()
        {
            try
            {
                if (!File.Exists(_seenFilePath)) return;
                foreach (var line in File.ReadAllLines(_seenFilePath, Encoding.UTF8))
                {
                    var id = line.Trim();
                    if (!string.IsNullOrEmpty(id)) _seenPostIds.Add(id);
                }
                _alertsInitialized = true;
            }
            catch { }
        }

        private static void SaveSeenPostIds()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_seenFilePath));
                File.WriteAllLines(_seenFilePath, _seenPostIds, Encoding.UTF8);
            }
            catch { }
        }

        private static void ShowTestAlert()
        {
            if (_notify == null) return;
            AddAlerts(new List<string[]> { new[] { "test:" + DateTime.Now.Ticks, "높음", "Windows Server", "[테스트] Microsoft 정기 보안 업데이트 권고" } }, true);
        }

        private static void CheckNewAlertsAsync()
        {
            if (_exiting || _restarting) return;
            if (Interlocked.CompareExchange(ref _checkingAlerts, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    var req = (HttpWebRequest)WebRequest.Create(_url + "/api/alerts/tray");
                    req.Method = "GET";
                    req.Timeout = 3000;
                    req.ReadWriteTimeout = 3000;
                    string body;
                    using (var res = (HttpWebResponse)req.GetResponse())
                    using (var sr = new StreamReader(res.GetResponseStream(), Encoding.UTF8))
                    {
                        if ((int)res.StatusCode != 200) return;
                        body = sr.ReadToEnd();
                    }

                    var fresh = new List<string[]>();
                    var nextCandidates = new HashSet<string>();
                    bool dirtySeen = false;
                    foreach (var raw in body.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        var cols = raw.Split('\t');
                        if (cols.Length < 4) continue;
                        string id = cols[0].Trim();
                        if (string.IsNullOrEmpty(id)) continue;
                        if (_seenPostIds.Contains(id)) continue;
                        if (_alertsInitialized && !_alertCandidates.Contains(id)) { nextCandidates.Add(id); continue; }
                        _seenPostIds.Add(id);
                        dirtySeen = true;
                        if (_alertsInitialized) fresh.Add(cols);
                    }

                    _alertCandidates = nextCandidates;
                    if (!_alertsInitialized)
                    {
                        _alertsInitialized = true;
                        SaveSeenPostIds();
                        return;
                    }
                    if (dirtySeen) SaveSeenPostIds();
                    if (fresh.Count == 0) return;

                    RunOnUi(() => AddAlerts(fresh));
                }
                catch { }
                finally
                {
                    Interlocked.Exchange(ref _checkingAlerts, 0);
                }
            });
        }

        private static void ApplyHealthState(bool ok, bool announceChange)
        {
            if (_exiting || _notify == null) return;
            if (ok)
            {
                bool hasAlert = _pendingAlerts.Count > 0;
                _notify.Icon = hasAlert ? _iconAlert : _iconOn;
                _notify.Text = "Security Watch v" + AppInfo.Version + (hasAlert ? ": 확인 안 한 알림 " + _pendingAlerts.Count + "건" : ": 구동 중");
                _statusItem.Text = "상태: 구동 중 (v" + AppInfo.Version + " · " + _url + ")";
            }
            else
            {
                _notify.Icon = _iconOff;
                _notify.Text = "Security Watch v" + AppInfo.Version + ": 중지됨";
                _statusItem.Text = "상태: 중지됨";
            }

            if (announceChange && _lastState.HasValue && _lastState.Value != ok)
            {
                _notify.ShowBalloonTip(3000, "Security Watch", ok ? "서버가 구동 중입니다." : "서버가 중지되었습니다.", ToolTipIcon.Info);
            }
            _lastState = ok;
        }

        [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
        [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hWnd);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr hWnd, StringBuilder sb, int max);
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
        [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr hWnd);
        [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr hWnd, int cmd);
        [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hWnd);

        // 이미 열려 있는 대시보드 창(Edge 앱 창, 제목 'Security Watch') 찾기
        private static IntPtr FindDashboardWindow()
        {
            IntPtr found = IntPtr.Zero;
            EnumWindows((h, l) =>
            {
                if (!IsWindowVisible(h)) return true;
                var cls = new StringBuilder(64);
                GetClassName(h, cls, cls.Capacity);
                if (cls.ToString() != "Chrome_WidgetWin_1") return true;
                var title = new StringBuilder(256);
                GetWindowText(h, title, title.Capacity);
                if (title.ToString() != "Security Watch") return true;
                uint pid;
                GetWindowThreadProcessId(h, out pid);
                try { if (!Process.GetProcessById((int)pid).ProcessName.Equals("msedge", StringComparison.OrdinalIgnoreCase)) return true; }
                catch { return true; }
                found = h;
                return false;
            }, IntPtr.Zero);
            return found;
        }

        private static void OpenDashboard()
        {
            // 대시보드 창은 하나만: 이미 열려 있으면 앞으로 가져오기
            try
            {
                IntPtr h = FindDashboardWindow();
                if (h != IntPtr.Zero)
                {
                    if (IsIconic(h)) ShowWindow(h, 9); // SW_RESTORE
                    SetForegroundWindow(h);
                    return;
                }
            }
            catch { }
            try
            {
                Process.Start(new ProcessStartInfo("msedge", "--app=" + _url) { UseShellExecute = true });
            }
            catch
            {
                try { Process.Start(new ProcessStartInfo(_url) { UseShellExecute = true }); }
                catch { }
            }
        }

        private static void OpenFolder()
        {
            try { Process.Start(new ProcessStartInfo("explorer.exe", _exeDir) { UseShellExecute = true }); }
            catch { }
        }

        // 프로그램 아이콘(파란 방패) 위에 상태 점: 구동 중이면 아이콘 그대로, 중지되면 오른쪽 아래 빨간 점
        private static Icon CreateStatusIcon(Color dotColor)
        {
            Bitmap baseBmp = null;
            try
            {
                using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico"))
                {
                    if (stream != null) using (var ico = new Icon(stream, 32, 32)) baseBmp = ico.ToBitmap();
                }
            }
            catch { baseBmp = null; }
            using (var bmp = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                if (baseBmp != null) { g.DrawImage(baseBmp, 0, 0, 32, 32); baseBmp.Dispose(); }
                else using (var bg = new SolidBrush(Color.FromArgb(37, 99, 235))) g.FillEllipse(bg, 1, 1, 30, 30);
                if (dotColor.R > dotColor.G)
                {
                    using (var ring = new SolidBrush(Color.White)) g.FillEllipse(ring, 17, 17, 15, 15);
                    using (var fg = new SolidBrush(dotColor)) g.FillEllipse(fg, 19, 19, 11, 11);
                }
                return Icon.FromHandle(bmp.GetHicon());
            }
        }

        // 확인 안 한 알림: 아이콘 오른쪽 위에 빨간 동그라미와 느낌표
        private static Icon CreateAlertIcon()
        {
            Bitmap baseBmp = null;
            try
            {
                using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico"))
                {
                    if (stream != null) using (var ico = new Icon(stream, 32, 32)) baseBmp = ico.ToBitmap();
                }
            }
            catch { baseBmp = null; }
            using (var bmp = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                if (baseBmp != null) { g.DrawImage(baseBmp, 0, 0, 32, 32); baseBmp.Dispose(); }
                else using (var bg = new SolidBrush(Color.FromArgb(37, 99, 235))) g.FillEllipse(bg, 1, 1, 30, 30);
                using (var ring = new SolidBrush(Color.White)) g.FillEllipse(ring, 13, 0, 19, 19);
                using (var fg = new SolidBrush(Color.FromArgb(220, 38, 38))) g.FillEllipse(fg, 15, 2, 15, 15);
                using (var w = new SolidBrush(Color.White))
                {
                    g.FillRectangle(w, 21, 4, 3, 7);
                    g.FillRectangle(w, 21, 12, 3, 3);
                }
                return Icon.FromHandle(bmp.GetHicon());
            }
        }

        private static void LoadPendingAlerts()
        {
            try
            {
                if (!File.Exists(_pendingFilePath)) return;
                foreach (var line in File.ReadAllLines(_pendingFilePath, Encoding.UTF8))
                {
                    var cols = line.Split('\t');
                    if (cols.Length >= 4 && cols[0].Trim().Length > 0 && !cols[0].StartsWith("due:")) _pendingAlerts.Add(cols); // 조치 기한 알림은 없앰 (예전 기록 무시)
                }
            }
            catch { }
        }

        private static void SavePendingAlerts()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_pendingFilePath));
                var lines = new List<string>();
                foreach (var a in _pendingAlerts) if (!a[0].StartsWith("test:")) lines.Add(string.Join("\t", a));
                if (lines.Count == 0) { if (File.Exists(_pendingFilePath)) File.Delete(_pendingFilePath); }
                else File.WriteAllLines(_pendingFilePath, lines, Encoding.UTF8);
            }
            catch { }
        }

        // UI 스레드에서 호출
        // userAsked: 사용자가 직접 누른 테스트는 대시보드를 쓰는 중이어도 바로 띄움
        private static void AddAlerts(List<string[]> rows, bool userAsked = false)
        {
            if (_exiting) return;
            var have = new HashSet<string>();
            foreach (var a in _pendingAlerts) have.Add(a[0]);
            bool added = false;
            foreach (var r in rows) if (have.Add(r[0])) { _pendingAlerts.Add(r); added = true; }
            if (!added) return;
            SavePendingAlerts();
            try { System.Media.SystemSounds.Exclamation.Play(); } catch { }
            ShowAlertWindow(userAsked);
            if (_alertDeferred && _notify != null)
                _notify.ShowBalloonTip(5000, "Security Watch", "새 알림 " + _pendingAlerts.Count + "건 · 대시보드 작업을 마치면 알림 창을 띄웁니다.", ToolTipIcon.Info);
        }

        [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] private static extern bool SetProcessDPIAware();
        private static bool DashboardInFront()
        {
            try { IntPtr h = FindDashboardWindow(); return h != IntPtr.Zero && h == GetForegroundWindow(); }
            catch { return false; }
        }

        private static string AlertLine(string[] r)
        {
            string kind = r[0].StartsWith("cert:") ? "인증서 만료" : r[0].StartsWith("self:") ? "프로그램 새 버전" : "신규 보안공지";
            string sev = string.IsNullOrEmpty(r[1]) ? "" : "[" + r[1] + "] ";
            string techs = string.IsNullOrEmpty(r[2]) ? "" : r[2] + " — ";
            return sev + kind + " · " + techs + r[3];
        }

        // 알림 창은 하나만: 이미 떠 있으면 내용만 새로 고치고 앞으로
        private static void ShowAlertWindow(bool userAsked)
        {
            if (_exiting) return;
            if (_pendingAlerts.Count == 0)
            {
                if (userAsked && _notify != null) _notify.ShowBalloonTip(3000, "Security Watch", "확인하지 않은 알림이 없습니다.", ToolTipIcon.Info);
                return;
            }
            // 대시보드에서 버전 등을 고치는 중이면 방해하지 않게 미룸 (트레이 빨간 표시는 그대로, 사용자가 직접 연 경우는 바로)
            bool formShown = _alertForm != null && !_alertForm.IsDisposed && _alertForm.Visible;
            if (!userAsked && !formShown && DashboardInFront()) { _alertDeferred = true; return; }
            _alertDeferred = false;
            if (_alertForm == null || _alertForm.IsDisposed) BuildAlertForm();
            _alertForm.SetAlerts(_pendingAlerts);
            _remindAt = DateTime.MaxValue;
            if (!_alertForm.Visible) _alertForm.Show();
            if (_alertForm.WindowState == FormWindowState.Minimized) _alertForm.WindowState = FormWindowState.Normal;
            _alertForm.TopMost = true;
            _alertForm.Activate();
            ApplyHealthState(_lastState ?? true, announceChange: false);
        }

        private static void ConfirmAlerts()
        {
            _pendingAlerts.Clear();
            SavePendingAlerts();
            _remindAt = DateTime.MaxValue;
            if (_alertForm != null && !_alertForm.IsDisposed) _alertForm.Hide();
            ApplyHealthState(_lastState ?? true, announceChange: false);
        }

        private static void BuildAlertForm()
        {
            var f = new AlertWindow(_iconAlert, RemindMinutes);
            f.OpenClicked += () => { OpenDashboard(); ConfirmAlerts(); };
            f.LaterClicked += () => f.Close();
            f.ConfirmClicked += () => ConfirmAlerts();
            // 닫거나 '30분 뒤 다시'로 닫으면 숨겨 두었다가 30분 뒤 다시
            f.FormClosing += (s, e) =>
            {
                if (_exiting || e.CloseReason == CloseReason.WindowsShutDown) return;
                e.Cancel = true;
                f.Hide();
                if (_pendingAlerts.Count > 0) _remindAt = DateTime.Now.AddMinutes(RemindMinutes);
            };
            _alertForm = f;
        }

        private static void Cleanup()
        {
            if (_exiting) return;
            _exiting = true;
            try { SystemEvents.SessionEnding -= OnSessionEnding; } catch { }
            try { if (_timer != null) { _timer.Stop(); _timer.Dispose(); } } catch { }
            StopServer();
            if (_jobHandle != IntPtr.Zero)
            {
                try { CloseHandle(_jobHandle); } catch { }
                _jobHandle = IntPtr.Zero;
            }
            try
            {
                if (_notify != null)
                {
                    _notify.Visible = false;
                    _notify.Dispose();
                }
            }
            catch { }
            try { if (_iconOn != null) _iconOn.Dispose(); } catch { }
            try { if (_iconOff != null) _iconOff.Dispose(); } catch { }
            try { if (_iconAlert != null) _iconAlert.Dispose(); } catch { }
            try { if (_alertForm != null && !_alertForm.IsDisposed) _alertForm.Dispose(); } catch { }
            try { if (_showSignal != null) _showSignal.Set(); } catch { }
            try { if (_ui != null && !_ui.IsDisposed) _ui.Dispose(); } catch { }
        }

        [DllImport("user32.dll")] private static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
        private const uint WM_CLOSE = 0x0010;

        // 종료할 때 이 프로그램이 연 대시보드 창(제목이 정확히 'Security Watch'인 Edge 앱 창)도 닫음
        // 화면에 저장 안 한 변경이 있으면 창이 먼저 저장을 보내고 '나가기' 확인을 띄우므로, 서버는 잠시 기다렸다가 끔
        private static void CloseDashboardWindow()
        {
            try
            {
                IntPtr h = FindDashboardWindow();
                if (h == IntPtr.Zero) return;
                PostMessage(h, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                var sw = Stopwatch.StartNew();
                while (sw.ElapsedMilliseconds < 3000)
                {
                    Application.DoEvents();
                    Thread.Sleep(100);
                    if (FindDashboardWindow() == IntPtr.Zero) return;
                }
            }
            catch { }
        }

        private static void ExitApp()
        {
            CloseDashboardWindow();
            Cleanup();
            Application.Exit();
        }
    }
}
