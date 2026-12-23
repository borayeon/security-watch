// 트레이 알림 창: 대시보드와 같은 느낌의 카드형 창 (외부 라이브러리 없이 직접 그림)
// - 알림마다 심각도·종류, 기술·시스템, 공지 제목, 해야 할 일을 한 카드에
// - 화면 배율(125%·150%)에 맞춰 크기를 키워 그려 글자가 흐리지 않음
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace SecurityWatchLauncher
{
    internal sealed class AlertWindow : Form
    {
        public event Action OpenClicked, LaterClicked, ConfirmClicked;

        private readonly int _remindMinutes;
        private List<string[]> _items = new List<string[]>();
        private float _s = 1f;
        private int _scroll, _maxScroll, _hover = -1;
        private Rectangle _listRect, _closeRect, _laterRect, _openRect, _okRect, _headRect;
        private readonly List<Rectangle> _cardRects = new List<Rectangle>();
        private Font _fTitle, _fSub, _fBody, _fBold, _fSmall, _fPill, _fBtn;
        private Point _dragFrom;
        private bool _dragging;

        // 색 (대시보드와 같은 계열)
        private static readonly Color Ink = Color.FromArgb(15, 23, 42), Muted = Color.FromArgb(100, 116, 139),
            Soft = Color.FromArgb(241, 245, 249), Card = Color.FromArgb(248, 250, 252), Blue = Color.FromArgb(37, 99, 235),
            BlueSoft = Color.FromArgb(219, 234, 254), Line = Color.FromArgb(226, 232, 240);

        private const int W = 480, HeadH = 76, FootH = 68, CardH = 104, Gap = 10, Pad = 20, MaxCards = 3;

        public AlertWindow(Icon icon, int remindMinutes)
        {
            _remindMinutes = remindMinutes;
            Text = "Security Watch 알림";
            Icon = icon;
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            ShowInTaskbar = true;
            TopMost = true;
            KeyPreview = true;
            BackColor = Color.White;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            using (var g = CreateGraphics()) _s = Math.Max(1f, g.DpiX / 96f);
            string face = "Malgun Gothic";
            _fTitle = new Font(face, 13f, FontStyle.Bold);
            _fSub = new Font(face, 9f);
            _fBody = new Font(face, 9.5f);
            _fBold = new Font(face, 10.5f, FontStyle.Bold);
            _fSmall = new Font(face, 8.5f);
            _fPill = new Font(face, 8f, FontStyle.Bold);
            _fBtn = new Font(face, 9.5f, FontStyle.Bold);
        }

        private int S(int v) { return (int)Math.Round(v * _s); }

        protected override CreateParams CreateParams
        {
            get { var cp = base.CreateParams; cp.ClassStyle |= 0x20000; return cp; } // CS_DROPSHADOW
        }

        [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int val, int size);
        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            try { int round = 2; DwmSetWindowAttribute(Handle, 33, ref round, 4); } catch { } // Windows 11 둥근 모서리
        }

        public void SetAlerts(List<string[]> items)
        {
            _items = new List<string[]>(items);
            // 기한 지남·긴급을 위로
            _items.Sort((a, b) => Rank(a).CompareTo(Rank(b)));
            int n = Math.Max(1, Math.Min(MaxCards, _items.Count));
            int listH = n * CardH + (n - 1) * Gap;
            ClientSize = new Size(S(W), S(HeadH + listH + FootH + 8));
            _scroll = 0;
            var wa = Screen.PrimaryScreen.WorkingArea;
            Location = new Point(wa.Right - Width - S(24), wa.Bottom - Height - S(24));
            Layout2();
            Invalidate();
        }

        private static int Rank(string[] a)
        {
            int k = a[0].StartsWith("due:") ? 0 : 10;
            switch (Col(a, 1)) { case "긴급": return k; case "높음": return k + 1; case "중간": return k + 2; case "낮음": return k + 3; default: return k + 4; }
        }
        private static string Col(string[] a, int i) { return a.Length > i ? (a[i] ?? "").Trim() : ""; }

        private void Layout2()
        {
            int w = ClientSize.Width;
            _headRect = new Rectangle(0, 0, w, S(HeadH));
            _closeRect = new Rectangle(w - S(48), S(16), S(32), S(32));
            _listRect = new Rectangle(S(Pad), S(HeadH), w - S(Pad * 2), ClientSize.Height - S(HeadH + FootH + 8));
            int fy = ClientSize.Height - S(FootH) + S(14);
            int bh = S(40);
            _okRect = new Rectangle(w - S(Pad) - S(96), fy, S(96), bh);
            _openRect = new Rectangle(_okRect.Left - S(8) - S(128), fy, S(128), bh);
            _laterRect = new Rectangle(S(Pad) - S(8), fy, S(110), bh);
            int total = _items.Count * S(CardH) + Math.Max(0, _items.Count - 1) * S(Gap);
            _maxScroll = Math.Max(0, total - _listRect.Height);
            _scroll = Math.Min(_scroll, _maxScroll);
        }

        private static GraphicsPath Round(Rectangle r, int rad)
        {
            var p = new GraphicsPath();
            int d = rad * 2;
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        private static void SevColors(string sev, out Color fg, out Color bg)
        {
            switch (sev)
            {
                case "긴급": fg = Color.White; bg = Color.FromArgb(185, 28, 28); break;
                case "높음": fg = Color.FromArgb(185, 28, 28); bg = Color.FromArgb(254, 226, 226); break;
                case "중간": fg = Color.FromArgb(146, 64, 14); bg = Color.FromArgb(254, 243, 199); break;
                case "낮음": fg = Color.FromArgb(3, 105, 161); bg = Color.FromArgb(224, 242, 254); break;
                default: fg = Color.FromArgb(71, 85, 105); bg = Color.FromArgb(226, 232, 240); break;
            }
        }

        private void Text2(Graphics g, string s, Font f, Color c, Rectangle r, bool ellipsis = true, bool right = false)
        {
            var fl = TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding;
            if (ellipsis) fl |= TextFormatFlags.EndEllipsis;
            if (right) fl |= TextFormatFlags.Right;
            TextRenderer.DrawText(g, s, f, r, c, fl);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.White);
            int w = ClientSize.Width;
            bool urgent = _items.Exists(a => Col(a, 1) == "긴급" || Col(a, 1) == "높음" || a[0].StartsWith("due:"));
            Color accent = urgent ? Color.FromArgb(220, 38, 38) : Blue;

            // 머리: 아이콘 원 + 제목 + 안내
            using (var top = new SolidBrush(accent)) g.FillRectangle(top, 0, 0, w, S(4));
            var ic = new Rectangle(S(Pad), S(20), S(40), S(40));
            using (var b = new SolidBrush(urgent ? Color.FromArgb(254, 226, 226) : BlueSoft)) g.FillEllipse(b, ic);
            TextRenderer.DrawText(g, "!", _fTitle, ic, accent, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
            int tx = ic.Right + S(14);
            int dueN = _items.FindAll(a => a[0].StartsWith("due:")).Count, newN = _items.Count - dueN;
            string title = dueN > 0 && newN > 0 ? "확인할 알림 " + _items.Count + "건" : dueN > 0 ? "조치 기한이 지났습니다" : _items.Count == 1 ? "새 보안공지가 있습니다" : "새 보안공지 " + _items.Count + "건";
            Text2(g, title, _fTitle, Ink, new Rectangle(tx, S(18), _closeRect.Left - tx - S(8), S(26)));
            string sub = dueN > 0 && newN > 0 ? "신규 공지 " + newN + "건 · 기한 지남 " + dueN + "건" : "'확인'을 누를 때까지 이 창이 남습니다";
            Text2(g, sub, _fSub, Muted, new Rectangle(tx, S(44), _closeRect.Left - tx - S(8), S(20)));
            // 닫기 ×
            if (_hover == -10) using (var hb = new SolidBrush(Soft)) using (var p = Round(_closeRect, S(8))) g.FillPath(hb, p);
            using (var pen = new Pen(Muted, Math.Max(1.5f, 1.5f * _s)))
            {
                int c = S(6), cx = _closeRect.X + _closeRect.Width / 2, cy = _closeRect.Y + _closeRect.Height / 2;
                g.DrawLine(pen, cx - c, cy - c, cx + c, cy + c); g.DrawLine(pen, cx - c, cy + c, cx + c, cy - c);
            }

            // 카드 목록
            _cardRects.Clear();
            var clip = g.Clip;
            g.SetClip(new Rectangle(_listRect.X - 2, _listRect.Y, _listRect.Width + 4, _listRect.Height));
            int y = _listRect.Y - _scroll;
            for (int i = 0; i < _items.Count; i++)
            {
                var a = _items[i];
                var r = new Rectangle(_listRect.X, y, _listRect.Width - (_maxScroll > 0 ? S(10) : 0), S(CardH));
                _cardRects.Add(r);
                y += S(CardH + Gap);
                if (r.Bottom < _listRect.Top || r.Top > _listRect.Bottom) continue;
                bool isDue = a[0].StartsWith("due:");
                string sev = Col(a, 1);
                Color fg, bg; SevColors(sev, out fg, out bg);
                using (var cb = new SolidBrush(_hover == i ? Color.FromArgb(241, 245, 249) : Card)) using (var p = Round(r, S(12))) g.FillPath(cb, p);
                // 왼쪽 심각도 막대
                using (var sb = new SolidBrush(isDue ? Color.FromArgb(220, 38, 38) : (sev == "" ? Color.FromArgb(148, 163, 184) : (sev == "긴급" ? bg : fg))))
                using (var p = Round(new Rectangle(r.X, r.Y + S(14), S(4), r.Height - S(28)), S(2))) g.FillPath(sb, p);
                int x = r.X + S(18), iy = r.Y + S(14);
                // 1줄: 심각도 알약 + 종류
                string pill = sev == "" ? "미분류" : sev;
                var ps = TextRenderer.MeasureText(pill, _fPill, Size.Empty, TextFormatFlags.NoPadding);
                var pr = new Rectangle(x, iy, ps.Width + S(14), S(20));
                using (var pb = new SolidBrush(bg)) using (var p = Round(pr, S(10))) g.FillPath(pb, p);
                TextRenderer.DrawText(g, pill, _fPill, pr, fg, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
                string kind = isDue ? "조치 기한 지남" : "신규 보안공지";
                Text2(g, kind, _fSmall, isDue ? Color.FromArgb(185, 28, 28) : Muted, new Rectangle(pr.Right + S(8), iy, S(160), S(20)));
                // 2줄: 기술 · 시스템
                string tech = Col(a, 2), sys = Col(a, 4);
                var tr = new Rectangle(x, iy + S(24), r.Right - x - S(14), S(22));
                var tw = TextRenderer.MeasureText(g, tech, _fBold, Size.Empty, TextFormatFlags.NoPadding | TextFormatFlags.SingleLine).Width;
                tw = Math.Min(tw, tr.Width * 2 / 3);
                Text2(g, tech, _fBold, Ink, new Rectangle(tr.X, tr.Y, tw, tr.Height));
                if (sys.Length > 0) Text2(g, "· " + sys, _fBody, Muted, new Rectangle(tr.X + tw + S(6), tr.Y, tr.Width - tw - S(6), tr.Height));
                // 3줄: 공지 제목 (기한 지남은 기한), 4줄: 해야 할 일
                string todo = Col(a, 5);
                string dueDay = isDue ? a[0].Substring(a[0].LastIndexOf(':') + 1) : "";
                string line3 = isDue ? "조치 기한 " + dueDay + " 지남" : Col(a, 3);
                Text2(g, line3, _fBody, Color.FromArgb(51, 65, 85), new Rectangle(x, iy + S(48), r.Right - x - S(14), S(20)));
                if (todo.Length > 0) Text2(g, "→ " + todo, _fSmall, Blue, new Rectangle(x, iy + S(68), r.Right - x - S(14), S(18)));
            }
            g.Clip = clip;
            // 스크롤 표시
            if (_maxScroll > 0)
            {
                int trackH = _listRect.Height, thumbH = Math.Max(S(30), trackH * trackH / (trackH + _maxScroll));
                int ty = _listRect.Y + (trackH - thumbH) * _scroll / _maxScroll;
                using (var tb = new SolidBrush(Color.FromArgb(203, 213, 225))) using (var p = Round(new Rectangle(_listRect.Right - S(4), ty, S(4), thumbH), S(2))) g.FillPath(tb, p);
            }

            // 아래 버튼
            using (var lb = new SolidBrush(_hover == -3 ? Soft : Color.White)) using (var p = Round(_laterRect, S(10))) g.FillPath(lb, p);
            TextRenderer.DrawText(g, _remindMinutes + "분 뒤 다시", _fBtn, _laterRect, Muted, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
            using (var ob = new SolidBrush(_hover == -2 ? Color.FromArgb(226, 232, 240) : Soft)) using (var p = Round(_openRect, S(10))) g.FillPath(ob, p);
            TextRenderer.DrawText(g, "대시보드 열기", _fBtn, _openRect, Ink, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
            using (var kb = new SolidBrush(_hover == -1 ? Color.FromArgb(29, 78, 216) : Blue)) using (var p = Round(_okRect, S(10))) g.FillPath(kb, p);
            TextRenderer.DrawText(g, "확인", _fBtn, _okRect, Color.White, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
        }

        private int HitTest(Point p)
        {
            if (_closeRect.Contains(p)) return -10;
            if (_okRect.Contains(p)) return -1;
            if (_openRect.Contains(p)) return -2;
            if (_laterRect.Contains(p)) return -3;
            if (_listRect.Contains(p)) for (int i = 0; i < _cardRects.Count; i++) if (_cardRects[i].Contains(p)) return i;
            if (_headRect.Contains(p)) return -20;
            return -100;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (_dragging) { Location = new Point(Location.X + e.X - _dragFrom.X, Location.Y + e.Y - _dragFrom.Y); return; }
            int h = HitTest(e.Location);
            if (h == -20 || h == -100) h = -99;
            Cursor = h >= -10 && h != -99 ? Cursors.Hand : Cursors.Default;
            if (h != _hover) { _hover = h; Invalidate(); }
        }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); if (_hover != -99) { _hover = -99; Invalidate(); } }
        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button == MouseButtons.Left && HitTest(e.Location) == -20) { _dragging = true; _dragFrom = e.Location; }
        }
        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (_dragging) { _dragging = false; return; }
            if (e.Button != MouseButtons.Left) return;
            int h = HitTest(e.Location);
            if (h == -1) Fire(ConfirmClicked);
            else if (h == -2 || h >= 0) Fire(OpenClicked);
            else if (h == -3 || h == -10) Fire(LaterClicked);
        }
        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            if (_maxScroll <= 0) return;
            _scroll = Math.Max(0, Math.Min(_maxScroll, _scroll - Math.Sign(e.Delta) * S(48)));
            Invalidate();
        }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.KeyCode == Keys.Enter) Fire(ConfirmClicked);
            else if (e.KeyCode == Keys.Escape) Fire(LaterClicked);
        }
        private static void Fire(Action a) { if (a != null) a(); }
    }
}
