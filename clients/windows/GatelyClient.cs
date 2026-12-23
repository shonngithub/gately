using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class Program
{
    internal static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Gately");
    internal static Uri Https(string value, bool originOnly)
    {
        Uri u;
        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out u) || u.Scheme != "https" ||
            !String.IsNullOrEmpty(u.UserInfo) || !String.IsNullOrEmpty(u.Query) ||
            !String.IsNullOrEmpty(u.Fragment) || (originOnly && u.AbsolutePath != "/"))
            throw new ArgumentException("请输入可信 HTTPS 地址，包含所需端口，不含用户名、密码或查询参数。");
        return u;
    }

    private static Stream Script()
    {
        return Assembly.GetExecutingAssembly().GetManifestResourceStream("Gately.RegisterDevice");
    }

    internal static string Enroll(string server, string code)
    {
        Uri uri = Https(server, true);
        if (String.IsNullOrWhiteSpace(code) || code.IndexOfAny(new[] { '\r', '\n' }) >= 0)
            throw new ArgumentException("请输入有效的一次性注册码。");
        Directory.CreateDirectory(Root);
        string temp = Path.Combine(Root, "bootstrap-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            using (Stream source = Script())
            using (FileStream dest = new FileStream(Path.Combine(temp, "register-device.ps1"), FileMode.CreateNew))
                source.CopyTo(dest);
            const string bootstrap = "$ErrorActionPreference='Stop'; $server=[Console]::ReadLine(); $code=[Console]::ReadLine(); try { $secret=ConvertTo-SecureString $code -AsPlainText -Force; $code=$null; & (Join-Path (Get-Location) 'register-device.ps1') -Mode Auto -ServerUrl $server -EnrollmentCode $secret; exit 0 } catch { [Console]::Error.WriteLine('Enrollment failed. Check the HTTPS certificate, server URL and enrollment code.'); exit 1 }";
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(bootstrap));
            var info = new ProcessStartInfo {
                FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe"),
                Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded,
                WorkingDirectory = temp, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            using (Process proc = Process.Start(info))
            {
                Task<string> output = proc.StandardOutput.ReadToEndAsync();
                Task<string> errors = proc.StandardError.ReadToEndAsync();
                proc.StandardInput.WriteLine(uri.GetLeftPart(UriPartial.Authority));
                proc.StandardInput.WriteLine(code.Trim());
                proc.StandardInput.Close();
                if (!proc.WaitForExit(120000))
                {
                    proc.Kill();
                    throw new TimeoutException("注册超时。请核对地址，再联系管理员确认注册码状态。");
                }
                Task.WaitAll(output, errors);
                if (proc.ExitCode != 0) throw new InvalidOperationException("注册失败。请检查 HTTPS 信任、服务地址、注册码或管理员授权。");
                return output.Result.Replace(code.Trim(), "[redacted]");
            }
        }
        finally { try { Directory.Delete(temp, true); } catch { } }
    }

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--self-test")
        {
            try
            {
                using (Stream s = Script()) { if (s == null || s.Length == 0) return 1; }
                Https("https://example.test:18860", true);
                try { Https("http://example.test", true); return 1; } catch (ArgumentException) { }
                return 0;
            }
            catch { return 1; }
        }
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new ClientForm());
        return 0;
    }
}

internal sealed class ClientForm : Form
{
    private readonly TextBox address = new TextBox();
    private readonly TextBox invitation = new TextBox { UseSystemPasswordChar = true };
    private readonly TextBox service = new TextBox();
    private readonly TextBox knock = new TextBox();
    private readonly TextBox status = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Height = 155 };
    private readonly Button enroll = new Button { Text = "一键注册", AutoSize = true };
    private readonly string config = Path.Combine(Program.Root, "client-urls.txt");

    internal ClientForm()
    {
        Text = "Gately Client";
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(540, 440);
        Size = new Size(650, 510);
        Font = new Font("Microsoft YaHei UI", 10);
        AutoScaleMode = AutoScaleMode.Font;
        var tabs = new TabControl { Dock = DockStyle.Fill };
        Controls.Add(tabs);
        var device = Page(tabs, "设备注册");
        LabelRow(device, "Gately 管理地址（HTTPS，含端口）", address);
        LabelRow(device, "管理员生成的一次性注册码", invitation);
        Add(device, enroll);
        Add(device, status);
        var certs = new Button { Text = "打开 Windows 用户证书管理", AutoSize = true };
        certs.Click += delegate { try { Process.Start("certmgr.msc"); } catch { MessageBox.Show("请运行 certmgr.msc"); } };
        Add(device, certs);
        enroll.Click += async delegate {
            string origin = address.Text, code = invitation.Text;
            invitation.Clear();
            enroll.Enabled = false;
            status.Text = "正在注册设备并安装证书...";
            try {
                Program.Https(origin, true);
                SaveUrls();
                status.Text = await Task.Run(() => Program.Enroll(origin, code));
                status.AppendText(Environment.NewLine + "注册完成。请使用当前 Windows 用户的浏览器访问受保护服务。");
            } catch (Exception e) { status.Text = e.Message; }
            finally { enroll.Enabled = true; }
        };
        var services = Page(tabs, "受保护服务");
        LabelRow(services, "HTTPS 服务地址（含端口）", service);
        AddOpen(services, service, "打开受保护服务");
        var knocking = Page(tabs, "Web 敲门");
        LabelRow(knocking, "Web 敲门入口（例如 https://域名:18860）", knock);
        AddOpen(knocking, knock, "打开敲门认证");
        Add(knocking, new Label { Text = "在系统浏览器登录并获取临时 IP 放行，再打开受保护服务。", AutoSize = true });
        try {
            if (File.Exists(config)) {
                string[] values = File.ReadAllLines(config);
                if (values.Length > 0) address.Text = values[0];
                if (values.Length > 1) service.Text = values[1];
                if (values.Length > 2) knock.Text = values[2];
            }
        } catch { }
    }

    private static FlowLayoutPanel Page(TabControl tabs, string title)
    {
        var page = new TabPage(title);
        var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(18), FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        page.Controls.Add(panel);
        tabs.TabPages.Add(page);
        return panel;
    }
    private static void Add(FlowLayoutPanel panel, Control control)
    {
        control.Margin = new Padding(0, 4, 0, 9);
        if (control is TextBox) control.Width = 455;
        panel.Controls.Add(control);
    }
    private static void LabelRow(FlowLayoutPanel panel, string label, TextBox field)
    {
        Add(panel, new Label { Text = label, AutoSize = true });
        Add(panel, field);
    }
    private void AddOpen(FlowLayoutPanel panel, TextBox field, string text)
    {
        var b = new Button { Text = text, AutoSize = true };
        b.Click += delegate {
            try {
                Uri u = Program.Https(field.Text, false);
                SaveUrls();
                Process.Start(new ProcessStartInfo(u.AbsoluteUri) { UseShellExecute = true });
            } catch (Exception e) { MessageBox.Show(e.Message); }
        };
        Add(panel, b);
    }
    private void SaveUrls()
    {
        Directory.CreateDirectory(Program.Root);
        File.WriteAllLines(config, new[] { SafeUrl(address.Text, true), SafeUrl(service.Text, false), SafeUrl(knock.Text, false) });
    }
    private static string SafeUrl(string text, bool originOnly)
    {
        if (String.IsNullOrWhiteSpace(text)) return "";
        try { return Program.Https(text, originOnly).AbsoluteUri; } catch { return ""; }
    }
}
