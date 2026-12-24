namespace OfflineCryptoTool;

using Microsoft.Web.WebView2.Core;
using System.Drawing;
using System.Text;
using System.Text.Json;

public partial class Form1
{
    private readonly System.Windows.Forms.Timer rendererProbeTimer = new() { Interval = 1500 };
    private readonly Queue<string> diagnosticRecent = new();
    private readonly object diagnosticFileLock = new();
    private readonly System.Threading.Channels.Channel<(string Path, string Line)> diagnosticQueue =
        System.Threading.Channels.Channel.CreateBounded<(string, string)>(512);
    private Task? diagnosticWriter;
    private Panel? runtimeFailurePanel;
    private Label? runtimeFailureLabel;
    private bool runtimeDiagnosticsInstalled, rendererUnresponsive, rendererProbePending;
    private int rendererProbeGeneration;
    private int runtimeGeneration, diagnosticDropped;
    private string runtimeIncident = "";
    private volatile string diagnosticWriteFailure = "";
    private JsonElement? lastFrontendDiagnostic;
    private string runtimeLogPath => Path.Combine(Path.GetDirectoryName(startupLogPath)!, "runtime.log");

    // Failure policy is deliberately separate from startup readiness. GPU and
    // utility exits are auto-recoverable; an unresponsive renderer is still alive.
    private void HandleRuntimeProcessFailed(object? sender, CoreWebView2ProcessFailedEventArgs args)
    {
        if (IsDisposed || Disposing) return;
        var kind = args.ProcessFailedKind;
        var incident = runtimeIncident.Length > 0 && rendererUnresponsive
            ? runtimeIncident : Guid.NewGuid().ToString("N")[..12];
        WriteRuntimeDiagnostic("webview.process", new
        {
            incident, kind = kind.ToString(), reason = args.Reason.ToString(),
            processState = kind == CoreWebView2ProcessFailedKind.RenderProcessUnresponsive ? "still-active" : "exited",
            exitCode = args.ExitCode, description = args.ProcessDescription,
            failureSource = args.FailureSourceModulePath, operation = lastFrontendDiagnostic
        });
        if (kind == CoreWebView2ProcessFailedKind.RenderProcessUnresponsive)
        {
            runtimeIncident = incident;
            if (!rendererUnresponsive)
            {
                rendererUnresponsive = true;
                startupWatchdog.Stop();
                ShowRuntimeFailureSurface("RENDERER_UNRESPONSIVE",
                    "界面暂时无响应，程序尚未退出。正在等待恢复；不会自动刷新或清除当前材料。", "wait");
                rendererProbeTimer.Start();
                _ = ProbeRendererAsync();
            }
            return;
        }
        if (kind == CoreWebView2ProcessFailedKind.RenderProcessExited ||
            kind == CoreWebView2ProcessFailedKind.BrowserProcessExited)
        {
            runtimeIncident = incident;
            rendererUnresponsive = false;
            runtimeGeneration++;
            rendererProbeTimer.Stop();
            ShowRuntimeFailureSurface(kind == CoreWebView2ProcessFailedKind.RenderProcessExited
                ? "RENDERER_EXITED" : "BROWSER_EXITED",
                kind == CoreWebView2ProcessFailedKind.RenderProcessExited
                    ? "界面进程已退出，本次操作未完成。可重新加载界面；未保存的页面状态无法保证恢复。"
                    : "浏览器主进程已退出，需要重新启动程序。本次操作未完成。",
                kind == CoreWebView2ProcessFailedKind.RenderProcessExited ? "reload" : "restart");
        }
        // Frame/GPU/utility and unknown child failures remain in the log. Do not
        // hide a working main document or incorrectly claim the whole app exited.
    }

    private void InstallRuntimeDiagnostics()
    {
        if (runtimeDiagnosticsInstalled || webView.CoreWebView2 is null) return;
        runtimeDiagnosticsInstalled = true;
        rendererProbeTimer.Tick += async (_, _) => await ProbeRendererAsync();
        webView.CoreWebView2.WebMessageReceived += (_, args) =>
        {
            if (!IsTrustedApplicationUri(args.Source)) return;
            try
            {
                var text = args.WebMessageAsJson;
                if (text.Length > 32768) return;
                using var doc = JsonDocument.Parse(text);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object ||
                    !root.TryGetProperty("source", out var source) || source.GetString() != "offline-crypto-diagnostics") return;
                if (!root.TryGetProperty("event", out var eventNode) || eventNode.ValueKind != JsonValueKind.String) return;
                var eventName = eventNode.GetString() ?? "";
                if (eventName.Length > 96) return;
                // Errors do not overwrite the last progress context, which is
                // needed to explain what a renderer was doing when it stalled.
                if (eventName is "operation.begin" or "operation.progress" or "operation.end") lastFrontendDiagnostic = root.Clone();
                WriteRuntimeDiagnostic("frontend", root.Clone());
            }
            catch (Exception ex) { WriteRuntimeDiagnostic("diagnostic.message.invalid", new { error = ex.Message }); }
        };
        FormClosed += (_, _) =>
        {
            runtimeGeneration++;
            rendererProbeTimer.Stop(); rendererProbeTimer.Dispose();
            diagnosticQueue.Writer.TryComplete();
        };
    }

    private async Task ProbeRendererAsync()
    {
        if (!rendererUnresponsive || (rendererProbePending && rendererProbeGeneration == runtimeGeneration) || IsDisposed || webView.CoreWebView2 is null) return;
        var generation = runtimeGeneration;
        rendererProbePending = true; rendererProbeGeneration = generation;
        try
        {
            // Never queue an unbounded number of scripts against a hung renderer.
            var result = await webView.CoreWebView2.ExecuteScriptAsync("true");
            if (!IsDisposed && rendererUnresponsive && generation == runtimeGeneration && result == "true")
            {
                WriteRuntimeDiagnostic("webview.responsive", new { incident = runtimeIncident, operation = lastFrontendDiagnostic });
                ClearRuntimeFailureSurface();
                if (!uiReady) startupWatchdog.Start();
            }
        }
        catch (Exception ex)
        {
            if (!IsDisposed && generation == runtimeGeneration)
                WriteRuntimeDiagnostic("webview.probe.failed", new { incident = runtimeIncident, error = ex.Message });
        }
        finally { if (rendererProbeGeneration == generation) rendererProbePending = false; }
    }

    private void ClearRuntimeFailureSurface()
    {
        rendererUnresponsive = false;
        rendererProbeTimer.Stop();
        runtimeFailurePanel?.Dispose(); runtimeFailurePanel = null; runtimeFailureLabel = null;
        loadErrorShown = false; runtimeIncident = "";
        if (!IsDisposed && !webView.IsDisposed) webView.Visible = true;
    }

    private void ShowRuntimeFailureSurface(string code, string message, string recovery)
    {
        if (IsDisposed || Disposing) return;
        runtimeIncident = runtimeIncident.Length > 0 ? runtimeIncident : Guid.NewGuid().ToString("N")[..12];
        loadErrorShown = recovery != "wait";
        if (recovery != "wait") startupWatchdog.Stop();
        WriteRuntimeDiagnostic("ui.failure", new { code, incident = runtimeIncident, message, recovery, operation = lastFrontendDiagnostic });
        runtimeFailurePanel?.Dispose();
        var panel = new Panel
        {
            Dock = recovery == "wait" ? DockStyle.Top : DockStyle.Fill,
            Height = 190, Padding = new Padding(18), AutoScroll = recovery != "wait",
            BackColor = Color.FromArgb(28, 41, 52), ForeColor = Color.White
        };
        runtimeFailurePanel = panel;
        runtimeFailureLabel = new Label
        {
            Dock = DockStyle.Top, AutoSize = true, MaximumSize = new Size(Math.Max(480, ClientSize.Width - 60), 0),
            Font = new Font("Microsoft YaHei UI", 10F),
            Text = $"{message}\n错误编号：{code} / {runtimeIncident}\n版本：{Application.ProductVersion}；WebView2：{webViewEnvironment?.BrowserVersionString ?? "未初始化"}\n诊断记录：{runtimeLogPath}"
        };
        var actions = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = true };
        void AddAction(string label, Action action)
        {
            var button = new Button { Text = label, AutoSize = true, UseVisualStyleBackColor = true, ForeColor = Color.Black };
            button.Click += (_, _) => { try { action(); } catch (Exception ex) { WriteRuntimeDiagnostic("recovery.action.failed", new { error = ex.ToString() }); MessageBox.Show(this, ex.Message, "恢复操作未完成"); } };
            actions.Controls.Add(button);
        }
        AddAction(recovery == "restart" ? "重新启动程序" : "重新加载界面", () =>
        {
            if (MessageBox.Show(this, "此操作会结束当前计算并清除未保存的页面状态，是否继续？", "恢复界面",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            WriteRuntimeDiagnostic("recovery.requested", new { incident = runtimeIncident, recovery });
            if (recovery == "restart") { Application.Restart(); return; }
            runtimeGeneration++;
            // The confirmed reload ends the old page's operation. Its context
            // remains in the incident log, but must not describe a later page.
            lastFrontendDiagnostic = null;
            ClearRuntimeFailureSurface();
            uiReady = false; startupWatchdog.Start();
            try { webView.CoreWebView2.Reload(); }
            catch (Exception ex) { ShowRuntimeFailureSurface("RELOAD_FAILED", "重新加载失败：" + ex.Message, "restart"); }
        });
        AddAction("复制诊断信息", () => Clipboard.SetText(BuildRuntimeDiagnosticReport()));
        AddAction("保存诊断记录", SaveRuntimeDiagnosticReport);
        panel.Controls.Add(runtimeFailureLabel); panel.Controls.Add(actions);
        var sizing = false;
        void SizeRecoverySurface()
        {
            if (sizing || panel.IsDisposed || runtimeFailureLabel is null) return;
            sizing = true;
            try
            {
                var width = Math.Max(240, panel.ClientSize.Width - panel.Padding.Horizontal);
                runtimeFailureLabel.MaximumSize = new Size(width, 0);
                if (recovery == "wait")
                {
                    // A fixed pixel height clips the prompt/buttons at high
                    // DPI or when the version/log path wraps onto more lines.
                    var prompt = runtimeFailureLabel.GetPreferredSize(new Size(width, 0)).Height;
                    var buttons = actions.GetPreferredSize(new Size(width, 0)).Height;
                    panel.Height = prompt + buttons + panel.Padding.Vertical + Math.Max(8, DeviceDpi / 12);
                }
            }
            finally { sizing = false; }
        }
        panel.ClientSizeChanged += (_, _) => SizeRecoverySurface();
        webView.Visible = !loadErrorShown;
        Controls.Add(panel); panel.BringToFront();
        SizeRecoverySurface();
    }

    private void WriteRuntimeDiagnostic(string eventName, object details)
    {
        try
        {
            var line = JsonSerializer.Serialize(new
            {
                time = DateTimeOffset.Now, @event = eventName, version = Application.ProductVersion,
                runtime = webViewEnvironment?.BrowserVersionString, details
            });
            if (diagnosticRecent.Count >= 256) diagnosticRecent.Dequeue();
            diagnosticRecent.Enqueue(line);
            QueueDiagnosticLine(runtimeLogPath, line);
        }
        catch (Exception ex) { diagnosticWriteFailure = ex.Message; }
    }

    private void QueueDiagnosticLine(string path, string line)
    {
        // One bounded writer keeps disk/rotation work off the WinForms thread.
        if (!diagnosticQueue.Writer.TryWrite((path, line))) System.Threading.Interlocked.Increment(ref diagnosticDropped);
        diagnosticWriter ??= Task.Run(async () =>
        {
            await foreach (var item in diagnosticQueue.Reader.ReadAllAsync())
            {
                try { AppendDiagnosticLine(item.Path, item.Line); }
                catch (Exception ex) { diagnosticWriteFailure = ex.Message; }
            }
        });
    }

    private void AppendDiagnosticLine(string path, string line)
    {
        lock (diagnosticFileLock)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            if (File.Exists(path) && new FileInfo(path).Length > 4 * 1024 * 1024)
            {
                if (File.Exists(path + ".2")) File.Delete(path + ".2");
                if (File.Exists(path + ".1")) File.Move(path + ".1", path + ".2");
                File.Move(path, path + ".1");
            }
            File.AppendAllText(path, line + Environment.NewLine, Encoding.UTF8);
        }
    }

    private string BuildRuntimeDiagnosticReport()
    {
        var report = new StringBuilder()
            .AppendLine($"版本：{Application.ProductVersion}")
            .AppendLine($"WebView2：{webViewEnvironment?.BrowserVersionString ?? "未初始化"}")
            .AppendLine($"运行目录：{AppContext.BaseDirectory}")
            .AppendLine($"诊断编号：{runtimeIncident}")
            .AppendLine($"日志写入错误：{diagnosticWriteFailure}；队列丢弃条数：{diagnosticDropped}");
        foreach (var path in new[] { startupLogPath + ".1", startupLogPath, runtimeLogPath + ".1", runtimeLogPath })
        {
            try { if (File.Exists(path)) report.AppendLine("\n--- " + Path.GetFileName(path) + " ---").AppendLine(File.ReadAllText(path)); }
            catch (Exception ex) { report.AppendLine($"日志读取失败：{Path.GetFileName(path)}：{ex.Message}"); }
        }
        report.AppendLine("\n--- 当前进程最近记录（包括尚未落盘记录） ---");
        foreach (var line in diagnosticRecent) report.AppendLine(line);
        return report.ToString();
    }

    private void SaveRuntimeDiagnosticReport()
    {
        using var dialog = new SaveFileDialog { Filter = "诊断记录 (*.txt)|*.txt", FileName = $"密码工具诊断-{DateTime.Now:yyyyMMdd-HHmmss}.txt" };
        if (dialog.ShowDialog(this) == DialogResult.OK) File.WriteAllText(dialog.FileName, BuildRuntimeDiagnosticReport(), Encoding.UTF8);
    }
}
