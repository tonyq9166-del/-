namespace OfflineCryptoTool;

using Microsoft.Web.WebView2.Core;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

public partial class Form1
{
    private const string NativeBridgeSource = "offline-crypto-tool";
    private const string AutoCaptureInterfaceId = "auto";
    private const long MaxInlinePcapBytes = 24L * 1024L * 1024L;
    private const int MaxInlineTSharkFieldBytes = 8 * 1024 * 1024;
    private const int MaxInlineTSharkJsonBytes = 24 * 1024 * 1024;
    private readonly JsonSerializerOptions nativeJsonOptions = new(JsonSerializerDefaults.Web);
    private Tls13CaptureSession? activeTls13CaptureSession;
    private Tls13CaptureSession? lastTls13CaptureSession;
    private readonly SemaphoreSlim tls13CaptureGate = new(1, 1);
    private OwnedCaptureProcesses? ownedCaptureProcesses;
    private bool nativeBridgeClosing;
    private bool nativeBridgeCloseComplete;

    private void InstallNativeBridge()
    {
        // Register the sole validating handler before navigation. A queued
        // rebind can run during an earlier await and must not be undone here.
        RebindHardenedNativeBridge();
        FormClosing += HandleCaptureFormClosing;
        FormClosed += (_, _) => ownedCaptureProcesses?.Dispose();
    }

    private async void HandleNativeWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs args)
    {
        NativeWebRequest? request = null;
        try
        {
            if (!Uri.TryCreate(args.Source, UriKind.Absolute, out var source) ||
                source.Scheme != Uri.UriSchemeHttps || !string.Equals(source.Host, LocalHostName, StringComparison.OrdinalIgnoreCase)) return;
            request = JsonSerializer.Deserialize<NativeWebRequest>(args.WebMessageAsJson, nativeJsonOptions);
            if (request is null || !string.Equals(request.Source, NativeBridgeSource, StringComparison.Ordinal)) return;

            var result = request.Command switch
            {
                "tls13CaptureDetect" => await DetectTls13CaptureEnvironmentAsync(),
                "tls13CaptureStart" => await ExecuteCaptureCommandAsync(() => StartTls13CaptureAsync(request.Payload)),
                "tls13CaptureStop" => await ExecuteCaptureCommandAsync(StopTls13CaptureAsync),
                "tls13CaptureOpenFolder" => await OpenTls13CaptureFolderAsync(),
                "cryptoEngineExecute" => await ExecuteNativeCryptoEngineAsync(request.Id, request.Payload),
                "cryptoEngineCancel" => CancelNativeCryptoEngine(request.Payload),
                _ => new NativeCommandResult(false, $"未知桌面命令：{request.Command}", null),
            };

            PostNativeReply(request.Id, result.Ok, result.Message, result.Data);
        }
        catch (Exception ex)
        {
            PostNativeReply(request?.Id, false, ex.Message, null);
        }
    }

    private async Task<NativeCommandResult> ExecuteCaptureCommandAsync(Func<Task<NativeCommandResult>> command)
    {
        if (nativeBridgeClosing) return new NativeCommandResult(false, "应用正在关闭，不能启动新的抓包操作。", null);
        if (!await tls13CaptureGate.WaitAsync(0)) return new NativeCommandResult(false, "抓包正在启动、停止或分析，请等待当前操作完成。", null);
        try { return await command(); }
        finally { tls13CaptureGate.Release(); }
    }

    private async void HandleCaptureFormClosing(object? sender, FormClosingEventArgs args)
    {
        if (nativeBridgeCloseComplete) return;
        args.Cancel = true;
        if (nativeBridgeClosing) return;
        nativeBridgeClosing = true;
        // Closing the job first terminates any start/analysis operation still awaiting a child process.
        ownedCaptureProcesses?.Dispose();
        await tls13CaptureGate.WaitAsync();
        try
        {
            var session = activeTls13CaptureSession ?? lastTls13CaptureSession;
            if (session is not null)
            {
                await StopProcessTreeAsync(session.CaptureProcess);
                await StopProcessTreeAsync(session.BrowserProcess);
            }
            activeTls13CaptureSession = null;
        }
        catch (Exception ex) { WriteStartupLog("Capture shutdown cleanup: " + ex.Message); }
        finally
        {
            tls13CaptureGate.Release();
            nativeBridgeCloseComplete = true;
            if (!IsDisposed && IsHandleCreated) BeginInvoke(Close);
        }
    }

    private void PostNativeReply(string? replyTo, bool ok, string message, object? data)
    {
        if (IsDisposed || webView.IsDisposed || nativeBridgeClosing || webView.CoreWebView2 is null || string.IsNullOrWhiteSpace(replyTo)) return;
        var json = JsonSerializer.Serialize(new { replyTo, ok, message, data }, nativeJsonOptions);
        webView.CoreWebView2.PostWebMessageAsJson(json);
    }

    private async Task<NativeCommandResult> DetectTls13CaptureEnvironmentAsync()
    {
        var dumpcapPath = FindExecutable("dumpcap.exe", WiresharkSearchDirectories());
        var tsharkPath = FindExecutable("tshark.exe", WiresharkSearchDirectories());
        var browsers = FindSupportedBrowsers();
        var browserPath = browsers.FirstOrDefault()?.Path;
        var availableInterfaces = dumpcapPath is null ? [] : await GetCaptureInterfacesAsync(dumpcapPath);
        var interfaces = availableInterfaces.Count == 0 ? [] : AddAutoCaptureInterface(availableInterfaces);
        var warnings = new List<string>();

        if (dumpcapPath is null) warnings.Add("未检测到 dumpcap.exe，请安装 Wireshark，并确认已安装 Npcap 抓包驱动。");
        if (tsharkPath is null) warnings.Add("未检测到 tshark.exe，可以抓包但无法自动解密分析 TLS/HTTP 内容。");
        if (browserPath is null) warnings.Add("未检测到 Edge 或 Chrome，无法自动启动带 SSLKEYLOGFILE 的浏览器实例。");
        if (dumpcapPath is not null && interfaces.Count == 0) warnings.Add("dumpcap 未返回可用网卡，请检查 Npcap 权限或以管理员身份运行。");

        var ok = dumpcapPath is not null && browserPath is not null && interfaces.Count > 0;
        var data = new Dictionary<string, object?>
        {
            ["captureTool"] = dumpcapPath,
            ["tsharkPath"] = tsharkPath,
            ["browserPath"] = browserPath,
            ["browsers"] = browsers,
            ["interfaces"] = interfaces,
            ["warnings"] = warnings,
        };
        var message = ok ? "环境检测通过，可以开始自动抓包。" : "环境检测完成，请按注意事项处理后再抓包。";
        return new NativeCommandResult(ok, message, data);
    }

    private async Task<NativeCommandResult> StartTls13CaptureAsync(JsonElement payload)
    {
        if (activeTls13CaptureSession?.CaptureProcess is { HasExited: false })
        {
            return new NativeCommandResult(true, "已有 TLS 1.3 抓包任务正在运行。", BuildSessionData(activeTls13CaptureSession));
        }
        if (activeTls13CaptureSession is { } endedSession)
        {
            await StopProcessTreeAsync(endedSession.BrowserProcess);
            activeTls13CaptureSession = null;
        }

        var browserUrlInput = JsonString(payload, "browserUrl").Trim();
        if (!TryParseTlsBrowserUrl(browserUrlInput, out var browserUrl, out var serverAddress, out var serverPort, out var urlError))
        {
            return new NativeCommandResult(false, urlError, null);
        }

        var requestedInterface = NormalizeCaptureInterfaceId(JsonString(payload, "captureInterface"));
        var requestedBrowserPath = JsonString(payload, "browserPath").Trim();
        var browsers = FindSupportedBrowsers();
        var browser = SelectSupportedBrowser(requestedBrowserPath, browsers);
        var browserPath = browser?.Path;
        var dumpcapPath = FindExecutable("dumpcap.exe", WiresharkSearchDirectories());
        var tsharkPath = FindExecutable("tshark.exe", WiresharkSearchDirectories());

        if (dumpcapPath is null)
        {
            return new NativeCommandResult(false, "未检测到 dumpcap.exe，请先安装 Wireshark/Npcap。", null);
        }
        if (browserPath is null)
        {
            return new NativeCommandResult(false, "未检测到可用的 Edge、Chrome、Chromium 或 Firefox 浏览器。", null);
        }

        var interfaces = await GetCaptureInterfacesAsync(dumpcapPath);
        if (nativeBridgeClosing) return new NativeCommandResult(false, "应用正在关闭，抓包启动已取消。", null);
        var captureInterfaces = SelectCaptureInterfaces(requestedInterface, interfaces);
        if (captureInterfaces.Count == 0)
        {
            return new NativeCommandResult(false, "未找到可用抓包网卡，请先点击“检测环境”确认网卡编号。", null);
        }
        var captureInterface = CaptureInterfaceDisplay(captureInterfaces, requestedInterface);

        var saveDir = CreateCaptureSaveDirectory(serverAddress, serverPort);
        var keylogPath = Path.Combine(saveDir, "sslkeylog.log");
        var pcapPath = Path.Combine(saveDir, "traffic.pcapng");
        var analysisPath = Path.Combine(saveDir, "analysis.txt");
        var jsonPath = Path.Combine(saveDir, "tshark_tls.json");
        var browserProfileDir = Path.Combine(saveDir, "browser-profile");
        Directory.CreateDirectory(browserProfileDir);

        var filter = await BuildCaptureFilterAsync(serverAddress, "", serverPort);
        var dumpcapArgs = BuildDumpcapCaptureArgs(captureInterfaces, filter, pcapPath);

        ownedCaptureProcesses ??= new OwnedCaptureProcesses();
        var captureProcess = StartBackgroundProcess(
            dumpcapPath,
            dumpcapArgs,
            null,
            saveDir);
        Process? browserProcess = null;
        try
        {
        ownedCaptureProcesses.Add(captureProcess);
        await Task.Delay(900);
        if (nativeBridgeClosing) return new NativeCommandResult(false, "应用正在关闭，抓包启动已取消。", null);
        if (captureProcess.HasExited)
        {
            var data = new Dictionary<string, object?>
            {
                ["captureTool"] = dumpcapPath,
                ["captureInterface"] = captureInterface,
                ["captureInterfaces"] = captureInterfaces,
                ["filter"] = filter,
                ["saveDir"] = saveDir,
            };
            return new NativeCommandResult(false, "dumpcap 启动后立即退出，请检查网卡编号、Npcap 权限或抓包过滤条件。", data);
        }

        browserProcess = StartBrowserWithKeylog(browser!, browserProfileDir, browserUrl, keylogPath)
            ?? throw new InvalidOperationException("抓包浏览器启动失败。");
        ownedCaptureProcesses.Add(browserProcess);
        var session = new Tls13CaptureSession(
            captureProcess,
            browserProcess,
            saveDir,
            pcapPath,
            keylogPath,
            analysisPath,
            jsonPath,
            filter,
            captureInterface,
            dumpcapPath,
            tsharkPath,
            browserPath,
            browser?.Name,
            browserUrl);
        activeTls13CaptureSession = session;
        lastTls13CaptureSession = session;

        var startData = BuildSessionData(session);
        startData["interfaces"] = AddAutoCaptureInterface(interfaces);
        startData["captureInterfaces"] = captureInterfaces;
        startData["browsers"] = browsers;
        startData["warnings"] = new[]
        {
            "请在自动打开的浏览器窗口中完成目标系统访问或登录操作。",
            "完成业务操作后回到本页面点击“停止并分析”。",
            "自动模式会在当前活动网卡上使用宽松 TCP/UDP 抓取，避免因默认网卡、CDN 解析、IPv6 或代理导致空包。",
        };
        return new NativeCommandResult(true, "TLS 1.3 抓包已启动，浏览器 keylog 已开启。", startData);
        }
        finally
        {
            if (activeTls13CaptureSession?.CaptureProcess != captureProcess)
            {
                await StopProcessTreeAsync(captureProcess);
                await StopProcessTreeAsync(browserProcess);
                captureProcess.Dispose();
                browserProcess?.Dispose();
            }
        }
    }

    private Task<NativeCommandResult> StopTls13CaptureAsync() => StopTls13CaptureHardenedAsync();

    private Task<NativeCommandResult> OpenTls13CaptureFolderAsync()
    {
        var session = activeTls13CaptureSession ?? lastTls13CaptureSession;
        if (session is null || !Directory.Exists(session.SaveDir))
        {
            return Task.FromResult(new NativeCommandResult(false, "还没有可打开的 TLS 1.3 抓包保存目录。", null));
        }

        Process.Start(new ProcessStartInfo
        {
            FileName = session.SaveDir,
            UseShellExecute = true,
        });
        return Task.FromResult(new NativeCommandResult(true, "已打开 TLS 1.3 抓包保存目录。", BuildSessionData(session)));
    }

    private async Task<Tls13TSharkAnalysisResult> AnalyzeTls13CaptureAsync(Tls13CaptureSession session)
    {
        var analysisClock = Stopwatch.StartNew();
        var report = new StringBuilder();
        report.AppendLine("TLS 1.3 自动抓取解析报告");
        report.AppendLine($"生成时间：{DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        report.AppendLine($"抓包文件：{session.PcapPath}");
        report.AppendLine($"Keylog 文件：{session.KeylogPath}");
        report.AppendLine($"抓包过滤：{session.Filter}");
        report.AppendLine($"抓包文件大小：{FileLengthOrZero(session.PcapPath)} 字节");
        report.AppendLine($"Keylog 文件大小：{FileLengthOrZero(session.KeylogPath)} 字节");
        report.AppendLine("范围：字段摘要与 JSON 均尝试读取完整捕获，不按前 2000 帧采样。总分析限时 170 秒；每条命令标准输出最多 64 Mi 字符、错误输出最多 2 Mi 字符，达到上限明确标记未完整核验。原始捕获始终保留。");
        report.AppendLine();

        if (!File.Exists(session.PcapPath) || FileLengthOrZero(session.PcapPath) == 0)
        {
            report.AppendLine("未生成有效 pcapng 数据，请确认访问流量经过所选网卡，或调整双方地址/端口。");
            WriteTextFile(session.AnalysisPath, report.ToString());
            return new Tls13TSharkAnalysisResult(report.ToString(), "", "");
        }

        if (string.IsNullOrWhiteSpace(session.TSharkPath) || !File.Exists(session.TSharkPath))
        {
            report.AppendLine("未检测到 tshark.exe，已保存 pcapng 和 keylog；安装 Wireshark 后可手工用 keylog 解密分析。");
            WriteTextFile(session.AnalysisPath, report.ToString());
            return new Tls13TSharkAnalysisResult(report.ToString(), "", "");
        }

        if (!File.Exists(session.KeylogPath) || FileLengthOrZero(session.KeylogPath) == 0)
        {
            report.AppendLine("Keylog 文件为空。只有由本功能启动的 Edge/Chrome 实例产生的 TLS 会话才能自动解密。");
            report.AppendLine();
        }

        using var tsharkInputs = PrepareTSharkInputFiles(session);
        if (!string.IsNullOrWhiteSpace(tsharkInputs.TempDir))
        {
            report.AppendLine($"tshark 临时分析目录：{tsharkInputs.TempDir}");
            report.AppendLine("说明：抓包保存路径包含中文或非 ASCII 字符，已复制到临时目录供 tshark 读取。");
            report.AppendLine();
        }

        var fieldArgs = BuildTsharkBaseArgs(session, tsharkInputs);
        fieldArgs.AddRange([
            "-Y", "tls || http || http2 || quic || http3",
            "-T", "fields",
            "-E", "header=y",
            "-E", "separator=\t",
            "-E", "occurrence=f",
            "-e", "frame.number",
            "-e", "frame.time",
            "-e", "tcp.stream",
            "-e", "ip.src",
            "-e", "ipv6.src",
            "-e", "tcp.srcport",
            "-e", "udp.srcport",
            "-e", "ip.dst",
            "-e", "ipv6.dst",
            "-e", "tcp.dstport",
            "-e", "udp.dstport",
            "-e", "_ws.col.Protocol",
            "-e", "_ws.col.Info",
            "-e", "tls.handshake.type",
            "-e", "tls.handshake.version",
            "-e", "tls.handshake.extensions.supported_version",
            "-e", "tls.handshake.extensions_server_name",
            "-e", "tls.handshake.ciphersuite",
            "-e", "tls.handshake.certificate_length",
            "-e", "tls.handshake.certificate",
            "-e", "x509sat.printableString",
            "-e", "x509sat.uTF8String",
            "-e", "x509af.serialNumber",
            "-e", "x509af.algorithm.id",
            "-e", "x509af.utcTime",
            "-e", "x509ce.dNSName",
            "-e", "http.request.method",
            "-e", "http.host",
            "-e", "http.request.uri",
            "-e", "http.response.code",
        ]);

        var fieldResult = await RunProcessCaptureAsync(session.TSharkPath, fieldArgs, 170000);
        report.AppendLine("tshark 字段摘要：");
        report.AppendLine(TrimForReport(fieldResult.StandardOutput, 24000));
        if (!fieldResult.Success)
        {
            report.AppendLine();
            report.AppendLine("tshark 字段摘要错误输出：");
            report.AppendLine(TrimForReport(fieldResult.StandardError, 8000));
        }

        var jsonArgs = BuildTsharkBaseArgs(session, tsharkInputs);
        jsonArgs.AddRange(TsharkAnalysisState.JsonArguments());
        // Preserve actual decrypted Handshake bytes; decoded fields cannot recreate a transcript.
        jsonArgs.Add("-x");
        var jsonResult = await RunProcessCaptureAsync(session.TSharkPath, jsonArgs, Math.Max(1, 170000 - (int)analysisClock.ElapsedMilliseconds));
        var jsonText = jsonResult.StandardOutput ?? "";
        if (!string.IsNullOrWhiteSpace(jsonResult.StandardOutput))
        {
            WriteTextFile(session.JsonPath, jsonResult.StandardOutput);
            report.AppendLine();
            report.AppendLine($"tshark JSON 明细已保存：{session.JsonPath}");
        }
        if (!jsonResult.Success && !string.IsNullOrWhiteSpace(jsonResult.StandardError))
        {
            report.AppendLine();
            report.AppendLine("tshark JSON 错误输出：");
            report.AppendLine(TrimForReport(jsonResult.StandardError, 8000));
        }

        var state = TsharkAnalysisState.Evaluate(fieldResult.StandardOutput, jsonText, fieldResult.Success, jsonResult.Success);
        report.AppendLine();
        report.AppendLine($"字段命令：exit={fieldResult.ExitCode}，超时={fieldResult.TimedOut}，输出达限={fieldResult.OutputLimited}");
        report.AppendLine($"JSON 命令：exit={jsonResult.ExitCode}，超时={jsonResult.TimedOut}，输出达限={jsonResult.OutputLimited}");
        report.AppendLine(state.Complete
            ? $"结构分析范围：完整输入；JSON 匹配帧 {state.PacketCount} 条。"
            : $"结构分析范围：部分结果或未完整核验；JSON 结构有效={state.JsonValid}。不得据此作完整性或安全性结论，可从原始捕获继续分析。");
        report.AppendLine(state.DecryptedProtocolObserved
            ? "解密证据：观察到 TLS/QUIC 内已解码的应用协议；不表示所有会话均已解密，也不代表签名、证书链或信任验证通过。"
            : "解密证据：未观察到 TLS/QUIC 内已解码的应用协议。keylog 非空、握手或告警可解析不等于解密成功。");
        var text = report.ToString();
        WriteTextFile(session.AnalysisPath, text);
        return new Tls13TSharkAnalysisResult(text, fieldResult.StandardOutput ?? "", jsonText, state, fieldResult, jsonResult);
    }

    private static List<string> BuildTsharkBaseArgs(Tls13CaptureSession session, TSharkInputFiles? inputFiles = null)
    {
        var pcapPath = inputFiles?.PcapPath ?? session.PcapPath;
        var keylogPath = inputFiles?.KeylogPath ?? session.KeylogPath;
        var args = new List<string> { "-r", pcapPath };
        if (File.Exists(keylogPath) && FileLengthOrZero(keylogPath) > 0)
        {
            args.AddRange(["-o", $"tls.keylog_file:{keylogPath}"]);
        }
        return args;
    }

    private static TSharkInputFiles PrepareTSharkInputFiles(Tls13CaptureSession session)
    {
        if (!PathNeedsAsciiWorkaround(session.PcapPath) && !PathNeedsAsciiWorkaround(session.KeylogPath))
        {
            return new TSharkInputFiles(session.PcapPath, session.KeylogPath, null);
        }

        var tempDir = Path.Combine(Path.GetTempPath(), ToolboxBranding.ProductBranding.DataDirectoryName + "-tshark", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var pcapPath = Path.Combine(tempDir, "traffic.pcapng");
        var keylogPath = Path.Combine(tempDir, "sslkeylog.log");
        File.Copy(session.PcapPath, pcapPath, true);
        if (File.Exists(session.KeylogPath)) File.Copy(session.KeylogPath, keylogPath, true);
        return new TSharkInputFiles(pcapPath, keylogPath, tempDir);
    }

    private static bool PathNeedsAsciiWorkaround(string path)
    {
        return path.Any(ch => ch > 127);
    }

    private static Process StartBackgroundProcess(string fileName, IEnumerable<string> arguments, IDictionary<string, string>? environment, string workingDirectory)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var argument in arguments) startInfo.ArgumentList.Add(argument);
        if (environment is not null)
        {
            foreach (var item in environment) startInfo.Environment[item.Key] = item.Value;
        }

        var process = Process.Start(startInfo) ?? throw new InvalidOperationException($"无法启动进程：{fileName}");
        return process;
    }

    private static Process? StartBrowserWithKeylog(BrowserInfo browser, string profileDir, string browserUrl, string keylogPath)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = browser.Path,
            UseShellExecute = false,
            CreateNoWindow = false,
        };
        startInfo.Environment["SSLKEYLOGFILE"] = keylogPath;
        if (string.Equals(browser.Kind, "firefox", StringComparison.OrdinalIgnoreCase))
        {
            WriteFirefoxTls13CapturePrefs(profileDir);
            startInfo.ArgumentList.Add("-no-remote");
            startInfo.ArgumentList.Add("-profile");
            startInfo.ArgumentList.Add(profileDir);
            startInfo.ArgumentList.Add("-new-window");
        }
        else
        {
            startInfo.ArgumentList.Add($"--user-data-dir={profileDir}");
            startInfo.ArgumentList.Add("--no-first-run");
            startInfo.ArgumentList.Add("--no-default-browser-check");
            startInfo.ArgumentList.Add("--disable-search-engine-choice-screen");
            startInfo.ArgumentList.Add("--disable-features=msEdgeOnRampFRE,msEdgeFirstRunPage,EdgeOnRampFRE");
            startInfo.ArgumentList.Add("--disable-quic");
            startInfo.ArgumentList.Add("--new-window");
        }
        startInfo.ArgumentList.Add(browserUrl);
        return Process.Start(startInfo);
    }

    private static void WriteFirefoxTls13CapturePrefs(string profileDir)
    {
        try
        {
            Directory.CreateDirectory(profileDir);
            File.WriteAllText(
                Path.Combine(profileDir, "user.js"),
                "user_pref(\"network.http.http3.enable\", false);\n",
                Encoding.UTF8);
        }
        catch
        {
            // Capture still works; HTTP/3 may simply remain enabled for Firefox.
        }
    }

    private static async Task StopProcessTreeAsync(Process? process)
    {
        if (process is null) return;
        try
        {
            if (process.HasExited) return;
            try
            {
                if (process.CloseMainWindow())
                {
                    await Task.Delay(1200);
                    if (process.HasExited) return;
                }
            }
            catch
            {
                // Some console processes do not have a main window.
            }

            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            }
        }
        catch (Exception ex)
        {
            try { if (process.HasExited) return; }
            catch (InvalidOperationException) { return; } // Already disposed after a rejected process start.
            throw new InvalidOperationException("无法确认抓包子进程已停止，请重试停止操作或关闭应用。", ex);
        }
    }

    private async Task<ProcessCaptureResult> RunProcessCaptureAsync(string fileName, IEnumerable<string> arguments, int timeoutMs)
    {
        if (nativeBridgeClosing) throw new OperationCanceledException("应用正在关闭。");
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo
        {
            FileName = fileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var argument in arguments) process.StartInfo.ArgumentList.Add(argument);

        ownedCaptureProcesses ??= new OwnedCaptureProcesses();
        process.Start();
        ownedCaptureProcesses.Add(process);
        var limitReached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stdoutTask = BoundedProcessText.ReadAsync(process.StandardOutput, BoundedProcessText.StandardOutputCharacterLimit, () => limitReached.TrySetResult());
        var stderrTask = BoundedProcessText.ReadAsync(process.StandardError, BoundedProcessText.StandardErrorCharacterLimit, () => limitReached.TrySetResult());
        var waitTask = process.WaitForExitAsync();

        if (await Task.WhenAny(waitTask, Task.Delay(timeoutMs), limitReached.Task) != waitTask)
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            var timedOutStdout = await ReadCompletedOutputAsync(stdoutTask);
            var timedOutStderr = await ReadCompletedOutputAsync(stderrTask);
            return new ProcessCaptureResult(-1, timedOutStdout, timedOutStderr, !limitReached.Task.IsCompleted, limitReached.Task.IsCompleted);
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        return new ProcessCaptureResult(process.ExitCode, stdout, stderr, false, limitReached.Task.IsCompleted);
    }

    private static async Task<string> ReadCompletedOutputAsync(Task<string> task)
    {
        try
        {
            return await task.WaitAsync(TimeSpan.FromSeconds(2));
        }
        catch
        {
            return "";
        }
    }

    private async Task<List<CaptureInterfaceInfo>> GetCaptureInterfacesAsync(string dumpcapPath)
    {
        var result = await RunProcessCaptureAsync(dumpcapPath, ["-D"], 15000);
        if (string.IsNullOrWhiteSpace(result.StandardOutput)) return [];

        var interfaces = new List<CaptureInterfaceInfo>();
        foreach (var rawLine in result.StandardOutput.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            var dotIndex = line.IndexOf('.');
            if (dotIndex <= 0) continue;
            var id = line[..dotIndex].Trim();
            if (!id.All(char.IsDigit)) continue;
            var name = line[(dotIndex + 1)..].Trim();
            interfaces.Add(new CaptureInterfaceInfo(id, name, line));
        }
        return interfaces;
    }

    private static List<CaptureInterfaceInfo> AddAutoCaptureInterface(List<CaptureInterfaceInfo> interfaces)
    {
        if (interfaces.Any(item => string.Equals(item.Id, AutoCaptureInterfaceId, StringComparison.OrdinalIgnoreCase)))
        {
            return interfaces;
        }

        var output = new List<CaptureInterfaceInfo>
        {
            new(AutoCaptureInterfaceId, "自动选择（推荐，活动网卡）", $"{AutoCaptureInterfaceId}. 自动选择（推荐，活动网卡）"),
        };
        output.AddRange(interfaces);
        return output;
    }

    private static List<CaptureInterfaceInfo> SelectCaptureInterfaces(string requestedInterface, List<CaptureInterfaceInfo> interfaces)
    {
        if (interfaces.Count == 0) return [];

        if (!string.IsNullOrWhiteSpace(requestedInterface) &&
            !string.Equals(requestedInterface, AutoCaptureInterfaceId, StringComparison.OrdinalIgnoreCase))
        {
            var selected = interfaces.FirstOrDefault(item =>
                string.Equals(item.Id, requestedInterface, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(item.Raw, requestedInterface, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(item.Name, requestedInterface, StringComparison.OrdinalIgnoreCase));
            return selected is null ? [] : [selected];
        }

        var activeIds = ActiveNetworkInterfaceIds();
        var active = interfaces
            .Where(item => !IsLoopbackCaptureInterface(item))
            .Where(item => CaptureInterfaceMatchesActiveAdapter(item, activeIds))
            .ToList();
        if (active.Count > 0) return active;

        var useful = interfaces.Where(item => !IsLoopbackCaptureInterface(item)).ToList();
        return useful.Count > 0 ? useful : interfaces;
    }

    private static List<string> BuildDumpcapCaptureArgs(List<CaptureInterfaceInfo> interfaces, string filter, string pcapPath)
    {
        var args = new List<string>();
        foreach (var item in interfaces)
        {
            args.Add("-i");
            args.Add(item.Id);
        }
        if (!string.IsNullOrWhiteSpace(filter))
        {
            args.Add("-f");
            args.Add(filter);
        }
        args.AddRange(["-w", pcapPath, "-q"]);
        return args;
    }

    private static string CaptureInterfaceDisplay(List<CaptureInterfaceInfo> interfaces, string requestedInterface)
    {
        if (interfaces.Count == 1) return interfaces[0].Id;
        if (string.Equals(requestedInterface, AutoCaptureInterfaceId, StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(requestedInterface))
        {
            return $"auto({string.Join(",", interfaces.Select(item => item.Id))})";
        }
        return string.Join(",", interfaces.Select(item => item.Id));
    }

    private static HashSet<string> ActiveNetworkInterfaceIds()
    {
        try
        {
            var activeInterfaces = NetworkInterface.GetAllNetworkInterfaces()
                .Where(item => item.OperationalStatus == OperationalStatus.Up)
                .Where(item => item.NetworkInterfaceType is not NetworkInterfaceType.Loopback and not NetworkInterfaceType.Tunnel)
                .ToList();
            var defaultRouteInterfaces = activeInterfaces
                .Where(HasDefaultGateway)
                .ToList();
            var selectedInterfaces = defaultRouteInterfaces.Count > 0 ? defaultRouteInterfaces : activeInterfaces;

            return selectedInterfaces
                .SelectMany(item => new[] { item.Id, item.Name, item.Description })
                .Where(item => !string.IsNullOrWhiteSpace(item))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }
    }

    private static bool HasDefaultGateway(NetworkInterface item)
    {
        try
        {
            return item.GetIPProperties().GatewayAddresses.Any(gateway => gateway.Address is not null);
        }
        catch
        {
            return false;
        }
    }

    private static bool CaptureInterfaceMatchesActiveAdapter(CaptureInterfaceInfo item, HashSet<string> activeIds)
    {
        if (activeIds.Count == 0) return false;
        var guid = ExtractCaptureInterfaceGuid(item.Raw);
        if (!string.IsNullOrWhiteSpace(guid) && activeIds.Contains(guid)) return true;
        return activeIds.Any(active =>
            item.Raw.Contains(active, StringComparison.OrdinalIgnoreCase) ||
            item.Name.Contains(active, StringComparison.OrdinalIgnoreCase));
    }

    private static string ExtractCaptureInterfaceGuid(string value)
    {
        var match = Regex.Match(value, @"\{(?<guid>[0-9A-Fa-f-]{36})\}");
        return match.Success ? match.Groups["guid"].Value : "";
    }

    private static bool IsLoopbackCaptureInterface(CaptureInterfaceInfo item)
    {
        return item.Raw.Contains("NPF_Loopback", StringComparison.OrdinalIgnoreCase) ||
               item.Name.Contains("loopback", StringComparison.OrdinalIgnoreCase) ||
               item.Name.Contains("环回", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<string> BuildCaptureFilterAsync(string serverAddress, string clientAddress, int serverPort)
    {
        var terms = new List<string> { "(tcp or udp)" };
        if (serverPort is > 0 and <= 65535)
        {
            terms.Add($"port {serverPort}");
        }
        await Task.CompletedTask;
        return string.Join(" and ", terms);
    }

    private static async Task<string> HostFilterTermAsync(string value)
    {
        value = value.Trim();
        if (string.IsNullOrWhiteSpace(value)) return "";
        if (IPAddress.TryParse(value.Trim('[', ']'), out var address)) return $"host {address}";

        try
        {
            var addresses = await Dns.GetHostAddressesAsync(value);
            var selected = addresses.FirstOrDefault(item => item.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                ?? addresses.FirstOrDefault();
            if (selected is not null) return $"host {selected}";
        }
        catch
        {
            // If DNS is not reachable, dumpcap may still resolve a plain host name.
        }

        return Regex.IsMatch(value, @"^[A-Za-z0-9_.-]+$") ? $"host {value}" : "";
    }

    private static string CreateCaptureSaveDirectory(string serverAddress, int serverPort)
    {
        Exception? lastError = null;
        var folderName = $"{DateTime.Now:yyyyMMdd-HHmmss-fff}_{SafePathToken(serverAddress)}_{serverPort}_{Guid.NewGuid():N}";
        foreach (var root in CaptureRootCandidates())
        {
            try
            {
                Directory.CreateDirectory(root);
                var testPath = Path.Combine(root, ".write-test");
                File.WriteAllText(testPath, "ok", Encoding.UTF8);
                File.Delete(testPath);

                var dir = Path.Combine(root, folderName);
                Directory.CreateDirectory(dir);
                return dir;
            }
            catch (Exception ex)
            {
                lastError = ex;
            }
        }

        throw new InvalidOperationException("无法创建抓包保存目录：" + lastError?.Message);
    }

    private static IEnumerable<string> CaptureRootCandidates()
    {
        yield return Path.Combine(AppContext.BaseDirectory, "captures");
        foreach (var folder in new[] { Environment.SpecialFolder.CommonApplicationData, Environment.SpecialFolder.LocalApplicationData })
            yield return Path.Combine(Environment.GetFolderPath(folder), ToolboxBranding.ProductBranding.DataDirectoryName, "captures");
    }

    private static string? FindExecutable(string executableName, IEnumerable<string>? additionalDirectories = null)
    {
        if (Path.IsPathFullyQualified(executableName) && File.Exists(executableName)) return executableName;

        foreach (var directory in (additionalDirectories ?? []).Concat(PathEnvironmentDirectories()))
        {
            if (string.IsNullOrWhiteSpace(directory)) continue;
            try
            {
                var candidate = Path.Combine(directory, executableName);
                if (File.Exists(candidate)) return candidate;
            }
            catch
            {
                // Ignore invalid PATH entries.
            }
        }
        return null;
    }

    private static string? FindBrowserExecutable(string preferredPath)
    {
        if (!string.IsNullOrWhiteSpace(preferredPath))
        {
            try
            {
                var fullPath = Path.GetFullPath(preferredPath.Trim('"'));
                if (File.Exists(fullPath)) return fullPath;
            }
            catch
            {
                // Fall back to auto discovery.
            }
        }

        return FindExecutable("msedge.exe", BrowserSearchDirectories())
            ?? FindExecutable("chrome.exe", BrowserSearchDirectories());
    }

    private static List<BrowserInfo> FindSupportedBrowsers()
    {
        var browsers = new List<BrowserInfo>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        AddBrowserCandidate(browsers, seen, "Microsoft Edge", "chromium", Path.Combine(programFilesX86, "Microsoft", "Edge", "Application", "msedge.exe"));
        AddBrowserCandidate(browsers, seen, "Microsoft Edge", "chromium", Path.Combine(programFiles, "Microsoft", "Edge", "Application", "msedge.exe"));
        AddBrowserCandidate(browsers, seen, "Google Chrome", "chromium", Path.Combine(programFiles, "Google", "Chrome", "Application", "chrome.exe"));
        AddBrowserCandidate(browsers, seen, "Google Chrome", "chromium", Path.Combine(programFilesX86, "Google", "Chrome", "Application", "chrome.exe"));
        AddBrowserCandidate(browsers, seen, "Google Chrome", "chromium", Path.Combine(localAppData, "Google", "Chrome", "Application", "chrome.exe"));
        AddBrowserCandidate(browsers, seen, "Chromium", "chromium", Path.Combine(programFiles, "Chromium", "Application", "chrome.exe"));
        AddBrowserCandidate(browsers, seen, "Chromium", "chromium", Path.Combine(programFilesX86, "Chromium", "Application", "chrome.exe"));
        AddBrowserCandidate(browsers, seen, "Chromium", "chromium", Path.Combine(localAppData, "Chromium", "Application", "chrome.exe"));
        AddBrowserCandidate(browsers, seen, "Mozilla Firefox", "firefox", Path.Combine(programFiles, "Mozilla Firefox", "firefox.exe"));
        AddBrowserCandidate(browsers, seen, "Mozilla Firefox", "firefox", Path.Combine(programFilesX86, "Mozilla Firefox", "firefox.exe"));
        AddBrowserCandidate(browsers, seen, "Mozilla Firefox", "firefox", Path.Combine(localAppData, "Mozilla Firefox", "firefox.exe"));

        foreach (var executable in new[] { "msedge.exe", "chrome.exe", "firefox.exe" })
        {
            var path = FindExecutable(executable, BrowserSearchDirectories());
            if (path is not null)
            {
                AddBrowserCandidate(browsers, seen, BrowserDisplayName(path), BrowserKindFromPath(path), path);
            }
        }

        return browsers;
    }

    private static BrowserInfo? SelectSupportedBrowser(string preferredPath, List<BrowserInfo> browsers)
    {
        if (string.IsNullOrWhiteSpace(preferredPath)) return browsers.FirstOrDefault();

        var trimmed = preferredPath.Trim('"');
        var selected = browsers.FirstOrDefault(item =>
            string.Equals(item.Path, trimmed, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(item.Name, trimmed, StringComparison.OrdinalIgnoreCase));
        if (selected is not null) return selected;

        try
        {
            var fullPath = Path.GetFullPath(trimmed);
            if (File.Exists(fullPath))
            {
                return new BrowserInfo(BrowserDisplayName(fullPath), fullPath, BrowserKindFromPath(fullPath));
            }
        }
        catch
        {
            // Fall back to auto selection.
        }

        return browsers.FirstOrDefault();
    }

    private static void AddBrowserCandidate(List<BrowserInfo> browsers, HashSet<string> seen, string name, string kind, string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return;
        try
        {
            path = Path.GetFullPath(path);
        }
        catch
        {
            return;
        }

        if (!seen.Add(path)) return;
        browsers.Add(new BrowserInfo(name, path, kind));
    }

    private static string BrowserKindFromPath(string path)
    {
        return Path.GetFileName(path).Equals("firefox.exe", StringComparison.OrdinalIgnoreCase) ? "firefox" : "chromium";
    }

    private static string BrowserDisplayName(string path)
    {
        var fileName = Path.GetFileName(path).ToLowerInvariant();
        if (fileName == "msedge.exe") return "Microsoft Edge";
        if (fileName == "firefox.exe") return "Mozilla Firefox";
        if (path.Contains("Chromium", StringComparison.OrdinalIgnoreCase)) return "Chromium";
        return "Google Chrome";
    }

    private static IEnumerable<string> WiresharkSearchDirectories()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrWhiteSpace(programFiles)) yield return Path.Combine(programFiles, "Wireshark");
        if (!string.IsNullOrWhiteSpace(programFilesX86)) yield return Path.Combine(programFilesX86, "Wireshark");
    }

    private static IEnumerable<string> BrowserSearchDirectories()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrWhiteSpace(programFilesX86)) yield return Path.Combine(programFilesX86, "Microsoft", "Edge", "Application");
        if (!string.IsNullOrWhiteSpace(programFiles)) yield return Path.Combine(programFiles, "Microsoft", "Edge", "Application");
        if (!string.IsNullOrWhiteSpace(programFiles)) yield return Path.Combine(programFiles, "Google", "Chrome", "Application");
        if (!string.IsNullOrWhiteSpace(programFilesX86)) yield return Path.Combine(programFilesX86, "Google", "Chrome", "Application");
    }

    private static IEnumerable<string> PathEnvironmentDirectories()
    {
        return (Environment.GetEnvironmentVariable("PATH") ?? "")
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(item => item.Trim('"', ' '));
    }

    private static Dictionary<string, object?> BuildSessionData(Tls13CaptureSession session)
    {
        var data = new Dictionary<string, object?>
        {
            ["saveDir"] = session.SaveDir,
            ["pcapPath"] = session.PcapPath,
            ["keylogPath"] = session.KeylogPath,
            ["analysisPath"] = session.AnalysisPath,
            ["jsonPath"] = session.JsonPath,
            ["filter"] = session.Filter,
            ["captureInterface"] = session.CaptureInterface,
            ["captureTool"] = session.CaptureTool,
            ["tsharkPath"] = session.TSharkPath,
            ["browserPath"] = session.BrowserPath,
            ["browserName"] = session.BrowserName,
            ["browserUrl"] = session.BrowserUrl,
        };
        try
        {
            var keylog = TlsSessionMaterialPolicy.ReadOwnedKeylog(session.SaveDir, session.KeylogPath);
            if (keylog.Length > 0) data["keylogBase64"] = Convert.ToBase64String(keylog);
            data["keylogSource"] = Path.GetFullPath(session.KeylogPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            data["keylogInlineError"] = "本次密钥未自动带入：" + ex.Message;
        }
        return data;
    }

    private static void AddInlinePcapData(Dictionary<string, object?> data, string pcapPath, long pcapBytes)
    {
        if (pcapBytes <= 0 || !File.Exists(pcapPath)) return;

        data["pcapFileName"] = Path.GetFileName(pcapPath);
        if (pcapBytes > MaxInlinePcapBytes)
        {
            data["pcapInlineLimitBytes"] = MaxInlinePcapBytes;
            data["pcapInlineSkipped"] = $"抓包文件超过 {MaxInlinePcapBytes / 1024 / 1024} MB，已保存在本地目录，请使用普通 TLS 包解析页面上传该 pcapng 文件。";
            return;
        }

        try
        {
            data["pcapBase64"] = Convert.ToBase64String(File.ReadAllBytes(pcapPath));
        }
        catch (Exception ex)
        {
            data["pcapInlineError"] = "读取抓包文件用于页面解析失败：" + ex.Message;
        }
    }

    private static void AddInlineTSharkFields(Dictionary<string, object?> data, string fieldText)
    {
        if (string.IsNullOrWhiteSpace(fieldText)) return;

        var bytes = Encoding.UTF8.GetBytes(fieldText);
        data["tsharkFieldsBytes"] = bytes.Length;
        if (bytes.Length > MaxInlineTSharkFieldBytes)
        {
            data["tsharkFieldsInlineSkipped"] = $"tshark 字段明细超过 {MaxInlineTSharkFieldBytes / 1024 / 1024} MB，完整内容请查看保存目录中的 tshark JSON 和分析报告。";
            return;
        }

        data["tsharkFieldsBase64"] = Convert.ToBase64String(bytes);
    }

    private static void AddInlineTSharkJson(Dictionary<string, object?> data, string jsonText)
    {
        if (string.IsNullOrWhiteSpace(jsonText)) return;

        var bytes = Encoding.UTF8.GetBytes(jsonText);
        data["tsharkJsonBytes"] = bytes.Length;
        if (bytes.Length > MaxInlineTSharkJsonBytes)
        {
            data["tsharkJsonInlineSkipped"] = $"tshark JSON 明细超过 {MaxInlineTSharkJsonBytes / 1024 / 1024} MB，完整内容请查看保存目录中的 tshark_tls.json。";
            return;
        }

        data["tsharkJsonBase64"] = Convert.ToBase64String(bytes);
    }

    private static string JsonString(JsonElement payload, string propertyName)
    {
        if (payload.ValueKind != JsonValueKind.Object || !payload.TryGetProperty(propertyName, out var value)) return "";
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? "",
            JsonValueKind.Number => value.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => "",
        };
    }

    private static int ParsePort(string value, int fallback)
    {
        return int.TryParse(value, out var port) && port is > 0 and <= 65535 ? port : fallback;
    }

    private static bool TryParseTlsBrowserUrl(string input, out string browserUrl, out string serverAddress, out int serverPort, out string error)
    {
        browserUrl = "";
        serverAddress = "";
        serverPort = 443;
        error = "";

        var text = input.Trim();
        if (string.IsNullOrWhiteSpace(text))
        {
            error = "请先填写访问地址。";
            return false;
        }

        if (!Regex.IsMatch(text, @"^[a-z][a-z0-9+\-.]*://", RegexOptions.IgnoreCase))
        {
            text = "https://" + text;
        }

        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            error = "访问地址格式不正确，请输入例如 https://www.example.com/ 或 https://192.168.1.10:8443/。";
            return false;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            error = "TLS 1.3 自动抓取需要 HTTPS 访问地址，请输入 https:// 开头的地址。";
            return false;
        }

        browserUrl = uri.ToString();
        serverAddress = uri.Host;
        serverPort = uri.IsDefaultPort ? 443 : uri.Port;
        return true;
    }

    private static string NormalizeCaptureInterfaceId(string value)
    {
        value = value.Trim();
        var dotIndex = value.IndexOf('.');
        if (dotIndex > 0 && value[..dotIndex].All(char.IsDigit)) return value[..dotIndex];
        return value;
    }

    private static string BuildHttpsUrl(string serverAddress, int serverPort)
    {
        var host = serverAddress.Contains(':') && !serverAddress.StartsWith('[') ? $"[{serverAddress}]" : serverAddress;
        return serverPort == 443 ? $"https://{host}/" : $"https://{host}:{serverPort}/";
    }

    private static string SafePathToken(string value)
    {
        var builder = new StringBuilder();
        foreach (var ch in value)
        {
            builder.Append(char.IsLetterOrDigit(ch) || ch is '.' or '-' or '_' ? ch : '_');
        }
        var token = builder.ToString().Trim('_');
        return string.IsNullOrWhiteSpace(token) ? "tls13" : token[..Math.Min(token.Length, 48)];
    }

    private static long FileLengthOrZero(string path)
    {
        try
        {
            return File.Exists(path) ? new FileInfo(path).Length : 0;
        }
        catch
        {
            return 0;
        }
    }

    private static string TrimForReport(string value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value)) return "无输出。";
        return value.Length <= maxLength ? value : value[..maxLength] + Environment.NewLine + "... 输出过长，已截断，完整内容请查看保存目录中的明细文件。";
    }

    private static void WriteTextFile(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text, new UTF8Encoding(false));
    }

    private sealed class NativeWebRequest
    {
        public string? Source { get; set; }
        public string? Id { get; set; }
        public string? Command { get; set; }
        public JsonElement Payload { get; set; }
    }

    private sealed record NativeCommandResult(bool Ok, string Message, object? Data);

    private sealed record Tls13TSharkAnalysisResult(string ReportText, string FieldText, string JsonText,
        TsharkAnalysisState? State = null, ProcessCaptureResult? FieldProcess = null, ProcessCaptureResult? JsonProcess = null);

    private sealed record ProcessCaptureResult(int ExitCode, string StandardOutput, string StandardError, bool TimedOut, bool OutputLimited = false)
    {
        public bool Success => !TimedOut && !OutputLimited && ExitCode == 0;
    }

    private sealed record CaptureInterfaceInfo(string Id, string Name, string Raw);

    private sealed record BrowserInfo(string Name, string Path, string Kind);

    private sealed class TSharkInputFiles : IDisposable
    {
        public TSharkInputFiles(string pcapPath, string keylogPath, string? tempDir)
        {
            PcapPath = pcapPath;
            KeylogPath = keylogPath;
            TempDir = tempDir;
        }

        public string PcapPath { get; }

        public string KeylogPath { get; }

        public string? TempDir { get; }

        public void Dispose()
        {
            if (string.IsNullOrWhiteSpace(TempDir)) return;
            try { Directory.Delete(TempDir, recursive: true); } catch { }
        }
    }

    private sealed record Tls13CaptureSession(
        Process CaptureProcess,
        Process? BrowserProcess,
        string SaveDir,
        string PcapPath,
        string KeylogPath,
        string AnalysisPath,
        string JsonPath,
        string Filter,
        string CaptureInterface,
        string CaptureTool,
        string? TSharkPath,
        string BrowserPath,
        string? BrowserName,
        string BrowserUrl);
}
