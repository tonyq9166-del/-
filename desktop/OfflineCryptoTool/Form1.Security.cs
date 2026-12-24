namespace OfflineCryptoTool;

using Microsoft.Web.WebView2.Core;
using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

public partial class Form1
{
    private const int MaxNativeControlMessageCharacters = 256 * 1024;
    private const int MaxNativeCryptoMessageCharacters = 64 * 1024 * 1024;

    private static readonly HashSet<string> AllowedNativeBridgeCommands = new(StringComparer.Ordinal)
    {
        "tls13CaptureDetect",
        "tls13CaptureStart",
        "tls13CaptureStop",
        "tls13CaptureOpenFolder",
        "tls13CaptureDeleteLast",
        "cryptoEngineExecute",
        "cryptoEngineCancel",
    };

    private static readonly HashSet<string> AllowedNativeCryptoCommands = new(StringComparer.Ordinal)
    {
        "selfTest",
        "engineCapabilities",
        "mlkemGenerate",
        "mlkemEncapsulate",
        "mlkemDecapsulate",
        "zucCrypt",
        "zucMac",
        "zucAuthSeal",
        "zucAuthOpen",
        "sm9GenerateMaster",
        "sm9GenerateUser",
        "sm9Sign",
        "sm9Verify",
        "sm9Encrypt",
        "sm9Decrypt",
        "sm9Wrap",
        "sm9Unwrap",
        "sm9Agreement",
        "sm2Agreement",
        "pkcs7Sign",
        "pkcs7Verify",
        "cmsEnvelopedDecrypt",
        "datagramPremasterDecrypt", "datagramAgreement",
        "sm2AuthSeal",
        "sm2AuthOpen",
        "pqcInspect",
        "pqcGenerate",
        "pqcSign",
        "pqcVerify",
        "standardContainer2026",
        "timestampVerify2025",
        "sm2CollaborativeDemo",
        "ocspVerify",
    };

    private bool securityInitializationHookInstalled;
    private bool hardenedNativeBridgeBound;

    protected override void OnLoad(EventArgs e)
    {
        if (!securityInitializationHookInstalled)
        {
            securityInitializationHookInstalled = true;
            webView.CoreWebView2InitializationCompleted += HandleSecurityInitializationCompleted;
        }

        base.OnLoad(e);
    }

    private void HandleSecurityInitializationCompleted(object? sender, CoreWebView2InitializationCompletedEventArgs args)
    {
        if (!args.IsSuccess || webView.CoreWebView2 is null) return;

        var core = webView.CoreWebView2;
        core.Settings.AreHostObjectsAllowed = false;
        core.Settings.AreDefaultContextMenusEnabled = false;
        core.NavigationStarting += HandleTrustedNavigationStarting;
        core.NewWindowRequested += HandleTrustedNewWindowRequested;
        core.NavigationCompleted += (_, _) => RebindHardenedNativeBridge();

        // InstallNativeBridge also binds synchronously before navigation, so
        // automatic startup requests cannot reach both old and new handlers.
        RebindHardenedNativeBridge();
    }

    private void RebindHardenedNativeBridge()
    {
        if (webView.CoreWebView2 is null) return;

        var core = webView.CoreWebView2;
        core.WebMessageReceived -= HandleNativeWebMessageReceived;
        core.WebMessageReceived -= HandleHardenedNativeWebMessageReceived;
        core.WebMessageReceived += HandleHardenedNativeWebMessageReceived;
        hardenedNativeBridgeBound = true;
    }

    private async void HandleHardenedNativeWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs args)
    {
        NativeWebRequest? request = null;
        try
        {
            if (!hardenedNativeBridgeBound || !IsTrustedApplicationUri(args.Source)) return;

            var json = args.WebMessageAsJson;
            if (string.IsNullOrWhiteSpace(json) || json.Length > MaxNativeCryptoMessageCharacters) return;

            request = JsonSerializer.Deserialize<NativeWebRequest>(json, nativeJsonOptions);
            if (request is null ||
                !string.Equals(request.Source, NativeBridgeSource, StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(request.Id) || request.Id.Length > 160 ||
                string.IsNullOrWhiteSpace(request.Command) ||
                !AllowedNativeBridgeCommands.Contains(request.Command))
            {
                return;
            }

            if (!string.Equals(request.Command, "cryptoEngineExecute", StringComparison.Ordinal) &&
                json.Length > MaxNativeControlMessageCharacters)
            {
                PostNativeReply(request.Id, false, "桌面控制消息超过允许大小。", null);
                return;
            }

            if (string.Equals(request.Command, "cryptoEngineExecute", StringComparison.Ordinal) &&
                !IsAllowedCryptoEnginePayload(request.Payload))
            {
                PostNativeReply(request.Id, false, "密码引擎命令不在允许列表中。", null);
                return;
            }

            if (string.Equals(request.Command, "tls13CaptureStart", StringComparison.Ordinal) &&
                !IsAllowedBrowserSelection(request.Payload))
            {
                PostNativeReply(request.Id, false, "浏览器必须从桌面端检测到的 Edge、Chrome、Chromium 或 Firefox 列表中选择。", null);
                return;
            }

            var result = request.Command switch
            {
                "tls13CaptureDetect" => await DetectTls13CaptureEnvironmentAsync(),
                "tls13CaptureStart" => await ExecuteCaptureCommandAsync(() => StartTls13CaptureHardenedAsync(request.Payload)),
                "tls13CaptureStop" => await ExecuteCaptureCommandAsync(StopTls13CaptureHardenedAsync),
                "tls13CaptureOpenFolder" => await OpenTls13CaptureFolderAsync(),
                "tls13CaptureDeleteLast" => await ExecuteCaptureCommandAsync(DeleteLastTls13CaptureAsync),
                "cryptoEngineExecute" => await ExecuteNativeCryptoEngineAsync(request.Id, request.Payload),
                "cryptoEngineCancel" => CancelNativeCryptoEngine(request.Payload),
                _ => new NativeCommandResult(false, "未知桌面命令。", null),
            };

            PostNativeReply(request.Id, result.Ok, result.Message, result.Data);
        }
        catch (Exception ex)
        {
            PostNativeReply(request?.Id, false, ex.Message, null);
        }
    }

    private static bool IsAllowedCryptoEnginePayload(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty("command", out var commandNode) ||
            commandNode.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var command = commandNode.GetString();
        return !string.IsNullOrWhiteSpace(command) && AllowedNativeCryptoCommands.Contains(command);
    }

    private static bool IsAllowedBrowserSelection(JsonElement payload)
    {
        var requested = JsonString(payload, "browserPath").Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(requested)) return true;

        var browsers = FindSupportedBrowsers();
        if (browsers.Any(item => string.Equals(item.Name, requested, StringComparison.OrdinalIgnoreCase))) return true;

        try
        {
            var fullPath = Path.GetFullPath(requested);
            return browsers.Any(item =>
                string.Equals(Path.GetFullPath(item.Path), fullPath, StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return false;
        }
    }

    private async Task<NativeCommandResult> StartTls13CaptureHardenedAsync(JsonElement payload)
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
        var dumpcapPath = FindExecutable("dumpcap.exe", WiresharkSearchDirectories());
        var tsharkPath = FindExecutable("tshark.exe", WiresharkSearchDirectories());

        if (dumpcapPath is null)
        {
            return new NativeCommandResult(false, "未检测到 dumpcap.exe，请先安装 Wireshark/Npcap。", null);
        }
        if (browser is null)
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

        var filter = await BuildStrictCaptureFilterAsync(serverAddress, serverPort);
        var dumpcapArgs = BuildDumpcapCaptureArgs(captureInterfaces, filter, pcapPath);

        ownedCaptureProcesses ??= new OwnedCaptureProcesses();
        var captureProcess = StartBackgroundProcess(dumpcapPath, dumpcapArgs, null, saveDir);
        Process? browserProcess = null;
        var committed = false;
        try
        {
            ownedCaptureProcesses.Add(captureProcess);
            await Task.Delay(900);
            if (nativeBridgeClosing)
            {
                return new NativeCommandResult(false, "应用正在关闭，抓包启动已取消。", null);
            }
            if (captureProcess.HasExited)
            {
                var failureData = new Dictionary<string, object?>
                {
                    ["captureTool"] = dumpcapPath,
                    ["captureInterface"] = captureInterface,
                    ["captureInterfaces"] = captureInterfaces,
                    ["filter"] = filter,
                    ["saveDir"] = saveDir,
                };
                return new NativeCommandResult(false, "dumpcap 启动后立即退出，请检查 Npcap 权限、目标地址解析或抓包过滤条件。", failureData);
            }

            browserProcess = StartBrowserWithKeylog(browser, browserProfileDir, browserUrl, keylogPath)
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
                browser.Path,
                browser.Name,
                browserUrl);
            activeTls13CaptureSession = session;
            lastTls13CaptureSession = session;
            committed = true;

            var startData = BuildSessionData(session);
            startData["interfaces"] = AddAutoCaptureInterface(interfaces);
            startData["captureInterfaces"] = captureInterfaces;
            startData["browsers"] = browsers;
            startData["captureScope"] = "目标主机全部已解析 IP 与目标端口";
            startData["sensitiveData"] = new[] { "sslkeylog.log", "traffic.pcapng", "tshark_tls.json", "browser-profile" };
            startData["warnings"] = new[]
            {
                "请只在自动打开的独立浏览器窗口中完成目标系统访问或登录操作。",
                "完成业务操作后回到本页面点击“停止并分析”。",
                "sslkeylog.log 可用于解密对应 TLS 会话，使用完成后请删除本次抓包敏感数据。",
                "严格抓包过滤会限定目标主机和端口；目标域名解析变化时请重新开始抓取。",
            };
            return new NativeCommandResult(true, "TLS 1.3 抓包已启动，已启用目标主机严格过滤和浏览器 keylog。", startData);
        }
        finally
        {
            if (!committed)
            {
                await StopProcessTreeAsync(captureProcess);
                await StopProcessTreeAsync(browserProcess);
                captureProcess.Dispose();
                browserProcess?.Dispose();
                TryDeleteControlledCaptureDirectory(saveDir);
            }
        }
    }

    private async Task<NativeCommandResult> StopTls13CaptureHardenedAsync()
    {
        var session = activeTls13CaptureSession ?? lastTls13CaptureSession;
        if (session is null)
        {
            return new NativeCommandResult(false, "当前没有正在运行或最近完成的 TLS 1.3 抓包任务。", null);
        }

        await StopProcessTreeAsync(session.CaptureProcess);
        await StopProcessTreeAsync(session.BrowserProcess);
        activeTls13CaptureSession = null;
        lastTls13CaptureSession = session;

        var data = BuildSessionData(session);
        try
        {
            var analysis = await AnalyzeTls13CaptureAsync(session);
            var pcapBytes = FileLengthOrZero(session.PcapPath);
            var keylogBytes = FileLengthOrZero(session.KeylogPath);
            data["analysisText"] = analysis.ReportText;
            data["pcapBytes"] = pcapBytes;
            data["keylogBytes"] = keylogBytes;
            AddInlineTSharkFields(data, analysis.FieldText);
            AddInlineTSharkJson(data, analysis.JsonText);
            AddInlinePcapData(data, session.PcapPath, pcapBytes);

            var captureOk = pcapBytes > 0;
            var keylogOk = keylogBytes > 0;
            var tsharkAvailable = !string.IsNullOrWhiteSpace(session.TSharkPath) && File.Exists(session.TSharkPath);
            var analysisOk = tsharkAvailable && analysis.State?.Complete == true && HasTSharkAnalysisPayload(analysis);
            data["captureOk"] = captureOk;
            data["keylogOk"] = keylogOk;
            data["analysisOk"] = analysisOk;
            data["analysisComplete"] = analysis.State?.Complete == true;
            data["analysisCoverage"] = analysis.State?.Coverage ?? "not-analyzed";
            data["decryptedProtocolObserved"] = analysis.State?.DecryptedProtocolObserved == true;
            data["tsharkJsonValid"] = analysis.State?.JsonValid == true;
            data["tsharkMatchingPackets"] = analysis.State?.PacketCount ?? 0;
            data["tsharkFieldProcess"] = analysis.FieldProcess is { } fp ? new { fp.ExitCode, fp.TimedOut, fp.OutputLimited } : null;
            data["tsharkJsonProcess"] = analysis.JsonProcess is { } jp ? new { jp.ExitCode, jp.TimedOut, jp.OutputLimited } : null;
            data["browserClosed"] = session.BrowserProcess is null || session.BrowserProcess.HasExited;
            data["sensitiveDataRetained"] = Directory.Exists(session.SaveDir);

            var ok = captureOk && keylogOk && analysisOk;
            var message = ok
                ? "抓包、keylog 保存及完整输入结构分析均已完成；解密证据另见下方报告，不代表所有会话解密成功。独立浏览器已关闭，使用完成后请删除敏感数据。"
                : $"抓包已停止，结果需核验：抓包={(captureOk ? "已保存" : "失败")}，keylog={(keylogOk ? "非空" : "缺失或空")}，完整结构分析={(analysisOk ? "完成" : "未完成或无匹配数据")}。部分可用结果和原始捕获已保留。";
            return new NativeCommandResult(ok, message, data);
        }
        catch (Exception ex)
        {
            data["captureOk"] = FileLengthOrZero(session.PcapPath) > 0;
            data["keylogOk"] = FileLengthOrZero(session.KeylogPath) > 0;
            data["analysisOk"] = false;
            data["analysisError"] = ex.Message;
            data["browserClosed"] = session.BrowserProcess is null || session.BrowserProcess.HasExited;
            return new NativeCommandResult(false, "抓包已停止，但 tshark 分析失败：" + ex.Message, data);
        }
    }

    private async Task<NativeCommandResult> DeleteLastTls13CaptureAsync()
    {
        var session = activeTls13CaptureSession ?? lastTls13CaptureSession;
        if (session is null)
        {
            return new NativeCommandResult(false, "没有可删除的 TLS 1.3 抓包数据。", null);
        }

        await StopProcessTreeAsync(session.CaptureProcess);
        await StopProcessTreeAsync(session.BrowserProcess);

        var saveDir = Path.GetFullPath(session.SaveDir);
        if (!IsTrustedCaptureDirectory(saveDir))
        {
            return new NativeCommandResult(false, "抓包目录不在受控保存根目录内，已拒绝递归删除。", new { saveDir });
        }

        try
        {
            if (Directory.Exists(saveDir)) Directory.Delete(saveDir, recursive: true);
            activeTls13CaptureSession = null;
            lastTls13CaptureSession = null;
            return new NativeCommandResult(true, "本次 pcap、keylog、tshark 明细和独立浏览器配置已删除。", new { deleted = saveDir });
        }
        catch (Exception ex)
        {
            return new NativeCommandResult(false, "删除本次抓包敏感数据失败：" + ex.Message, new { saveDir });
        }
    }

    private static async Task<string> BuildStrictCaptureFilterAsync(string serverAddress, int serverPort)
    {
        if (serverPort is <= 0 or > 65535) throw new InvalidOperationException("目标端口不合法。");

        var addresses = new List<IPAddress>();
        if (IPAddress.TryParse(serverAddress.Trim('[', ']'), out var literal))
        {
            addresses.Add(literal);
        }
        else
        {
            try
            {
                addresses.AddRange(await Dns.GetHostAddressesAsync(serverAddress));
            }
            catch
            {
                // A safe hostname token can still be handed to libpcap for resolution.
            }
        }

        var hostTerms = addresses
            .Select(address => address.ToString())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(32)
            .Select(address => $"host {address}")
            .ToList();
        if (hostTerms.Count == 0 && Regex.IsMatch(serverAddress, @"^[A-Za-z0-9_.-]+$"))
        {
            hostTerms.Add($"host {serverAddress}");
        }
        if (hostTerms.Count == 0)
        {
            throw new InvalidOperationException("目标主机无法安全转换为抓包过滤条件。");
        }

        var hostFilter = hostTerms.Count == 1 ? hostTerms[0] : $"({string.Join(" or ", hostTerms)})";
        return $"(tcp or udp) and port {serverPort} and {hostFilter}";
    }

    private static bool HasTSharkAnalysisPayload(Tls13TSharkAnalysisResult analysis)
    {
        return analysis.State is { Complete: true, JsonValid: true, HasPayload: true };
    }

    private static bool IsTrustedCaptureDirectory(string saveDir)
    {
        foreach (var candidate in CaptureRootCandidates())
        {
            try
            {
                var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidate));
                var prefix = root + Path.DirectorySeparatorChar;
                if (saveDir.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return true;
            }
            catch
            {
                // Ignore an unavailable or malformed fallback root.
            }
        }
        return false;
    }

    private static void TryDeleteControlledCaptureDirectory(string saveDir)
    {
        try
        {
            var fullPath = Path.GetFullPath(saveDir);
            if (Directory.Exists(fullPath) && IsTrustedCaptureDirectory(fullPath))
            {
                Directory.Delete(fullPath, recursive: true);
            }
        }
        catch
        {
            // Cleanup after a failed start is best effort.
        }
    }

    private static bool IsTrustedApplicationUri(string? value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)) return false;
        return string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(uri.Host, LocalHostName, StringComparison.OrdinalIgnoreCase) &&
               uri.IsDefaultPort && string.IsNullOrEmpty(uri.UserInfo);
    }

    private static void HandleTrustedNavigationStarting(object? sender, CoreWebView2NavigationStartingEventArgs args)
    {
        if (IsTrustedApplicationUri(args.Uri)) return;
        args.Cancel = true;
    }

    private static void HandleTrustedNewWindowRequested(object? sender, CoreWebView2NewWindowRequestedEventArgs args)
    {
        args.Handled = true;
        if (!Uri.TryCreate(args.Uri, UriKind.Absolute, out var uri)) return;
        if (uri.Scheme is not ("http" or "https")) return;
        if (IsTrustedApplicationUri(uri.AbsoluteUri)) return;

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = uri.AbsoluteUri,
                UseShellExecute = true,
            });
        }
        catch
        {
            // External navigation is best effort and never enters the privileged WebView.
        }
    }
}
