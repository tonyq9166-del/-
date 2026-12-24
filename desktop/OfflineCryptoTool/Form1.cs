namespace OfflineCryptoTool;

using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using System.Drawing;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

public partial class Form1 : Form
{
    private const string LocalHostName = "offline-crypto-tool.local";
    private const string CompatibilityBrowserArguments = "--disable-gpu --disable-gpu-compositing";
    private const string EmbeddedResourceRoot = ".EmbeddedApp.";
    private readonly WebView2 webView = new();
    private readonly System.Windows.Forms.Timer resizeScaleTimer = new() { Interval = 80 };
    private readonly System.Windows.Forms.Timer startupWatchdog = new() { Interval = 30000 };
    private CoreWebView2Environment? webViewEnvironment;
    private bool webViewReady;
    private bool uiReady;
    private bool loadErrorShown;
    private bool embeddedHandlerInstalled;
    private bool embeddedFallbackAttempted;
    private string startupLogPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        ToolboxBranding.ProductBranding.DataDirectoryName,
        "logs",
        "startup.log");

    public Form1()
    {
        InitializeComponent();
        ApplyInitialWindowBounds();
        WindowState = FormWindowState.Maximized;
        Icon = LoadAppIcon();
        webView.Dock = DockStyle.Fill;
        webView.DefaultBackgroundColor = Color.FromArgb(247, 248, 247);
        webView.Resize += (_, _) => ScheduleResponsiveScale();
        Resize += (_, _) => ScheduleResponsiveScale();
        resizeScaleTimer.Tick += (_, _) =>
        {
            resizeScaleTimer.Stop();
            ApplyResponsiveScale();
        };
        startupWatchdog.Tick += (_, _) =>
        {
            startupWatchdog.Stop();
            if (!uiReady)
            {
                ShowLoadError(BuildLoadErrorMessage("界面启动超时。"));
            }
        };
        Controls.Add(webView);
        Load += async (_, _) =>
        {
            WriteStartupLog($"Application starting. Version={Application.ProductVersion}; BaseDirectory={AppContext.BaseDirectory}");
            startupWatchdog.Start();
            await InitializeWebViewAsync();
        };
        Shown += (_, _) => WindowState = FormWindowState.Maximized;
    }

    private void ApplyInitialWindowBounds()
    {
        var workArea = Screen.FromControl(this).WorkingArea;
        var normalWidth = workArea.Width;
        var normalHeight = Math.Min(workArea.Height, Math.Max((int)Math.Round(workArea.Height * 0.94), 820));

        Size = new Size(normalWidth, normalHeight);
        MinimumSize = new Size(Math.Min(workArea.Width, 980), Math.Min(workArea.Height, 620));
    }

    private static Icon? LoadAppIcon()
    {
        var iconPath = Path.Combine(AppContext.BaseDirectory, "app", "assets", "logo.ico");
        if (HasFileSystemApp() && File.Exists(iconPath)) return new Icon(iconPath);

        try
        {
            return Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }
        catch
        {
            return null;
        }
    }

    private async Task InitializeWebViewAsync()
    {
        try
        {
            var installId = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(AppContext.BaseDirectory)))[..16];
            var userDataFolder = ApplicationDataPaths.EnsureAppDirectory("WebView2", installId);

            var browserArguments = EnableCompatibilityRendering();
            var environmentOptions = new CoreWebView2EnvironmentOptions(
                browserArguments,
                null,
                null,
                false,
                []);
            webViewEnvironment = await CoreWebView2Environment.CreateAsync(null, userDataFolder, environmentOptions);
            WriteStartupLog($"WebView2 environment created. Runtime={webViewEnvironment.BrowserVersionString}; UserDataFolder={webViewEnvironment.UserDataFolder}; RenderingMode=software-compatible; Arguments={browserArguments}");
            await webView.EnsureCoreWebView2Async(webViewEnvironment);
            WriteStartupLog("WebView2 control initialized.");
            var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "未记录";
            var versionJson = System.Text.Json.JsonSerializer.Serialize(version);
            await webView.CoreWebView2.AddScriptToExecuteOnDocumentCreatedAsync(
                $"if(location.hostname==='offline-crypto-tool.local')Object.defineProperty(globalThis,'OFFLINE_CRYPTO_VERSION',{{value:{versionJson},writable:false,configurable:false}});");
            await InstallDesktopPreferencesAsync(installId);

            webViewReady = true;
            ScheduleResponsiveScale();
            webView.CoreWebView2.Settings.AreDevToolsEnabled = false;
            webView.CoreWebView2.Settings.IsStatusBarEnabled = false;
            webView.CoreWebView2.Settings.IsZoomControlEnabled = false;
            webView.CoreWebView2.Settings.IsPinchZoomEnabled = false;
            webView.CoreWebView2.NavigationCompleted += HandleNavigationCompleted;
            webView.CoreWebView2.ProcessFailed += HandleRuntimeProcessFailed;
            InstallRuntimeDiagnostics();
            InstallNativeBridge();
            await ClearCachedEmbeddedAssetsAsync();

            if (HasFileSystemApp())
            {
                NavigateFileSystemApp();
            }
            else
            {
                NavigateEmbeddedApp();
            }
        }
        catch (Exception ex)
        {
            WriteStartupLog("WebView2 initialization failed: " + ex);
            ShowLoadError(BuildLoadErrorMessage("界面初始化失败，具体异常已记录。\n\n" + ex.Message));
        }
    }

    private static bool HasFileSystemApp()
    {
        // Release builds always use embedded resources, even if loose files exist.
        return ApplicationResourcePolicy.UseLooseFiles(AppContext.BaseDirectory);
    }

    private static string EnableCompatibilityRendering()
    {
        var existingArguments = Environment.GetEnvironmentVariable("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS")?.Trim();
        var browserArguments = string.IsNullOrWhiteSpace(existingArguments)
            ? CompatibilityBrowserArguments
            : $"{existingArguments} {CompatibilityBrowserArguments}";

        // WebView2 environment variables take precedence over explicit options. Set the
        // combined process-local value so diagnostics such as remote debugging remain
        // available while all clients use the stable software-rendering path.
        Environment.SetEnvironmentVariable("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", browserArguments);
        return browserArguments;
    }

    private async Task ClearCachedEmbeddedAssetsAsync()
    {
        if (webView.CoreWebView2 is null) return;

        try
        {
            // The embedded UI is served from a stable virtual host name. Clear only its
            // disk cache at startup to avoid reusing stale CSS or JS after an update.
            await webView.CoreWebView2.Profile.ClearBrowsingDataAsync(CoreWebView2BrowsingDataKinds.DiskCache);
        }
        catch
        {
            // Cache cleanup is an update safeguard; navigation must still work if WebView2
            // temporarily refuses cleanup because another process is shutting down.
        }
    }

    private void NavigateFileSystemApp()
    {
        var appFolder = Path.Combine(AppContext.BaseDirectory, "app");
        var indexPath = Path.Combine(appFolder, "index.html");
        if (!File.Exists(indexPath))
        {
            ShowLoadError($"未找到界面文件：{indexPath}");
            return;
        }

        webView.CoreWebView2.SetVirtualHostNameToFolderMapping(
            LocalHostName,
            appFolder,
            CoreWebView2HostResourceAccessKind.Allow);
        WriteStartupLog($"Navigating to deployed UI. Folder={appFolder}");
        webView.CoreWebView2.Navigate($"https://{LocalHostName}/index.html");
    }

    private void NavigateEmbeddedApp()
    {
        using var indexStream = GetEmbeddedResourceStream("index.html");
        if (indexStream is null)
        {
            ShowLoadError("未找到嵌入界面资源：index.html");
            return;
        }

        if (!embeddedHandlerInstalled)
        {
            webView.CoreWebView2.AddWebResourceRequestedFilter($"https://{LocalHostName}/*", CoreWebView2WebResourceContext.All, CoreWebView2WebResourceRequestSourceKinds.All);
            webView.CoreWebView2.WebResourceRequested += HandleEmbeddedWebResourceRequested;
            embeddedHandlerInstalled = true;
        }
        WriteStartupLog("Navigating to embedded UI fallback.");
        webView.CoreWebView2.Navigate($"https://{LocalHostName}/index.html");
    }

    private async void HandleNavigationCompleted(object? sender, CoreWebView2NavigationCompletedEventArgs args)
    {
        var generation = runtimeGeneration;
        ApplyResponsiveScale(force: true);
        WriteStartupLog($"Navigation completed. Success={args.IsSuccess}; Status={args.WebErrorStatus}");

        if (!args.IsSuccess)
        {
            if (!embeddedFallbackAttempted && HasFileSystemApp())
            {
                embeddedFallbackAttempted = true;
                WriteStartupLog("Deployed UI navigation failed; trying embedded fallback.");
                NavigateEmbeddedApp();
                return;
            }

            ShowLoadError(BuildLoadErrorMessage($"界面加载失败（{args.WebErrorStatus}）。"));
            return;
        }

        try
        {
            for (var attempt = 0; attempt < 60 && !IsDisposed; attempt++)
            {
                var readyResult = await webView.CoreWebView2.ExecuteScriptAsync("Boolean(window.__offlineCryptoToolReady)");
                if (IsDisposed || generation != runtimeGeneration) return;
                if (string.Equals(readyResult.Trim(), "true", StringComparison.OrdinalIgnoreCase))
                {
                    uiReady = true;
                    startupWatchdog.Stop();
                    ClearRuntimeFailureSurface();
                    WriteStartupLog("UI startup completed successfully.");
                    return;
                }

                await Task.Delay(250);
            }

            ShowLoadError(BuildLoadErrorMessage("界面文件已加载，但界面脚本未能完成启动。"));
        }
        catch (Exception ex)
        {
            if (IsDisposed || generation != runtimeGeneration) return;
            WriteStartupLog("UI readiness check failed: " + ex);
            ShowLoadError(BuildLoadErrorMessage("界面启动检查失败：" + ex.Message));
        }
    }

    private void HandleEmbeddedWebResourceRequested(object? sender, CoreWebView2WebResourceRequestedEventArgs args)
    {
        if (webViewEnvironment is null)
        {
            args.Response = CreateTextResponse(500, "Internal Server Error", "WebView2 environment is not ready.");
            return;
        }

        if (!TryGetEmbeddedRoute(args.Request.Uri, out var route))
        {
            args.Response = CreateTextResponse(400, "Bad Request", "Bad resource path.");
            return;
        }

        var resourceStream = GetEmbeddedResourceStream(route);
        if (resourceStream is null)
        {
            WriteRuntimeDiagnostic("resource.missing", new { route, status = 404 });
            args.Response = CreateTextResponse(404, "Not Found", "Resource not found.");
            return;
        }

        Stream responseStream = IsGzipEmbedded(route)
            ? new GZipStream(resourceStream, CompressionMode.Decompress)
            : resourceStream;

        args.Response = webViewEnvironment.CreateWebResourceResponse(
            responseStream,
            200,
            "OK",
            BuildResourceHeaders(route));
    }

    private static bool TryGetEmbeddedRoute(string requestUri, out string route)
    {
        route = "";
        if (!Uri.TryCreate(requestUri, UriKind.Absolute, out var uri)) return false;
        if (!string.Equals(uri.Host, LocalHostName, StringComparison.OrdinalIgnoreCase)) return false;

        var path = Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/')).Replace('\\', '/');
        if (string.IsNullOrWhiteSpace(path)) path = "index.html";

        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            route = "index.html";
            return true;
        }

        if (parts.Any(part => part is "." or "..")) return false;

        route = string.Join("/", parts);
        return true;
    }

    private static Stream? GetEmbeddedResourceStream(string route)
    {
        var assembly = Assembly.GetExecutingAssembly();
        var normalizedRoute = route.Replace('/', '.');
        var resourceName = assembly.GetManifestResourceNames()
            .FirstOrDefault(name => name.EndsWith(EmbeddedResourceRoot + normalizedRoute, StringComparison.OrdinalIgnoreCase));
        return resourceName is null ? null : assembly.GetManifestResourceStream(resourceName);
    }

    private CoreWebView2WebResourceResponse CreateTextResponse(int statusCode, string reasonPhrase, string message)
    {
        var body = new MemoryStream(Encoding.UTF8.GetBytes(message));
        return webViewEnvironment!.CreateWebResourceResponse(
            body,
            statusCode,
            reasonPhrase,
            "Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store");
    }

    private static string BuildResourceHeaders(string route)
    {
        var extension = Path.GetExtension(route).ToLowerInvariant();
        var contentType = extension switch
        {
            ".html" => "text/html; charset=utf-8",
            ".js" => "text/javascript; charset=utf-8",
            ".css" => "text/css; charset=utf-8",
            ".json" => "application/json; charset=utf-8",
            ".svg" => "image/svg+xml; charset=utf-8",
            ".png" => "image/png",
            ".ico" => "image/x-icon",
            _ => "application/octet-stream",
        };
        return $"Content-Type: {contentType}\r\nCache-Control: no-cache";
    }

    private static bool IsGzipEmbedded(string route)
    {
        return Path.GetExtension(route).ToLowerInvariant() is ".html" or ".js" or ".css" or ".json" or ".svg";
    }

    private void ScheduleResponsiveScale()
    {
        if (!webViewReady) return;

        resizeScaleTimer.Stop();
        resizeScaleTimer.Start();
    }

    private void ApplyResponsiveScale(bool force = false)
    {
        if (!webViewReady || webView.CoreWebView2 is null || webView.ClientSize.Width <= 0 || webView.ClientSize.Height <= 0) return;

        try
        {
            // Preserve Windows DPI. The page owns its single application scale.
            if (webView.ZoomFactor != 1.0)
            {
                webView.ZoomFactor = 1.0;
            }

            var script = """
                (() => {
                  const applyDesktopScale = () => {
                    const root = document.documentElement;
                    root.classList.add("desktop-responsive-scale");
                    root.classList.toggle("desktop-compact", window.innerWidth < 1500);
                  };

                  if (!window.__offlineCryptoDesktopScaleInstalled) {
                    window.__offlineCryptoDesktopScaleInstalled = true;
                    window.__offlineCryptoApplyDesktopScale = applyDesktopScale;
                    window.addEventListener("resize", () => {
                      window.requestAnimationFrame(window.__offlineCryptoApplyDesktopScale);
                    });
                  } else {
                    window.__offlineCryptoApplyDesktopScale = applyDesktopScale;
                  }

                  applyDesktopScale();
                })();
                """;
            _ = webView.CoreWebView2.ExecuteScriptAsync(script).ContinueWith(_ => { }, TaskScheduler.Default);
        }
        catch (Exception) when (!IsDisposed && !webView.IsDisposed)
        {
            // Resize can fire while WebView2 is navigating; the next resize or navigation completion reapplies the scale.
        }
    }

    private void ShowLoadError(string message)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => ShowLoadError(message));
            return;
        }
        if (IsDisposed) return;
        startupWatchdog.Stop();
        WriteStartupLog("UI load failed: " + message.Replace(Environment.NewLine, " | "));
        ShowRuntimeFailureSurface("UI_LOAD_FAILED", message, webViewReady ? "reload" : "restart");
    }

    private string BuildLoadErrorMessage(string reason)
    {
        var runtime = webViewEnvironment?.BrowserVersionString ?? "未检测到";
        return $"{reason}\n\nWebView2 Runtime：{runtime}\n诊断日志：{startupLogPath}\n\n可使用下方操作恢复界面或保存诊断记录。";
    }

    private void WriteStartupLog(string message)
    {
        try
        {
            var logDirectory = ApplicationDataPaths.EnsureAppDirectory("logs");
            startupLogPath = Path.Combine(logDirectory, "startup.log");
            QueueDiagnosticLine(startupLogPath, $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz} {message}");
        }
        catch
        {
            // Diagnostics must never prevent the application from starting.
        }
    }
}
