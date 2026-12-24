using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.Extensions.FileProviders;

// Resolve appsettings.json alongside the executable even when launched from another directory.
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory
});
const string AccessCookieName = "open_crypto_toolbox_access";
var config = builder.Configuration;
var engineRequestLimit = Math.Clamp(config.GetValue<int?>("Web:CryptoEngineRequestBytes") ?? config.GetValue<int?>("Web:MaxRequestBytes") ?? 16777216, 1024, 268435456);
var ocspRequestLimit = 2 * 1024 * 1024;
var outputLimit = Math.Clamp(config.GetValue<int?>("Web:CryptoEngineResponseBytes") ?? config.GetValue<int?>("Web:CryptoEngineMaxOutputBytes") ?? 33554432, 1024, 268435456);
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = Math.Max(engineRequestLimit, ocspRequestLimit));
builder.Services.Configure<FormOptions>(options => options.MultipartBodyLengthLimit = 65536);
builder.Services.AddResponseCompression(options =>
{
    options.EnableForHttps = true;
    options.Providers.Add<BrotliCompressionProvider>();
    options.Providers.Add<GzipCompressionProvider>();
    options.MimeTypes = new[] { "text/html", "text/css", "text/javascript", "application/javascript", "image/svg+xml" };
});
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
    options.AddPolicy("anonymous-crypto", context => RateLimitPartition.GetTokenBucketLimiter(
        // Do not trust arbitrary X-Forwarded-For supplied by internet clients.
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new TokenBucketRateLimiterOptions
        {
            TokenLimit = Math.Clamp(config.GetValue<int?>("Web:RateBurst") ?? 30, 1, 1000),
            TokensPerPeriod = 1,
            ReplenishmentPeriod = TimeSpan.FromSeconds(60.0 / Math.Clamp(config.GetValue<int?>("Web:RatePerMinute") ?? 60, 1, 10000)),
            AutoReplenishment = true, QueueLimit = 0
        }));
    options.OnRejected = async (context, token) =>
    {
        var retry = context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var after) ? Math.Max(1, Math.Ceiling(after.TotalSeconds)) : 1;
        context.HttpContext.Response.Headers["Retry-After"] = retry.ToString(System.Globalization.CultureInfo.InvariantCulture);
        await context.HttpContext.Response.WriteAsJsonAsync(new { ok = false, message = "请求过于频繁，请稍后重试。" }, token);
    };
});
var app = builder.Build();
var accessKey = config["Web:AccessKey"]?.Trim() ?? "";
var engineTimeout = TimeSpan.FromSeconds(Math.Clamp(config.GetValue<int?>("Web:CryptoEngineTimeoutSeconds") ?? 60, 5, 300));
var engineGate = new SemaphoreSlim(Math.Clamp(config.GetValue<int?>("Web:CryptoEngineConcurrency") ?? 4, 1, 32));
var ocspGate = new SemaphoreSlim(8);
var enginePath = Path.Combine(AppContext.BaseDirectory, "tools", "offline-crypto-engine.exe");
var staticRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.0.0";
if (!File.Exists(enginePath)) throw new FileNotFoundException("Web版未包含密码引擎。", enginePath);
if (!File.Exists(Path.Combine(staticRoot, "index.html"))) throw new FileNotFoundException("Web版未包含界面文件。", staticRoot);
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' http: https:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
    if (IsInternalApiPath(context.Request.Path)) context.Response.Headers.CacheControl = "no-store";
    await next();
});
app.UseRouting();
app.UseRateLimiter();
app.Use(async (context, next) =>
{
    if (!string.IsNullOrEmpty(accessKey) && !context.Request.Path.StartsWithSegments("/__health") && !context.Request.Path.StartsWithSegments("/__login") &&
        (!context.Request.Cookies.TryGetValue(AccessCookieName, out var supplied) || !FixedTimeEquals(supplied, accessKey)))
    {
        if (IsInternalApiPath(context.Request.Path)) { context.Response.StatusCode = 401; await context.Response.WriteAsJsonAsync(new { ok = false, message = "访问会话已失效。" }); }
        else context.Response.Redirect("/__login");
        return;
    }
    if (IsInternalApiPath(context.Request.Path) && context.Request.Method is not "GET" and not "HEAD")
    {
        var origin = context.Request.Headers.Origin.ToString();
        if (origin.Length > 0 && (!Uri.TryCreate(origin, UriKind.Absolute, out var uri) || !string.Equals(uri.Authority, context.Request.Host.Value, StringComparison.OrdinalIgnoreCase)))
        { context.Response.StatusCode = 403; await context.Response.WriteAsJsonAsync(new { ok = false, message = "拒绝跨站接口调用。" }); return; }
    }
    await next();
});
object Runtime(HttpContext context) => new
{
    ok = true, edition = "web", version, engine = File.Exists(enginePath),
    accessControl = string.IsNullOrEmpty(accessKey) ? "disabled" : "enabled",
    publicAccess = string.IsNullOrEmpty(accessKey), transport = context.Request.Scheme,
    engineExecution = "server", browserLocalTools = true
};
app.MapGet("/__health", (HttpContext context) => Results.Json(Runtime(context)));
app.MapGet("/__runtime_info", (HttpContext context) => Results.Json(Runtime(context)));
app.MapGet("/__login", () => string.IsNullOrEmpty(accessKey) ? (IResult)Results.Redirect("/") : Results.Content(LoginPage(null), "text/html; charset=utf-8"));
app.MapPost("/__login", async (HttpContext context) =>
{
    if (string.IsNullOrEmpty(accessKey)) return (IResult)Results.Redirect("/");
    if (context.Request.ContentLength is > 65536) return Error("登录数据过大。", 413);
    var form = await context.Request.ReadFormAsync(context.RequestAborted);
    if (!FixedTimeEquals(form["accessKey"].ToString(), accessKey)) return Results.Content(LoginPage("访问口令不正确。"), "text/html; charset=utf-8", statusCode: 401);
    context.Response.Cookies.Append(AccessCookieName, accessKey, new CookieOptions { HttpOnly = true, Secure = context.Request.IsHttps, SameSite = SameSiteMode.Strict, MaxAge = TimeSpan.FromHours(12), IsEssential = true });
    return Results.Redirect("/");
}).RequireRateLimiting("anonymous-crypto");
// Explicit Func selects the route-handler overload. RequestDelegate would discard
// Task<IResult>, including the GateResult responsible for returning the lease.
app.MapPost("/__crypto_engine", (Func<HttpContext, Task<IResult>>)((HttpContext context) =>
{
    var invalidHeaders = CheckRequest(context.Request, engineRequestLimit);
    if (invalidHeaders != null) return Task.FromResult(invalidHeaders);
    // Continue the concurrent repair's bounded transport and keep its lease
    // through response transmission; add schema checks inside that lease.
    return WebCryptoEndpoint.HandleAsync(context, enginePath, engineGate, engineRequestLimit,
        outputLimit, TimeSpan.FromSeconds(Math.Clamp(config.GetValue<int?>("Web:RequestReadTimeoutSeconds") ?? 15, 5, 300)),
        engineTimeout, app.Logger, WebRequestPolicy.Validate);
})).RequireRateLimiting("anonymous-crypto");
var ocspClient = new HttpClient(OcspConnectionPolicy.CreateHandler(config.GetValue<bool?>("Web:AllowPrivateOcspTargets") ?? false)) { Timeout = Timeout.InfiniteTimeSpan };
app.Lifetime.ApplicationStopped.Register(ocspClient.Dispose);
app.MapPost("/__ocsp_proxy", async (HttpContext context) =>
{
    if (!await ocspGate.WaitAsync(0, context.RequestAborted)) return Error("OCSP服务繁忙，请稍后重试。", 503);
    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
    timeout.CancelAfter(TimeSpan.FromSeconds(20));
    try
    {
        var error = CheckRequest(context.Request, ocspRequestLimit);
        if (error != null) return error;
        var bytes = await WebRequestPolicy.ReadLimitedAsync(context.Request.Body, ocspRequestLimit, timeout.Token);
        using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) return Error("OCSP请求必须是对象。", 400);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string url = "", data = "";
        foreach (var field in root.EnumerateObject())
        {
            if (!seen.Add(field.Name) || field.Value.ValueKind != JsonValueKind.String) return Error("OCSP字段无效或重复。", 400);
            if (field.Name.Equals("url", StringComparison.OrdinalIgnoreCase)) url = field.Value.GetString()!;
            else if (field.Name.Equals("requestBase64", StringComparison.OrdinalIgnoreCase)) data = field.Value.GetString()!;
            else return Error("OCSP请求包含未知字段。", 400);
        }
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) || target.Scheme is not ("http" or "https") || target.UserInfo.Length != 0) return Error("OCSP地址无效。", 400);
        var body = Convert.FromBase64String(data);
        if (body.Length == 0 || body.Length > 1048576) return Error("OCSP请求数据无效。", 400);
        using var message = new HttpRequestMessage(HttpMethod.Post, target) { Content = new ByteArrayContent(body) };
        message.Content.Headers.ContentType = new("application/ocsp-request");
        message.Headers.Accept.ParseAdd("application/ocsp-response");
        using var response = await ocspClient.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
        var output = await WebRequestPolicy.ReadLimitedAsync(stream, 4 * 1048576, timeout.Token);
        return Results.Json(new { ok = response.IsSuccessStatusCode, status = (int)response.StatusCode, statusText = response.ReasonPhrase, contentType = response.Content.Headers.ContentType?.ToString() ?? "", responseBase64 = Convert.ToBase64String(output) }, statusCode: response.IsSuccessStatusCode ? 200 : 502);
    }
    catch (PayloadLimitException) { return Error("OCSP数据超过允许大小。", 413); }
    catch (BadHttpRequestException ex) { return Error("HTTP请求格式或大小不符合要求。", ex.StatusCode); }
    catch (Exception ex) when (ex is JsonException or FormatException) { return Error("OCSP请求格式错误。", 400); }
    catch (OperationCanceledException) { return Error("OCSP请求已取消或超时。", 504); }
    catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or SocketException or IOException)
    { app.Logger.LogWarning("OCSP代理失败：{ErrorType}", ex.GetType().Name); return Error("OCSP请求失败。", 502); }
    finally { ocspGate.Release(); }
}).RequireRateLimiting("anonymous-crypto");
// Only static text is compressed; sensitive JSON responses never use compression.
app.UseWhen(context => !IsInternalApiPath(context.Request.Path), branch => branch.UseResponseCompression());
var fileProvider = new PhysicalFileProvider(staticRoot);
app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = fileProvider });
app.UseStaticFiles(new StaticFileOptions { FileProvider = fileProvider, OnPrepareResponse = context =>
    context.Context.Response.Headers.CacheControl = context.File.Name.EndsWith(".html", StringComparison.OrdinalIgnoreCase) ? "no-cache, no-store" : "public, max-age=3600" });
app.MapFallbackToFile("index.html", new StaticFileOptions { FileProvider = fileProvider });
app.Run();

static bool IsInternalApiPath(PathString path) => path.Value?.StartsWith("/__", StringComparison.Ordinal) == true;
static IResult Error(string message, int status) => Results.Json(new { ok = false, message }, statusCode: status);
static IResult? CheckRequest(HttpRequest request, int limit)
{
    if (!string.IsNullOrEmpty(request.Headers["Content-Encoding"].ToString())) return Error("不支持压缩请求体。", 415);
    if (request.ContentLength > limit) return Error("请求数据过大。", 413);
    if (!request.HasJsonContentType()) return Error("请求必须使用 application/json。", 415);
    return null;
}
static bool FixedTimeEquals(string left, string right) => CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(left)), SHA256.HashData(Encoding.UTF8.GetBytes(right)));
static string LoginPage(string? error) => "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>访问工具箱</title><h1>访问工具箱</h1><p>此部署已由管理员配置访问口令。</p><p role=\"alert\">" + WebUtility.HtmlEncode(error ?? "") + "</p><form method=\"post\"><label>访问口令<input name=\"accessKey\" type=\"password\" required autocomplete=\"current-password\"></label><button type=\"submit\">进入</button></form></html>";
