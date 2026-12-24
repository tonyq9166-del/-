namespace OfflineCryptoTool;

using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

public partial class Form1
{
    private const string NativeCryptoEngineResource = "OfflineCryptoTool.Native.offline-crypto-engine.exe";
    private const int NativeCryptoEngineTimeoutMs = 60_000;
    private string? extractedNativeCryptoEnginePath;
    private readonly SemaphoreSlim nativeEngineExtractionGate = new(1, 1);
    private readonly CancellationTokenSource nativeEngineLifetime = new();
    private readonly Dictionary<string, NativeEngineOperation> nativeEngineOperations = new(StringComparer.Ordinal);
    private sealed class NativeEngineOperation(CancellationTokenSource cancellation)
    {
        public CancellationTokenSource Cancellation { get; } = cancellation;
        public bool UserCancelled { get; set; }
    }
    private bool nativeEngineClosingBound;

    private NativeCommandResult CancelNativeCryptoEngine(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object || payload.EnumerateObject().Count() != 1 ||
            !payload.TryGetProperty("requestId", out var idNode) || idNode.ValueKind != JsonValueKind.String ||
            idNode.GetString() is not { Length: > 0 and <= 160 } id || string.IsNullOrWhiteSpace(id))
            return new NativeCommandResult(false, "取消请求缺少有效的任务标识。", null);
        lock (nativeEngineOperations)
        {
            if (!nativeEngineOperations.TryGetValue(id, out var operation))
                return new NativeCommandResult(false, "该密码任务已结束或不存在。", null);
            operation.UserCancelled = true;
            operation.Cancellation.Cancel();
            return new NativeCommandResult(true, "已请求停止该密码任务。", null);
        }
    }

    private async Task<NativeCommandResult> ExecuteNativeCryptoEngineAsync(string? requestId, JsonElement payload)
    {
        if (string.IsNullOrWhiteSpace(requestId) || requestId.Length > 160)
            return new NativeCommandResult(false, "密码任务标识无效。", null);
        if (!nativeEngineClosingBound)
        {
            nativeEngineClosingBound = true;
            FormClosed += (_, _) => nativeEngineLifetime.Cancel();
        }
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(nativeEngineLifetime.Token);
        var operation = new NativeEngineOperation(deadline);
        lock (nativeEngineOperations)
        {
            if (!nativeEngineOperations.TryAdd(requestId, operation))
                return new NativeCommandResult(false, "密码任务标识重复，未启动新任务。", null);
        }
        deadline.CancelAfter(NativeCryptoEngineTimeoutMs);
        try
        {
            var enginePath = await EnsureNativeCryptoEngineAsync(deadline.Token);
            var input = Encoding.UTF8.GetBytes(payload.GetRawText());
            var output = await NativeEngineProcess.RunAsync(enginePath, input, 32 * 1024 * 1024, deadline.Token);
            var envelope = NativeEngineProcess.Parse(output);
            return new NativeCommandResult(envelope.Ok, envelope.Message, envelope.Data);
        }
        catch (OperationCanceledException)
        {
            return new NativeCommandResult(false, operation.UserCancelled ? "密码任务已取消，进程已停止。" : nativeEngineLifetime.IsCancellationRequested ? "窗口已关闭，密码任务已取消。" : "本地密码引擎执行超时，任务已停止。", null);
        }
        catch (JsonException)
        {
            return new NativeCommandResult(false, "本地密码引擎返回格式无效，未采用返回数据。", null);
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception)
        {
            return new NativeCommandResult(false, ex.Message, null);
        }
        finally
        {
            lock (nativeEngineOperations) nativeEngineOperations.Remove(requestId);
        }
    }

    private async Task<string> EnsureNativeCryptoEngineAsync(CancellationToken token)
    {
        await nativeEngineExtractionGate.WaitAsync(token);
        try
        {
            if (!string.IsNullOrWhiteSpace(extractedNativeCryptoEnginePath) && File.Exists(extractedNativeCryptoEnginePath)) return extractedNativeCryptoEnginePath;
            var assembly = Assembly.GetExecutingAssembly();
            await using var resource = assembly.GetManifestResourceStream(NativeCryptoEngineResource)
                ?? throw new InvalidOperationException("程序未包含本地密码引擎资源。");
            using var memory = new MemoryStream();
            await resource.CopyToAsync(memory, token);
            var bytes = memory.ToArray();
            var expected = SHA256.HashData(bytes);
            var digest = Convert.ToHexString(expected).ToLowerInvariant()[..16];
            var directory = ApplicationDataPaths.EnsureAppDirectory("NativeCryptoEngine", digest);
            var enginePath = Path.Combine(directory, "offline-crypto-engine.exe");
            async Task<bool> Matches() => File.Exists(enginePath) && CryptographicOperations.FixedTimeEquals(SHA256.HashData(await File.ReadAllBytesAsync(enginePath, token)), expected);
            if (!await Matches())
            {
                // Unique temporary file also avoids collisions with another app instance.
                var temporaryPath = enginePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    await File.WriteAllBytesAsync(temporaryPath, bytes, token);
                    token.ThrowIfCancellationRequested();
                    try { File.Move(temporaryPath, enginePath, overwrite: true); }
                    catch (IOException) { if (!await Matches()) throw; }
                    if (!await Matches()) throw new IOException("密码引擎解包校验失败。");
                }
                finally { if (File.Exists(temporaryPath)) File.Delete(temporaryPath); }
            }
            extractedNativeCryptoEnginePath = enginePath;
            return enginePath;
        }
        finally { nativeEngineExtractionGate.Release(); }
    }
}
