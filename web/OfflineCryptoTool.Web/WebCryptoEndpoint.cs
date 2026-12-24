using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json;

// Transport limits only: standard algorithms remain in the bundled native engine.
internal static class WebCryptoEndpoint
{
    internal static async Task<IResult> HandleAsync(HttpContext context, string enginePath,
        SemaphoreSlim gate, long requestLimit, int outputLimit, TimeSpan readTimeout,
        TimeSpan executionTimeout, ILogger logger, Func<JsonElement, string?>? validateRequest = null)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (context.Request.ContentLength > requestLimit)
            return Failure(413, "请求数据过大。");
        try
        {
            if (!await gate.WaitAsync(0, context.RequestAborted))
            {
                context.Response.Headers["Retry-After"] = "1";
                return Failure(503, "密码引擎繁忙，请稍后重试。");
            }
        }
        catch (OperationCanceledException) { return Results.StatusCode(499); }

        var releaseHere = true;
        try
        {
            byte[] requestBytes;
            using (var receive = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted))
            {
                receive.CancelAfter(readTimeout);
                try { requestBytes = await ReadLimitedAsync(context.Request.Body, requestLimit, receive.Token); }
                catch (StreamLimitException) { return Failure(413, "请求数据过大。"); }
                catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
                { return Failure(408, "接收请求数据超时，请重试。"); }
            }

            try
            {
                using var document = JsonDocument.Parse(requestBytes);
                var validationError = validateRequest?.Invoke(document.RootElement) ?? WebRequestPolicy.Validate(document.RootElement);
                if (validationError != null) return Failure(400, validationError);
            }
            catch (JsonException) { return Failure(400, "请求不是有效 JSON。"); }

            using var execution = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            execution.CancelAfter(executionTimeout);
            try
            {
                var result = await RunProcessAsync(enginePath, requestBytes, outputLimit, execution.Token);
                if (result.ExitCode != 0)
                {
                    logger.LogWarning("Crypto engine exited with code {ExitCode}", result.ExitCode);
                    return Failure(502, "密码引擎异常退出，未采用返回结果。");
                }
                if (!IsResponseEnvelope(result.Output)) return Failure(502, "密码引擎返回了无效的 JSON 结果。");
                var response = new GateResult(Results.Bytes(result.Output, "application/json; charset=utf-8"), gate);
                releaseHere = false;
                return response;
            }
            catch (JsonException) { return Failure(502, "密码引擎返回了无效的 JSON 结果。"); }
            catch (StreamLimitException) { return Failure(502, "密码引擎输出超过限制，任务已停止。"); }
            catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
            { return Failure(504, "密码引擎执行超时，任务已停止。"); }
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested) { return Results.StatusCode(499); }
        catch (BadHttpRequestException ex) { return Failure(ex.StatusCode, ex.StatusCode == 413 ? "请求数据过大。" : "请求数据无效。"); }
        catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException)
        {
            logger.LogWarning("Crypto transport failed ({FailureType})", ex.GetType().Name);
            return Failure(502, "密码引擎通信失败，请检查服务状态。");
        }
        finally { if (releaseHere) gate.Release(); }
    }

    internal static bool IsSupportedRequest(ReadOnlyMemory<byte> bytes)
    {
        using var document = JsonDocument.Parse(bytes);
        return WebRequestPolicy.Validate(document.RootElement) == null;
    }

    internal static bool IsResponseEnvelope(ReadOnlyMemory<byte> bytes)
    {
        using var document = JsonDocument.Parse(bytes);
        var root = document.RootElement;
        return root.ValueKind == JsonValueKind.Object &&
            root.EnumerateObject().Count(p => p.NameEquals("ok")) == 1 &&
            root.TryGetProperty("ok", out var ok) && ok.ValueKind is JsonValueKind.True or JsonValueKind.False;
    }

    internal static async Task<byte[]> ReadLimitedAsync(Stream stream, long maximumBytes, CancellationToken token)
    {
        if (maximumBytes <= 0 || maximumBytes > int.MaxValue) throw new ArgumentOutOfRangeException(nameof(maximumBytes));
        using var output = new MemoryStream();
        var buffer = new byte[16 * 1024];
        while (true)
        {
            var count = (int)Math.Min(buffer.Length, maximumBytes - output.Length + 1);
            var read = await stream.ReadAsync(buffer.AsMemory(0, count), token);
            if (read == 0) return output.ToArray();
            if (read > maximumBytes - output.Length) throw new StreamLimitException();
            output.Write(buffer, 0, read);
        }
    }

    internal static async Task<ProcessResult> RunProcessAsync(string enginePath, byte[] input, int outputLimit, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var process = new Process { StartInfo = new ProcessStartInfo { FileName = enginePath, UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardInputEncoding = new UTF8Encoding(false) } };
        if (!process.Start()) throw new InvalidOperationException("密码引擎启动失败。");
        using var io = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var cancellation = io.Token.Register(() => Kill(process));
        var outputExceeded = 0;
        async Task<byte[]> DrainAsync(Stream stream, int cap)
        {
            try { return await ReadLimitedAsync(stream, cap, io.Token); }
            catch (StreamLimitException) { Interlocked.Exchange(ref outputExceeded, 1); io.Cancel(); throw; }
            catch { io.Cancel(); throw; }
        }
        async Task SendAsync()
        {
            try { await process.StandardInput.BaseStream.WriteAsync(input, io.Token); await process.StandardInput.BaseStream.FlushAsync(io.Token); process.StandardInput.Close(); }
            catch { io.Cancel(); throw; }
        }
        var stdout = DrainAsync(process.StandardOutput.BaseStream, outputLimit);
        var stderr = DrainAsync(process.StandardError.BaseStream, 64 * 1024);
        var send = SendAsync();
        var exit = process.WaitForExitAsync(io.Token);
        try
        {
            await Task.WhenAll(stdout, stderr, send, exit);
            token.ThrowIfCancellationRequested();
            return new ProcessResult(process.ExitCode, await stdout);
        }
        catch when (Volatile.Read(ref outputExceeded) != 0) { throw new StreamLimitException(); }
        catch (Exception) when (token.IsCancellationRequested) { throw new OperationCanceledException(token); }
        catch (Exception ex) when (ex is OperationCanceledException) { throw new IOException("密码引擎管道异常中止。", ex); }
        finally
        {
            io.Cancel(); Kill(process);
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            try { await process.WaitForExitAsync(cleanup.Token); } catch (OperationCanceledException) { }
        }
    }

    private static void Kill(Process process) { try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { } }
    private static IResult Failure(int status, string message) => Results.Json(new { ok = false, message }, statusCode: status);
    internal sealed record ProcessResult(int ExitCode, byte[] Output);
    internal sealed class StreamLimitException : Exception { }
    internal sealed class GateResult(IResult inner, SemaphoreSlim gate) : IResult
    {
        public async Task ExecuteAsync(HttpContext httpContext) { try { await inner.ExecuteAsync(httpContext); } finally { gate.Release(); } }
    }
}
