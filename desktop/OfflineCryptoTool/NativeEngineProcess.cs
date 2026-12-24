using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace OfflineCryptoTool;

// UI-independent process boundary, also compiled into NativeProcessChecks.
internal static class NativeEngineProcess
{
    internal sealed record Output(int ExitCode, byte[] Bytes);
    internal sealed record Envelope(bool Ok, string Message, JsonElement? Data);
    internal sealed class OutputLimitException : IOException
    {
        internal OutputLimitException() : base("密码引擎输出超过允许大小，已停止任务。") { }
    }

    internal static async Task<byte[]> ReadLimitedAsync(Stream stream, int cap, CancellationToken token)
    {
        if (cap < 1) throw new ArgumentOutOfRangeException(nameof(cap));
        using var output = new MemoryStream();
        var buffer = new byte[16384];
        while (true)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, (long)cap - output.Length + 1)), token);
            if (read == 0) return output.ToArray();
            if (read > cap - output.Length) throw new OutputLimitException();
            output.Write(buffer, 0, read);
        }
    }

    internal static Envelope Parse(Output output)
    {
        if (output.ExitCode != 0) throw new IOException($"密码引擎异常退出（{output.ExitCode}），未采用返回结果。");
        using var document = JsonDocument.Parse(output.Bytes);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object) throw new JsonException("密码引擎结果不是对象。");
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in root.EnumerateObject())
            if (!names.Add(p.Name) || p.Name is not ("ok" or "error" or "data")) throw new JsonException("密码引擎结果字段重复或未知。");
        if (!root.TryGetProperty("ok", out var ok) || ok.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw new JsonException("密码引擎缺少布尔ok字段。");
        if (ok.GetBoolean())
        {
            if (root.TryGetProperty("error", out _) || !root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object) throw new JsonException("成功结果缺少data对象或包含错误。");
            return new Envelope(true, "本地密码引擎执行完成。", data.Clone());
        }
        if (root.TryGetProperty("data", out _) || !root.TryGetProperty("error", out var error) || error.ValueKind != JsonValueKind.String) throw new JsonException("失败结果包含数据或缺少错误信息。");
        return new Envelope(false, error.GetString() ?? "本地密码引擎执行失败。", null);
    }

    internal static async Task<Output> RunAsync(string path, byte[] input, int outputCap, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (input.Length > 64 * 1024 * 1024) throw new IOException("密码引擎输入超过64 MiB。");
        using var process = new Process { StartInfo = new ProcessStartInfo
        {
            FileName = path, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false)
        } };
        if (!process.Start()) throw new IOException("本地密码引擎启动失败。");
        using var io = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var cancellation = io.Token.Register(() => Kill(process));
        var exceeded = 0;
        async Task<byte[]> Drain(Stream stream, int cap)
        {
            try { return await ReadLimitedAsync(stream, cap, io.Token); }
            catch (OutputLimitException) { Interlocked.Exchange(ref exceeded, 1); io.Cancel(); throw; }
            catch { io.Cancel(); throw; }
        }
        async Task Send()
        {
            try
            {
                await process.StandardInput.BaseStream.WriteAsync(input, io.Token);
                await process.StandardInput.BaseStream.FlushAsync(io.Token);
                process.StandardInput.Close();
            }
            catch { io.Cancel(); throw; }
        }
        // Begin both reads before writing; all I/O belongs to the caller's
        // deadline, including a child that never reads its stdin.
        var stdout = Drain(process.StandardOutput.BaseStream, outputCap);
        var stderr = Drain(process.StandardError.BaseStream, 64 * 1024);
        var send = Send();
        var exited = process.WaitForExitAsync(io.Token);
        try
        {
            await Task.WhenAll(stdout, stderr, send, exited);
            token.ThrowIfCancellationRequested();
            return new Output(process.ExitCode, await stdout);
        }
        catch when (Volatile.Read(ref exceeded) != 0) { throw new OutputLimitException(); }
        catch (Exception) when (token.IsCancellationRequested) { throw new OperationCanceledException(token); }
        catch (OperationCanceledException ex) { throw new IOException("密码引擎管道提前关闭。", ex); }
        finally
        {
            io.Cancel(); Kill(process);
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            try { await process.WaitForExitAsync(cleanup.Token); } catch (OperationCanceledException) { }
        }
    }
    private static void Kill(Process process) { try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { } catch (System.ComponentModel.Win32Exception) { } }
}
