namespace OfflineCryptoTool;

using System.Text;
using System.Text.Json;

// Structural parsing, process completion and decryption evidence are independent.
// Kept outside Form1 so the exact production policy is exercised without WebView2.
internal sealed record TsharkAnalysisState(bool Complete, bool JsonValid, int PacketCount,
    bool HasPayload, bool DecryptedProtocolObserved, string Coverage)
{
    internal static string[] JsonArguments() => ["-Y", "tls || http || http2 || quic || http3", "-T", "json"];
    internal static TsharkAnalysisState Evaluate(string fields, string json, bool fieldsSucceeded, bool jsonSucceeded)
    {
        var valid = false;
        var count = 0;
        var decrypted = false;
        try
        {
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 256 });
            if (document.RootElement.ValueKind == JsonValueKind.Array)
            {
                valid = true;
                count = document.RootElement.GetArrayLength();
                foreach (var packet in document.RootElement.EnumerateArray())
                {
                    if (packet.ValueKind != JsonValueKind.Object || !packet.TryGetProperty("_source", out var source) ||
                        source.ValueKind != JsonValueKind.Object || !source.TryGetProperty("layers", out var layers) ||
                        layers.ValueKind != JsonValueKind.Object) continue;
                    // Plain HTTP, TLS alerts and Client/ServerHello do not establish decryption.
                    // This is observed decoded upper-layer content, not proof every stream decrypted.
                    if (layers.TryGetProperty("tls", out _) &&
                        (layers.TryGetProperty("http", out _) || layers.TryGetProperty("http2", out _))) decrypted = true;
                    if (layers.TryGetProperty("quic", out _) && layers.TryGetProperty("http3", out _)) decrypted = true;
                }
            }
        }
        catch (JsonException) { }
        var hasFields = fields.Split(['\n'], StringSplitOptions.RemoveEmptyEntries).Length > 1;
        var complete = fieldsSucceeded && jsonSucceeded && valid;
        return new(complete, valid, count, count > 0 || hasFields, decrypted,
            complete ? "full-input" : "partial-or-unverified");
    }
}

internal static class BoundedProcessText
{
    // The public analysis report names this character bound. Never silently retain
    // unbounded stdout, even when a decoder emits huge JSON for a small capture.
    internal const int StandardOutputCharacterLimit = 64 * 1024 * 1024;
    internal const int StandardErrorCharacterLimit = 2 * 1024 * 1024;

    internal static async Task<string> ReadAsync(TextReader reader, int limit, Action onLimit)
    {
        if (limit < 1) throw new ArgumentOutOfRangeException(nameof(limit));
        var text = new StringBuilder();
        var buffer = new char[16384];
        var notified = false;
        int read;
        while ((read = await reader.ReadAsync(buffer.AsMemory())) > 0)
        {
            var keep = Math.Min(read, limit - text.Length);
            if (keep > 0) text.Append(buffer, 0, keep);
            if (keep < read && !notified) { notified = true; onLimit(); }
            // Drain after signaling cancellation so a terminating child cannot
            // deadlock on either redirected pipe. Discarded text is never a result.
        }
        return text.ToString();
    }
}
