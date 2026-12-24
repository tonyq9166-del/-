using System.Text.Json;

// Shared by the public HTTP boundary and the focused contract test. Keep in sync
// with native/crypto-engine/main.go and the desktop command allow-list.
internal static class WebRequestPolicy
{
    internal static readonly HashSet<string> Commands = new(StringComparer.Ordinal)
    {
        "selfTest", "engineCapabilities", "mlkemGenerate", "mlkemEncapsulate", "mlkemDecapsulate",
        "zucCrypt", "zucMac", "zucAuthSeal", "zucAuthOpen", "sm9GenerateMaster", "sm9GenerateUser", "sm9Sign",
        "sm9Verify", "sm9Encrypt", "sm9Decrypt", "sm9Wrap", "sm9Unwrap",
        "sm9Agreement", "sm2Agreement", "pkcs7Sign", "pkcs7Verify", "sm2AuthSeal", "sm2AuthOpen", "pqcInspect", "sm2CollaborativeDemo", "ocspVerify"
    };
    private static readonly HashSet<string> StringFields = new(StringComparer.Ordinal)
    {
        "command", "parameterSet", "publicKey", "purpose", "key", "hashKey", "tagKey", "aad", "iv", "input",
        "identity", "masterPrivate", "masterPublic", "userPrivate", "peerUserPrivate",
        "peerIdentity", "certificate", "issuerCertificate", "privateKey", "signature", "ciphertext", "capsule", "verificationTime"
    };

    internal static string? Validate(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return "请求必须是 JSON 对象。";
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in root.EnumerateObject())
        {
            if (!seen.Add(property.Name)) return $"字段重复：{property.Name}。";
            if (StringFields.Contains(property.Name))
            {
                if (property.Value.ValueKind != JsonValueKind.String) return $"字段 {property.Name} 必须是字符串。";
            }
            else if (property.Name is "detached" or "messageConfirmed")
            {
                if (property.Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return $"{property.Name} 必须是布尔值。";
            }
            else if (property.Name is "length" or "tagSize")
            {
                if (property.Value.ValueKind != JsonValueKind.Number || !property.Value.TryGetInt32(out var number) || number < 0 || number > (property.Name == "length" ? 65536 : 128))
                    return $"字段 {property.Name} 超出允许的整数范围。";
            }
            else return $"不支持的字段：{property.Name}。";
        }
        if (!root.TryGetProperty("command", out var command) || command.ValueKind != JsonValueKind.String || !Commands.Contains(command.GetString()!))
            return "不支持的密码引擎命令。";
        return null;
    }

    internal static async Task<byte[]> ReadLimitedAsync(Stream stream, int maximum, CancellationToken token)
    {
        using var result = new MemoryStream();
        var buffer = new byte[16384];
        while (true)
        {
            var count = await stream.ReadAsync(buffer.AsMemory(), token);
            if (count == 0) break;
            if (count > maximum - result.Length) throw new PayloadLimitException();
            await result.WriteAsync(buffer.AsMemory(0, count), token);
        }
        return result.ToArray();
    }

}
internal sealed class PayloadLimitException : Exception
{
    public PayloadLimitException() : base("数据超过本接口允许的大小。") { }
}
