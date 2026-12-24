namespace OfflineCryptoTool;

// Only a capture job may expose its own bounded key log. Never accepts a UI path.
internal static class TlsSessionMaterialPolicy
{
    internal const int MaxKeylogBytes = 1024 * 1024;
    internal static byte[] ReadOwnedKeylog(string saveDirectory, string keylogPath)
    {
        var root = Path.GetFullPath(saveDirectory);
        var expected = Path.Combine(root, "sslkeylog.log");
        var actual = Path.GetFullPath(keylogPath);
        if (!string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
            throw new IOException("密钥日志不属于当前捕获作业。");
        // Reject a redirected directory anywhere in the path, and a redirected file.
        for (var directory = new DirectoryInfo(root); directory is not null; directory = directory.Parent)
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("捕获路径包含重定向目录，未读取密钥日志。");
        if (!File.Exists(actual)) return [];
        if ((File.GetAttributes(actual) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("密钥日志是重定向文件，未读取。");
        using var stream = new FileStream(actual, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > MaxKeylogBytes) throw new IOException("密钥日志超过 1 MiB，未自动带入。");
        using var output = new MemoryStream();
        var buffer = new byte[8192];
        int count;
        while ((count = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (output.Length + count > MaxKeylogBytes) throw new IOException("密钥日志读取期间超过限制。");
            output.Write(buffer, 0, count);
        }
        return output.ToArray();
    }
}
