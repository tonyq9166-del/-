namespace OfflineCryptoTool;

internal static class ApplicationResourcePolicy
{
    internal static bool UseLooseFiles(string applicationDirectory)
    {
#if DEBUG
        return File.Exists(Path.Combine(applicationDirectory, "app", "index.html"));
#else
        return false;
#endif
    }
}
