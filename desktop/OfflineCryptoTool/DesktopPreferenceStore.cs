namespace OfflineCryptoTool;

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

// UI settings only. Signing material, uploaded files and operation inputs never
// pass through this store or the preference message endpoint.
internal sealed class DesktopPreferenceStore
{
    internal const string SaveMessageType = "offline-crypto-tool.preferences.save.v1";
    internal const string SavedMessageType = "offline-crypto-tool.preferences.saved.v1";
    internal const int MaxJsonBytes = 32 * 1024;
    internal const int MaxMessageCharacters = MaxJsonBytes;
    private const string Prefix = "offlineCryptoTool.";
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly HashSet<string> Keys = new(StringComparer.Ordinal)
    {
        Prefix + "theme", Prefix + "uiScale", Prefix + "sidebarCollapsed",
        Prefix + "expandedGroups", Prefix + "favoritePages.v1",
    };
    private readonly string directory;
    private readonly string mutexName;
    internal string FilePath { get; }

    internal DesktopPreferenceStore(string directory)
    {
        if (!Path.IsPathFullyQualified(directory)) throw new ArgumentException("配置目录必须是绝对路径。", nameof(directory));
        this.directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        FilePath = Path.Combine(this.directory, "ui-preferences.json");
        mutexName = "Local\\" + ToolboxBranding.ProductBranding.DataDirectoryName + "-preferences-" + Convert.ToHexString(SHA256.HashData(Utf8.GetBytes(this.directory.ToUpperInvariant())));
    }

    internal IReadOnlyDictionary<string, string> Read()
    {
        using var gate = Acquire();
        return new ReadOnlyDictionary<string, string>(ReadUnlocked());
    }

    internal IReadOnlyDictionary<string, string> Save(IReadOnlyDictionary<string, string> patch)
    {
        if (patch.Count is < 1 or > 5) throw new InvalidDataException("配置消息需要一至五个界面设置。");
        foreach (var (key, value) in patch) Validate(key, value);
        using var gate = Acquire();
        AssertOrdinaryPaths();
        // Reload under the per-install lock: a second window changing its scale
        // must not erase favourites last saved by the first window.
        var values = ReadUnlocked();
        foreach (var (key, value) in patch) values[key] = value;
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new { version = 1, values });
        if (bytes.Length > MaxJsonBytes) throw new InvalidDataException("界面配置超过大小限制。");
        Directory.CreateDirectory(directory);
        AssertOrdinaryPaths();
        var temporary = Path.Combine(directory, ".ui-preferences-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                file.Write(bytes);
                file.Flush(flushToDisk: true);
            }
            File.Move(temporary, FilePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
        return new ReadOnlyDictionary<string, string>(values);
    }

    internal static (string Id, IReadOnlyDictionary<string, string> Values) ParseSaveRequest(string json)
    {
        if (json.Length > MaxMessageCharacters || Utf8.GetByteCount(json) > MaxJsonBytes) throw new InvalidDataException("界面配置消息超过大小限制。");
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
        var root = document.RootElement;
        RequireObject(root, ["type", "id", "values"]);
        if (root.GetProperty("type").ValueKind != JsonValueKind.String || root.GetProperty("type").GetString() != SaveMessageType) throw new InvalidDataException("未知界面配置消息。");
        var idNode = root.GetProperty("id");
        var id = idNode.ValueKind == JsonValueKind.String ? idNode.GetString() : null;
        if (id is null || !Regex.IsMatch(id, @"\A[A-Za-z0-9._-]{1,128}\z", RegexOptions.CultureInvariant)) throw new InvalidDataException("界面配置消息编号无效。");
        var values = ReadValues(root.GetProperty("values"));
        if (values.Count == 0) throw new InvalidDataException("界面配置消息没有设置。");
        return (id, new ReadOnlyDictionary<string, string>(values));
    }

    internal static string BootstrapScript(IReadOnlyDictionary<string, string> values)
    {
        foreach (var (key, value) in values) Validate(key, value);
        // Runs before any document script. Other origins and child frames must
        // never receive even this limited per-install preference snapshot.
        return "(() => { if (window !== window.top || window.location.origin !== 'https://offline-crypto-tool.local') return; " +
            "Object.defineProperty(window, '__offlineCryptoToolDesktopPreferences', {value: Object.freeze(" + JsonSerializer.Serialize(values) +
            "), writable: false, configurable: false}); })();";
    }

    private Dictionary<string, string> ReadUnlocked()
    {
        AssertOrdinaryPaths();
        if (!File.Exists(FilePath)) return new(StringComparer.Ordinal);
        using var file = new FileStream(FilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length > MaxJsonBytes) throw new InvalidDataException("界面配置文件超过大小限制。");
        var bytes = new byte[MaxJsonBytes + 1];
        var length = 0;
        while (length < bytes.Length)
        {
            var count = file.Read(bytes, length, bytes.Length - length);
            if (count == 0) break;
            length += count;
        }
        if (length > MaxJsonBytes) throw new InvalidDataException("界面配置文件超过大小限制。");
        using var document = JsonDocument.Parse(bytes.AsMemory(0, length), new JsonDocumentOptions { MaxDepth = 8 });
        var root = document.RootElement;
        RequireObject(root, ["version", "values"]);
        if (!root.GetProperty("version").TryGetInt32(out var version) || version != 1) throw new InvalidDataException("界面配置文件版本无效。");
        return ReadValues(root.GetProperty("values"));
    }

    private static Dictionary<string, string> ReadValues(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object) throw new InvalidDataException("界面配置需要键值对象。");
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (values.Count >= 5 || values.ContainsKey(property.Name) || property.Value.ValueKind != JsonValueKind.String) throw new InvalidDataException("界面配置字段重复、类型错误或超限。");
            var value = property.Value.GetString()!;
            Validate(property.Name, value);
            values.Add(property.Name, value);
        }
        return values;
    }

    private static void Validate(string key, string value)
    {
        if (!Keys.Contains(key) || value is null || value.Length > 12 * 1024) throw new InvalidDataException("只允许保存指定界面设置。");
        switch (key)
        {
            case Prefix + "theme":
                if (value is not ("light" or "dark-blue")) throw new InvalidDataException("主题设置无效。");
                break;
            case Prefix + "uiScale":
                if (!Regex.IsMatch(value, @"^(?:0|1|2)(?:\.[0-9]{1,2})?$", RegexOptions.CultureInvariant) || !decimal.TryParse(value, System.Globalization.NumberStyles.AllowDecimalPoint, System.Globalization.CultureInfo.InvariantCulture, out var scale) || scale < 0.8m || scale > 2m || scale * 20m != decimal.Truncate(scale * 20m)) throw new InvalidDataException("缩放设置无效。");
                break;
            case Prefix + "sidebarCollapsed":
                if (value is not ("true" or "false")) throw new InvalidDataException("侧栏设置无效。");
                break;
            default:
                using (var document = JsonDocument.Parse(value, new JsonDocumentOptions { MaxDepth = 2 }))
                {
                    var list = document.RootElement;
                    if (list.ValueKind != JsonValueKind.Array || list.GetArrayLength() > 128) throw new InvalidDataException("收藏或菜单设置必须是有限页面编号数组。");
                    foreach (var item in list.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.String || !Regex.IsMatch(item.GetString()!, @"\A[a-z][a-z0-9-]{0,63}\z", RegexOptions.CultureInvariant)) throw new InvalidDataException("收藏或菜单编号无效。");
                    }
                }
                break;
        }
    }

    private static void RequireObject(JsonElement element, string[] names)
    {
        if (element.ValueKind != JsonValueKind.Object) throw new InvalidDataException("界面配置不是对象。");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
            if (!names.Contains(property.Name, StringComparer.Ordinal) || !seen.Add(property.Name)) throw new InvalidDataException("界面配置包含未知或重复字段。");
        if (seen.Count != names.Length) throw new InvalidDataException("界面配置缺少必要字段。");
    }

    private void AssertOrdinaryPaths()
    {
        if (new DirectoryInfo(directory).LinkTarget is not null || new FileInfo(FilePath).LinkTarget is not null || Directory.Exists(FilePath)) throw new IOException("界面配置路径不可用。");
    }

    private IDisposable Acquire()
    {
        var mutex = new Mutex(false, mutexName);
        try
        {
            try { if (!mutex.WaitOne(TimeSpan.FromSeconds(3))) throw new IOException("其他窗口正在保存界面配置，请重试。"); }
            catch (AbandonedMutexException) { /* The lock is now owned; still validate the last atomic file. */ }
            return new Gate(mutex);
        }
        catch { mutex.Dispose(); throw; }
    }

    private sealed class Gate(Mutex mutex) : IDisposable
    {
        public void Dispose() { mutex.ReleaseMutex(); mutex.Dispose(); }
    }
}
