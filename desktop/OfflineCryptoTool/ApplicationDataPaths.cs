namespace OfflineCryptoTool;

using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

/// <summary>
/// Preserves logical app-data locations while creating new children through the
/// existing ancestor's physical path. Some redirected local folders report
/// ERROR_ALREADY_EXISTS for a new child even though no child was created.
/// </summary>
internal static class ApplicationDataPaths
{
    internal static string AppRootDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), ToolboxBranding.ProductBranding.DataDirectoryName);

    internal static string EnsureAppDirectory(params string[] components)
    {
        var path = AppRootDirectory;
        foreach (var component in components)
        {
            if (string.IsNullOrWhiteSpace(component) || component is "." or ".." || component.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                throw new ArgumentException("应用数据子目录必须是单个有效目录名。", nameof(components));
            path = Path.Combine(path, component);
        }
        return EnsureDirectory(path);
    }

    internal static string EnsureDirectory(string requestedPath)
    {
        if (!Path.IsPathFullyQualified(requestedPath)) throw new ArgumentException("数据目录必须是绝对路径。", nameof(requestedPath));
        var path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(requestedPath));
        var ancestor = path;
        var missing = new Stack<string>();
        while (!Directory.Exists(ancestor))
        {
            // A file or dangling link is not a directory we may replace/create.
            if (File.Exists(ancestor) || new DirectoryInfo(ancestor).LinkTarget is not null)
                throw new IOException($"数据目录被文件或不可用链接占用：{ancestor}");
            var parent = Path.GetDirectoryName(ancestor);
            if (string.IsNullOrEmpty(parent)) throw new DirectoryNotFoundException($"数据目录的父路径不可用：{requestedPath}");
            missing.Push(Path.GetFileName(ancestor));
            ancestor = parent;
        }

        var physical = ResolveExistingDirectory(ancestor);
        while (missing.Count > 0) physical = Path.Combine(physical, missing.Pop());
        Directory.CreateDirectory(physical);
        if (!Directory.Exists(physical)) throw new IOException($"系统未实际创建数据目录：{physical}");
        return ResolveExistingDirectory(physical);
    }

    private static string ResolveExistingDirectory(string path)
    {
        // OPEN_EXISTING + BACKUP_SEMANTICS follows junctions in ANY ancestor;
        // no read of directory contents and no ACL, cache or link modification.
        using var handle = CreateFile(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (handle.IsInvalid) throw new IOException($"无法打开数据目录：{path}", new Win32Exception(Marshal.GetLastWin32Error()));
        var buffer = new StringBuilder(512);
        var length = GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Capacity, 0);
        if (length == 0) throw new IOException($"无法解析数据目录实际位置：{path}", new Win32Exception(Marshal.GetLastWin32Error()));
        if (length >= buffer.Capacity)
        {
            if (length > 32768) throw new IOException("数据目录路径过长。");
            buffer = new StringBuilder((int)length + 1);
            length = GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Capacity, 0);
            if (length == 0 || length >= buffer.Capacity) throw new IOException($"无法解析完整数据目录：{path}", new Win32Exception(Marshal.GetLastWin32Error()));
        }
        var resolved = buffer.ToString();
        if (resolved.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + resolved[8..];
        if (resolved.StartsWith(@"\\?\", StringComparison.Ordinal) && resolved.Length >= 7 && resolved[5] == ':') return resolved[4..];
        return resolved;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder path, uint capacity, uint flags);
}
