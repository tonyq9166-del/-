namespace OfflineCryptoTool;

using Microsoft.Web.WebView2.Core;
using System.Text.Json;

public partial class Form1
{
    private DesktopPreferenceStore? desktopPreferences;
    private string? desktopPreferenceBootstrapId;
    private readonly SemaphoreSlim desktopPreferenceMessageGate = new(1, 1);

    private async Task InstallDesktopPreferencesAsync(string installId)
    {
        IReadOnlyDictionary<string, string> values = new Dictionary<string, string>();
        try
        {
            desktopPreferences = new DesktopPreferenceStore(ApplicationDataPaths.EnsureAppDirectory("Preferences", installId));
            values = desktopPreferences.Read();
        }
        catch (Exception ex) { WriteStartupLog("UI preferences could not be read: " + ex); }
        // AddScript is awaited before either navigation route is chosen.
        desktopPreferenceBootstrapId = await webView.CoreWebView2.AddScriptToExecuteOnDocumentCreatedAsync(DesktopPreferenceStore.BootstrapScript(values));
        webView.CoreWebView2.WebMessageReceived += HandleDesktopPreferenceMessage;
    }

    private async void HandleDesktopPreferenceMessage(object? sender, CoreWebView2WebMessageReceivedEventArgs args)
    {
        if (!IsTrustedApplicationUri(args.Source) || IsDisposed || nativeBridgeClosing) return;
        string? id = null;
        try
        {
            var json = args.WebMessageAsJson;
            if (json.Length > DesktopPreferenceStore.MaxMessageCharacters) return;
            using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String || type.GetString() != DesktopPreferenceStore.SaveMessageType) return;
            if (root.TryGetProperty("id", out var idNode) && idNode.ValueKind == JsonValueKind.String) id = idNode.GetString();
            var request = DesktopPreferenceStore.ParseSaveRequest(json);
            id = request.Id;
            if (desktopPreferences is null) throw new IOException("界面配置目录不可用。");
            await desktopPreferenceMessageGate.WaitAsync();
            try
            {
                var values = desktopPreferences.Save(request.Values);
                // Reload/recovery in this host must also see the last saved
                // snapshot, rather than the values from its initial launch.
                try
                {
                    var nextId = await webView.CoreWebView2.AddScriptToExecuteOnDocumentCreatedAsync(DesktopPreferenceStore.BootstrapScript(values));
                    if (desktopPreferenceBootstrapId is not null) webView.CoreWebView2.RemoveScriptToExecuteOnDocumentCreated(desktopPreferenceBootstrapId);
                    desktopPreferenceBootstrapId = nextId;
                }
                catch (Exception ex)
                {
                    // The atomic file has already committed successfully. A
                    // closing renderer must not turn that durable write into a
                    // false failed-save acknowledgement.
                    WriteStartupLog("Saved UI preferences; reload snapshot update unavailable: " + ex);
                }
            }
            finally { desktopPreferenceMessageGate.Release(); }
            PostDesktopPreferenceReply(id, true);
        }
        catch (Exception ex)
        {
            WriteStartupLog("UI preferences could not be saved: " + ex);
            PostDesktopPreferenceReply(id, false);
        }
    }

    private void PostDesktopPreferenceReply(string? id, bool ok)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 128 || IsDisposed || webView.IsDisposed || nativeBridgeClosing || webView.CoreWebView2 is null) return;
        try
        {
            webView.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new {
                type = DesktopPreferenceStore.SavedMessageType, replyTo = id, ok,
                message = ok ? "界面配置已保存。" : "界面配置未能保存，请重试。",
            }));
        }
        catch (Exception ex)
        {
            // A closing renderer cannot receive a second failure reply either.
            // Keep the persisted outcome and prevent async-void error escape.
            WriteStartupLog("UI preference acknowledgement unavailable: " + ex);
        }
    }
}
