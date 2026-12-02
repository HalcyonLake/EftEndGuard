using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace EftEndGuard.Models;

/// <summary>
/// 配置模型（监听端口、接入模式、上游串联、DoH 解析、目标 Host、拦截 Path、倒计时、热键、开关等）。
/// 实现 INotifyPropertyChanged：界面每次编辑（TwoWay 绑定）都会触发变更通知，供 MainViewModel 自动保存到 app.config。
/// </summary>
public sealed class AppConfig : INotifyPropertyChanged
{
    private int _listenPort = 8008;
    private GuardMode _guardMode = GuardMode.CertificateLessLog;
    private int _logPollIntervalMs = 20;
    private int _logModeBufferMs = 60;
    private IngressMode _ingressMode = IngressMode.SystemProxy;
    private bool _autoChainUpstreamProxy = true;
    private string _customUpstreamProxy = string.Empty;
    private bool _enableSecureDns = true;
    private string _dohServerUrl = "https://223.5.5.5/dns-query";
    private bool _enableActiveLinkProbe = true;
    private string _transparentLoopbackIp = "127.0.55.1";

    private string _targetHost = "gw-pve*.escapefromtarkov, prod*.escapefromtarkov";
    private string _interceptPath = "/client/match/local/end";
    private int _countdownSeconds = 15;
    private InterceptDecision _timeoutAction = InterceptDecision.AllowUpload;
    private string _targetProcessName = "EscapeFromTarkov";
    private bool _autoStartProxy = false;
    private bool _playSoundOnIntercept = true;
    private int _maxLogEntries = 500;

    // 诊断开关：开启后把“非目标 Host”的流量也记录到监控列表（默认仅记录目标网关）。
    private bool _logAllTraffic = false;
    private string _allowHotkey = "F9";
    private string _rejectHotkey = "F10";
    private HotkeyTriggerMode _hotkeyTriggerMode = HotkeyTriggerMode.SinglePress;
    private int _holdDurationMs = 800;
    private int _inputArmDelayMs = 500;

    private bool _enableFirewallBlockOnReject = true;
    private string _firewallRuleName = "EftEndGuard_TempBlock";

    private string _rootCertificatePath = "";
    private string _rootCertificatePassword = "EftEndGuard";

    /// <summary>本地代理监听端口（系统代理将指向 127.0.0.1:此端口）。</summary>
    public int ListenPort { get => _listenPort; set => Set(ref _listenPort, value); }

    /// <summary>结算拦截工作模式：无证书日志模式（默认） / HTTPS 解密代理模式。</summary>
    public GuardMode GuardMode { get => _guardMode; set => Set(ref _guardMode, value); }

    /// <summary>无证书日志模式下轮询 backend 日志文件的间隔（毫秒，默认 20ms）。</summary>
    public int LogPollIntervalMs { get => _logPollIntervalMs; set => Set(ref _logPollIntervalMs, value); }

    /// <summary>无证书日志模式下对目标网关出站隧道的微缓冲时长（毫秒，默认 60ms，确保 20ms 日志监控零竞态）。</summary>
    public int LogModeBufferMs { get => _logModeBufferMs; set => Set(ref _logModeBufferMs, value); }

    /// <summary>本地流量接入模式（系统代理 / 双擎混合 / 仅 Hosts 透明回环）。</summary>
    public IngressMode IngressMode { get => _ingressMode; set => Set(ref _ingressMode, value); }

    /// <summary>自动识别并串联系统原有上游代理（如 Clash 7890），并在运行期实时守护系统代理不被抢占。</summary>
    public bool AutoChainUpstreamProxy { get => _autoChainUpstreamProxy; set => Set(ref _autoChainUpstreamProxy, value); }

    /// <summary>手动指定上游代理（如 127.0.0.1:7890 或 socks5://127.0.0.1:10808；留空则自动识别）。</summary>
    public string CustomUpstreamProxy { get => _customUpstreamProxy; set => Set(ref _customUpstreamProxy, value); }

    /// <summary>启用内置安全 DoH 解析与低延迟优选回源（解决进程模式掉加速/DNS污染，并防止 Hosts 透明模式自环）。</summary>
    public bool EnableSecureDns { get => _enableSecureDns; set => Set(ref _enableSecureDns, value); }

    /// <summary>主用 DoH 服务器地址（默认阿里公共 DoH 223.5.5.5，内置腾讯/Cloudflare 自动回退）。</summary>
    public string DohServerUrl { get => _dohServerUrl; set => Set(ref _dohServerUrl, value); }

    /// <summary>启用主动 TCP 链路探针：实时比对游戏公网连接与代理会话，一旦被加速器绕过立即告警。</summary>
    public bool EnableActiveLinkProbe { get => _enableActiveLinkProbe; set => Set(ref _enableActiveLinkProbe, value); }

    /// <summary>透明回环模式使用的专用本机回环别名 IP（须位于 127.0.0.0/8 网段，默认 127.0.55.1，避开 127.0.0.1 端口占用）。</summary>
    public string TransparentLoopbackIp { get => _transparentLoopbackIp; set => Set(ref _transparentLoopbackIp, value); }

    /// <summary>仅对该主机名开启 SSL 解密，其余流量直接透传。</summary>
    public string TargetHost { get => _targetHost; set => Set(ref _targetHost, value); }

    /// <summary>触发挂起确认的请求路径（默认战局结算接口）。</summary>
    public string InterceptPath { get => _interceptPath; set => Set(ref _interceptPath, value); }

    /// <summary>确认弹窗倒计时秒数。</summary>
    public int CountdownSeconds { get => _countdownSeconds; set => Set(ref _countdownSeconds, value); }

    /// <summary>倒计时超时后的默认动作。</summary>
    public InterceptDecision TimeoutAction { get => _timeoutAction; set => Set(ref _timeoutAction, value); }

    /// <summary>需要强杀的目标进程名（不含路径，含 .exe 亦可）。</summary>
    public string TargetProcessName { get => _targetProcessName; set => Set(ref _targetProcessName, value); }

    /// <summary>是否在程序启动时自动开启代理。</summary>
    public bool AutoStartProxy { get => _autoStartProxy; set => Set(ref _autoStartProxy, value); }

    /// <summary>是否在捕获结算请求时播放提示音。</summary>
    public bool PlaySoundOnIntercept { get => _playSoundOnIntercept; set => Set(ref _playSoundOnIntercept, value); }

    /// <summary>主界面最多保留的日志条数。</summary>
    public int MaxLogEntries { get => _maxLogEntries; set => Set(ref _maxLogEntries, value); }

    /// <summary>
    /// 诊断开关：开启后把经过代理的“所有”请求（含非目标 Host）都记录到监控列表，
    /// 用于排查“加速器/系统代理是否真的把流量导入了本工具”。默认关闭（仅记录目标网关）。
    /// </summary>
    public bool LogAllTraffic { get => _logAllTraffic; set => Set(ref _logAllTraffic, value); }

    // ---------------- 确认热键 ----------------
    /// <summary>“允许上传”全局热键（仅弹窗挂起期间生效）。</summary>
    public string AllowHotkey { get => _allowHotkey; set => Set(ref _allowHotkey, value); }

    /// <summary>“拒绝/强杀”全局热键（仅弹窗挂起期间生效）。</summary>
    public string RejectHotkey { get => _rejectHotkey; set => Set(ref _rejectHotkey, value); }

    /// <summary>触发模式：单击即触发 / 长按触发。</summary>
    public HotkeyTriggerMode HotkeyTriggerMode { get => _hotkeyTriggerMode; set => Set(ref _hotkeyTriggerMode, value); }

    /// <summary>长按模式下的按住时长（毫秒）。</summary>
    public int HoldDurationMs { get => _holdDurationMs; set => Set(ref _holdDurationMs, value); }

    /// <summary>防抖静默期（毫秒）：弹窗出现后此期间内忽略 F9/F10，防止结算黑屏瞬间玩家激动乱按误触发。</summary>
    public int InputArmDelayMs { get => _inputArmDelayMs; set => Set(ref _inputArmDelayMs, value); }

    // ---------------- 拒绝断网双保险 ----------------
    /// <summary>拒绝时是否额外添加临时防火墙出站阻断规则（毫秒级，冷却后自动删除）。</summary>
    public bool EnableFirewallBlockOnReject { get => _enableFirewallBlockOnReject; set => Set(ref _enableFirewallBlockOnReject, value); }

    /// <summary>防火墙临时规则名称前缀（同时用于退出时清理残留）。</summary>
    public string FirewallRuleName { get => _firewallRuleName; set => Set(ref _firewallRuleName, value); }

    // ---------------- 证书 ----------------
    /// <summary>代理桩根证书的保存路径（pfx）。</summary>
    public string RootCertificatePath { get => _rootCertificatePath; set => Set(ref _rootCertificatePath, value); }

    /// <summary>代理桩根证书口令。</summary>
    public string RootCertificatePassword { get => _rootCertificatePassword; set => Set(ref _rootCertificatePassword, value); }

    public AppConfig Clone() => (AppConfig)MemberwiseClone();

    /// <summary>简单合法性校验。</summary>
    public string? Validate()
    {
        if (ListenPort is < 1 or > 65535) return "监听端口必须在 1-65535 之间。";
        if (LogPollIntervalMs is < 10 or > 100) return "日志轮询间隔必须在 10-100 ms 之间。";
        if (LogModeBufferMs is < 0 or > 300) return "日志模式微缓冲必须在 0-300 ms 之间。";
        var hostTokens = ParseTargetHostTokens(TargetHost);
        if (hostTokens.Length == 0) return "目标 Host 不能为空。";
        foreach (var token in hostTokens)
        {
            if (token.Replace("*", "").Replace(".", "").Length == 0)
                return "目标 Host 通配范围过大，请指定具体的域名规则（如 gw-pve*.escapefromtarkov）。";
        }
        var trimmedPath = InterceptPath?.Trim();
        if (string.IsNullOrWhiteSpace(trimmedPath)) return "拦截 Path 不能为空。";
        if (!trimmedPath.StartsWith('/')) return "拦截 Path 必须以 / 开头。";
        if (CountdownSeconds is < 5 or > 30) return "倒计时秒数必须在 5-30 之间。";
        if (string.IsNullOrWhiteSpace(TargetProcessName)) return "目标进程名不能为空。";
        if (HoldDurationMs is < 100 or > 5000) return "长按毫秒数必须在 100-5000 之间。";
        if (string.IsNullOrWhiteSpace(AllowHotkey)) return "允许热键不能为空。";
        if (string.IsNullOrWhiteSpace(RejectHotkey)) return "拒绝热键不能为空。";
        if (string.Equals(AllowHotkey, RejectHotkey, StringComparison.OrdinalIgnoreCase))
            return "允许热键与拒绝热键不能相同。";
        if (EnableFirewallBlockOnReject && string.IsNullOrWhiteSpace(FirewallRuleName))
            return "启用防火墙阻断时，规则名不能为空。";

        if (!string.IsNullOrWhiteSpace(TransparentLoopbackIp))
        {
            if (!IPAddress.TryParse(TransparentLoopbackIp.Trim(), out var loopIp) || !IPAddress.IsLoopback(loopIp))
                return "透明回环 IP 必须是合法的 127.x.x.x 本机回环地址（如 127.0.55.1）。";
        }

        if (!string.IsNullOrWhiteSpace(CustomUpstreamProxy))
        {
            if (!Services.UpstreamProxyParser.TryParse(CustomUpstreamProxy, ListenPort, out _))
                return "手动上游代理格式无效（示例：127.0.0.1:7890 或 socks5://127.0.0.1:10808，且不能指向本工具监听端口）。";
        }

        return null;
    }

    /// <summary>
    /// 判断请求 Host 或 TLS SNI 域名是否命中目标解密规则。
    /// 支持：
    /// 1) 无顶级域名后缀匹配（如 gw-pve.escapefromtarkov 自动匹配 .com / .ru / .net 等任意后缀）；
    /// 2) 网关分片自动兼容（如配置 gw-pve.escapefromtarkov 自动兼容 gw-pve-01.escapefromtarkov.com）；
    /// 3) * 通配符（同样兼容省略顶级域名后缀）与逗号/分号分隔多域名。
    /// </summary>
    public bool MatchesTargetHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;

        var normalizedHost = StripHostPort(host).TrimEnd('.');
        if (normalizedHost.Length == 0) return false;

        // 纯 IP 字面量不按通配域名误判（除非用户显式在 TargetHost 中配置了该 IP）
        bool isIpHost = IPAddress.TryParse(normalizedHost, out _);

        foreach (var rawToken in ParseTargetHostTokens(TargetHost))
        {
            var cleanToken = rawToken.Trim().TrimEnd('.');
            if (cleanToken.Length == 0) continue;

            if (isIpHost)
            {
                if (normalizedHost.Equals(cleanToken, StringComparison.OrdinalIgnoreCase))
                    return true;
                continue;
            }

            if (cleanToken.Contains('*'))
            {
                // 允许省略顶级域名后缀（例如 gw-pve*.escapefromtarkov 自动兼容 .com / .ru 等后缀）
                var regexCore = Regex.Escape(cleanToken).Replace("\\*", "[a-z0-9.-]*");
                var pattern = "^" + regexCore + @"(\.[a-z0-9-]+)*$";
                if (Regex.IsMatch(normalizedHost, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                    return true;
            }
            else
            {
                if (normalizedHost.Equals(cleanToken, StringComparison.OrdinalIgnoreCase)
                    || normalizedHost.EndsWith("." + cleanToken, StringComparison.OrdinalIgnoreCase)
                    || normalizedHost.StartsWith(cleanToken + ".", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                // 自动兼容网关编号分片：例如 gw-pve.escapefromtarkov 兼容 gw-pve-01.escapefromtarkov.com
                int dotIdx = cleanToken.IndexOf('.');
                if (dotIdx > 0 && dotIdx < cleanToken.Length - 1)
                {
                    var firstLabel = Regex.Escape(cleanToken[..dotIdx]);
                    var restLabels = Regex.Escape(cleanToken[(dotIdx + 1)..]);
                    var shardPattern = $"^{firstLabel}(-[a-z0-9]+)*\\.{restLabels}(\\.[a-z0-9-]+)*$";
                    if (Regex.IsMatch(normalizedHost, shardPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                        return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// 提取用于 Hosts 透明回环写入的「BSG 会话出口统一域名组」。
    ///
    /// 关键原理（解决开加速器后“授权错误”）：
    /// 塔科夫服务端强制校验登录会话（PHPSESSID / 启动 Token）的源公网 IP 一致性：
    /// 若启动器（launcher / profile.tarkov）或 gw-pvp 走了加速器海外节点 IP，而 gw-pve 走了本工具本地出口 IP，
    /// 两端出口 IP 不一致会立即触发 BSG 230/206「授权错误」。
    /// 因此透明模式下需将 BSG 鉴权与关联网关一并引入 127.0.55.1:443（非目标域名保持 DecryptSsl=false 纯 TLS 透传，不解密），
    /// 确保整个塔科夫会话族 100% 走同一公网出口 IP，同时完全不影响浏览器/Steam 等其他软件。
    /// </summary>
    public IReadOnlyList<string> GetHostsUnifiedSessionDomains()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            // 目标业务网关（开启解密以观测结算包）
            "gw-pve.escapefromtarkov.com",
            "gw-pve.escapefromtarkov.ru",
            "prod.escapefromtarkov.com",
            "prod.escapefromtarkov.ru",

            // BSG 鉴权与同会话关联网关（在透明端点中保持 DecryptSsl=false 纯透传，仅统一出口 IP 防授权错误）
            "launcher.escapefromtarkov.com",
            "launcher.escapefromtarkov.ru",
            "gw-pvp.escapefromtarkov.com",
            "gw-pvp.escapefromtarkov.ru",
            "profile.tarkov.com",
            "auth.escapefromtarkov.com",
            "www.escapefromtarkov.com",
            "escapefromtarkov.com",
            "ragfair.escapefromtarkov.com",
            "trading.escapefromtarkov.com"
        };

        var commonTlds = new[] { "com", "ru", "net" };
        foreach (var rawToken in ParseTargetHostTokens(TargetHost))
        {
            var clean = rawToken.Trim().TrimEnd('.').Replace("*", "");
            if (string.IsNullOrWhiteSpace(clean) || IPAddress.TryParse(clean, out _))
                continue;

            if (clean.EndsWith(".com", StringComparison.OrdinalIgnoreCase)
                || clean.EndsWith(".ru", StringComparison.OrdinalIgnoreCase)
                || clean.EndsWith(".net", StringComparison.OrdinalIgnoreCase)
                || clean.EndsWith(".org", StringComparison.OrdinalIgnoreCase))
            {
                set.Add(clean);
            }
            else
            {
                foreach (var tld in commonTlds)
                    set.Add($"{clean}.{tld}");
            }
        }

        return new List<string>(set);
    }

    /// <summary>
    /// 判断请求路径是否命中拦截 Path（支持完整 URL 或相对路径，忽略域名/顶级域名差异，兼容 ?retry=1 等查询参数）。
    /// 支持多个 Path 以逗号或分号分隔。
    /// </summary>
    public bool MatchesInterceptPath(string? pathOrUrl)
    {
        if (string.IsNullOrWhiteSpace(pathOrUrl)) return false;

        var tokens = ParseTargetHostTokens(InterceptPath);
        if (tokens.Length == 0) return false;

        string path = pathOrUrl.Trim();
        if (Uri.TryCreate(path, UriKind.Absolute, out var absUri))
        {
            path = absUri.AbsolutePath;
        }
        else
        {
            int q = path.IndexOfAny(new[] { '?', '#' });
            if (q >= 0) path = path[..q];
        }

        foreach (var token in tokens)
        {
            if (path.Contains(token, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    public static string StripHostPort(string? rawHost)
    {
        if (string.IsNullOrWhiteSpace(rawHost)) return string.Empty;
        var normalizedHost = rawHost.Trim();
        if (normalizedHost.StartsWith('[') && normalizedHost.Contains(']'))
        {
            int closeBracket = normalizedHost.IndexOf(']');
            return normalizedHost[1..closeBracket];
        }
        int colon = normalizedHost.LastIndexOf(':');
        if (colon > 0 && normalizedHost.IndexOf(':') == colon)
            normalizedHost = normalizedHost[..colon];
        return normalizedHost;
    }

    private static string[] ParseTargetHostTokens(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return Array.Empty<string>();
        return raw.Split(new[] { ',', ';', ' ', '\t', '\r', '\n' },
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    /// <summary>规范化：去掉进程名可能的 .exe 后缀。</summary>
    public string NormalizedProcessName =>
        TargetProcessName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? TargetProcessName[..^4]
            : TargetProcessName;

    // ---------------- INotifyPropertyChanged ----------------
    public event PropertyChangedEventHandler? PropertyChanged;

    private void Set<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}
