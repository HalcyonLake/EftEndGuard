using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace EftEndGuard.Services;

/// <summary>
/// 系统代理防残留保护 + 上游代理自动识别 + 运行期实时自愈守护（最高优先级）。
///
/// 核心职责：
/// 1) 启动时快照当前 WinINet 代理配置（涵盖 LAN、PPPoE 拨号及 VPN/虚拟宽带连接）；
///    若快照到其他存活代理（如 Clash 127.0.0.1:7890），提取为 <see cref="DetectedUpstreamProxy"/> 供引擎自动串联；
///    若快照到历史崩溃残留的死端口或自身端口，自动净化为直连，防止退出还原后断网。
/// 2) 运行期监听网卡变更与注册表代理状态：
///    - 加速器后启动创建新 VPN/RAS 虚拟连接时，自动补写代理；
///    - 外部代理软件中途覆盖系统代理时，自动吸收新上游并重绑自身端口（内置防死循环限流保护）。
/// 3) 正常退出 / 异常崩溃 / 手动清理时幂等还原系统代理，并联动清理 Hosts 映射与临时防火墙规则。
/// </summary>
public sealed class SystemProxyGuard : IDisposable
{
    // --------------------------- WinINet P/Invoke ---------------------------
    private const int INTERNET_OPTION_PER_CONNECTION_OPTION = 75;
    private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
    private const int INTERNET_OPTION_REFRESH = 37;

    private const int INTERNET_PER_CONN_FLAGS = 1;
    private const int INTERNET_PER_CONN_PROXY_SERVER = 2;
    private const int INTERNET_PER_CONN_PROXY_BYPASS = 3;
    private const int INTERNET_PER_CONN_AUTOCONFIG_URL = 4;

    private const int PROXY_TYPE_DIRECT = 0x00000001;
    private const int PROXY_TYPE_PROXY = 0x00000002;
    private const int PROXY_TYPE_AUTO_PROXY_URL = 0x00000004;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct INTERNET_PER_CONN_OPTION_LIST
    {
        public int dwSize;
        public IntPtr pszConnection;
        public int dwOptionCount;
        public int dwOptionError;
        public IntPtr pOptions;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct INTERNET_PER_CONN_OPTION
    {
        public int dwOption;
        public INTERNET_PER_CONN_OPTION_VALUE Value;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct INTERNET_PER_CONN_OPTION_VALUE
    {
        [FieldOffset(0)] public int dwValue;
        [FieldOffset(0)] public IntPtr pszValue;
        [FieldOffset(0)] public System.Runtime.InteropServices.ComTypes.FILETIME ftValue;
    }

    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, ref INTERNET_PER_CONN_OPTION_LIST lpBuffer, ref int lpdwBufferLength);

    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    // ------------------------------ 状态 ------------------------------
    private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string ConnectionsRegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";

    private ProxySnapshot? _snapshot;
    private readonly Dictionary<string, byte[]?> _connectionSnapshots = new(StringComparer.OrdinalIgnoreCase);

    private FirewallManager? _firewall;
    private HostsRedirectGuard? _hostsGuard;
    private bool _installed;
    private readonly object _gate = new();
    private bool _disposed;

    // 实时自愈守护状态
    private System.Threading.Timer? _healTimer;
    private int _activeSelfPort;
    private bool _autoChainEnabled;
    private Action<string>? _logCallback;
    private readonly Queue<long> _reassertTimestamps = new();
    private bool _fightYielded;

    /// <summary>从系统原有代理配置中识别到的可用上游代理（用于自动代理链串联）。</summary>
    public UpstreamProxySpec? DetectedUpstreamProxy { get; private set; }

    /// <summary>运行期检测到外部上游代理变更时触发。</summary>
    public event EventHandler<UpstreamProxySpec?>? UpstreamProxyChanged;

    // ------------------------------ 公共 API ------------------------------

    /// <summary>
    /// 启动代理前调用：快照当前系统代理（含 LAN 及所有拨号/VPN 连接），并探测可用的原有上游代理。
    /// </summary>
    public void CaptureSnapshot(int selfListenPort = 0, Action<string>? log = null)
    {
        lock (_gate)
        {
            var rawSnap = ReadCurrentSnapshot();
            UpstreamProxySpec? detected = null;

            if (rawSnap.ProxyEnable == 1 && !string.IsNullOrWhiteSpace(rawSnap.ProxyServer))
            {
                if (selfListenPort > 0 && UpstreamProxyParser.IsSelfProxy(rawSnap.ProxyServer, selfListenPort))
                {
                    // 上一次异常断电/强杀残留的本工具自身端口：净化为直连，防止停止代理时还原成死端口
                    log?.Invoke($"检测到上次残留的本机代理 ({rawSnap.ProxyServer})，快照已自动净化为直连。");
                    rawSnap = new ProxySnapshot { ProxyEnable = 0 };
                }
                else if (UpstreamProxyParser.TryParse(rawSnap.ProxyServer, selfListenPort, out var candidate) && candidate is not null)
                {
                    if (UpstreamProxyParser.IsReachable(candidate, 200))
                    {
                        detected = candidate;
                        log?.Invoke($"已识别系统原有存活代理：{candidate.DisplayText}（支持自动串联）");
                    }
                    else
                    {
                        log?.Invoke($"检测到系统残留的不可达代理 ({rawSnap.ProxyServer})，已忽略并净化快照。");
                        rawSnap = new ProxySnapshot { ProxyEnable = 0 };
                    }
                }
            }

            _snapshot = rawSnap;
            DetectedUpstreamProxy = detected;
            _connectionSnapshots.Clear();

            // 快照所有拨号与虚拟宽带连接
            var names = GetAllConnectionNames();
            try
            {
                using var connKey = Registry.CurrentUser.OpenSubKey(ConnectionsRegPath, writable: false);
                foreach (var name in names)
                {
                    byte[]? blob = connKey?.GetValue(name) as byte[];
                    // 若连接快照中也残留了自身端口，同样净化为 null（还原时恢复直连）
                    if (blob is not null && selfListenPort > 0)
                    {
                        ParseBlob(blob, out _, out string connProxy, out _, out _);
                        if (UpstreamProxyParser.IsSelfProxy(connProxy, selfListenPort))
                            blob = null;
                    }
                    _connectionSnapshots[name] = blob;
                }
            }
            catch (Exception ex)
            {
                Trace.WriteLine("[SystemProxyGuard] Capture connection snapshots failed: " + ex);
            }
        }
    }

    /// <summary>标记系统代理已被本程序接管，Dispose/崩溃时会触发还原。</summary>
    public void MarkInstalled() => _installed = true;

    /// <summary>注册防火墙管理器，退出/崩溃兜底时一并清理临时阻断规则。</summary>
    public void AttachFirewallManager(FirewallManager firewall) => _firewall = firewall;

    /// <summary>注册 Hosts 透明守卫，退出/崩溃兜底时一并清理临时 Hosts 映射。</summary>
    public void AttachHostsGuard(HostsRedirectGuard hostsGuard) => _hostsGuard = hostsGuard;

    /// <summary>
    /// 主动把系统代理设置为指定的本地代理（包含 LAN、拨号上网及虚拟宽带/VPN 连接）。
    /// </summary>
    public bool SetProxy(string host, int port)
    {
        lock (_gate)
        {
            var proxyServer = $"{host}:{port}";
            var snap = new ProxySnapshot
            {
                ProxyEnable = 1,
                ProxyServer = proxyServer,
                ProxyOverride = "<-loopback>;localhost;127.*;*.local;<local>;10.*;172.16.*;192.168.*",
                AutoConfigUrl = string.Empty,
            };

            try
            {
                RestoreViaWinInet(snap, connectionName: null);
                RestoreViaRegistry(snap);

                var connectionNames = GetAllConnectionNames();
                foreach (var connName in connectionNames)
                {
                    if (!_connectionSnapshots.ContainsKey(connName))
                    {
                        // 记录运行期间新出现的虚拟连接原始状态
                        try
                        {
                            using var ck = Registry.CurrentUser.OpenSubKey(ConnectionsRegPath, writable: false);
                            _connectionSnapshots[connName] = ck?.GetValue(connName) as byte[];
                        }
                        catch { _connectionSnapshots[connName] = null; }
                    }
                    SetConnectionProxy(connName, proxyServer, "<-loopback>");
                }

                NotifySettingsChanged();
            }
            catch (Exception ex)
            {
                Trace.WriteLine("[SystemProxyGuard] SetProxy failed: " + ex);
                return false;
            }

            var current = ReadCurrentSnapshot();
            bool ok = current.ProxyEnable == 1
                      && string.Equals(current.ProxyServer, proxyServer, StringComparison.OrdinalIgnoreCase);
            return ok;
        }
    }

    /// <summary>
    /// 启动运行期自愈守护：监听新虚拟网卡/VPN 上线与外部软件抢占系统代理。
    /// </summary>
    public void StartWatching(int selfListenPort, bool autoChainUpstream, Action<string>? logCallback = null)
    {
        StopWatching();

        lock (_gate)
        {
            _activeSelfPort = selfListenPort;
            _autoChainEnabled = autoChainUpstream;
            _logCallback = logCallback;
            _reassertTimestamps.Clear();
            _fightYielded = false;

            NetworkChange.NetworkAddressChanged += OnNetworkChanged;
            NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
            _healTimer = new System.Threading.Timer(OnSelfHealTick, null, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));
        }
    }

    /// <summary>停止运行期自愈守护。</summary>
    public void StopWatching()
    {
        lock (_gate)
        {
            NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
            NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
            try { _healTimer?.Dispose(); } catch { }
            _healTimer = null;
        }
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => TriggerHealCheck();
    private void OnNetworkChanged(object? sender, EventArgs e) => TriggerHealCheck();

    private void TriggerHealCheck()
    {
        ThreadPool.QueueUserWorkItem(_ => OnSelfHealTick(null));
    }

    private void OnSelfHealTick(object? state)
    {
        UpstreamProxySpec? notifyNewUpstream = null;
        bool shouldNotify = false;

        lock (_gate)
        {
            if (!_installed || _activeSelfPort <= 0 || _disposed)
                return;

            var expectedProxy = $"127.0.0.1:{_activeSelfPort}";

            // 1. 检查是否有新上线的拨号/VPN/加速器虚拟宽带连接（解决“先开本工具、后开加速器路由”漏挂代理问题）
            var allConns = GetAllConnectionNames();
            foreach (var conn in allConns)
            {
                if (!_connectionSnapshots.ContainsKey(conn))
                {
                    try
                    {
                        using var ck = Registry.CurrentUser.OpenSubKey(ConnectionsRegPath, writable: false);
                        _connectionSnapshots[conn] = ck?.GetValue(conn) as byte[];
                    }
                    catch { _connectionSnapshots[conn] = null; }

                    SetConnectionProxy(conn, expectedProxy, "<-loopback>");
                    NotifySettingsChanged();
                    _logCallback?.Invoke($"[自愈] 检测到新虚拟连接 '{conn}' 上线，已自动同步本地代理。");
                }
            }

            // 2. 检查默认系统代理是否被外部代理软件/加速器覆盖
            var current = ReadCurrentSnapshot();
            bool intact = current.ProxyEnable == 1
                          && string.Equals(current.ProxyServer, expectedProxy, StringComparison.OrdinalIgnoreCase);
            if (intact || _fightYielded)
                return;

            // 若外部程序写入了另一个存活的代理地址（如用户中途打开了 Clash 系统代理 127.0.0.1:7890）
            if (_autoChainEnabled
                && current.ProxyEnable == 1
                && UpstreamProxyParser.TryParse(current.ProxyServer, _activeSelfPort, out var extSpec)
                && extSpec is not null
                && UpstreamProxyParser.IsReachable(extSpec, 150))
            {
                _snapshot = current; // 退出时还原回该代理
                if (DetectedUpstreamProxy != extSpec)
                {
                    DetectedUpstreamProxy = extSpec;
                    notifyNewUpstream = extSpec;
                    shouldNotify = true;
                    _logCallback?.Invoke($"[自愈] 检测到外部代理接管 ({extSpec.DisplayText})，已自动吸收为上游代理并重绑守卫端口。");
                }
            }
            else if (current.ProxyEnable == 0 && DetectedUpstreamProxy is not null)
            {
                // 外部代理被用户关闭（切回直连）：若原上游端口已关闭，则解除上游串联切回直连/DoH
                if (!UpstreamProxyParser.IsReachable(DetectedUpstreamProxy, 150))
                {
                    _snapshot = new ProxySnapshot { ProxyEnable = 0 };
                    DetectedUpstreamProxy = null;
                    notifyNewUpstream = null;
                    shouldNotify = true;
                    _logCallback?.Invoke("[自愈] 检测到原上游代理已下线，已自动切换为安全直连回源。");
                }
            }

            // 防抢占死循环保护：10 秒内最多自动重绑 4 次，若某安全软件强锁注册表则退避并提示切换透明模式
            var now = Environment.TickCount64;
            while (_reassertTimestamps.Count > 0 && now - _reassertTimestamps.Peek() > 10_000)
                _reassertTimestamps.Dequeue();

            if (_reassertTimestamps.Count >= 4)
            {
                _fightYielded = true;
                _logCallback?.Invoke("[告警] 检测到外部软件持续强行锁定/篡改系统代理！已停止争抢，建议将接入模式切换为「双擎混合」或「仅 Hosts 透明回环」。");
                return;
            }

            _reassertTimestamps.Enqueue(now);
            SetProxy("127.0.0.1", _activeSelfPort);
        }

        if (shouldNotify)
        {
            try { UpstreamProxyChanged?.Invoke(this, notifyNewUpstream); }
            catch { }
        }
    }

    /// <summary>还原系统代理到启动时的快照（幂等，涵盖 LAN、拨号/VPN、Hosts 映射及临时防火墙规则）。</summary>
    public bool Restore()
    {
        StopWatching();

        lock (_gate)
        {
            bool ok = true;
            if (_snapshot is not null || _connectionSnapshots.Count > 0)
            {
                try
                {
                    if (_snapshot is not null)
                    {
                        // 还原前最后校验一次：绝不把自身残留端口写回系统代理
                        var snapToRestore = _snapshot;
                        if (_activeSelfPort > 0 && UpstreamProxyParser.IsSelfProxy(snapToRestore.ProxyServer, _activeSelfPort))
                            snapToRestore = new ProxySnapshot { ProxyEnable = 0 };

                        ok = RestoreViaWinInet(snapToRestore, connectionName: null) & RestoreViaRegistry(snapToRestore);
                    }

                    using var connKey = Registry.CurrentUser.OpenSubKey(ConnectionsRegPath, writable: true);
                    foreach (var kvp in _connectionSnapshots)
                    {
                        var connName = kvp.Key;
                        var origBlob = kvp.Value;

                        try
                        {
                            if (origBlob is not null)
                            {
                                connKey?.SetValue(connName, origBlob, RegistryValueKind.Binary);
                                ParseBlob(origBlob, out int flags, out string origProxy, out string origBypass, out string origPac);
                                var connSnap = new ProxySnapshot
                                {
                                    ProxyEnable = (flags & PROXY_TYPE_PROXY) != 0 ? 1 : 0,
                                    ProxyServer = origProxy,
                                    ProxyOverride = origBypass,
                                    AutoConfigUrl = origPac
                                };
                                RestoreViaWinInet(connSnap, connName);
                            }
                            else
                            {
                                byte[] directBlob = BuildConnectionBlob(flags: PROXY_TYPE_DIRECT, string.Empty, string.Empty, string.Empty);
                                connKey?.SetValue(connName, directBlob, RegistryValueKind.Binary);
                                var connSnap = new ProxySnapshot { ProxyEnable = 0 };
                                RestoreViaWinInet(connSnap, connName);
                            }
                        }
                        catch (Exception ex)
                        {
                            Trace.WriteLine($"[SystemProxyGuard] Restore connection '{connName}' failed: {ex}");
                        }
                    }

                    NotifySettingsChanged();
                }
                catch (Exception ex)
                {
                    Trace.WriteLine("[SystemProxyGuard] Restore failed: " + ex);
                    try { if (_snapshot is not null) ok = RestoreViaRegistry(_snapshot); }
                    catch { ok = false; }
                }
            }

            _installed = false;

            // 联动兜底清理：Hosts 映射与防火墙临时规则
            try { _hostsGuard?.Cleanup(); }
            catch (Exception ex) { Trace.WriteLine("[SystemProxyGuard] Hosts cleanup failed: " + ex); }

            try { _firewall?.RemoveAll(); }
            catch (Exception ex) { Trace.WriteLine("[SystemProxyGuard] Firewall cleanup failed: " + ex); }

            return ok;
        }
    }

    /// <summary>强制清除任何指向本机 127.0.0.1 的代理及残留 Hosts/防火墙规则（用于手动兜底清理按钮）。</summary>
    public void ForceClearLoopback()
    {
        StopWatching();

        lock (_gate)
        {
            var snap = _snapshot ?? new ProxySnapshot
            {
                ProxyEnable = 0,
                ProxyServer = string.Empty,
                ProxyOverride = string.Empty,
            };
            if (snap.ProxyServer.Contains("127.0.0.1", StringComparison.OrdinalIgnoreCase)
                || snap.ProxyServer.Contains("localhost", StringComparison.OrdinalIgnoreCase))
            {
                snap = new ProxySnapshot { ProxyEnable = 0, ProxyServer = string.Empty, ProxyOverride = string.Empty };
            }
            RestoreViaWinInet(snap, connectionName: null);
            RestoreViaRegistry(snap);

            try
            {
                using var connKey = Registry.CurrentUser.OpenSubKey(ConnectionsRegPath, writable: true);
                if (connKey is not null)
                {
                    foreach (var name in connKey.GetValueNames())
                    {
                        if (connKey.GetValue(name) is byte[] blob)
                        {
                            ParseBlob(blob, out _, out string proxy, out _, out string pac);
                            if (proxy.Contains("127.0.0.1", StringComparison.OrdinalIgnoreCase))
                            {
                                byte[] direct = BuildConnectionBlob(flags: PROXY_TYPE_DIRECT, string.Empty, string.Empty, pac);
                                connKey.SetValue(name, direct, RegistryValueKind.Binary);
                                var directSnap = new ProxySnapshot { ProxyEnable = 0, AutoConfigUrl = pac };
                                RestoreViaWinInet(directSnap, name);
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Trace.WriteLine("[SystemProxyGuard] ForceClearLoopback connections failed: " + ex);
            }

            NotifySettingsChanged();

            try { _hostsGuard?.Cleanup(); } catch { }
            try { _firewall?.RemoveAll(); } catch { }
        }
    }

    private static void SetConnectionProxy(string connName, string proxyServer, string bypass)
    {
        try
        {
            var snap = new ProxySnapshot
            {
                ProxyEnable = 1,
                ProxyServer = proxyServer,
                ProxyOverride = bypass,
                AutoConfigUrl = string.Empty
            };
            RestoreViaWinInet(snap, connName);

            using var key = Registry.CurrentUser.OpenSubKey(ConnectionsRegPath, writable: true)
                            ?? Registry.CurrentUser.CreateSubKey(ConnectionsRegPath);

            int counter = 1;
            if (key.GetValue(connName) is byte[] existing && existing.Length >= 8)
            {
                counter = BitConverter.ToInt32(existing, 4) + 1;
            }

            byte[] blob = BuildConnectionBlob(
                flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
                proxyServer: proxyServer,
                bypass: bypass,
                autoConfigUrl: string.Empty,
                counter: counter);

            key.SetValue(connName, blob, RegistryValueKind.Binary);
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"[SystemProxyGuard] SetConnectionProxy for '{connName}' failed: {ex}");
        }
    }

    private static HashSet<string> GetAllConnectionNames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(ConnectionsRegPath, writable: false);
            if (key is not null)
            {
                foreach (var valName in key.GetValueNames())
                {
                    if (string.Equals(valName, "DefaultConnectionSettings", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(valName, "SavedLegacySettings", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    if (!string.IsNullOrWhiteSpace(valName))
                        names.Add(valName);
                }
            }
        }
        catch { }

        try
        {
            foreach (var entry in RasHelper.GetAllEntries())
            {
                if (!string.IsNullOrWhiteSpace(entry))
                    names.Add(entry);
            }
        }
        catch { }

        try
        {
            foreach (var active in RasHelper.GetActiveConnections())
            {
                if (!string.IsNullOrWhiteSpace(active))
                    names.Add(active);
            }
        }
        catch { }

        return names;
    }

    private static byte[] BuildConnectionBlob(int flags, string proxyServer, string bypass, string autoConfigUrl, int counter = 1)
    {
        var proxyBytes = Encoding.ASCII.GetBytes(proxyServer ?? string.Empty);
        var bypassBytes = Encoding.ASCII.GetBytes(bypass ?? string.Empty);
        var pacBytes = Encoding.ASCII.GetBytes(autoConfigUrl ?? string.Empty);

        using var ms = new MemoryStream();
        using var writer = new BinaryWriter(ms);

        writer.Write(0x46);
        writer.Write(counter);
        writer.Write(flags);

        writer.Write(proxyBytes.Length);
        if (proxyBytes.Length > 0) writer.Write(proxyBytes);

        writer.Write(bypassBytes.Length);
        if (bypassBytes.Length > 0) writer.Write(bypassBytes);

        writer.Write(pacBytes.Length);
        if (pacBytes.Length > 0) writer.Write(pacBytes);

        writer.Write(new byte[32]);
        return ms.ToArray();
    }

    private static void ParseBlob(byte[]? bytes, out int flags, out string proxy, out string bypass, out string pac)
    {
        flags = 0;
        proxy = string.Empty;
        bypass = string.Empty;
        pac = string.Empty;

        if (bytes == null || bytes.Length < 16) return;

        try
        {
            using var ms = new MemoryStream(bytes);
            using var reader = new BinaryReader(ms);

            _ = reader.ReadInt32();
            _ = reader.ReadInt32();
            flags = reader.ReadInt32();

            int proxyLen = reader.ReadInt32();
            if (proxyLen > 0 && proxyLen <= ms.Length - ms.Position)
                proxy = Encoding.ASCII.GetString(reader.ReadBytes(proxyLen));

            if (ms.Position + 4 <= ms.Length)
            {
                int bypassLen = reader.ReadInt32();
                if (bypassLen > 0 && bypassLen <= ms.Length - ms.Position)
                    bypass = Encoding.ASCII.GetString(reader.ReadBytes(bypassLen));
            }

            if (ms.Position + 4 <= ms.Length)
            {
                int pacLen = reader.ReadInt32();
                if (pacLen > 0 && pacLen <= ms.Length - ms.Position)
                    pac = Encoding.ASCII.GetString(reader.ReadBytes(pacLen));
            }
        }
        catch { }
    }

    private static bool IsValidProxyServer(string? value)
    {
        return UpstreamProxyParser.TryParse(value, 0, out _);
    }

    private static ProxySnapshot ReadCurrentSnapshot()
    {
        var snap = new ProxySnapshot();
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: false);
            if (key is not null)
            {
                snap.ProxyEnable = Convert.ToInt32(key.GetValue("ProxyEnable", 0) ?? 0);
                snap.ProxyServer = key.GetValue("ProxyServer") as string ?? string.Empty;
                snap.ProxyOverride = key.GetValue("ProxyOverride") as string ?? string.Empty;
                snap.AutoConfigUrl = key.GetValue("AutoConfigURL") as string ?? string.Empty;
            }
        }
        catch { }
        return snap;
    }

    private static bool RestoreViaWinInet(ProxySnapshot snap, string? connectionName)
    {
        IntPtr pOptions = IntPtr.Zero;
        IntPtr pszServer = IntPtr.Zero;
        IntPtr pszBypass = IntPtr.Zero;
        IntPtr pszAutoCfg = IntPtr.Zero;
        IntPtr pszConn = IntPtr.Zero;
        var optSize = Marshal.SizeOf<INTERNET_PER_CONN_OPTION>();

        try
        {
            var options = new INTERNET_PER_CONN_OPTION[4];
            int count = 0;

            options[count].dwOption = INTERNET_PER_CONN_FLAGS;
            options[count].Value.dwValue = snap.BuildFlags();
            count++;

            if (!string.IsNullOrEmpty(snap.ProxyServer))
            {
                pszServer = Marshal.StringToHGlobalUni(snap.ProxyServer);
                options[count].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
                options[count].Value.pszValue = pszServer;
                count++;
            }

            if (!string.IsNullOrEmpty(snap.ProxyOverride))
            {
                pszBypass = Marshal.StringToHGlobalUni(snap.ProxyOverride);
                options[count].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
                options[count].Value.pszValue = pszBypass;
                count++;
            }

            if (!string.IsNullOrEmpty(snap.AutoConfigUrl))
            {
                pszAutoCfg = Marshal.StringToHGlobalUni(snap.AutoConfigUrl);
                options[count].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
                options[count].Value.pszValue = pszAutoCfg;
                count++;
            }

            pOptions = Marshal.AllocHGlobal(optSize * count);
            for (int i = 0; i < count; i++)
                Marshal.StructureToPtr(options[i], pOptions + i * optSize, false);

            if (connectionName is not null)
                pszConn = Marshal.StringToHGlobalUni(connectionName);

            var list = new INTERNET_PER_CONN_OPTION_LIST
            {
                dwSize = Marshal.SizeOf<INTERNET_PER_CONN_OPTION_LIST>(),
                pszConnection = pszConn,
                dwOptionCount = count,
                dwOptionError = 0,
                pOptions = pOptions,
            };

            int listSize = list.dwSize;
            return InternetSetOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, ref listSize);
        }
        finally
        {
            if (pOptions != IntPtr.Zero) Marshal.FreeHGlobal(pOptions);
            if (pszServer != IntPtr.Zero) Marshal.FreeHGlobal(pszServer);
            if (pszBypass != IntPtr.Zero) Marshal.FreeHGlobal(pszBypass);
            if (pszAutoCfg != IntPtr.Zero) Marshal.FreeHGlobal(pszAutoCfg);
            if (pszConn != IntPtr.Zero) Marshal.FreeHGlobal(pszConn);
        }
    }

    private static void NotifySettingsChanged()
    {
        try
        {
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
        }
        catch { }
    }

    private static bool RestoreViaRegistry(ProxySnapshot snap)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true)
                            ?? Registry.CurrentUser.CreateSubKey(RegPath);

            if (snap.ProxyEnable == 1 && IsValidProxyServer(snap.ProxyServer))
            {
                key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                key.SetValue("ProxyServer", snap.ProxyServer, RegistryValueKind.String);
                if (!string.IsNullOrEmpty(snap.ProxyOverride))
                    key.SetValue("ProxyOverride", snap.ProxyOverride, RegistryValueKind.String);
            }
            else
            {
                key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                key.DeleteValue("ProxyServer", throwOnMissingValue: false);
                if (string.IsNullOrEmpty(snap.ProxyOverride))
                    key.DeleteValue("ProxyOverride", throwOnMissingValue: false);
            }

            if (string.IsNullOrEmpty(snap.AutoConfigUrl))
                key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
            else
                key.SetValue("AutoConfigURL", snap.AutoConfigUrl, RegistryValueKind.String);

            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        StopWatching();
        if (_installed)
            Restore();
    }

    private sealed class ProxySnapshot
    {
        public int ProxyEnable;
        public string ProxyServer = string.Empty;
        public string ProxyOverride = string.Empty;
        public string AutoConfigUrl = string.Empty;

        public int BuildFlags()
        {
            int flags = PROXY_TYPE_DIRECT;
            if (ProxyEnable == 1 && !string.IsNullOrEmpty(ProxyServer))
                flags |= PROXY_TYPE_PROXY;
            if (!string.IsNullOrEmpty(AutoConfigUrl))
                flags |= PROXY_TYPE_AUTO_PROXY_URL;
            return flags;
        }
    }

    private static class RasHelper
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct RASCONN
        {
            public int dwSize;
            public IntPtr hrasconn;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)]
            public string szEntryName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)]
            public string szDeviceType;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 129)]
            public string szDeviceName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szPhonebook;
            public int dwSubEntry;
            public Guid guidEntry;
            public int dwFlags;
            public Guid correlationId;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct RASENTRYNAME
        {
            public int dwSize;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)]
            public string szEntryName;
            public int dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szPhonebookPath;
        }

        [DllImport("rasapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RasEnumConnections([In, Out] RASCONN[]? lprasconn, ref int lpcb, out int lpcConnections);

        [DllImport("rasapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RasEnumEntries(string? reserved, string? lpszPhonebook, [In, Out] RASENTRYNAME[]? lprasentryname, ref int lpcb, out int lpcEntries);

        public static List<string> GetActiveConnections()
        {
            var list = new List<string>();
            try
            {
                int cb = Marshal.SizeOf<RASCONN>();
                var conns = new RASCONN[1];
                conns[0].dwSize = cb;
                int ret = RasEnumConnections(conns, ref cb, out int count);
                if (ret == 603)
                {
                    int num = cb / Marshal.SizeOf<RASCONN>();
                    conns = new RASCONN[num];
                    for (int i = 0; i < num; i++) conns[i].dwSize = Marshal.SizeOf<RASCONN>();
                    ret = RasEnumConnections(conns, ref cb, out count);
                }
                if (ret == 0 && count > 0)
                {
                    for (int i = 0; i < count; i++)
                    {
                        if (!string.IsNullOrWhiteSpace(conns[i].szEntryName))
                            list.Add(conns[i].szEntryName);
                    }
                }
            }
            catch { }
            return list;
        }

        public static List<string> GetAllEntries()
        {
            var list = new List<string>();
            try
            {
                int cb = Marshal.SizeOf<RASENTRYNAME>();
                var entries = new RASENTRYNAME[1];
                entries[0].dwSize = cb;
                int ret = RasEnumEntries(null, null, entries, ref cb, out int count);
                if (ret == 603)
                {
                    int num = cb / Marshal.SizeOf<RASENTRYNAME>();
                    entries = new RASENTRYNAME[num];
                    for (int i = 0; i < num; i++) entries[i].dwSize = Marshal.SizeOf<RASENTRYNAME>();
                    ret = RasEnumEntries(null, null, entries, ref cb, out count);
                }
                if (ret == 0 && count > 0)
                {
                    for (int i = 0; i < count; i++)
                    {
                        if (!string.IsNullOrWhiteSpace(entries[i].szEntryName))
                            list.Add(entries[i].szEntryName);
                    }
                }
            }
            catch { }
            return list;
        }
    }
}
