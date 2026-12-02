using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using EftEndGuard.Interfaces;
using EftEndGuard.Models;
using Titanium.Web.Proxy;
using Titanium.Web.Proxy.EventArguments;
using Titanium.Web.Proxy.Models;

namespace EftEndGuard.Services;

/// <summary>
/// 全模式自适应代理引擎核心实现（显式系统代理 + Hosts 回环透明代理 + 上游代理自动串联 + DoH 安全回源 + 主动探针）。
/// </summary>
public sealed class ProxyEngineService : IProxyEngineService
{
    private const string CategoryKeepAlive = "心跳";
    private const string CategoryBot = "Bot生成";
    private const string CategoryMatchEnd = "结算";
    private const string CategoryOther = "其他";

    private readonly IUserConfirmService _confirmService;
    private readonly IProcessManagerService _processManager;
    private readonly SystemProxyGuard _proxyGuard;
    private readonly HostsRedirectGuard _hostsGuard;
    private readonly ActiveLinkProbeService _linkProbe;
    private readonly SecureDnsResolver _dnsResolver;
    private readonly LocalUpstreamBridge _localBridge;
    private readonly BackendLogMonitorService _logMonitor;
    private readonly AppLogger _logger;
    private readonly FirewallManager _firewall;

    private ProxyServer? _proxyServer;
    private ExplicitProxyEndPoint? _ipv4EndPoint;
    private ExplicitProxyEndPoint? _ipv6EndPoint;
    private TransparentProxyEndPoint? _transparentEndPoint;
    private Titanium.Web.Proxy.Network.CertificateManager? _certificateManager;

    private volatile ExternalProxy? _activeExternalUpstream;
    private string _activeUpstreamDesc = "直连";
    private bool _transparentActive;

    private AppConfig _config = new();
    private readonly object _lifecycleGate = new();
    private readonly SemaphoreSlim _interceptGate = new(1, 1);

    private volatile bool _isAbandoning;
    private const int AbandonCooldownMs = 2000;
    private CancellationTokenSource _engineCts = new();

    public ProxyEngineService(
        IUserConfirmService confirmService,
        IProcessManagerService processManager,
        SystemProxyGuard proxyGuard,
        HostsRedirectGuard hostsGuard,
        ActiveLinkProbeService linkProbe,
        SecureDnsResolver dnsResolver,
        AppLogger logger,
        FirewallManager firewall)
    {
        _confirmService = confirmService;
        _processManager = processManager;
        _proxyGuard = proxyGuard;
        _hostsGuard = hostsGuard;
        _linkProbe = linkProbe;
        _dnsResolver = dnsResolver;
        _logger = logger;
        _firewall = firewall;

        _localBridge = new LocalUpstreamBridge(_dnsResolver, () => _isAbandoning);
        _logMonitor = new BackendLogMonitorService(_processManager, Log);
        _logMonitor.MatchEndDetected += OnLogMatchEndDetected;
        _logMonitor.RequestObserved += OnLogRequestObserved;
        _logMonitor.FileAttached += OnLogFileAttached;
        _logMonitor.MonitorStatusChanged += (_, s) => LogMonitorStatusChanged?.Invoke(this, s);

        _proxyGuard.UpstreamProxyChanged += OnDynamicUpstreamProxyChanged;
        _linkProbe.StateChanged += (_, state) => LinkHealthChanged?.Invoke(this, state);
        _linkProbe.BypassWarningTriggered += (_, msg) =>
        {
            Log("[绕过告警] " + msg.Replace("\n", " "));
            BypassAlert?.Invoke(this, msg);
        };
    }

    public bool IsRunning { get; private set; }
    public bool IsCertificateTrusted { get; private set; }
    public AppConfig Config => _config;
    public LinkHealthState LinkHealth => _linkProbe.CurrentState;
    public string RouteSummary { get; private set; } = "未启动";
    public string LogMonitorStatus => _logMonitor.CurrentStatus;

    public event EventHandler<TrafficLogEntry>? TrafficObserved;
    public event EventHandler<string>? StatusMessage;
    public event EventHandler<string>? EngineLog;
    public event EventHandler<LinkHealthState>? LinkHealthChanged;
    public event EventHandler<string>? BypassAlert;
    public event EventHandler<string>? LogMonitorStatusChanged;

    // ============================================================
    // 生命周期
    // ============================================================
    public async Task StartAsync(AppConfig config)
    {
        lock (_lifecycleGate)
        {
            if (IsRunning)
                return;
        }

        _config = config.Clone();
        var err = _config.Validate();
        if (err is not null)
            throw new InvalidOperationException("配置非法：" + err);

        bool isLogMode = _config.GuardMode == GuardMode.CertificateLessLog;
        bool useSystemProxy = _config.IngressMode is IngressMode.SystemProxy or IngressMode.DualHybrid;
        bool wantHostsTransparent = _config.IngressMode is IngressMode.HostsTransparent or IngressMode.DualHybrid;

        // 1. 快照当前系统代理并识别原有可用上游代理（如 Clash 7890）
        _proxyGuard.CaptureSnapshot(_config.ListenPort, Log);
        _engineCts = new CancellationTokenSource();

        // 2. 计算当前生效的外部上游代理（优先手动配置，其次自动识别的系统上游代理）
        RefreshActiveExternalUpstream();

        var server = new ProxyServer(
            userTrustRootCertificate: !isLogMode,
            machineTrustRootCertificate: false,
            trustRootCertificateAsAdmin: false)
        {
            ForwardToUpstreamGateway = false,
            EnableConnectionPool = true,
            Enable100ContinueBehaviour = true,
            ConnectionTimeOutSeconds = 60,
            NoDelay = true,
            GetCustomUpStreamProxyFunc = ResolveSessionUpstreamProxyAsync
        };

        server.ExceptionFunc = ex => Log("引擎异常: " + ex.Message);
        _certificateManager = server.CertificateManager;

        // 3. 根证书准备（仅在 HTTPS 解密模式下安装/信任根证书）
        if (!isLogMode)
        {
            EnsureCertificatePfxPath(_certificateManager);
            try
            {
                server.CertificateManager.EnsureRootCertificate(true, true, true);
                IsCertificateTrusted = server.CertificateManager.IsRootCertificateMachineTrusted();
            }
            catch (Exception ex)
            {
                IsCertificateTrusted = false;
                RaiseStatus("根证书安装失败（HTTPS 解密可能不可用）：" + ex.Message);
                Log("EnsureRootCertificate 失败: " + ex);
            }
        }

        // 4. 注册显式代理端点（IPv4 + IPv6 双栈监听；无证书模式必须置 decryptSsl: false，防止 Titanium.Start 自动弹窗装证书）
        if (useSystemProxy)
        {
            _ipv4EndPoint = new ExplicitProxyEndPoint(IPAddress.Loopback, _config.ListenPort, decryptSsl: !isLogMode);
            _ipv4EndPoint.BeforeTunnelConnectRequest += OnBeforeTunnelConnectRequest;
            server.AddEndPoint(_ipv4EndPoint);

            if (Socket.OSSupportsIPv6)
            {
                try
                {
                    _ipv6EndPoint = new ExplicitProxyEndPoint(IPAddress.IPv6Loopback, _config.ListenPort, decryptSsl: !isLogMode);
                    _ipv6EndPoint.BeforeTunnelConnectRequest += OnBeforeTunnelConnectRequest;
                    server.AddEndPoint(_ipv6EndPoint);
                }
                catch (Exception ex)
                {
                    _ipv6EndPoint = null;
                    Log("IPv6 回环监听跳过: " + ex.Message);
                }
            }
        }

        // 5. 注册透明回环端点（127.0.55.1:443，专克进程模式绕过与免重启接管）
        _transparentActive = false;
        var loopIpStr = string.IsNullOrWhiteSpace(_config.TransparentLoopbackIp) ? "127.0.55.1" : _config.TransparentLoopbackIp.Trim();
        var loopIp = IPAddress.Parse(loopIpStr);

        if (wantHostsTransparent)
        {
            if (IsLocalEndpointAvailable(loopIp, 443))
            {
                _transparentEndPoint = new TransparentProxyEndPoint(loopIp, 443, decryptSsl: !isLogMode);
                _transparentEndPoint.BeforeSslAuthenticate += OnBeforeSslAuthenticate;
                server.AddEndPoint(_transparentEndPoint);
                _transparentActive = true;
            }
            else if (_config.IngressMode == IngressMode.HostsTransparent)
            {
                SafeDisposeServer();
                throw new InvalidOperationException(
                    $"无法绑定透明回环端点 {loopIp}:443（本机 443 端口被 IIS/VMware 等全局服务占用）。请改用「自适应系统代理」或「双擎混合」模式。");
            }
            else
            {
                Log($"提示：{loopIp}:443 已被系统其他全局服务占用，双擎模式已自动降级为自适应系统代理。");
            }
        }

        server.BeforeRequest += OnBeforeRequest;
        _proxyServer = server;
        SyncServerExternalUpstream();

        try
        {
            // 6. 启动内置安全回源微桥接（无证书日志模式下启用目标隧道微缓冲 + 挂起闸门，并支持串联外部上游代理）
            _localBridge.Start(
                _config.DohServerUrl,
                hostsRedirectActive: _transparentActive,
                holdEnabled: isLogMode,
                bufferMs: isLogMode ? _config.LogModeBufferMs : 0,
                isTargetHostProvider: h => _config.MatchesTargetHost(h),
                externalUpstreamProvider: () => _activeExternalUpstream);

            // 7. 启动 Titanium 监听
            server.Start(changeSystemProxySettings: false);

            // 7.5 若为无证书日志模式，启动 backend 日志 20ms 高频监控
            if (isLogMode)
                _logMonitor.Start(_config);
            else
                _logMonitor.Stop();

            // 8. 挂载 Hosts 映射（若启用透明回环：同步覆盖 BSG 鉴权同会话域名组，防止加速器下出口 IP 分裂报“授权错误”）
            if (_transparentActive)
            {
                var domains = _config.GetHostsUnifiedSessionDomains();
                var hostsOk = _hostsGuard.ApplyRedirect(loopIpStr, domains);
                int launcherReset = TcpConnectionTools.ResetHttpsKeepAliveForProcess("BsgLauncher");
                Log($"Hosts 透明回环挂载 ({loopIpStr}:443, 统一会话域名 {domains.Count} 个, 重置启动器旧连接 {launcherReset} 条) -> {(hostsOk ? "成功" : "失败")}");
                if (!hostsOk && _config.IngressMode == IngressMode.HostsTransparent)
                    throw new InvalidOperationException("写入系统 hosts 文件失败（可能被杀毒软件锁定），请改用「自适应系统代理」模式。");
            }

            // 9. 挂载系统代理并启动运行期自愈守护（若启用系统代理）
            if (useSystemProxy)
            {
                var proxySet = _proxyGuard.SetProxy("127.0.0.1", _config.ListenPort);
                if (!proxySet)
                {
                    Log("警告：系统代理设置后读回校验未通过，可能被安全软件锁定。");
                    if (!_transparentActive)
                        RaiseStatus("系统代理设置未生效（建议切换为「双擎混合」或检查安全软件代理锁定）");
                }
                else
                {
                    _proxyGuard.MarkInstalled();
                    _proxyGuard.StartWatching(_config.ListenPort, _config.AutoChainUpstreamProxy, Log);
                }
            }

            IsRunning = true;
            UpdateRouteSummary();
            _linkProbe.Start(_config);

            RaiseStatus(isLogMode ? "日志监控已启动，正在追踪游戏 backend 日志" : $"代理已启动 · {RouteSummary}");
            Log($"Started. GuardMode={_config.GuardMode}, IngressMode={_config.IngressMode}, Route='{RouteSummary}', DecryptHost='{_config.TargetHost}'");
        }
        catch (Exception ex)
        {
            IsRunning = false;
            _logMonitor.Stop();
            _linkProbe.Stop();
            _localBridge.Stop();
            SafeCleanupGuards();
            SafeDisposeServer();
            UpdateRouteSummary();
            throw new InvalidOperationException($"代理启动失败：{ex.Message}", ex);
        }

        await Task.CompletedTask;
    }

    public async Task StopAsync()
    {
        lock (_lifecycleGate)
        {
            if (!IsRunning && _proxyServer is null)
                return;
        }

        try { _engineCts.Cancel(); } catch { }
        _logMonitor.Stop();
        _linkProbe.Stop();

        try
        {
            _proxyServer?.Stop();
        }
        catch (Exception ex)
        {
            Log("Stop 异常: " + ex.Message);
        }
        finally
        {
            bool wasLogMode = _config.GuardMode == GuardMode.CertificateLessLog;
            IsRunning = false;
            _transparentActive = false;
            _localBridge.Stop();
            SafeDisposeServer();
            SafeCleanupGuards();
            UpdateRouteSummary();
            RaiseStatus(wasLogMode ? "日志监控已停止" : "代理已停止，系统代理与路由已还原");
        }

        await Task.CompletedTask;
    }

    public async Task ApplyConfigAsync(AppConfig config)
    {
        var err = config.Validate();
        if (err is not null)
            throw new InvalidOperationException("配置非法：" + err);

        var wasRunning = IsRunning;
        if (wasRunning)
            await StopAsync();

        _config = config.Clone();

        if (wasRunning)
            await StartAsync(_config);
    }

    // ============================================================
    // 动态上游路由决策
    // ============================================================
    private void RefreshActiveExternalUpstream()
    {
        // 1. 优先手动配置的上游代理
        if (!string.IsNullOrWhiteSpace(_config.CustomUpstreamProxy)
            && UpstreamProxyParser.TryParse(_config.CustomUpstreamProxy, _config.ListenPort, out var manualSpec)
            && manualSpec is not null)
        {
            _activeExternalUpstream = manualSpec.ToExternalProxy();
            _activeUpstreamDesc = $"手动上游({manualSpec.DisplayText})";
            return;
        }

        // 2. 其次自动串联系统原有存活代理
        if (_config.AutoChainUpstreamProxy && _proxyGuard.DetectedUpstreamProxy is { } autoSpec)
        {
            _activeExternalUpstream = autoSpec.ToExternalProxy();
            _activeUpstreamDesc = $"自动串联({autoSpec.DisplayText})";
            return;
        }

        _activeExternalUpstream = null;
        _activeUpstreamDesc = _config.EnableSecureDns || _transparentActive ? "DoH安全回源" : "系统直连";
    }

    private void SyncServerExternalUpstream()
    {
        if (_proxyServer is null) return;
        _proxyServer.UpStreamHttpProxy = _activeExternalUpstream;
        _proxyServer.UpStreamHttpsProxy = _activeExternalUpstream;
    }

    private void OnDynamicUpstreamProxyChanged(object? sender, UpstreamProxySpec? newSpec)
    {
        if (!IsRunning) return;
        RefreshActiveExternalUpstream();
        SyncServerExternalUpstream();
        UpdateRouteSummary();
        RaiseStatus($"链路已自动热更新 · {RouteSummary}");
    }

    private Task<IExternalProxy?> ResolveSessionUpstreamProxyAsync(SessionEventArgsBase e)
    {
        bool isHttpsFlow = e.IsHttps || e is TunnelConnectSessionEventArgs || e.IsTransparent;
        var host = ExtractCandidateHost(e);

        // 无证书日志模式下：所有目标域名隧道必须经由 _localBridge 转发（由其统一串联外部上游或 DoH 直连，并提供挂起闸门）
        if (_config.GuardMode == GuardMode.CertificateLessLog &&
            isHttpsFlow &&
            _localBridge.AsExternalProxy is { } logBridge &&
            _config.MatchesTargetHost(host))
        {
            return Task.FromResult<IExternalProxy?>(logBridge);
        }

        // 优先走外部上游代理（Clash / v2rayN / 加速器本地 SOCKS5/HTTP 端口）
        var ext = _activeExternalUpstream;
        if (ext is not null)
            return Task.FromResult<IExternalProxy?>(ext);

        // 注意：进程内安全微桥接仅承载 HTTPS (CONNECT / TLS)，纯明文 HTTP 请求直接走系统出站避免协议不匹配
        if (isHttpsFlow && _localBridge.AsExternalProxy is { } bridge)
        {
            if (_transparentActive || e.IsTransparent)
                return Task.FromResult<IExternalProxy?>(bridge);

            if (_config.EnableSecureDns && _config.MatchesTargetHost(host))
                return Task.FromResult<IExternalProxy?>(bridge);
        }

        return Task.FromResult<IExternalProxy?>(null);
    }

    private void UpdateRouteSummary()
    {
        if (!IsRunning)
        {
            RouteSummary = _config.GuardMode == GuardMode.CertificateLessLog ? "日志监控未启动" : "未启动";
            LinkHealthChanged?.Invoke(this, LinkHealth);
            return;
        }

        if (_config.GuardMode == GuardMode.CertificateLessLog)
        {
            RouteSummary = "无证书日志监控中（命中 local/end 自动挂起）";
            LinkHealthChanged?.Invoke(this, LinkHealth);
            return;
        }

        string ingress = _config.IngressMode switch
        {
            IngressMode.HostsTransparent => $"Hosts透明({_config.TransparentLoopbackIp}:443)",
            IngressMode.DualHybrid => _transparentActive
                ? $"双擎({_config.ListenPort}+透明443)"
                : $"系统代理({_config.ListenPort})",
            _ => $"系统代理({_config.ListenPort})"
        };

        string outbound = _activeExternalUpstream is not null
            ? _activeUpstreamDesc
            : (_config.EnableSecureDns || _transparentActive ? "DoH安全回源" : "系统直连");

        RouteSummary = $"HTTPS解密 · {ingress} ➔ {outbound}";
        LinkHealthChanged?.Invoke(this, LinkHealth);
    }

    // ============================================================
    // 隧道与透明 TLS 握手阶段：Host + SNI 双重识别
    // ============================================================
    private Task OnBeforeTunnelConnectRequest(object sender, TunnelConnectSessionEventArgs e)
    {
        var req = e.HttpClient.Request;
        string uriHost = !string.IsNullOrEmpty(req?.RequestUri?.Host)
            ? req.RequestUri.Host
            : AppConfig.StripHostPort(req?.Host);

        string sniHost = ExtractSniFromTunnel(e);
        string effectiveHost = _config.MatchesTargetHost(uriHost)
            ? uriHost
            : (!string.IsNullOrEmpty(sniHost) ? sniHost : uriHost);

        // 过滤启动器内置 Chromium 的虚拟本地域名（如 eftlauncher.local），避免无效连接报错刷屏
        if (effectiveHost.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            e.DecryptSsl = false;
            e.DenyConnect = true;
            return Task.CompletedTask;
        }

        bool isLogMode = _config.GuardMode == GuardMode.CertificateLessLog;
        bool isTarget = _config.MatchesTargetHost(effectiveHost);
        e.DecryptSsl = !isLogMode && isTarget;

        if (isTarget)
        {
            if (!string.IsNullOrEmpty(effectiveHost))
                e.ClientUserData = effectiveHost;

            _linkProbe.NotifyTargetTrafficObserved();
            if (_transparentActive)
                _hostsGuard.TryAddObservedDomain(effectiveHost);

            Log(isLogMode
                ? $"[无证书隧道] {effectiveHost} (DecryptSsl=false, 微缓冲={_config.LogModeBufferMs}ms)"
                : $"[隧道解密] {effectiveHost} (URI={uriHost}, SNI={sniHost})");
        }
        else
        {
            Log($"[隧道透传] {effectiveHost} (DecryptSsl=false)");
        }

        return Task.CompletedTask;
    }

    private async Task OnBeforeSslAuthenticate(object sender, BeforeSslAuthenticateEventArgs e)
    {
        string sni = e.SniHostName ?? string.Empty;
        bool isLogMode = _config.GuardMode == GuardMode.CertificateLessLog;
        bool isTarget = _config.MatchesTargetHost(sni);
        e.DecryptSsl = !isLogMode && isTarget;

        if (isTarget)
        {
            e.ClientUserData = sni;
            _linkProbe.NotifyTargetTrafficObserved();
            _hostsGuard.TryAddObservedDomain(sni);
            if (!isLogMode)
            {
                Log($"[透明TLS解密] {sni} (DecryptSsl=true)");
                return;
            }
            Log($"[透明TLS无证书透传] {sni} (DecryptSsl=false)");
        }

        // 非目标但同属 BSG 会话组的鉴权域名（如 launcher / gw-pvp / profile.tarkov）：
        // 保持 DecryptSsl = false（零解密原样透传原始 TLS 握手），同时若无外部上游代理，
        // 必须通过 DoH 将 ForwardHttpsHostName 解析为真实公网 IP，防止 Titanium 读取本机 hosts 自环回 127.0.55.1！
        if (_activeExternalUpstream is null && !string.IsNullOrWhiteSpace(sni))
        {
            int port = e.ForwardHttpsPort > 0 ? e.ForwardHttpsPort : 443;
            var ips = await _dnsResolver.ResolvePublicIpsAsync(
                sni, _config.DohServerUrl, targetPort: port, allowSystemFakeIp: false, cancellationToken: _engineCts.Token)
                .ConfigureAwait(false);

            if (ips.Length > 0)
            {
                e.ForwardHttpsHostName = ips[0].ToString();
                Log($"[透明TLS同源透传] {sni} -> {e.ForwardHttpsHostName}:{port} (DecryptSsl=false)");
                return;
            }
        }

        Log($"[透明TLS透传] {sni} (DecryptSsl=false)");
    }

    // ============================================================
    // 应用层：命中结算接口 -> 卡包挂起确认
    // ============================================================
    private async Task OnBeforeRequest(object sender, SessionEventArgs e)
    {
        try
        {
            var request = e.HttpClient.Request;
            var uri = request.RequestUri;
            var rawHost = AppConfig.StripHostPort(uri?.Host ?? request.Host);
            var sniSaved = e.ClientUserData as string;
            var host = _config.MatchesTargetHost(rawHost) || string.IsNullOrEmpty(sniSaved) ? rawHost : sniSaved;

            var path = uri?.AbsolutePath ?? ExtractPath(request.Url);
            var method = request.Method ?? string.Empty;

            Log($"[流量] {method} {host}{(uri?.PathAndQuery ?? string.Empty)}");

            if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
                return;

            if (!_config.MatchesTargetHost(host))
            {
                if (_config.LogAllTraffic)
                {
                    Publish(new TrafficLogEntry
                    {
                        Method = method,
                        Host = host,
                        Path = path,
                        Category = CategoryOther,
                        Status = "非目标Host·透传(诊断)",
                    });
                }
                return;
            }

            // 收到目标网关真实业务请求 -> 立即标记主动探针为“已验证过流”
            _linkProbe.NotifyTargetTrafficObserved();
            if (_transparentActive)
                _hostsGuard.TryAddObservedDomain(host);

            // 1. 熔断状态：拦截所有后续并发或重试请求，立即掐断
            if (_isAbandoning)
            {
                _localBridge.AbortAllActiveConnections();
                try { e.TerminateSession(); }
                catch (Exception ex) { Log("熔断掐断异常: " + ex.Message); }

                Publish(new TrafficLogEntry
                {
                    Method = method,
                    Host = host,
                    Path = path,
                    Category = Categorize(path),
                    Status = "熔断中：并发/重试包已直接掐断",
                    IsCritical = true,
                });
                return;
            }

            // 2. 命中结算判定
            if (!IsBusinessMethod(method) || !IsInterceptPath(uri, path))
            {
                Publish(new TrafficLogEntry
                {
                    Method = method,
                    Host = host,
                    Path = path,
                    Category = Categorize(path),
                    Status = "透传",
                });
                return;
            }

            await HandleInterceptAsync(e, method, host, path);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            Log("OnBeforeRequest 异常: " + ex);
        }
    }

    // ============================================================
    // 无证书日志模式：命中 backend 日志 local/end -> 挂起隧道并弹窗确认
    // ============================================================
    private void OnLogFileAttached(object? sender, string desc)
    {
        Publish(new TrafficLogEntry
        {
            Method = "LOG",
            Host = "backend.log",
            Path = desc,
            Category = "日志监控",
            Status = "已挂载实时增量读取",
        });
    }

    private void OnLogRequestObserved(object? sender, BackendLogMatchEvent match)
    {
        // local/end 由 HandleLogInterceptAsync 专门发布状态，这里展示其余关键接口（心跳 / Bot 等）
        if (_config.MatchesInterceptPath(match.Path))
            return;

        string category = match.Path.Contains("keepalive", StringComparison.OrdinalIgnoreCase)
            ? CategoryKeepAlive
            : match.Path.Contains("bot/generate", StringComparison.OrdinalIgnoreCase)
                ? CategoryBot
                : CategoryOther;

        Publish(new TrafficLogEntry
        {
            Method = "LOG",
            Host = string.IsNullOrWhiteSpace(match.Host) ? "gw-pve" : match.Host,
            Path = match.Path,
            Category = category,
            Status = $"backend 日志捕获 (id={match.RequestId})",
        });
    }

    private void OnLogMatchEndDetected(object? sender, BackendLogMatchEvent match)
    {
        if (!IsRunning || _config.GuardMode != GuardMode.CertificateLessLog)
            return;

        if (_isAbandoning)
        {
            _localBridge.AbortAllActiveConnections();
            return;
        }

        // 第一时间锁死目标域名出站隧道（微缓冲窗口内直接拦截）
        _localBridge.PauseTargetTunnels();
        _ = Task.Run(() => HandleLogInterceptAsync(match));
    }

    private async Task HandleLogInterceptAsync(BackendLogMatchEvent match)
    {
        await _interceptGate.WaitAsync();
        try
        {
            if (_isAbandoning)
            {
                _localBridge.AbortAllActiveConnections();
                return;
            }

            var startedAt = Environment.TickCount64;
            string host = string.IsNullOrWhiteSpace(match.Host) ? "gw-pve.escapefromtarkov.com" : match.Host;
            string path = string.IsNullOrWhiteSpace(match.Path) ? _config.InterceptPath : match.Path;
            string headersSummary = $"Source: BackendLog (id={match.RequestId})\nURL: {match.Url}";

            Publish(new TrafficLogEntry
            {
                Method = "POST",
                Host = host,
                Path = path,
                Category = CategoryMatchEnd,
                Status = "日志命中结算，已挂起隧道等待确认…",
                IsCritical = true,
            });

            var confirmRequest = new ConfirmRequest("POST", host, path, match.Query, headersSummary);
            var decision = await _confirmService.RequestDecisionAsync(confirmRequest, _config, _engineCts.Token);

            if (decision == InterceptDecision.AllowUpload)
            {
                _localBridge.ResumeTargetTunnels();
                var elapsed = Environment.TickCount64 - startedAt;
                Publish(new TrafficLogEntry
                {
                    Method = "POST",
                    Host = host,
                    Path = path,
                    Category = CategoryMatchEnd,
                    Status = $"已放行上传（无证书挂起 {elapsed} ms）",
                    IsCritical = true,
                    ElapsedMs = elapsed,
                });
                return;
            }

            await AbandonAndKillAsync(null, "POST", host, path, startedAt);
        }
        catch (Exception ex)
        {
            Log("HandleLogInterceptAsync 异常: " + ex);
            _localBridge.ResumeTargetTunnels();
        }
        finally
        {
            _interceptGate.Release();
        }
    }

    private async Task HandleInterceptAsync(SessionEventArgs e, string method, string host, string path)
    {
        await _interceptGate.WaitAsync();
        try
        {
            if (_isAbandoning)
            {
                try { e.TerminateSession(); } catch { }
                return;
            }

            var startedAt = Environment.TickCount64;
            var request = e.HttpClient.Request;
            string query = request.RequestUri?.Query ?? string.Empty;
            var headersSummary = BuildHeadersSummary(request);

            Publish(new TrafficLogEntry
            {
                Method = method,
                Host = host,
                Path = path,
                Category = CategoryMatchEnd,
                Status = "已卡包挂起，等待用户确认…",
                IsCritical = true,
            });

            var confirmRequest = new ConfirmRequest(method, host, path, query, headersSummary);
            var decision = await _confirmService.RequestDecisionAsync(confirmRequest, _config, _engineCts.Token);

            if (decision == InterceptDecision.AllowUpload)
            {
                var elapsed = Environment.TickCount64 - startedAt;
                Publish(new TrafficLogEntry
                {
                    Method = method,
                    Host = host,
                    Path = path,
                    Category = CategoryMatchEnd,
                    Status = $"已放行上传（卡包 {elapsed} ms）",
                    IsCritical = true,
                    ElapsedMs = elapsed,
                });
                return;
            }

            await AbandonAndKillAsync(e, method, host, path, startedAt);
        }
        finally
        {
            _interceptGate.Release();
        }
    }

    /// <summary>
    /// 拒绝回档（毫秒级五重保险）：
    /// ① 置熔断锁 -> ② 立即销毁代理会话并 RST 清空出站桥接 -> ③ COM 防火墙按完整路径阻断 + 内核 DELETE_TCB 断连 -> ④ 快杀进程树 -> ⑤ 冷却复位。
    /// </summary>
    private async Task AbandonAndKillAsync(
        SessionEventArgs? e, string method, string host, string path, long startedAt)
    {
        _isAbandoning = true;
        _logger.Warn("拒绝回档触发：置位熔断 _isAbandoning=true");

        // 第一时间在应用层掐死当前挂起会话与桥接出站 Socket（0.1ms 级，杜绝任何字节发出）
        int bridgeAborted = _localBridge.AbortAllActiveConnections();
        if (e is not null)
        {
            try { e.TerminateSession(); }
            catch (Exception ex) { Log("TerminateSession 异常: " + ex.Message); }
        }

        var elapsed = Environment.TickCount64 - startedAt;
        Publish(new TrafficLogEntry
        {
            Method = method,
            Host = host,
            Path = path,
            Category = CategoryMatchEnd,
            Status = "已拒绝上传：会话已销毁，正在执行断流与强杀…",
            IsCritical = true,
            ElapsedMs = elapsed,
        });

        // 采集当前运行中的目标进程 PID 与完整绝对路径
        var targetPids = _processManager.GetTargetProcessIds();
        var targetPaths = _processManager.GetTargetExecutablePaths();

        // 可选：COM 原生防火墙按游戏真实完整路径毫秒级封禁出站
        bool firewallApplied = false;
        if (_config.EnableFirewallBlockOnReject && targetPaths.Count > 0)
        {
            firewallApplied = _firewall.AddBlockForPaths(targetPaths);
            _logger.Warn($"防火墙完整路径阻断 ({string.Join("; ", targetPaths)}) -> {(firewallApplied ? "成功" : "未生效")}");
            Publish(new TrafficLogEntry
            {
                Method = method,
                Host = host,
                Path = path,
                Category = "防火墙",
                Status = firewallApplied
                    ? $"已按完整路径临时阻断出站（冷却后自动解除）"
                    : "防火墙阻断未生效（继续内核断连与强杀兜底）",
                IsCritical = true,
            });
        }

        // 内核 TCP 表直接 DELETE_TCB（< 1ms 立即触发 RST 断开游戏进程残余连接）
        if (targetPids.Count > 0)
        {
            int tcpResetCount = TcpConnectionTools.KillProcessTcpConnections(targetPids);
            _logger.Warn($"内核 TCP 快速重置：已断开游戏进程 {tcpResetCount} 条活跃连接（桥接重置 {bridgeAborted} 条）");
        }

        // 强杀游戏进程树
        int killed = 0;
        try
        {
            var report = await _processManager.KillTargetProcessesWithReportAsync();

            Publish(new TrafficLogEntry
            {
                Method = method,
                Host = host,
                Path = path,
                Category = "进程管理",
                Status = report.FoundAny
                    ? $"【请求】枚举到 {report.InitialPids.Count} 个目标进程：{string.Join(",", report.InitialPids)}"
                    : "【请求】未枚举到目标进程（可能已自行退出）",
                IsCritical = true,
            });

            Publish(new TrafficLogEntry
            {
                Method = method,
                Host = host,
                Path = path,
                Category = "进程管理",
                Status = report.AllExited
                    ? $"【进程退出】全部退出：已终止 {report.TerminatedPids.Count} 个" + (report.UsedFallback ? "（二次兜底后）" : "")
                    : $"【进程退出】仍有 {report.SurvivingPids.Count} 个存活：{string.Join(",", report.SurvivingPids)}",
                IsCritical = true,
            });

            killed = report.Killed;
            _logger.Warn($"强杀目标进程报告：{report}");
        }
        catch (UnauthorizedAccessException ex)
        {
            _logger.Error("强杀失败：权限不足", ex);
            RaiseStatus(ex.Message);
        }
        catch (Exception ex)
        {
            _logger.Error("强杀异常", ex);
            RaiseStatus("强杀异常：" + ex.Message);
        }

        RaiseStatus(killed > 0
            ? $"结算已回滚：强杀 {killed} 个进程（熔断 {AbandonCooldownMs} ms）"
            : $"结算已回滚：会话已销毁（熔断 {AbandonCooldownMs} ms）");

        var removeFirewall = firewallApplied;
        _ = Task.Delay(AbandonCooldownMs).ContinueWith(_ =>
        {
            _isAbandoning = false;
            if (removeFirewall)
            {
                try
                {
                    _firewall.RemoveActive();
                    _logger.Info("冷却结束：已删除临时防火墙阻断规则");
                }
                catch (Exception ex) { Log("删除临时防火墙规则异常: " + ex.Message); }
            }
            Log("熔断已复位，可处理下一局结算。");
        }, TaskScheduler.Default);
    }

    // ============================================================
    // 辅助
    // ============================================================
    private static string ExtractSniFromTunnel(TunnelConnectSessionEventArgs e)
    {
        try
        {
            var exts = e.HttpClient?.ConnectRequest?.ClientHelloInfo?.Extensions;
            if (exts is not null && exts.TryGetValue("server_name", out var sniExt) && !string.IsNullOrWhiteSpace(sniExt.Data))
                return sniExt.Data.Trim();
        }
        catch { }
        return string.Empty;
    }

    private static string ExtractCandidateHost(SessionEventArgsBase e)
    {
        if (e.ClientUserData is string saved && !string.IsNullOrEmpty(saved))
            return saved;

        var req = e.HttpClient?.Request;
        if (!string.IsNullOrEmpty(req?.RequestUri?.Host))
            return req.RequestUri.Host;

        return AppConfig.StripHostPort(req?.Host);
    }

    private static bool IsLocalEndpointAvailable(IPAddress ip, int port)
    {
        try
        {
            var listener = new TcpListener(ip, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private bool IsInterceptPath(Uri? uri, string? fallbackPath = null)
    {
        var target = uri?.AbsolutePath ?? fallbackPath;
        return _config.MatchesInterceptPath(target);
    }

    private static string ExtractPath(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl)) return string.Empty;
        var trimmed = rawUrl.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var abs))
            return abs.AbsolutePath;
        int q = trimmed.IndexOfAny(new[] { '?', '#' });
        return q >= 0 ? trimmed[..q] : trimmed;
    }

    private static bool IsBusinessMethod(string method)
    {
        return method.Equals("POST", StringComparison.OrdinalIgnoreCase)
            || method.Equals("GET", StringComparison.OrdinalIgnoreCase)
            || method.Equals("PUT", StringComparison.OrdinalIgnoreCase)
            || method.Equals("PATCH", StringComparison.OrdinalIgnoreCase)
            || method.Equals("DELETE", StringComparison.OrdinalIgnoreCase);
    }

    private static string BuildHeadersSummary(Titanium.Web.Proxy.Http.Request request)
    {
        try
        {
            var picked = new List<string>();
            var pathAndQuery = request.RequestUri?.PathAndQuery ?? request.Url ?? string.Empty;
            picked.Add($"{request.Method} {pathAndQuery}");

            var wanted = new[] { "Host", "Content-Type", "Content-Length", "Transfer-Encoding", "User-Agent" };
            foreach (var name in wanted)
            {
                var h = request.Headers.FirstOrDefault(x =>
                    string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase));
                if (h is not null && !string.IsNullOrEmpty(h.Value))
                    picked.Add($"{h.Name}: {h.Value}");
            }

            return string.Join("\n", picked);
        }
        catch
        {
            return string.Empty;
        }
    }

    private string Categorize(string path)
    {
        if (path.Contains("/keepalive", StringComparison.OrdinalIgnoreCase)) return CategoryKeepAlive;
        if (path.Contains("/bot/generate", StringComparison.OrdinalIgnoreCase)) return CategoryBot;
        if (path.Contains("/match/local/end", StringComparison.OrdinalIgnoreCase)
            || _config.MatchesInterceptPath(path)) return CategoryMatchEnd;
        return CategoryOther;
    }

    private void Publish(TrafficLogEntry entry)
    {
        try { _logger.Traffic(entry.ToString()); } catch { }
        try { TrafficObserved?.Invoke(this, entry); }
        catch (Exception ex) { Log("TrafficObserved 订阅者异常: " + ex.Message); }
    }

    private void RaiseStatus(string msg) => StatusMessage?.Invoke(this, msg);

    private void Log(string msg)
    {
        try { _logger.Info(msg); } catch { }
        EngineLog?.Invoke(this, msg);
    }

    private void SafeCleanupGuards()
    {
        try { _hostsGuard.Cleanup(); }
        catch (Exception ex) { Log("清理 Hosts 映射异常: " + ex.Message); }

        try { _proxyGuard.Restore(); }
        catch (Exception ex) { Log("还原系统代理异常: " + ex.Message); }
    }

    private void SafeDisposeServer()
    {
        try
        {
            if (_ipv4EndPoint is not null) _ipv4EndPoint.BeforeTunnelConnectRequest -= OnBeforeTunnelConnectRequest;
            if (_ipv6EndPoint is not null) _ipv6EndPoint.BeforeTunnelConnectRequest -= OnBeforeTunnelConnectRequest;
            if (_transparentEndPoint is not null) _transparentEndPoint.BeforeSslAuthenticate -= OnBeforeSslAuthenticate;
        }
        catch { }

        try { _proxyServer?.Dispose(); } catch { }
        _ipv4EndPoint = null;
        _ipv6EndPoint = null;
        _transparentEndPoint = null;
        _certificateManager = null;
        _proxyServer = null;
    }

    // ============================================================
    // 根证书状态 / 修复
    // ============================================================
    private static void EnsureCertificatePfxPath(Titanium.Web.Proxy.Network.CertificateManager cm)
    {
        if (string.IsNullOrEmpty(cm.PfxFilePath))
            cm.PfxFilePath = System.IO.Path.Combine(AppContext.BaseDirectory, "rootCert.pfx");
    }

    private T WithCertificateManager<T>(Func<Titanium.Web.Proxy.Network.CertificateManager, T> action)
    {
        if (_certificateManager is not null)
        {
            EnsureCertificatePfxPath(_certificateManager);
            return action(_certificateManager);
        }

        using var tempServer = new ProxyServer();
        var cm = tempServer.CertificateManager;
        EnsureCertificatePfxPath(cm);
        return action(cm);
    }

    public bool CheckCertificateTrusted()
    {
        try
        {
            IsCertificateTrusted = WithCertificateManager(cm =>
            {
                cm.RootCertificate ??= cm.LoadRootCertificate();
                if (cm.RootCertificate is null)
                    return false;

                return cm.IsRootCertificateMachineTrusted() || cm.IsRootCertificateUserTrusted();
            });
            return IsCertificateTrusted;
        }
        catch (Exception ex)
        {
            Log("检测证书信任失败: " + ex.Message);
            IsCertificateTrusted = false;
            return false;
        }
    }

    public Task<bool> RepairCertificateAsync()
    {
        return Task.Run(() =>
        {
            try
            {
                var trusted = WithCertificateManager(cm =>
                {
                    cm.EnsureRootCertificate(true, true, true);
                    return cm.IsRootCertificateMachineTrusted() || cm.IsRootCertificateUserTrusted();
                });
                IsCertificateTrusted = trusted;
                RaiseStatus(trusted ? "根证书已重新安装并受系统信任" : "根证书安装后仍未受信任");
                Log("RepairCertificate -> trusted=" + trusted);
                return trusted;
            }
            catch (Exception ex)
            {
                IsCertificateTrusted = false;
                RaiseStatus("根证书修复失败：" + ex.Message);
                Log("RepairCertificate 异常: " + ex);
                return false;
            }
        });
    }

    public Task<bool> UninstallCertificateAsync()
    {
        return Task.Run(() =>
        {
            if (IsRunning)
            {
                try { StopAsync().GetAwaiter().GetResult(); }
                catch (Exception ex) { Log("卸载证书前停止代理异常: " + ex.Message); }
            }

            bool stillTrusted = WithCertificateManager(cm =>
            {
                cm.RootCertificate ??= cm.LoadRootCertificate();
                Log("开始卸载根证书：" + (cm.RootCertificateName ?? "(?)"));

                try
                {
                    var ok = cm.RemoveTrustedRootCertificateAsAdmin(true);
                    Log("卸载机器级根证书 -> " + (ok ? "成功" : "未成功/未找到"));
                }
                catch (Exception ex) { Log("卸载机器级根证书异常: " + ex.Message); }

                try
                {
                    cm.RemoveTrustedRootCertificate(false);
                    Log("卸载用户级根证书 -> 已执行");
                }
                catch (Exception ex) { Log("卸载用户级根证书异常: " + ex.Message); }

                if (cm.RootCertificate is null)
                    return false;

                try
                {
                    return cm.IsRootCertificateMachineTrusted() || cm.IsRootCertificateUserTrusted();
                }
                catch
                {
                    return false;
                }
            });

            IsCertificateTrusted = stillTrusted;
            RaiseStatus(stillTrusted
                ? "根证书卸载后仍检测到受信任（可能残留，请重启后再试）"
                : "根证书已卸载（不再受系统信任）");
            Log("UninstallCertificate -> stillTrusted=" + stillTrusted);
            return stillTrusted;
        });
    }

    public void Dispose()
    {
        try
        {
            if (IsRunning) StopAsync().GetAwaiter().GetResult();
        }
        catch { }

        _proxyGuard.UpstreamProxyChanged -= OnDynamicUpstreamProxyChanged;
        try { _engineCts.Cancel(); } catch { }
        try { _logMonitor.Dispose(); } catch { }
        try { _localBridge.Dispose(); } catch { }
        SafeDisposeServer();
        SafeCleanupGuards();
    }
}
