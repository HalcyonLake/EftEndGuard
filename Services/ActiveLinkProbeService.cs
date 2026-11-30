using System;
using System.Linq;
using System.Net;
using System.Threading;
using EftEndGuard.Interfaces;
using EftEndGuard.Models;

namespace EftEndGuard.Services;

/// <summary>
/// 主动过流验证与绕过探针服务。
///
/// 每 2 秒对比一次「游戏进程系统 TCP 连接表」与「代理引擎实际过流计数」：
/// 1) 观测到目标网关请求经过本工具，或检测到游戏进程建立了指向本工具监听端口/透明 443 回环地址的活跃连接 -> 置为 <see cref="LinkHealthState.VerifiedActive"/>（绿灯）；
/// 2) 游戏正在运行且连续多轮存在指向外部公网 443 端口的活跃 TCP 连接，但本工具未收到任何流量 -> 置为 <see cref="LinkHealthState.BypassWarning"/>（红灯）并立即触发告警！
/// 玩家在主菜单即可获知链路是否被当前加速器模式绕过，无需等到打完一局结算时才发现没弹窗。
/// </summary>
public sealed class ActiveLinkProbeService : IDisposable
{
    private readonly IProcessManagerService _processManager;
    private readonly object _gate = new();

    private System.Threading.Timer? _timer;
    private int _listenPort;
    private IPAddress? _transparentLoopbackIp;
    private bool _enabled;

    private long _lastProxyTrafficTick;
    private int _consecutiveBypassHits;
    private bool _bypassAlertedForCurrentGameRun;

    public ActiveLinkProbeService(IProcessManagerService processManager)
    {
        _processManager = processManager;
    }

    public LinkHealthState CurrentState { get; private set; } = LinkHealthState.Idle;

    public event EventHandler<LinkHealthState>? StateChanged;
    public event EventHandler<string>? BypassWarningTriggered;

    /// <summary>启动链路探针并重置会话观测计数（每 2 秒巡检一次目标进程 TCP 连接）。</summary>
    public void Start(AppConfig config)
    {
        Stop();

        lock (_gate)
        {
            _enabled = config.EnableActiveLinkProbe;
            _listenPort = config.ListenPort;
            _transparentLoopbackIp = IPAddress.TryParse(config.TransparentLoopbackIp, out var ip) ? ip : IPAddress.Parse("127.0.55.1");
            _lastProxyTrafficTick = 0;
            _consecutiveBypassHits = 0;
            _bypassAlertedForCurrentGameRun = false;

            SetStateInternal(LinkHealthState.WaitingForTraffic);

            if (_enabled)
            {
                _timer = new System.Threading.Timer(OnProbeTick, null, TimeSpan.FromSeconds(1.5), TimeSpan.FromSeconds(2.0));
            }
        }
    }

    public void Stop()
    {
        lock (_gate)
        {
            try { _timer?.Dispose(); } catch { }
            _timer = null;
            _lastProxyTrafficTick = 0;
            _consecutiveBypassHits = 0;
            _bypassAlertedForCurrentGameRun = false;
            SetStateInternal(LinkHealthState.Idle);
        }
    }

    /// <summary>由代理引擎在收到目标网关或游戏流量时调用，立即点亮“已验证过流”绿灯。</summary>
    public void NotifyTargetTrafficObserved()
    {
        lock (_gate)
        {
            if (CurrentState == LinkHealthState.Idle)
                return;

            Interlocked.Exchange(ref _lastProxyTrafficTick, Environment.TickCount64);
            _consecutiveBypassHits = 0;
            SetStateInternal(LinkHealthState.VerifiedActive);
        }
    }

    /// <summary>
    /// 定时巡检回调：先检查目标进程是否存活，再对比代理过流时间戳与内核 TCP 连接表，
    /// 判定当前处于「等待流量」「已验证过流」或「被绕过告警」状态。
    /// </summary>
    private void OnProbeTick(object? state)
    {
        string? alertMessage = null;

        lock (_gate)
        {
            if (CurrentState == LinkHealthState.Idle || !_enabled)
                return;

            var pids = _processManager.GetTargetProcessIds();
            if (pids.Count == 0)
            {
                // 游戏已退出：重置本轮会话状态，重新等待下一次游戏启动
                _lastProxyTrafficTick = 0;
                _consecutiveBypassHits = 0;
                _bypassAlertedForCurrentGameRun = false;
                SetStateInternal(LinkHealthState.WaitingForTraffic);
                return;
            }

            // 若本轮游戏运行期间已收到过真实网关流量，保持绿灯
            if (Interlocked.Read(ref _lastProxyTrafficTick) > 0)
            {
                _consecutiveBypassHits = 0;
                SetStateInternal(LinkHealthState.VerifiedActive);
                return;
            }

            var conns = TcpConnectionTools.GetConnectionsForPids(pids);

            // 检查游戏是否已建立指向本地代理端口或透明 443 回环地址的 TCP 连接
            bool connectedToSelf = conns.Any(c =>
                (IPAddress.IsLoopback(c.RemoteAddress) && c.RemotePort == _listenPort)
                || (_transparentLoopbackIp is not null && c.RemoteAddress.Equals(_transparentLoopbackIp) && c.RemotePort == 443));

            if (connectedToSelf)
            {
                _consecutiveBypassHits = 0;
                SetStateInternal(LinkHealthState.VerifiedActive);
                return;
            }

            // 检查游戏是否存在绕过本地回环、直接发往公网/虚拟网卡 443 端口的活跃 HTTPS 连接
            bool hasDirectExternal443 = conns.Any(c =>
                !IPAddress.IsLoopback(c.RemoteAddress)
                && c.RemotePort == 443
                && c.State is TcpConnectionTools.MIB_TCP_STATE_ESTAB or TcpConnectionTools.MIB_TCP_STATE_SYN_SENT);

            if (hasDirectExternal443)
            {
                _consecutiveBypassHits++;
                // 连续 2 次（约 4 秒）观测到直连 443 且本工具零流量 -> 判定被当前加速器模式或旧代理缓存绕过
                if (_consecutiveBypassHits >= 2)
                {
                    SetStateInternal(LinkHealthState.BypassWarning);
                    if (!_bypassAlertedForCurrentGameRun)
                    {
                        _bypassAlertedForCurrentGameRun = true;
                        alertMessage =
                            "检测到游戏正在直连公网 443 端口，流量未经过本守卫！\n" +
                            "可能原因：① 先开了游戏后开代理（已缓存旧状态）；② 当前加速器「进程模式」强行劫持绕过了系统代理。\n" +
                            "处理建议：请将本工具接入模式切换为「双擎混合模式」并重启游戏，或将加速器切换为「路由/TUN模式」。";
                    }
                }
            }
            else
            {
                _consecutiveBypassHits = 0;
            }
        }

        if (alertMessage is not null)
        {
            try { BypassWarningTriggered?.Invoke(this, alertMessage); }
            catch { }
        }
    }

    private void SetStateInternal(LinkHealthState next)
    {
        if (CurrentState == next)
            return;

        CurrentState = next;
        try { StateChanged?.Invoke(this, next); }
        catch { }
    }

    public void Dispose()
    {
        Stop();
    }
}
