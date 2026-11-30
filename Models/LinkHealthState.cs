namespace EftEndGuard.Models;

/// <summary>
/// 主动链路探针观测到的实时过流健康状态。
/// </summary>
public enum LinkHealthState
{
    /// <summary>代理未启动。</summary>
    Idle = 0,

    /// <summary>代理监听中，等待游戏启动或产生网关请求。</summary>
    WaitingForTraffic = 1,

    /// <summary>已观测到游戏流量经过本工具，守卫链路确认生效。</summary>
    VerifiedActive = 2,

    /// <summary>告警：检测到游戏进程存在直连公网 443 连接，但本工具未收到流量（疑似被当前加速器模式绕过）。</summary>
    BypassWarning = 3
}
