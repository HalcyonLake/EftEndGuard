namespace EftEndGuard.Models;

/// <summary>
/// 本地流量接入模式（决定如何将游戏流量引入本工具）。
/// </summary>
public enum IngressMode
{
    /// <summary>
    /// 自适应系统代理（默认推荐）：接管 LAN + VPN/RAS 连接代理，自动串联原有上游代理并实时防顶号。
    /// 兼容路由/TUN模式、常规 WFP 进程模式及各类系统代理软件。
    /// </summary>
    SystemProxy = 0,

    /// <summary>
    /// 双擎混合模式：同时启用「自适应系统代理」与「Hosts 回环别名透明代理 (127.0.55.1:443)」。
    /// 即使游戏已提前启动缓存了无代理状态，或加速器忽略系统代理，仍可通过本地回环 443 捕获。
    /// </summary>
    DualHybrid = 1,

    /// <summary>
    /// 仅 Hosts 透明回环模式：完全不触碰 Windows 系统代理，仅将目标网关通过 Hosts 指向 127.0.55.1:443，
    /// 并通过内置安全 DoH / 上游代理回源。对浏览器与其他全局代理零干扰。
    /// </summary>
    HostsTransparent = 2
}
