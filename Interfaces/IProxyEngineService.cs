using System;
using System.Threading.Tasks;
using EftEndGuard.Models;

namespace EftEndGuard.Interfaces;

/// <summary>代理引擎生命周期与拦截事件的对外契约。</summary>
public interface IProxyEngineService : IDisposable
{
    /// <summary>代理当前是否已启动。</summary>
    bool IsRunning { get; }

    /// <summary>代理根证书是否已被系统信任（用于 HTTPS 解密）。</summary>
    bool IsCertificateTrusted { get; }

    /// <summary>当前生效的配置快照。</summary>
    AppConfig Config { get; }

    /// <summary>当前实时链路过流健康状态。</summary>
    LinkHealthState LinkHealth { get; }

    /// <summary>当前生效的接入与出站路由摘要（用于界面展示）。</summary>
    string RouteSummary { get; }

    /// <summary>无证书日志模式下的日志监控状态（定位进度/当前监控的 backend 日志文件）。</summary>
    string LogMonitorStatus { get; }

    /// <summary>每捕获到一条关键接口流量时触发（心跳 / Bot / 结算）。</summary>
    event EventHandler<TrafficLogEntry>? TrafficObserved;

    /// <summary>引擎内部发生需要提示用户的异常/状态时触发。</summary>
    event EventHandler<string>? StatusMessage;

    /// <summary>引擎日志（调试用）。</summary>
    event EventHandler<string>? EngineLog;

    /// <summary>实时链路健康状态或路由摘要变化时触发。</summary>
    event EventHandler<LinkHealthState>? LinkHealthChanged;

    /// <summary>检测到游戏流量绕过代理时触发告警消息。</summary>
    event EventHandler<string>? BypassAlert;

    /// <summary>无证书日志监控状态变化时触发。</summary>
    event EventHandler<string>? LogMonitorStatusChanged;

    /// <summary>启动代理（含根证书准备、接入挂载、上游代理串联与主动探针）。</summary>
    Task StartAsync(AppConfig config);

    /// <summary>停止代理并归还系统代理与 Hosts 设置。</summary>
    Task StopAsync();

    /// <summary>应用新配置；若引擎正在运行则自动重启使其生效。</summary>
    Task ApplyConfigAsync(AppConfig config);

    /// <summary>重新检测根证书是否已安装并受系统信任。</summary>
    bool CheckCertificateTrusted();

    /// <summary>重新安装 / 修复根证书（以管理员身份信任到机器级），返回是否成功且已信任。</summary>
    Task<bool> RepairCertificateAsync();

    /// <summary>从系统受信任根证书存储中卸载本工具根证书（用户级 + 机器级），返回卸载后是否仍处于受信任状态。</summary>
    Task<bool> UninstallCertificateAsync();
}
