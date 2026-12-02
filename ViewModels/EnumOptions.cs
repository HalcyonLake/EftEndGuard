using System.Collections.Generic;
using EftEndGuard.Models;

namespace EftEndGuard.ViewModels;

/// <summary>下拉选项：值 + 中文显示名。用于把枚举以下拉方式呈现为中文文本。</summary>
public sealed class EnumOption<T> where T : struct, System.Enum
{
    public EnumOption(T value, string display) { Value = value; Display = display; }
    public T Value { get; }
    public string Display { get; }
    public override string ToString() => Display;
}

/// <summary>统一提供“接入模式 / 超时默认动作 / 触发模式”中文下拉选项。</summary>
public static class EnumOptions
{
    /// <summary>拦截工作模式（中文）。</summary>
    public static IReadOnlyList<EnumOption<GuardMode>> GuardModes { get; } = new List<EnumOption<GuardMode>>
    {
        new(GuardMode.CertificateLessLog, "无证书日志模式（默认·免装证书）"),
        new(GuardMode.HttpsDecryptProxy, "HTTPS 解密模式（需安装根证书）"),
    };

    /// <summary>本地流量接入模式（中文）。</summary>
    public static IReadOnlyList<EnumOption<IngressMode>> IngressModes { get; } = new List<EnumOption<IngressMode>>
    {
        new(IngressMode.SystemProxy, "自适应系统代理（推荐·支持串联/TUN）"),
        new(IngressMode.DualHybrid, "双擎混合（系统代理 + Hosts透明兜底）"),
        new(IngressMode.HostsTransparent, "仅 Hosts 透明回环（不改系统代理）"),
    };

    /// <summary>超时默认动作（仅含可执行的两个动作，中文）。</summary>
    public static IReadOnlyList<EnumOption<InterceptDecision>> TimeoutActions { get; } = new List<EnumOption<InterceptDecision>>
    {
        new(InterceptDecision.AllowUpload, "允许上传"),
        new(InterceptDecision.BlockAndKill, "拒绝并强杀"),
    };

    /// <summary>触发模式（中文）。</summary>
    public static IReadOnlyList<EnumOption<HotkeyTriggerMode>> TriggerModes { get; } = new List<EnumOption<HotkeyTriggerMode>>
    {
        new(HotkeyTriggerMode.SinglePress, "单击触发"),
        new(HotkeyTriggerMode.Hold, "长按触发"),
    };
}
