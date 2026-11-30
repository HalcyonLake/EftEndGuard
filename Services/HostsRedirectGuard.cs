using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace EftEndGuard.Services;

/// <summary>
/// 系统 Hosts 回环别名映射守卫（专用于「双擎混合」与「Hosts 透明回环模式」）。
///
/// 原理：
/// 将目标网关域名临时映射到专用本地回环别名 IP（默认 127.0.55.1），配合 TransparentProxyEndPoint(127.0.55.1, 443) 捕获 HTTPS。
/// 1) 127.0.55.1 位于 127.0.0.0/8 回环段，WFP 进程模式加速器驱动会自动放行本地回环；
/// 2) 即使游戏已提前启动缓存了无代理状态，或加速器忽略 WinINet 系统代理，刷新 DNS 缓存后仍可立即捕获；
/// 3) 每条写入均带唯一标记 # EftEndGuard-Managed，启动自检、正常停止与异常崩溃时幂等清理并调用 DnsFlushResolverCache。
/// </summary>
public sealed class HostsRedirectGuard
{
    private const string ManagedTag = "# EftEndGuard-Managed";
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly object _gate = new();
    private readonly HashSet<string> _managedDomains = new(StringComparer.OrdinalIgnoreCase);
    private string _activeLoopbackIp = "127.0.55.1";
    private bool _active;

    private static string HostsFilePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern uint DnsFlushResolverCache();

    /// <summary>当前透明映射是否已激活。</summary>
    public bool IsActive => _active;

    /// <summary>
    /// 写入目标网关的临时回环映射并刷新系统 DNS 缓存。
    /// </summary>
    public bool ApplyRedirect(string loopbackIp, IEnumerable<string> domains)
    {
        if (!IPAddress.TryParse(loopbackIp, out var ip) || !IPAddress.IsLoopback(ip))
            return false;

        lock (_gate)
        {
            try
            {
                _activeLoopbackIp = ip.ToString();
                _managedDomains.Clear();

                foreach (var d in domains)
                {
                    var clean = d?.Trim().TrimEnd('.');
                    if (IsSafeDomainName(clean))
                        _managedDomains.Add(clean!);
                }

                if (_managedDomains.Count == 0)
                    return false;

                RewriteHostsFileInternal(_activeLoopbackIp, _managedDomains);
                _active = true;
                FlushDnsCache();
                return true;
            }
            catch (Exception ex)
            {
                Trace.WriteLine("[HostsRedirectGuard] ApplyRedirect failed: " + ex);
                return false;
            }
        }
    }

    /// <summary>运行期观测到新的分片网关子域名（如 gw-pve-02.escapefromtarkov.com）时动态追加映射。</summary>
    public void TryAddObservedDomain(string? domain)
    {
        if (!_active || string.IsNullOrWhiteSpace(domain))
            return;

        var clean = domain.Trim().TrimEnd('.');
        if (!IsSafeDomainName(clean))
            return;

        lock (_gate)
        {
            if (!_active || _managedDomains.Contains(clean))
                return;

            try
            {
                _managedDomains.Add(clean);
                RewriteHostsFileInternal(_activeLoopbackIp, _managedDomains);
                FlushDnsCache();
            }
            catch (Exception ex)
            {
                Trace.WriteLine("[HostsRedirectGuard] TryAddObservedDomain failed: " + ex);
            }
        }
    }

    /// <summary>幂等清除所有带 # EftEndGuard-Managed 标记的临时条目并刷新系统 DNS 缓存。</summary>
    public void Cleanup()
    {
        lock (_gate)
        {
            _active = false;
            _managedDomains.Clear();

            try
            {
                var path = HostsFilePath;
                if (!File.Exists(path))
                    return;

                var lines = File.ReadAllLines(path, Encoding.UTF8);
                bool hasManaged = lines.Any(l => l.Contains(ManagedTag, StringComparison.OrdinalIgnoreCase));
                if (!hasManaged)
                    return;

                var kept = lines.Where(l => !l.Contains(ManagedTag, StringComparison.OrdinalIgnoreCase)).ToList();
                WriteAllLinesSafe(path, kept);
                FlushDnsCache();
            }
            catch (Exception ex)
            {
                Trace.WriteLine("[HostsRedirectGuard] Cleanup failed: " + ex);
            }
        }
    }

    private static void RewriteHostsFileInternal(string loopbackIp, IReadOnlyCollection<string> domains)
    {
        var path = HostsFilePath;
        var existingLines = File.Exists(path)
            ? File.ReadAllLines(path, Encoding.UTF8)
                .Where(l => !l.Contains(ManagedTag, StringComparison.OrdinalIgnoreCase))
                .ToList()
            : new List<string>();

        // 移除尾部多余连续空行，保持 hosts 整洁
        while (existingLines.Count > 0 && string.IsNullOrWhiteSpace(existingLines[^1]))
            existingLines.RemoveAt(existingLines.Count - 1);

        foreach (var domain in domains.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            existingLines.Add($"{loopbackIp} {domain} {ManagedTag}");
        }

        WriteAllLinesSafe(path, existingLines);
    }

    private static void WriteAllLinesSafe(string path, List<string> lines)
    {
        // 移除可能带有的只读属性
        try
        {
            if (File.Exists(path))
            {
                var attrs = File.GetAttributes(path);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
            }
        }
        catch { }

        // Windows hosts 文件若带 UTF-8 BOM，首行注释/域名可能解析异常，故固定写入无 BOM UTF-8
        var content = string.Join(Environment.NewLine, lines) + Environment.NewLine;
        File.WriteAllText(path, content, Utf8NoBom);
    }

    /// <summary>校验域名格式：hosts 不支持通配符、空白符与纯 IP，且需至少包含一级点号。</summary>
    private static bool IsSafeDomainName(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain) || domain.Contains('*') || domain.Contains(' ') || domain.Contains('\t'))
            return false;
        if (IPAddress.TryParse(domain, out _))
            return false;
        return domain.Contains('.');
    }

    public static void FlushDnsCache()
    {
        try { _ = DnsFlushResolverCache(); }
        catch { }
    }
}
