using System;
using System.Net;
using System.Net.Sockets;
using Titanium.Web.Proxy.Models;

namespace EftEndGuard.Services;

/// <summary>
/// 解析后的上游代理规格（支持 HTTP / SOCKS4 / SOCKS5）。
/// </summary>
public sealed record UpstreamProxySpec(
    string Host,
    int Port,
    ExternalProxyType ProxyType,
    string? UserName = null,
    string? Password = null)
{
    public string DisplayText => $"{ProxyType.ToString().ToUpperInvariant()} {Host}:{Port}";

    public ExternalProxy ToExternalProxy()
    {
        var proxy = string.IsNullOrEmpty(UserName)
            ? new ExternalProxy(Host, Port)
            : new ExternalProxy(Host, Port, UserName, Password ?? string.Empty);

        proxy.ProxyType = ProxyType;
        proxy.BypassLocalhost = true;
        // HTTP CONNECT 代理默认由上游代理自行解析域名；SOCKS4/5 开启 ProxyDnsRequests 避免本地 DNS 污染
        proxy.ProxyDnsRequests = ProxyType != ExternalProxyType.Http;
        return proxy;
    }
}

/// <summary>
/// 解析 Windows WinINet ProxyServer 字符串或用户自定义代理地址（严格防自环）。
/// 支持格式：
/// - 127.0.0.1:7890
/// - http://127.0.0.1:7890 / socks5://user:pass@127.0.0.1:10808 / socks4://127.0.0.1:1080
/// - http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:10808
/// </summary>
public static class UpstreamProxyParser
{
    public static bool TryParse(string? raw, int selfListenPort, out UpstreamProxySpec? spec)
    {
        spec = null;
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var text = raw.Trim();

        // 1. 处理 WinINet 多协议分号分隔格式：https=host:port;http=host:port;socks=host:port
        if (text.Contains('='))
        {
            string? httpsCandidate = null;
            string? httpCandidate = null;
            string? socksCandidate = null;

            foreach (var part in text.Split(new[] { ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                int eq = part.IndexOf('=');
                if (eq <= 0 || eq >= part.Length - 1) continue;
                var schemeKey = part[..eq].Trim().ToLowerInvariant();
                var val = part[(eq + 1)..].Trim();

                if (schemeKey == "https") httpsCandidate = val;
                else if (schemeKey == "http") httpCandidate = val;
                else if (schemeKey is "socks" or "socks5" or "socks4") socksCandidate = schemeKey + "://" + val;
            }

            var chosen = httpsCandidate ?? httpCandidate ?? socksCandidate;
            if (chosen is null)
                return false;

            text = chosen;
        }

        // 2. 若不含协议前缀，补齐默认 http:// 供 Uri 解析
        if (!text.Contains("://", StringComparison.Ordinal))
            text = "http://" + text;

        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri))
            return false;

        if (string.IsNullOrWhiteSpace(uri.Host) || uri.Port is < 1 or > 65535)
            return false;

        ExternalProxyType proxyType = uri.Scheme.ToLowerInvariant() switch
        {
            "http" or "https" => ExternalProxyType.Http,
            "socks5" or "socks5h" or "socks" => ExternalProxyType.Socks5,
            "socks4" or "socks4a" => ExternalProxyType.Socks4,
            _ => (ExternalProxyType)(-1)
        };

        if ((int)proxyType < 0)
            return false;

        // 3. 防自环校验：禁止指向本工具自身的监听端口或透明 443 回环地址
        if (IsLoopbackHost(uri.Host))
        {
            if (uri.Port == selfListenPort)
                return false;
            if (uri.Port == 443 && uri.Host.StartsWith("127.0.55.", StringComparison.Ordinal))
                return false;
        }

        string? user = null;
        string? pass = null;
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            var parts = uri.UserInfo.Split(':', 2);
            user = Uri.UnescapeDataString(parts[0]);
            if (parts.Length > 1)
                pass = Uri.UnescapeDataString(parts[1]);
        }

        spec = new UpstreamProxySpec(uri.Host, uri.Port, proxyType, user, pass);
        return true;
    }

    /// <summary>判断是否为本工具自身的监听地址，防止代理串联时形成本地死循环。</summary>
    public static bool IsSelfProxy(string? rawProxyServer, int selfListenPort)
    {
        if (string.IsNullOrWhiteSpace(rawProxyServer))
            return false;

        var trimmed = rawProxyServer.Trim();
        return trimmed.Equals($"127.0.0.1:{selfListenPort}", StringComparison.OrdinalIgnoreCase)
               || trimmed.Equals($"localhost:{selfListenPort}", StringComparison.OrdinalIgnoreCase)
               || trimmed.Equals($"[::1]:{selfListenPort}", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsLoopbackHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        var h = host.Trim().Trim('[', ']');
        if (h.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            return true;
        return IPAddress.TryParse(h, out var ip) && IPAddress.IsLoopback(ip);
    }

    /// <summary>快速探测上游代理端口是否存活（防止串联到昨天崩溃残留的死端口导致断网）。</summary>
    public static bool IsReachable(UpstreamProxySpec spec, int timeoutMs = 200)
    {
        try
        {
            using var client = new TcpClient();
            var ar = client.BeginConnect(spec.Host, spec.Port, null, null);
            bool signaled = ar.AsyncWaitHandle.WaitOne(TimeSpan.FromMilliseconds(timeoutMs));
            if (!signaled || !client.Connected)
                return false;
            client.EndConnect(ar);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
