using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace EftEndGuard.Services;

/// <summary>
/// 内置安全 DNS 解析器（RFC 8484 DoH + 纯净 UDP DNS 双通道回退 + 低延迟 IP 优选）。
///
/// 解决两大核心痛点：
/// 1) 进程模式下 EftEndGuard.exe 独立出站时，绕开本地运营商 DNS 污染，并对多个 Cloudflare Anycast IP 做毫秒级竞速优选；
/// 2) 开启 Hosts 透明回环（127.0.55.1）时，完全绕过本机 hosts 文件解析真实公网 IP，彻底杜绝代理自环死循环。
/// </summary>
public sealed class SecureDnsResolver : IDisposable
{
    private sealed record CacheEntry(IPAddress[] Addresses, long ExpireTick);

    private static readonly string[] FallbackDohUrls =
    {
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "https://1.1.1.1/dns-query"
    };

    private static readonly IPAddress[] FallbackUdpDnsServers =
    {
        IPAddress.Parse("223.5.5.5"),
        IPAddress.Parse("119.29.29.29"),
        IPAddress.Parse("1.1.1.1")
    };

    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly HttpClient _dohHttpClient;
    private const int CacheTtlMs = 180_000; // 3 分钟缓存

    public SecureDnsResolver()
    {
        // 关键：UseProxy = false 确保 DoH 请求直达公共 DNS IP，绝不回流进 127.0.0.1:ListenPort 系统代理！
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromMilliseconds(1500),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        };
        _dohHttpClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMilliseconds(2200)
        };
    }

    /// <summary>
    /// 解析目标主机的真实公网 IPv4 地址列表（按连通延迟从快到慢排序，严格排除 127.0.0.0/8 回环地址）。
    /// </summary>
    /// <param name="host">目标域名或 IP 字面量。</param>
    /// <param name="primaryDohUrl">用户配置的主 DoH 端点 URL；为空或非法时自动使用内置公共 DoH。</param>
    /// <param name="targetPort">用于 TCP 握手延迟竞速测速的目标端口（默认 443）。</param>
    /// <param name="allowSystemFakeIp">
    /// 是否允许优先采纳系统 DNS 返回的 Fake-IP（198.18.0.0/15）。
    /// 未启用 Hosts 劫持时开启，可让回源流量继续命中 Clash/Sing-box TUN 虚拟网卡的域名分流规则。
    /// </param>
    /// <param name="cancellationToken">取消令牌。</param>
    public async Task<IPAddress[]> ResolvePublicIpsAsync(
        string host,
        string? primaryDohUrl,
        int targetPort = 443,
        bool allowSystemFakeIp = false,
        CancellationToken cancellationToken = default)
    {
        if (IPAddress.TryParse(host, out var literalIp))
            return new[] { literalIp };

        // 0. 若未启用 Hosts 劫持且系统处于 Clash TUN Fake-IP 模式（198.18.0.0/15），优先保留 Fake-IP 以命中 TUN 域名分流规则
        if (allowSystemFakeIp)
        {
            try
            {
                var sysIps = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, cancellationToken).ConfigureAwait(false);
                var fakeIps = sysIps.Where(IsBenchmarkFakeIp).ToArray();
                if (fakeIps.Length > 0)
                    return fakeIps;
            }
            catch { }
        }

        var now = Environment.TickCount64;
        if (_cache.TryGetValue(host, out var cached) && cached.ExpireTick > now && cached.Addresses.Length > 0)
            return cached.Addresses;

        var wireQuery = BuildDnsWireQuery(host, qtype: 1); // A 记录

        // 1. 优先并发查询 DoH（主配置 + 备用公共 DoH）
        var dohEndpoints = new List<string>();
        if (!string.IsNullOrWhiteSpace(primaryDohUrl) && Uri.TryCreate(primaryDohUrl.Trim(), UriKind.Absolute, out _))
            dohEndpoints.Add(primaryDohUrl.Trim());

        foreach (var fb in FallbackDohUrls)
        {
            if (!dohEndpoints.Contains(fb, StringComparer.OrdinalIgnoreCase))
                dohEndpoints.Add(fb);
        }

        var discovered = new List<IPAddress>();
        var dohTasks = dohEndpoints.Take(3).Select(url => QueryDohWireAsync(url, wireQuery, cancellationToken)).ToArray();
        try
        {
            var results = await Task.WhenAll(dohTasks).ConfigureAwait(false);
            foreach (var arr in results)
            {
                foreach (var ip in arr)
                {
                    if (IsValidPublicOrTunIp(ip) && !discovered.Contains(ip))
                        discovered.Add(ip);
                }
            }
        }
        catch { }

        // 2. 若 DoH 全部超时/受阻，回退纯净 UDP 53 查询（同样不经过本机 hosts 文件）
        if (discovered.Count == 0)
        {
            var udpTasks = FallbackUdpDnsServers.Select(srv => QueryUdpDnsAsync(srv, wireQuery, cancellationToken)).ToArray();
            try
            {
                var results = await Task.WhenAll(udpTasks).ConfigureAwait(false);
                foreach (var arr in results)
                {
                    foreach (var ip in arr)
                    {
                        if (IsValidPublicOrTunIp(ip) && !discovered.Contains(ip))
                            discovered.Add(ip);
                    }
                }
            }
            catch { }
        }

        // 3. 终极回退：系统 DNS（依然严格过滤掉 127.0.0.0/8，绝不允许自环）
        if (discovered.Count == 0)
        {
            try
            {
                var sys = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
                foreach (var ip in sys)
                {
                    if (!IPAddress.IsLoopback(ip) && !discovered.Contains(ip))
                        discovered.Add(ip);
                }
            }
            catch { }
        }

        if (discovered.Count == 0)
            return Array.Empty<IPAddress>();

        // 4. 多 IP 毫秒级 TCP 握手竞速排序（优选最快 Cloudflare/网关节点）
        var ranked = discovered.Count > 1
            ? await RankIpsByLatencyAsync(discovered, targetPort, cancellationToken).ConfigureAwait(false)
            : discovered.ToArray();

        _cache[host] = new CacheEntry(ranked, Environment.TickCount64 + CacheTtlMs);
        return ranked;
    }

    /// <summary>通过 RFC 8484 HTTP POST (application/dns-message) 向指定 DoH 端点查询 A 记录。</summary>
    private async Task<IPAddress[]> QueryDohWireAsync(string dohUrl, byte[] wireQuery, CancellationToken ct)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, dohUrl)
            {
                Content = new ByteArrayContent(wireQuery)
            };
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

            using var resp = await _dohHttpClient.SendAsync(req, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return Array.Empty<IPAddress>();

            var bytes = await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
            return ParseDnsWireResponseARecords(bytes);
        }
        catch
        {
            return Array.Empty<IPAddress>();
        }
    }

    /// <summary>向指定公共 DNS 服务器发送原生 UDP 53 查询（900ms 超时），绕过本机 hosts 文件。</summary>
    private static async Task<IPAddress[]> QueryUdpDnsAsync(IPAddress server, byte[] wireQuery, CancellationToken ct)
    {
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linkedCts.CancelAfter(900);

            await udp.SendAsync(wireQuery, new IPEndPoint(server, 53), linkedCts.Token).ConfigureAwait(false);
            var res = await udp.ReceiveAsync(linkedCts.Token).ConfigureAwait(false);
            return ParseDnsWireResponseARecords(res.Buffer);
        }
        catch
        {
            return Array.Empty<IPAddress>();
        }
    }

    /// <summary>
    /// 对前 4 个候选 IP 并发执行 700ms 超时的 TCP 握手测速并按耗时升序排列，其余候选顺延附后，
    /// 以在控制解析总耗时的同时优选低延迟 Cloudflare/网关节点。
    /// </summary>
    private static async Task<IPAddress[]> RankIpsByLatencyAsync(List<IPAddress> candidates, int port, CancellationToken ct)
    {
        var probeSet = candidates.Take(4).ToArray();
        var tasks = probeSet.Select(async ip =>
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                using var tcp = new TcpClient(ip.AddressFamily);
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(700);
                await tcp.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);
                return (ip, costMs: sw.ElapsedMilliseconds);
            }
            catch
            {
                return (ip, costMs: long.MaxValue);
            }
        }).ToArray();

        var finished = await Task.WhenAll(tasks).ConfigureAwait(false);
        var ordered = finished.OrderBy(x => x.costMs).Select(x => x.ip).ToList();
        foreach (var rest in candidates.Skip(4))
            ordered.Add(rest);
        return ordered.ToArray();
    }

    private static bool IsBenchmarkFakeIp(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        // Clash / Sing-box 标准 Fake-IP 网段 198.18.0.0/15
        return b[0] == 198 && (b[1] == 18 || b[1] == 19);
    }

    /// <summary>过滤无效/不可路由地址：排除 0.0.0.0/8（未指定）、127.0.0.0/8（防自环）及 224.0.0.0+（组播/保留段）。</summary>
    private static bool IsValidPublicOrTunIp(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.None) || ip.Equals(IPAddress.Broadcast))
            return false;

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] == 0 || b[0] == 127 || b[0] >= 224)
                return false;
        }
        return true;
    }

    /// <summary>构造标准 RFC 1035 二进制 DNS 查询报文。</summary>
    private static byte[] BuildDnsWireQuery(string domain, ushort qtype)
    {
        using var ms = new MemoryStream(64);
        ushort txId = (ushort)Random.Shared.Next(1, 65535);
        WriteUInt16BE(ms, txId);
        WriteUInt16BE(ms, 0x0100); // 标准递归查询 RD=1
        WriteUInt16BE(ms, 1);      // QDCOUNT = 1
        WriteUInt16BE(ms, 0);      // ANCOUNT
        WriteUInt16BE(ms, 0);      // NSCOUNT
        WriteUInt16BE(ms, 0);      // ARCOUNT

        foreach (var label in domain.Trim().TrimEnd('.').Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes, 0, bytes.Length);
        }
        ms.WriteByte(0); // 根结束符

        WriteUInt16BE(ms, qtype); // QTYPE: 1 = A
        WriteUInt16BE(ms, 1);     // QCLASS: 1 = IN
        return ms.ToArray();
    }

    /// <summary>解析标准 RFC 1035 DNS 响应报文中的 IPv4 A 记录。</summary>
    private static IPAddress[] ParseDnsWireResponseARecords(byte[] buf)
    {
        if (buf is null || buf.Length < 12)
            return Array.Empty<IPAddress>();

        int flags = (buf[2] << 8) | buf[3];
        int rcode = flags & 0x0F;
        if (rcode != 0)
            return Array.Empty<IPAddress>();

        int qdCount = (buf[4] << 8) | buf[5];
        int anCount = (buf[6] << 8) | buf[7];
        if (anCount <= 0)
            return Array.Empty<IPAddress>();

        int offset = 12;
        for (int q = 0; q < qdCount; q++)
        {
            if (!SkipDnsName(buf, ref offset) || offset + 4 > buf.Length)
                return Array.Empty<IPAddress>();
            offset += 4;
        }

        var results = new List<IPAddress>();
        for (int a = 0; a < anCount; a++)
        {
            if (!SkipDnsName(buf, ref offset) || offset + 10 > buf.Length)
                break;

            int type = (buf[offset] << 8) | buf[offset + 1];
            int cls = (buf[offset + 2] << 8) | buf[offset + 3];
            int rdLength = (buf[offset + 8] << 8) | buf[offset + 9];
            offset += 10;

            if (offset + rdLength > buf.Length)
                break;

            if (type == 1 && cls == 1 && rdLength == 4)
            {
                var ipBytes = new byte[4];
                Buffer.BlockCopy(buf, offset, ipBytes, 0, 4);
                results.Add(new IPAddress(ipBytes));
            }

            offset += rdLength;
        }

        return results.ToArray();
    }

    private static bool SkipDnsName(byte[] buf, ref int offset)
    {
        int jumps = 0;
        while (offset < buf.Length)
        {
            byte len = buf[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }

            // 压缩指针 11xxxxxx
            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 1 >= buf.Length) return false;
                offset += 2;
                return true;
            }

            offset += 1 + len;
            // 防止畸形/恶意 DNS 报文中的标签环路导致死循环
            if (++jumps > 64) return false;
        }
        return false;
    }

    private static void WriteUInt16BE(Stream s, ushort val)
    {
        s.WriteByte((byte)(val >> 8));
        s.WriteByte((byte)(val & 0xFF));
    }

    public void Dispose()
    {
        try { _dohHttpClient.Dispose(); } catch { }
    }
}
