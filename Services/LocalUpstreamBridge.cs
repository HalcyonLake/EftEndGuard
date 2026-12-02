using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Titanium.Web.Proxy.Models;

namespace EftEndGuard.Services;

/// <summary>
/// 进程内轻量 HTTP CONNECT 安全回源微桥接（监听 127.0.0.1 随机空闲端口）。
///
/// 作用：
/// 1) 保持 Titanium.Web.Proxy 的原始 TLS SNI（如 gw-pve.escapefromtarkov.com）完全不变，通过 Cloudflare SNI 校验；
/// 2) 由本桥接使用 <see cref="SecureDnsResolver"/> 解析真实公网 IP 建立 TCP 连接：
///    - 即使本机 hosts 将域名指到了 127.0.55.1，也不会发生代理自环；
///    - 即使处于进程模式（EftEndGuard.exe 未被加速器驱动加速），也能通过 DoH + 低延迟优选 IP 稳定连通网关；
///    - 即使处于路由/TUN 模式，连接真实公网 IP（或 Fake-IP）依然自动命中系统路由表进入加速虚拟网卡！
/// 3) 跟踪所有活跃出站 Socket：用户按 F10 拒绝回档瞬间，调用 <see cref="AbortAllActiveConnections"/>
///    以 Linger(true, 0) 直接向内核发送 TCP RST，0.1 毫秒级清空出站缓冲区。
/// </summary>
public sealed class LocalUpstreamBridge : IDisposable
{
    private readonly SecureDnsResolver _dnsResolver;
    private readonly Func<bool> _isAbandoningProvider;
    private readonly ConcurrentDictionary<Guid, TcpClient> _activeOutbounds = new();

    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private string? _dohUrl;
    private bool _hostsRedirectActive;

    private bool _holdEnabled;
    private int _bufferMs;
    private Func<string, bool>? _isTargetHostProvider;
    private Func<ExternalProxy?>? _externalUpstreamProvider;
    private readonly object _holdGate = new();
    private volatile TaskCompletionSource<bool>? _holdTcs;

    public LocalUpstreamBridge(SecureDnsResolver dnsResolver, Func<bool> isAbandoningProvider)
    {
        _dnsResolver = dnsResolver;
        _isAbandoningProvider = isAbandoningProvider;
    }

    public int ListenPort { get; private set; }
    public ExternalProxy? AsExternalProxy { get; private set; }

    /// <summary>启动本地回环 HTTP CONNECT 监听，分配随机空闲端口并生成对应的 ExternalProxy 描述。</summary>
    public void Start(
        string? dohServerUrl,
        bool hostsRedirectActive,
        bool holdEnabled = false,
        int bufferMs = 0,
        Func<string, bool>? isTargetHostProvider = null,
        Func<ExternalProxy?>? externalUpstreamProvider = null)
    {
        Stop();

        _dohUrl = dohServerUrl;
        _hostsRedirectActive = hostsRedirectActive;
        _holdEnabled = holdEnabled;
        _bufferMs = Math.Clamp(bufferMs, 0, 500);
        _isTargetHostProvider = isTargetHostProvider;
        _externalUpstreamProvider = externalUpstreamProvider;
        _holdTcs = null;
        _cts = new CancellationTokenSource();

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        ListenPort = ((IPEndPoint)_listener.LocalEndpoint).Port;
        // BypassLocalhost=false 允许 Titanium 将本地透明/目标流量经由此回环桥接器出站
        AsExternalProxy = new ExternalProxy("127.0.0.1", ListenPort)
        {
            ProxyType = ExternalProxyType.Http,
            BypassLocalhost = false,
            ProxyDnsRequests = true
        };

        _ = AcceptLoopAsync(_listener, _cts.Token);
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        _listener = null;
        AsExternalProxy = null;
        ListenPort = 0;
        ResumeTargetTunnels();
        AbortAllActiveConnections();
    }

    /// <summary>无证书日志模式命中 local/end 时调用：挂起所有目标 Host 隧道的上行转发，等待用户放行或拒绝。</summary>
    public void PauseTargetTunnels()
    {
        lock (_holdGate)
        {
            _holdTcs ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    /// <summary>用户允许上传或结束挂起时调用：释放所有被挂起的目标 Host 隧道上行字节流。</summary>
    public void ResumeTargetTunnels()
    {
        TaskCompletionSource<bool>? tcs;
        lock (_holdGate)
        {
            tcs = _holdTcs;
            _holdTcs = null;
        }
        tcs?.TrySetResult(true);
    }

    /// <summary>拒绝回档瞬间调用：对所有活跃出站连接置 Linger(0) 发送 TCP RST 立即掐断。</summary>
    public int AbortAllActiveConnections()
    {
        int count = 0;
        foreach (var kvp in _activeOutbounds)
        {
            if (_activeOutbounds.TryRemove(kvp.Key, out var client))
            {
                try
                {
                    client.LingerState = new LingerOption(true, 0);
                    client.Close();
                    client.Dispose();
                    count++;
                }
                catch { }
            }
        }
        ResumeTargetTunnels();
        return count;
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                client.NoDelay = true;
                _ = HandleClientAsync(client, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                if (ct.IsCancellationRequested) break;
            }
        }
    }

    /// <summary>
    /// 处理单条来自 Titanium 的 HTTP CONNECT 隧道请求：解析真实公网 IP（Hosts 劫持启用时禁用 Fake-IP 防自环），
    /// 建立出站连接并登记到 <see cref="_activeOutbounds"/>，随后执行全双工字节转发。
    /// </summary>
    private async Task HandleClientAsync(TcpClient inbound, CancellationToken ct)
    {
        Guid id = Guid.NewGuid();
        TcpClient? outbound = null;

        try
        {
            using (inbound)
            {
                if (_isAbandoningProvider())
                    return;

                var inStream = inbound.GetStream();
                var (host, port) = await ReadConnectHeaderAsync(inStream, ct).ConfigureAwait(false);
                if (string.IsNullOrEmpty(host) || port <= 0)
                    return;

                var ext = _externalUpstreamProvider?.Invoke();
                if (ext is not null)
                {
                    outbound = await ConnectViaExternalProxyAsync(ext, host, port, ct).ConfigureAwait(false);
                }
                else
                {
                    var ips = await _dnsResolver.ResolvePublicIpsAsync(
                        host,
                        _dohUrl,
                        targetPort: port,
                        allowSystemFakeIp: !_hostsRedirectActive,
                        cancellationToken: ct).ConfigureAwait(false);

                    if (ips.Length == 0 || _isAbandoningProvider())
                    {
                        await WriteAsciiAsync(inStream, "HTTP/1.1 502 Bad Gateway\r\n\r\n", ct).ConfigureAwait(false);
                        return;
                    }

                    // 依次尝试候选优选 IP
                    foreach (var ip in ips)
                    {
                        if (_isAbandoningProvider()) return;
                        var candidate = new TcpClient(ip.AddressFamily) { NoDelay = true };
                        try
                        {
                            using var connCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                            connCts.CancelAfter(3500);
                            await candidate.ConnectAsync(ip, port, connCts.Token).ConfigureAwait(false);
                            outbound = candidate;
                            break;
                        }
                        catch
                        {
                            try { candidate.Dispose(); } catch { }
                        }
                    }
                }

                if (outbound is null || _isAbandoningProvider())
                {
                    outbound?.Dispose();
                    await WriteAsciiAsync(inStream, "HTTP/1.1 504 Gateway Timeout\r\n\r\n", ct).ConfigureAwait(false);
                    return;
                }

                _activeOutbounds[id] = outbound;
                if (_isAbandoningProvider())
                {
                    AbortAllActiveConnections();
                    return;
                }

                await WriteAsciiAsync(inStream, "HTTP/1.1 200 Connection Established\r\n\r\n", ct).ConfigureAwait(false);

                var outStream = outbound.GetStream();
                bool isGuardedTarget = _holdEnabled && (_isTargetHostProvider?.Invoke(host) ?? false);
                var upTask = isGuardedTarget
                    ? CopyInboundWithHoldAsync(inStream, outStream, ct)
                    : inStream.CopyToAsync(outStream, 16384, ct);
                var downTask = outStream.CopyToAsync(inStream, 16384, ct);
                await Task.WhenAny(upTask, downTask).ConfigureAwait(false);
            }
        }
        catch
        {
            // 会话关闭或被熔断掐断
        }
        finally
        {
            _activeOutbounds.TryRemove(id, out _);
            if (outbound is not null)
            {
                try { outbound.Close(); outbound.Dispose(); } catch { }
            }
        }
    }

    private async Task CopyInboundWithHoldAsync(NetworkStream inStream, NetworkStream outStream, CancellationToken ct)
    {
        var buffer = new byte[16384];
        while (!ct.IsCancellationRequested)
        {
            int n = await inStream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
            if (n <= 0)
                break;

            // 微缓冲：确保 20ms 日志轮询有充足窗口先一步捕获 local/end 并置位挂起闸门
            if (_bufferMs > 0 && _holdTcs is null && !_isAbandoningProvider())
            {
                await Task.Delay(_bufferMs, ct).ConfigureAwait(false);
            }

            // 若日志已命中 local/end，阻塞在此等待用户放行或拒绝
            while (_holdTcs is { } hold)
            {
                await hold.Task.WaitAsync(ct).ConfigureAwait(false);
                if (_isAbandoningProvider())
                    return;
            }

            if (_isAbandoningProvider())
                return;

            await outStream.WriteAsync(buffer.AsMemory(0, n), ct).ConfigureAwait(false);
            await outStream.FlushAsync(ct).ConfigureAwait(false);
        }
    }

    private static async Task<TcpClient?> ConnectViaExternalProxyAsync(
        ExternalProxy ext, string targetHost, int targetPort, CancellationToken ct)
    {
        var client = new TcpClient { NoDelay = true };
        try
        {
            using var connCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connCts.CancelAfter(4000);
            await client.ConnectAsync(ext.HostName, ext.Port, connCts.Token).ConfigureAwait(false);

            var stream = client.GetStream();
            if (ext.ProxyType == ExternalProxyType.Socks5)
            {
                bool hasAuth = !string.IsNullOrEmpty(ext.UserName);
                byte[] greeting = hasAuth ? new byte[] { 0x05, 0x02, 0x00, 0x02 } : new byte[] { 0x05, 0x01, 0x00 };
                await stream.WriteAsync(greeting, connCts.Token).ConfigureAwait(false);

                var methodResp = new byte[2];
                await ReadExactAsync(stream, methodResp, connCts.Token).ConfigureAwait(false);
                if (methodResp[0] != 0x05 || methodResp[1] == 0xFF)
                    throw new IOException("SOCKS5 handshake rejected");

                if (methodResp[1] == 0x02)
                {
                    var uBytes = Encoding.UTF8.GetBytes(ext.UserName ?? string.Empty);
                    var pBytes = Encoding.UTF8.GetBytes(ext.Password ?? string.Empty);
                    var authReq = new byte[3 + uBytes.Length + pBytes.Length];
                    authReq[0] = 0x01;
                    authReq[1] = (byte)uBytes.Length;
                    uBytes.CopyTo(authReq, 2);
                    authReq[2 + uBytes.Length] = (byte)pBytes.Length;
                    pBytes.CopyTo(authReq, 3 + uBytes.Length);
                    await stream.WriteAsync(authReq, connCts.Token).ConfigureAwait(false);

                    var authResp = new byte[2];
                    await ReadExactAsync(stream, authResp, connCts.Token).ConfigureAwait(false);
                    if (authResp[1] != 0x00)
                        throw new IOException("SOCKS5 auth failed");
                }

                var hostBytes = Encoding.ASCII.GetBytes(targetHost);
                var req = new byte[7 + hostBytes.Length];
                req[0] = 0x05;
                req[1] = 0x01; // CONNECT
                req[2] = 0x00;
                req[3] = 0x03; // DOMAINNAME
                req[4] = (byte)hostBytes.Length;
                hostBytes.CopyTo(req, 5);
                req[5 + hostBytes.Length] = (byte)(targetPort >> 8);
                req[6 + hostBytes.Length] = (byte)(targetPort & 0xFF);
                await stream.WriteAsync(req, connCts.Token).ConfigureAwait(false);

                var head = new byte[4];
                await ReadExactAsync(stream, head, connCts.Token).ConfigureAwait(false);
                if (head[1] != 0x00)
                    throw new IOException($"SOCKS5 connect failed: {head[1]}");

                int skipLen = head[3] switch
                {
                    0x01 => 4 + 2,
                    0x04 => 16 + 2,
                    0x03 => (await ReadOneByteAsync(stream, connCts.Token).ConfigureAwait(false)) + 2,
                    _ => 0
                };
                if (skipLen > 0)
                    await ReadExactAsync(stream, new byte[skipLen], connCts.Token).ConfigureAwait(false);
            }
            else
            {
                var sb = new StringBuilder();
                sb.Append($"CONNECT {targetHost}:{targetPort} HTTP/1.1\r\n");
                sb.Append($"Host: {targetHost}:{targetPort}\r\n");
                if (!string.IsNullOrEmpty(ext.UserName))
                {
                    var creds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{ext.UserName}:{ext.Password ?? string.Empty}"));
                    sb.Append($"Proxy-Authorization: Basic {creds}\r\n");
                }
                sb.Append("\r\n");
                await WriteAsciiAsync(stream, sb.ToString(), connCts.Token).ConfigureAwait(false);

                var respHeader = await ReadHttpHeaderLineAsync(stream, connCts.Token).ConfigureAwait(false);
                if (!respHeader.Contains(" 200 ", StringComparison.Ordinal))
                    throw new IOException($"Upstream CONNECT rejected: {respHeader}");
            }

            return client;
        }
        catch
        {
            try { client.Dispose(); } catch { }
            return null;
        }
    }

    private static async Task ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (n <= 0) throw new EndOfStreamException();
            offset += n;
        }
    }

    private static async Task<int> ReadOneByteAsync(NetworkStream stream, CancellationToken ct)
    {
        var b = new byte[1];
        await ReadExactAsync(stream, b, ct).ConfigureAwait(false);
        return b[0];
    }

    private static async Task<string> ReadHttpHeaderLineAsync(NetworkStream stream, CancellationToken ct)
    {
        var buf = new MemoryStream(256);
        var one = new byte[1];
        int match = 0;
        while (buf.Length < 8192)
        {
            int n = await stream.ReadAsync(one.AsMemory(0, 1), ct).ConfigureAwait(false);
            if (n == 0) break;
            byte b = one[0];
            buf.WriteByte(b);
            if ((match is 0 or 2 && b == '\r') || (match is 1 or 3 && b == '\n'))
            {
                if (++match == 4) break;
            }
            else
            {
                match = b == '\r' ? 1 : 0;
            }
        }
        var text = Encoding.ASCII.GetString(buf.GetBuffer(), 0, (int)buf.Length);
        int eol = text.IndexOf("\r\n", StringComparison.Ordinal);
        return eol > 0 ? text[..eol] : text;
    }

    private static async Task<(string host, int port)> ReadConnectHeaderAsync(NetworkStream stream, CancellationToken ct)
    {
        var headerBuf = new MemoryStream(512);
        var oneByte = new byte[1];
        int matchState = 0; // 匹配 \r\n\r\n

        while (headerBuf.Length < 8192)
        {
            int n = await stream.ReadAsync(oneByte.AsMemory(0, 1), ct).ConfigureAwait(false);
            if (n == 0) return (string.Empty, 0);

            byte b = oneByte[0];
            headerBuf.WriteByte(b);

            if ((matchState is 0 or 2 && b == '\r') || (matchState is 1 or 3 && b == '\n'))
            {
                matchState++;
                if (matchState == 4) break;
            }
            else
            {
                matchState = b == '\r' ? 1 : 0;
            }
        }

        var text = Encoding.ASCII.GetString(headerBuf.GetBuffer(), 0, (int)headerBuf.Length);
        int lineEnd = text.IndexOf("\r\n", StringComparison.Ordinal);
        var firstLine = lineEnd > 0 ? text[..lineEnd] : text;

        // 形如: CONNECT gw-pve.escapefromtarkov.com:443 HTTP/1.1
        var parts = firstLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || !parts[0].Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
            return (string.Empty, 0);

        var authority = parts[1].Trim();
        int colon = authority.LastIndexOf(':');
        if (colon <= 0 || colon >= authority.Length - 1)
            return (authority, 443);

        var host = authority[..colon].Trim('[', ']');
        return int.TryParse(authority[(colon + 1)..], out int port) ? (host, port) : (host, 443);
    }

    private static ValueTask WriteAsciiAsync(NetworkStream stream, string text, CancellationToken ct)
    {
        var bytes = Encoding.ASCII.GetBytes(text);
        return stream.WriteAsync(bytes.AsMemory(), ct);
    }

    public void Dispose()
    {
        Stop();
        try { _cts?.Dispose(); } catch { }
    }
}
