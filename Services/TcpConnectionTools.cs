using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;

namespace EftEndGuard.Services;

/// <summary>
/// 基于 Windows 标准 IP Helper API (iphlpapi.dll) 的系统 TCP 连接表只读观测与毫秒级断连工具。
///
/// 安全合规特性：
/// - 全程只查询操作系统网络协议栈全局表，绝不对游戏进程调用 OpenProcess 读取内存，对反作弊 100% 零侵入；
/// - 拒绝回档时通过管理员权限调用 SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)，在 < 1 毫秒内由系统内核直接销毁目标进程的活跃 TCP 连接。
/// </summary>
public static class TcpConnectionTools
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const uint ERROR_INSUFFICIENT_BUFFER = 122;

    // TCP 状态常量
    public const uint MIB_TCP_STATE_LISTEN = 2;
    public const uint MIB_TCP_STATE_SYN_SENT = 3;
    public const uint MIB_TCP_STATE_SYN_RCVD = 4;
    public const uint MIB_TCP_STATE_ESTAB = 5;
    public const uint MIB_TCP_STATE_FIN_WAIT1 = 6;
    public const uint MIB_TCP_STATE_FIN_WAIT2 = 7;
    public const uint MIB_TCP_STATE_CLOSE_WAIT = 8;
    public const uint MIB_TCP_STATE_DELETE_TCB = 12;

    public readonly record struct TcpConnectionSnapshot(
        int OwningPid,
        IPAddress LocalAddress,
        int LocalPort,
        IPAddress RemoteAddress,
        int RemotePort,
        uint State);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucRemoteAddr;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint SetTcpEntry(ref MIB_TCPROW pTcpRow);

    /// <summary>
    /// 获取指定 PID 集合当前持有的所有活跃 TCP 连接（IPv4 + IPv6）。
    /// </summary>
    public static List<TcpConnectionSnapshot> GetConnectionsForPids(IReadOnlyCollection<int> pids)
    {
        var result = new List<TcpConnectionSnapshot>();
        if (pids is null || pids.Count == 0)
            return result;

        var pidSet = new HashSet<int>(pids);
        ReadIpv4Connections(pidSet, result);
        ReadIpv6Connections(pidSet, result);
        return result;
    }

    /// <summary>
    /// 重置指定进程名（如 BsgLauncher）当前指向公网 443 端口的闲置 Keep-Alive 连接（不杀进程）。
    /// 用于开启 Hosts 透明模式后，让已打开的启动器释放旧加速器 IP 的长连接，下次点击开始游戏时自动走统一出口 IP 获取 Token。
    /// </summary>
    public static int ResetHttpsKeepAliveForProcess(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
            return 0;

        var pids = new HashSet<int>();
        try
        {
            foreach (var p in System.Diagnostics.Process.GetProcessesByName(processName))
            {
                try { pids.Add(p.Id); } catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }

        if (pids.Count == 0)
            return 0;

        int reset = 0;
        int bufSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (bufSize <= 0) return 0;

        IntPtr tablePtr = Marshal.AllocHGlobal(bufSize);
        try
        {
            uint ret = GetExtendedTcpTable(tablePtr, ref bufSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret == ERROR_INSUFFICIENT_BUFFER)
            {
                Marshal.FreeHGlobal(tablePtr);
                tablePtr = Marshal.AllocHGlobal(bufSize);
                ret = GetExtendedTcpTable(tablePtr, ref bufSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            }
            if (ret != 0) return 0;

            int rowCount = Marshal.ReadInt32(tablePtr);
            IntPtr rowPtr = tablePtr + 4;
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < rowCount; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr += rowSize;

                int pid = unchecked((int)row.dwOwningPid);
                if (!pids.Contains(pid)) continue;

                var remoteIp = new IPAddress(row.dwRemoteAddr);
                int remotePort = NetworkPortToHost(row.dwRemotePort);
                if (IPAddress.IsLoopback(remoteIp) || remotePort != 443)
                    continue;

                // 仅重置活跃连接（SYN_SENT=3 ~ LAST_ACK=10），跳过 LISTEN / CLOSED / TIME_WAIT
                if (row.dwState is >= MIB_TCP_STATE_SYN_SENT and <= 10)
                {
                    var killRow = new MIB_TCPROW
                    {
                        dwState = MIB_TCP_STATE_DELETE_TCB,
                        dwLocalAddr = row.dwLocalAddr,
                        dwLocalPort = row.dwLocalPort,
                        dwRemoteAddr = row.dwRemoteAddr,
                        dwRemotePort = row.dwRemotePort
                    };
                    if (SetTcpEntry(ref killRow) == 0)
                        reset++;
                }
            }
        }
        catch { }
        finally
        {
            Marshal.FreeHGlobal(tablePtr);
        }

        return reset;
    }

    /// <summary>
    /// 毫秒级内核断流：将指定 PID 持有的所有非监听 IPv4 TCP 连接置为 DELETE_TCB（立即触发内核 RST 销毁连接）。
    /// 返回成功终止的活跃连接条数。
    /// </summary>
    public static int KillProcessTcpConnections(IReadOnlyCollection<int> pids)
    {
        if (pids is null || pids.Count == 0)
            return 0;

        var pidSet = new HashSet<int>(pids);
        int killed = 0;
        int bufSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (bufSize <= 0)
            return 0;

        IntPtr tablePtr = Marshal.AllocHGlobal(bufSize);
        try
        {
            uint ret = GetExtendedTcpTable(tablePtr, ref bufSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret == ERROR_INSUFFICIENT_BUFFER)
            {
                Marshal.FreeHGlobal(tablePtr);
                tablePtr = Marshal.AllocHGlobal(bufSize);
                ret = GetExtendedTcpTable(tablePtr, ref bufSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            }

            if (ret != 0)
                return 0;

            int rowCount = Marshal.ReadInt32(tablePtr);
            IntPtr rowPtr = tablePtr + 4;
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < rowCount; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr += rowSize;

                int pid = unchecked((int)row.dwOwningPid);
                if (!pidSet.Contains(pid))
                    continue;

                // 仅销毁活跃连接（SYN_SENT ~ LAST_ACK），跳过 LISTEN / CLOSED / TIME_WAIT
                // 仅重置活跃连接（SYN_SENT=3 ~ LAST_ACK=10），跳过 LISTEN / CLOSED / TIME_WAIT
                if (row.dwState is >= MIB_TCP_STATE_SYN_SENT and <= 10)
                {
                    var killRow = new MIB_TCPROW
                    {
                        dwState = MIB_TCP_STATE_DELETE_TCB,
                        dwLocalAddr = row.dwLocalAddr,
                        dwLocalPort = row.dwLocalPort,
                        dwRemoteAddr = row.dwRemoteAddr,
                        dwRemotePort = row.dwRemotePort
                    };

                    if (SetTcpEntry(ref killRow) == 0)
                        killed++;
                }
            }
        }
        catch
        {
            // 内核表操作异常不阻断后续进程强杀
        }
        finally
        {
            Marshal.FreeHGlobal(tablePtr);
        }

        return killed;
    }

    private static void ReadIpv4Connections(HashSet<int> pidSet, List<TcpConnectionSnapshot> output)
    {
        int bufSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (bufSize <= 0) return;

        IntPtr tablePtr = Marshal.AllocHGlobal(bufSize);
        try
        {
            uint ret = GetExtendedTcpTable(tablePtr, ref bufSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret == ERROR_INSUFFICIENT_BUFFER)
            {
                Marshal.FreeHGlobal(tablePtr);
                tablePtr = Marshal.AllocHGlobal(bufSize);
                ret = GetExtendedTcpTable(tablePtr, ref bufSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            }
            if (ret != 0) return;

            int count = Marshal.ReadInt32(tablePtr);
            IntPtr rowPtr = tablePtr + 4;
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr += rowSize;

                int pid = unchecked((int)row.dwOwningPid);
                if (!pidSet.Contains(pid)) continue;
                if (row.dwState is not (MIB_TCP_STATE_SYN_SENT or MIB_TCP_STATE_ESTAB or MIB_TCP_STATE_CLOSE_WAIT or MIB_TCP_STATE_FIN_WAIT1 or MIB_TCP_STATE_FIN_WAIT2))
                    continue;

                output.Add(new TcpConnectionSnapshot(
                    pid,
                    new IPAddress(row.dwLocalAddr),
                    NetworkPortToHost(row.dwLocalPort),
                    new IPAddress(row.dwRemoteAddr),
                    NetworkPortToHost(row.dwRemotePort),
                    row.dwState));
            }
        }
        catch { }
        finally
        {
            Marshal.FreeHGlobal(tablePtr);
        }
    }

    private static void ReadIpv6Connections(HashSet<int> pidSet, List<TcpConnectionSnapshot> output)
    {
        int bufSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufSize, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        if (bufSize <= 0) return;

        IntPtr tablePtr = Marshal.AllocHGlobal(bufSize);
        try
        {
            uint ret = GetExtendedTcpTable(tablePtr, ref bufSize, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret == ERROR_INSUFFICIENT_BUFFER)
            {
                Marshal.FreeHGlobal(tablePtr);
                tablePtr = Marshal.AllocHGlobal(bufSize);
                ret = GetExtendedTcpTable(tablePtr, ref bufSize, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
            }
            if (ret != 0) return;

            int count = Marshal.ReadInt32(tablePtr);
            IntPtr rowPtr = tablePtr + 4;
            int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                rowPtr += rowSize;

                int pid = unchecked((int)row.dwOwningPid);
                if (!pidSet.Contains(pid)) continue;
                if (row.dwState is not (MIB_TCP_STATE_SYN_SENT or MIB_TCP_STATE_ESTAB or MIB_TCP_STATE_CLOSE_WAIT))
                    continue;

                output.Add(new TcpConnectionSnapshot(
                    pid,
                    new IPAddress(row.ucLocalAddr, row.dwLocalScopeId),
                    NetworkPortToHost(row.dwLocalPort),
                    new IPAddress(row.ucRemoteAddr, row.dwRemoteScopeId),
                    NetworkPortToHost(row.dwRemotePort),
                    row.dwState));
            }
        }
        catch { }
        finally
        {
            Marshal.FreeHGlobal(tablePtr);
        }
    }

    /// <summary>将 Win32 MIB_TCPROW 中以网络字节序存放于低 16 位的端口号转换为主机字节序。</summary>
    private static int NetworkPortToHost(uint dwPort)
    {
        return (int)(((dwPort & 0xFF) << 8) | ((dwPort >> 8) & 0xFF));
    }
}
