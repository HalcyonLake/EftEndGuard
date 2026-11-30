using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EftEndGuard.Interfaces;
using EftEndGuard.Models;

namespace EftEndGuard.Services;

/// <summary>
/// 基于 System.Diagnostics.Process 与最小权限 Win32 查询的进程管理实现。
/// 纯外部进程管理：不注入、不申请 PROCESS_VM_READ、不读写游戏内存（完全兼容 BattlEye 保护回调）。
/// </summary>
public sealed class ProcessManagerService : IProcessManagerService
{
    private const int FirstWaitMs = 3000;
    private const int FallbackWaitMs = 2000;
    private const int PollIntervalMs = 100;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    private readonly Func<string> _processNameProvider;

    public ProcessManagerService(string targetProcessName)
        : this(() => targetProcessName)
    {
    }

    public ProcessManagerService(Func<string> processNameProvider)
    {
        _processNameProvider = processNameProvider;
    }

    private string NormalizedName
    {
        get
        {
            var name = _processNameProvider() ?? string.Empty;
            return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
        }
    }

    public bool IsTargetRunning() => GetTargetProcessIds().Count > 0;

    public IReadOnlyList<int> GetTargetProcessIds()
    {
        var name = NormalizedName;
        if (string.IsNullOrWhiteSpace(name))
            return Array.Empty<int>();

        var ids = new List<int>();
        foreach (var p in FindProcesses(name))
        {
            try { ids.Add(p.Id); } catch { }
            finally { p.Dispose(); }
        }
        return ids;
    }

    /// <summary>
    /// 使用 PROCESS_QUERY_LIMITED_INFORMATION + QueryFullProcessImageNameW 获取目标进程完整绝对路径。
    /// 注意：不调用 Process.MainModule（其内部申请 PROCESS_VM_READ 会被 BattlEye ObRegisterCallbacks 拒绝）。
    /// </summary>
    public IReadOnlyList<string> GetTargetExecutablePaths()
    {
        var pids = GetTargetProcessIds();
        if (pids.Count == 0)
            return Array.Empty<string>();

        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pid in pids)
        {
            var fullPath = TryQueryProcessImagePath(pid);
            if (!string.IsNullOrWhiteSpace(fullPath))
                paths.Add(fullPath);
        }
        return paths.ToList();
    }

    private static string? TryQueryProcessImagePath(int pid)
    {
        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero)
                return null;

            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (QueryFullProcessImageNameW(hProc, 0, sb, ref size) && size > 0)
                return sb.ToString(0, size);
        }
        catch { }
        finally
        {
            if (hProc != IntPtr.Zero)
                CloseHandle(hProc);
        }
        return null;
    }

    public async Task<int> KillTargetProcessesAsync(CancellationToken cancellationToken = default)
    {
        var report = await KillTargetProcessesWithReportAsync(cancellationToken).ConfigureAwait(false);
        return report.Killed;
    }

    public Task<ProcessKillReport> KillTargetProcessesWithReportAsync(CancellationToken cancellationToken = default)
    {
        return Task.Run(() => KillInternal(cancellationToken), cancellationToken);
    }

    private ProcessKillReport KillInternal(CancellationToken cancellationToken)
    {
        var name = NormalizedName;
        if (string.IsNullOrWhiteSpace(name))
            return new ProcessKillReport();

        var procs = FindProcesses(name).ToList();
        var initialPids = procs.Select(p => p.Id).ToList();

        var initialWindows = new List<long>();
        foreach (var p in procs)
        {
            try
            {
                var h = p.MainWindowHandle;
                if (h != IntPtr.Zero)
                    initialWindows.Add(h.ToInt64());
            }
            catch { }
        }

        if (procs.Count == 0)
            return new ProcessKillReport { InitialPids = initialPids, InitialMainWindowHandles = initialWindows };

        var terminated = new List<int>();
        foreach (var p in procs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            TryTerminate(p, terminated);
        }

        var surviving = WaitForExitProbe(name, FirstWaitMs, cancellationToken);

        bool usedFallback = false;
        if (surviving.Count > 0)
        {
            usedFallback = true;
            foreach (var p in FindProcesses(name))
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    try { p.CloseMainWindow(); } catch { }
                    TryTerminate(p, terminated);
                }
                finally
                {
                    p.Dispose();
                }
            }
            surviving = WaitForExitProbe(name, FallbackWaitMs, cancellationToken);
        }

        var remainingWindows = ProbeRemainingWindows(initialWindows);

        foreach (var p in procs)
        {
            try { p.Dispose(); } catch { }
        }

        return new ProcessKillReport
        {
            InitialPids = initialPids,
            TerminatedPids = terminated.Distinct().ToList(),
            SurvivingPids = surviving,
            InitialMainWindowHandles = initialWindows,
            RemainingMainWindowHandles = remainingWindows,
            UsedFallback = usedFallback,
        };
    }

    private static void TryTerminate(Process p, List<int> terminated)
    {
        try
        {
            var pid = p.Id;
            p.Kill(entireProcessTree: true);
            terminated.Add(pid);
        }
        catch (ArgumentException) { }
        catch (InvalidOperationException) { }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 5)
        {
            throw new UnauthorizedAccessException(
                "终止游戏进程被拒绝（Access Denied）。请确认本工具以管理员身份运行。", ex);
        }
        catch (Exception) { }
    }

    private List<int> WaitForExitProbe(string name, int waitMs, CancellationToken cancellationToken)
    {
        var deadline = Environment.TickCount64 + waitMs;
        while (Environment.TickCount64 < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var remain = FindProcesses(name).ToList();
            if (remain.Count == 0)
                return new List<int>();

            var stillAlive = remain.Select(p => p.Id).ToList();
            foreach (var p in remain) { try { p.Dispose(); } catch { } }

            if (Environment.TickCount64 + PollIntervalMs >= deadline)
                return stillAlive;

            Thread.Sleep(PollIntervalMs);
        }
        return FindProcesses(name).Select(p => { var id = p.Id; try { p.Dispose(); } catch { } return id; }).ToList();
    }

    private static List<long> ProbeRemainingWindows(List<long> initialWindows)
    {
        var remaining = new List<long>();
        foreach (var h in initialWindows)
        {
            try
            {
                if (IsWindow(new IntPtr(h)))
                    remaining.Add(h);
            }
            catch { }
        }
        return remaining;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindow(IntPtr hWnd);

    private static IEnumerable<Process> FindProcesses(string name)
    {
        Process[] all;
        try
        {
            all = Process.GetProcessesByName(name);
        }
        catch (Exception)
        {
            return Array.Empty<Process>();
        }
        return all.Where(p => p is not null);
    }
}
