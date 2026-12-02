using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using EftEndGuard.Interfaces;
using EftEndGuard.Models;

namespace EftEndGuard.Services;

/// <summary>
/// 日志命中事件参数（携带从 backend 日志解析出的请求 ID、URL、Host、Path 与原始行）。
/// </summary>
public sealed record BackendLogMatchEvent(
    string RequestId,
    string Url,
    string Host,
    string Path,
    string Query,
    string RawLine);

/// <summary>
/// 逃离塔科夫 backend 日志高频增量监控服务：
/// 1) 通过 <see cref="IProcessManagerService.GetTargetExecutablePaths"/>（BattlEye 安全查询）自动定位游戏目录下的 Logs 文件夹；
/// 2) 自动追踪最新修改日期的 log_* 子目录中的 *backend*.log（即使资源管理器显示 0 KB 也能通过 FileShare.ReadWrite 读取系统缓存）；
/// 3) 每 20ms 增量读取新写入内容，命中 "Request HTTPS" + 目标拦截 Path（如 /client/match/local/end）立即触发事件。
/// </summary>
public sealed class BackendLogMonitorService : IDisposable
{
    private static readonly Regex RequestLineRegex = new(
        @"Request\s+HTTPS(?:,\s*id\s*\[(?<id>[^\]]+)\])?:\s*URL:\s*(?<url>\S+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly IProcessManagerService _processManager;
    private readonly Action<string> _log;

    private CancellationTokenSource? _cts;
    private Task? _loopTask;
    private AppConfig _config = new();

    private string? _activeLogsDir;
    private string? _activeFilePath;
    private FileStream? _activeStream;
    private Decoder _decoder = Encoding.UTF8.GetDecoder();
    private readonly StringBuilder _lineBuffer = new(512);
    private readonly byte[] _readBuffer = new byte[16384];
    private readonly char[] _charBuffer = new char[16384];

    private long _lastDiscoveryTick;
    private long _lastTriggerTick;
    private string? _lastTriggeredRequestId;

    public BackendLogMonitorService(IProcessManagerService processManager, Action<string> log)
    {
        _processManager = processManager;
        _log = log;
    }

    public string CurrentStatus { get; private set; } = "未启动";
    public string? ActiveFilePath => _activeFilePath;

    public event EventHandler<BackendLogMatchEvent>? MatchEndDetected;
    public event EventHandler<BackendLogMatchEvent>? RequestObserved;
    public event EventHandler<string>? FileAttached;
    public event EventHandler<string>? MonitorStatusChanged;

    public void Start(AppConfig config)
    {
        Stop();

        _config = config.Clone();
        _cts = new CancellationTokenSource();
        _lastDiscoveryTick = 0;
        _lastTriggerTick = 0;
        _lastTriggeredRequestId = null;

        UpdateStatus("等待游戏进程启动以定位 Logs 目录…");
        _loopTask = Task.Run(() => MonitorLoopAsync(_cts.Token));
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _loopTask?.Wait(500); } catch { }
        _loopTask = null;
        try { _cts?.Dispose(); } catch { }
        _cts = null;

        CloseActiveStream();
        _activeLogsDir = null;
        _activeFilePath = null;
        UpdateStatus("未启动");
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        int pollMs = Math.Clamp(_config.LogPollIntervalMs, 10, 100);
        const int discoveryIntervalMs = 1000;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                long now = Environment.TickCount64;
                if (_activeStream is null || now - _lastDiscoveryTick >= discoveryIntervalMs)
                {
                    _lastDiscoveryTick = now;
                    RefreshTargetLogFile();
                }

                if (_activeStream is not null)
                {
                    ReadAvailableBytes();
                }
                else
                {
                    // 尚未定位到日志文件时放慢轮询，降低空转开销
                    await Task.Delay(300, ct).ConfigureAwait(false);
                    continue;
                }

                await Task.Delay(pollMs, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _log("[日志监控] 读取异常，将在下个周期重试: " + ex.Message);
                CloseActiveStream();
                try { await Task.Delay(300, ct).ConfigureAwait(false); } catch { break; }
            }
        }
    }

    private void RefreshTargetLogFile()
    {
        // 1. 通过游戏进程路径定位 build\Logs
        var logsDir = ResolveLogsDirectory();
        if (string.IsNullOrEmpty(logsDir) || !Directory.Exists(logsDir))
        {
            if (_activeLogsDir is not null)
            {
                _activeLogsDir = null;
                CloseActiveStream();
                _activeFilePath = null;
            }
            UpdateStatus("等待游戏进程启动以定位 Logs 目录…");
            return;
        }

        _activeLogsDir = logsDir;

        // 2. 查找最新修改日期的 log_* 目录下的 *backend*.log
        var latestBackendLog = FindLatestBackendLogFile(logsDir);
        if (string.IsNullOrEmpty(latestBackendLog))
        {
            UpdateStatus($"已定位 Logs 目录，等待生成 backend 日志…");
            return;
        }

        if (string.Equals(latestBackendLog, _activeFilePath, StringComparison.OrdinalIgnoreCase) && _activeStream is not null)
            return;

        // 3. 切换到新发现的日志文件
        bool hadPreviousFile = _activeFilePath is not null;
        CloseActiveStream();
        _activeFilePath = latestBackendLog;

        try
        {
            var fs = new FileStream(
                latestBackendLog,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);

            // 若首次挂载且文件已有历史内容（如工具在游戏已运行后启动），跳到当前末尾避免误触发旧战局
            // 若运行期间新创建了 log_* 会话文件，则从头读取以免漏掉刚写入的行
            long skippedBytes = 0;
            if (!hadPreviousFile)
            {
                skippedBytes = DrainToEndSilently(fs);
            }

            _activeStream = fs;
            var folderName = Path.GetFileName(Path.GetDirectoryName(latestBackendLog) ?? string.Empty);
            var fileName = Path.GetFileName(latestBackendLog);
            UpdateStatus($"监控中：{folderName}\\{fileName}");
            _log($"[日志监控] 已挂载日志文件：{latestBackendLog}（跳过历史 {skippedBytes} 字节）");
            FileAttached?.Invoke(this, $"{folderName}\\{fileName}（跳过历史 {skippedBytes} B）");
        }
        catch (Exception ex)
        {
            _log($"[日志监控] 打开日志文件失败 ({latestBackendLog}): {ex.Message}");
            _activeFilePath = null;
        }
    }

    private string? ResolveLogsDirectory()
    {
        try
        {
            var exePaths = _processManager.GetTargetExecutablePaths();
            foreach (var exePath in exePaths)
            {
                var dir = Path.GetDirectoryName(exePath);
                if (string.IsNullOrWhiteSpace(dir)) continue;
                var candidate = Path.Combine(dir, "Logs");
                if (Directory.Exists(candidate))
                    return candidate;
            }
        }
        catch { }

        return _activeLogsDir;
    }

    private static string? FindLatestBackendLogFile(string logsDir)
    {
        try
        {
            var dirInfo = new DirectoryInfo(logsDir);
            if (!dirInfo.Exists) return null;

            // 优先按最近修改时间排序的 log_* 子目录（兼顾创建时间）
            var recentSubDirs = dirInfo.GetDirectories("log_*", SearchOption.TopDirectoryOnly)
                .OrderByDescending(d => d.LastWriteTimeUtc > d.CreationTimeUtc ? d.LastWriteTimeUtc : d.CreationTimeUtc)
                .Take(3)
                .ToList();

            foreach (var subDir in recentSubDirs)
            {
                var backendFile = subDir.GetFiles("*backend*.log", SearchOption.TopDirectoryOnly)
                    .OrderByDescending(f => f.LastWriteTimeUtc > f.CreationTimeUtc ? f.LastWriteTimeUtc : f.CreationTimeUtc)
                    .FirstOrDefault();

                if (backendFile is not null)
                    return backendFile.FullName;
            }

            // 兜底：若 Logs 下直接存放了 *backend*.log
            return dirInfo.GetFiles("*backend*.log", SearchOption.TopDirectoryOnly)
                .OrderByDescending(f => f.LastWriteTimeUtc > f.CreationTimeUtc ? f.LastWriteTimeUtc : f.CreationTimeUtc)
                .FirstOrDefault()?.FullName;
        }
        catch
        {
            return null;
        }
    }

    private long DrainToEndSilently(FileStream fs)
    {
        long total = 0;
        try
        {
            int n;
            while ((n = fs.Read(_readBuffer, 0, _readBuffer.Length)) > 0)
            {
                total += n;
            }
        }
        catch { }
        _decoder.Reset();
        _lineBuffer.Clear();
        return total;
    }

    private void ReadAvailableBytes()
    {
        var fs = _activeStream;
        if (fs is null) return;

        while (true)
        {
            int bytesRead = fs.Read(_readBuffer, 0, _readBuffer.Length);
            if (bytesRead <= 0)
                break;

            int charsDecoded = _decoder.GetChars(_readBuffer, 0, bytesRead, _charBuffer, 0, flush: false);
            for (int i = 0; i < charsDecoded; i++)
            {
                char ch = _charBuffer[i];
                if (ch == '\n')
                {
                    ProcessLine(_lineBuffer.ToString());
                    _lineBuffer.Clear();
                }
                else if (ch != '\r')
                {
                    _lineBuffer.Append(ch);
                }
            }
        }
    }

    private void ProcessLine(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
            return;

        // 快速前置过滤，避免对无关日志行执行正则
        if (!line.Contains("Request HTTPS", StringComparison.OrdinalIgnoreCase))
            return;

        var m = RequestLineRegex.Match(line);
        if (!m.Success)
            return;

        var rawUrl = m.Groups["url"].Value.TrimEnd('.', ' ', '\t');
        var reqId = m.Groups["id"].Success ? m.Groups["id"].Value.Trim() : string.Empty;

        string host = string.Empty;
        string path = rawUrl;
        string query = string.Empty;

        if (Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
        {
            host = uri.Host;
            path = uri.AbsolutePath;
            query = uri.Query;
        }
        else
        {
            int qIdx = rawUrl.IndexOf('?');
            if (qIdx >= 0)
            {
                path = rawUrl[..qIdx];
                query = rawUrl[qIdx..];
            }
        }

        if (!string.IsNullOrEmpty(host) && !_config.MatchesTargetHost(host))
            return;

        var evt = new BackendLogMatchEvent(reqId, rawUrl, host, path, query, line);
        RequestObserved?.Invoke(this, evt);

        if (!_config.MatchesInterceptPath(path))
            return;

        // 短窗口去重（同一请求 ID 不重复触发）
        long now = Environment.TickCount64;
        if (!string.IsNullOrEmpty(reqId) &&
            string.Equals(reqId, _lastTriggeredRequestId, StringComparison.Ordinal) &&
            now - _lastTriggerTick < 3000)
        {
            return;
        }

        _lastTriggeredRequestId = reqId;
        _lastTriggerTick = now;

        _log($"[日志监控] 命中结算请求 (id={reqId}): {rawUrl}");
        MatchEndDetected?.Invoke(this, evt);
    }

    private void CloseActiveStream()
    {
        try { _activeStream?.Dispose(); } catch { }
        _activeStream = null;
        _decoder.Reset();
        _lineBuffer.Clear();
    }

    private void UpdateStatus(string status)
    {
        if (string.Equals(CurrentStatus, status, StringComparison.Ordinal))
            return;
        CurrentStatus = status;
        MonitorStatusChanged?.Invoke(this, status);
    }

    public void Dispose()
    {
        Stop();
    }
}
