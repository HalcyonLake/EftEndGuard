using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Media;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using EftEndGuard.Interfaces;
using EftEndGuard.Models;
using EftEndGuard.Services;
using MessageBox = System.Windows.MessageBox;

namespace EftEndGuard.ViewModels;

/// <summary>
/// 主窗口与系统托盘状态管理：代理开关、链路健康探针灯、路由摘要、最近拦截记录、证书状态、配置调整。
/// </summary>
public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly IProxyEngineService _engine;
    private readonly IProcessManagerService _processManager;
    private readonly ConfigService _configService;
    private readonly Services.SystemProxyGuard _proxyGuard;
    private readonly AppLogger _logger;
    private readonly IUserConfirmService _confirmService;
    private readonly Dispatcher _dispatcher;

    private AppConfig _config;
    private bool _isBusy;
    private string _statusText = "就绪";
    private string _routeSummary = "链路未启动";
    private string _logMonitorStatus = "未启动";
    private string _certificateStatus = "未知";
    private bool _isProxyRunning;
    private bool _isGameRunning;
    private bool _isCertificateTrusted;
    private LinkHealthState _linkHealth = LinkHealthState.Idle;
    private string _engineLog = string.Empty;
    private readonly DispatcherTimer _gameWatchTimer;
    private readonly DispatcherTimer _autoSaveTimer;

    /// <summary>检测到流量绕过代理时通知宿主弹出系统托盘气泡。</summary>
    public event EventHandler<string>? TrayAlertRequested;

    public MainViewModel(
        IProxyEngineService engine,
        IProcessManagerService processManager,
        ConfigService configService,
        Services.SystemProxyGuard proxyGuard,
        AppLogger logger,
        IUserConfirmService confirmService)
    {
        _engine = engine;
        _processManager = processManager;
        _configService = configService;
        _proxyGuard = proxyGuard;
        _logger = logger;
        _confirmService = confirmService;
        _dispatcher = Dispatcher.CurrentDispatcher;

        _config = _configService.Load();
        _config.PropertyChanged += OnConfigPropertyChanged;

        // 引擎事件订阅
        _engine.TrafficObserved += OnTrafficObserved;
        _engine.StatusMessage += OnStatusMessage;
        _engine.EngineLog += OnEngineLog;
        _engine.LinkHealthChanged += OnLinkHealthChanged;
        _engine.BypassAlert += OnBypassAlert;
        _engine.LogMonitorStatusChanged += OnLogMonitorStatusChanged;

        // 命令
        ToggleProxyCommand = new RelayCommand(async () => await ToggleProxyAsync(), () => !IsBusy);
        SaveConfigCommand = new RelayCommand(SaveConfig, () => !IsBusy);
        ReloadConfigCommand = new RelayCommand(ReloadConfig);
        ClearLogsCommand = new RelayCommand(() => { TrafficText = string.Empty; TrafficLogs.Clear(); });
        KillGameCommand = new RelayCommand(async () => await KillGameAsync(), () => IsGameRunning && !IsBusy);
        RestartSystemProxyCommand = new RelayCommand(RestartSystemProxy);
        RepairCertificateCommand = new RelayCommand(async () => await RepairCertificateAsync(), () => !IsBusy);
        UninstallCertificateCommand = new RelayCommand(async () => await UninstallCertificateAsync(), () => !IsBusy);
        OpenLogsCommand = new RelayCommand(OpenLogsDirectory);
        PreviewConfirmCommand = new RelayCommand(async () => await PreviewConfirmAsync(), () => !IsBusy);

        _gameWatchTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _gameWatchTimer.Tick += (_, _) => RefreshGameState();
        _gameWatchTimer.Start();

        _autoSaveTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        _autoSaveTimer.Tick += (_, _) =>
        {
            _autoSaveTimer.Stop();
            AutoSaveConfig();
        };

        IsProxyRunning = _engine.IsRunning;
        LinkHealth = _engine.LinkHealth;
        RouteSummary = _engine.IsRunning
            ? _engine.RouteSummary
            : (IsLogMode ? "日志监控未启动" : "链路未启动");
        LogMonitorStatus = _engine.LogMonitorStatus;
        RefreshGameState();

        var certOk = _engine.CheckCertificateTrusted() || _engine.IsCertificateTrusted;
        IsCertificateTrusted = certOk;
        RefreshCertificateStatusText();
    }

    // ---------------- 绑定属性 ----------------
    public ObservableCollection<TrafficLogEntry> TrafficLogs { get; } = new();

    private string _trafficText = string.Empty;
    public string TrafficText
    {
        get => _trafficText;
        private set { _trafficText = value; OnPropertyChanged(); }
    }

    private const int MaxTrafficTextChars = 200_000;

    public AppConfig Config
    {
        get => _config;
        set
        {
            if (ReferenceEquals(_config, value)) return;

            if (_config is not null)
                _config.PropertyChanged -= OnConfigPropertyChanged;

            _config = value;

            if (_config is not null)
                _config.PropertyChanged += OnConfigPropertyChanged;

            OnPropertyChanged();
            OnPropertyChanged(nameof(TimeoutActionText));
            OnPropertyChanged(nameof(IsHoldMode));
        }
    }

    public bool IsProxyRunning
    {
        get => _isProxyRunning;
        private set
        {
            if (_isProxyRunning == value) return;
            _isProxyRunning = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(ToggleProxyText));
            OnPropertyChanged(nameof(ProxyStatusLight));
        }
    }

    public bool IsGameRunning
    {
        get => _isGameRunning;
        private set
        {
            if (_isGameRunning == value) return;
            _isGameRunning = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(GameStatusLight));
            (KillGameCommand as RelayCommand)?.RaiseCanExecuteChanged();
        }
    }

    public LinkHealthState LinkHealth
    {
        get => _linkHealth;
        private set
        {
            if (_linkHealth == value) return;
            _linkHealth = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(LinkHealthLight));
            OnPropertyChanged(nameof(IsLinkVerified));
            OnPropertyChanged(nameof(IsLinkBypassWarning));
        }
    }

    public bool IsLinkVerified => LinkHealth == LinkHealthState.VerifiedActive;
    public bool IsLinkBypassWarning => LinkHealth == LinkHealthState.BypassWarning;

    public string LinkHealthLight => LinkHealth switch
    {
        LinkHealthState.WaitingForTraffic => "等待游戏流量",
        LinkHealthState.VerifiedActive => "已验证过流",
        LinkHealthState.BypassWarning => "流量绕过告警",
        _ => "链路待机"
    };

    public string RouteSummary
    {
        get => _routeSummary;
        private set { _routeSummary = value; OnPropertyChanged(); }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (_isBusy == value) return;
            _isBusy = value;
            OnPropertyChanged();
            RaiseCommandsCanExecute();
        }
    }

    public string StatusText
    {
        get => _statusText;
        private set { _statusText = value; OnPropertyChanged(); }
    }

    public string CertificateStatus
    {
        get => _certificateStatus;
        private set { _certificateStatus = value; OnPropertyChanged(); }
    }

    public bool IsCertificateTrusted
    {
        get => _isCertificateTrusted;
        private set
        {
            if (_isCertificateTrusted == value) return;
            _isCertificateTrusted = value;
            OnPropertyChanged();
        }
    }

    public string EngineLog
    {
        get => _engineLog;
        private set { _engineLog = value; OnPropertyChanged(); }
    }

    public string ToggleProxyText => IsLogMode
        ? (IsProxyRunning ? "停止日志监控" : "启动日志监控")
        : (IsProxyRunning ? "停止代理" : "启动代理");

    public string ProxyStatusLight => IsLogMode
        ? (IsProxyRunning ? "监控运行中" : "监控已停止")
        : (IsProxyRunning ? "代理运行中" : "代理已停止");
    public string GameStatusLight => IsGameRunning ? "游戏运行中" : "游戏未运行";

    public string TimeoutActionText => Config.TimeoutAction switch
    {
        InterceptDecision.BlockAndKill => "拒绝并强杀",
        _ => "允许上传",
    };

    public IReadOnlyList<EnumOption<GuardMode>> GuardModeOptions => EnumOptions.GuardModes;
    public IReadOnlyList<EnumOption<IngressMode>> IngressModeOptions => EnumOptions.IngressModes;
    public IReadOnlyList<EnumOption<InterceptDecision>> TimeoutActionOptions => EnumOptions.TimeoutActions;
    public IReadOnlyList<EnumOption<HotkeyTriggerMode>> TriggerModeOptions => EnumOptions.TriggerModes;

    public bool IsHoldMode => Config.HotkeyTriggerMode == HotkeyTriggerMode.Hold;
    public bool IsLogMode => Config.GuardMode == GuardMode.CertificateLessLog;

    public string LogMonitorStatus
    {
        get => _logMonitorStatus;
        private set { _logMonitorStatus = value; OnPropertyChanged(); }
    }

    // ---------------- 命令 ----------------
    public ICommand ToggleProxyCommand { get; }
    public ICommand SaveConfigCommand { get; }
    public ICommand ReloadConfigCommand { get; }
    public ICommand ClearLogsCommand { get; }
    public ICommand KillGameCommand { get; }
    public ICommand RestartSystemProxyCommand { get; }
    public ICommand RepairCertificateCommand { get; }
    public ICommand UninstallCertificateCommand { get; }
    public ICommand OpenLogsCommand { get; }
    public ICommand PreviewConfirmCommand { get; }

    private async Task ToggleProxyAsync()
    {
        IsBusy = true;
        try
        {
            if (IsProxyRunning)
            {
                await _engine.StopAsync();
                IsProxyRunning = false;
                LinkHealth = _engine.LinkHealth;
                RouteSummary = _engine.RouteSummary;
            }
            else
            {
                var err = Config.Validate();
                if (err is not null)
                {
                    StatusText = "配置错误：" + err;
                    return;
                }

                // 智能时序自检：仅在 HTTPS 解密模式下提示；无证书日志模式下静默自适配，不弹提示打扰
                if (!IsLogMode && Config.IngressMode == IngressMode.SystemProxy && _processManager.IsTargetRunning())
                {
                    var choice = MessageBox.Show(
                        "检测到游戏（" + Config.NormalizedProcessName + "）已经在运行！\n\n" +
                        "由于游戏引擎会在启动时缓存当时的系统代理状态，游戏运行后才开启单一「系统代理」可能无法接管本局流量。\n\n" +
                        "· 点击【是(Y)】：自动升级为「双擎混合模式」启动（通过本地透明回环免重启接管）；\n" +
                        "· 点击【否(N)】：仍以当前模式启动（建议随后重启一次游戏）；\n" +
                        "· 点击【取消】：放弃启动。",
                        "启动时序智能提醒",
                        MessageBoxButton.YesNoCancel,
                        MessageBoxImage.Question);

                    if (choice == MessageBoxResult.Cancel)
                    {
                        StatusText = "已取消启动代理";
                        return;
                    }
                    if (choice == MessageBoxResult.Yes)
                    {
                        Config.IngressMode = IngressMode.DualHybrid;
                    }
                }

                _configService.TrySave(Config);
                await _engine.StartAsync(Config);
                IsProxyRunning = _engine.IsRunning;
                LinkHealth = _engine.LinkHealth;
                RouteSummary = _engine.RouteSummary;
                IsCertificateTrusted = _engine.IsCertificateTrusted;
                LogMonitorStatus = _engine.LogMonitorStatus;
                RefreshCertificateStatusText();
                _logger.Info("代理已启动 -> " + RouteSummary);
            }
        }
        catch (Exception ex)
        {
            StatusText = "操作失败：" + ex.Message;
            IsProxyRunning = _engine.IsRunning;
            LinkHealth = _engine.LinkHealth;
            RouteSummary = _engine.RouteSummary;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task KillGameAsync()
    {
        IsBusy = true;
        try
        {
            var killed = await _processManager.KillTargetProcessesAsync();
            StatusText = killed > 0 ? $"已强杀 {killed} 个游戏进程" : "未找到运行中的游戏进程";
            RefreshGameState();
        }
        catch (Exception ex)
        {
            StatusText = "强杀失败：" + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void SaveConfig()
    {
        var err = Config.Validate();
        if (err is not null)
        {
            StatusText = "配置错误：" + err;
            return;
        }

        if (_configService.TrySave(Config))
        {
            StatusText = "配置已保存";
            _ = ApplyConfigIfRunningAsync();
        }
        else
        {
            StatusText = "配置保存失败（请检查磁盘权限）";
        }
    }

    private async Task ApplyConfigIfRunningAsync()
    {
        if (!IsProxyRunning) return;
        IsBusy = true;
        try
        {
            await _engine.ApplyConfigAsync(Config);
            RouteSummary = _engine.RouteSummary;
            LinkHealth = _engine.LinkHealth;
            StatusText = "配置已应用，代理已按新参数热重启";
        }
        catch (Exception ex)
        {
            StatusText = "应用配置失败：" + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ReloadConfig()
    {
        Config = _configService.Reload();
        StatusText = "已从磁盘重新加载配置";
    }

    private void RestartSystemProxy()
    {
        try
        {
            if (IsProxyRunning)
            {
                StatusText = "代理正在运行，请先停止代理再清理系统残留";
                return;
            }

            _proxyGuard.ForceClearLoopback();
            StatusText = "已清除系统代理、Hosts 与防火墙残留";
        }
        catch (Exception ex)
        {
            StatusText = "清理失败：" + ex.Message;
        }
    }

    private async Task RepairCertificateAsync()
    {
        IsBusy = true;
        try
        {
            var trusted = await _engine.RepairCertificateAsync();
            IsCertificateTrusted = trusted;
            CertificateStatus = trusted ? "已信任（可解密 HTTPS）" : "未信任（修复失败）";
            StatusText = trusted ? "根证书已修复并受系统信任" : "根证书修复失败";
            _logger.Info("修复根证书 -> trusted=" + trusted);
        }
        catch (Exception ex)
        {
            StatusText = "修复根证书异常：" + ex.Message;
            _logger.Error("修复根证书异常", ex);
        }
        finally
        {
            IsBusy = false;
            (RepairCertificateCommand as RelayCommand)?.RaiseCanExecuteChanged();
        }
    }

    private async Task UninstallCertificateAsync()
    {
        IsBusy = true;
        try
        {
            var confirm = MessageBox.Show(
                "将从系统受信任根证书存储中卸载本工具根证书（用户级 + 机器级）。\n\n" +
                "卸载后本工具将无法解密目标域名的 HTTPS，需要时请点「一键安装 / 修复证书」重新安装。\n\n确定卸载吗？",
                "卸载根证书",
                MessageBoxButton.OKCancel,
                MessageBoxImage.Warning);
            if (confirm != MessageBoxResult.OK)
            {
                StatusText = "已取消卸载证书";
                return;
            }

            var stillTrusted = await _engine.UninstallCertificateAsync();
            IsCertificateTrusted = stillTrusted;
            CertificateStatus = stillTrusted
                ? "仍受信任（卸载未彻底，请重启后再试）"
                : "未信任（点击“修复证书”安装）";
            StatusText = stillTrusted ? "根证书卸载未彻底" : "根证书已卸载";
            IsProxyRunning = _engine.IsRunning;
            LinkHealth = _engine.LinkHealth;
            RouteSummary = _engine.RouteSummary;
            _logger.Info("卸载根证书 -> stillTrusted=" + stillTrusted);
        }
        catch (Exception ex)
        {
            StatusText = "卸载根证书异常：" + ex.Message;
            _logger.Error("卸载根证书异常", ex);
        }
        finally
        {
            IsBusy = false;
            (UninstallCertificateCommand as RelayCommand)?.RaiseCanExecuteChanged();
        }
    }

    private void OpenLogsDirectory()
    {
        try
        {
            System.IO.Directory.CreateDirectory(_logger.LogDirectory);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = _logger.LogDirectory,
                UseShellExecute = true,
            });
            StatusText = "已打开日志目录：" + _logger.LogDirectory;
        }
        catch (Exception ex)
        {
            StatusText = "打开日志目录失败：" + ex.Message;
        }
    }

    private async Task PreviewConfirmAsync()
    {
        IsBusy = true;
        try
        {
            var sample = new ConfirmRequest(
                "POST",
                "gw-pve.escapefromtarkov.com",
                string.IsNullOrWhiteSpace(Config.InterceptPath) ? "/client/match/local/end" : Config.InterceptPath,
                "",
                "POST " + (string.IsNullOrWhiteSpace(Config.InterceptPath) ? "/client/match/local/end" : Config.InterceptPath) + "\n" +
                "Host: gw-pve.escapefromtarkov.com\n" +
                "Content-Type: application/json\n" +
                "Content-Length: 96");

            StatusText = "预览确认弹窗中…（倒计时结束后自动关闭）";
            var decision = await _confirmService.RequestDecisionAsync(sample, Config);

            StatusText = decision switch
            {
                InterceptDecision.AllowUpload => "预览结果：允许上传",
                InterceptDecision.BlockAndKill => "预览结果：拒绝并回滚",
                _ => "预览结果：" + decision,
            };
            _logger.Info("[预览] 确认弹窗结果 -> " + decision);
        }
        catch (Exception ex)
        {
            StatusText = "预览弹窗异常：" + ex.Message;
            _logger.Error("预览确认弹窗异常", ex);
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void OnConfigPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(AppConfig.GuardMode))
        {
            OnPropertyChanged(nameof(IsLogMode));
            OnPropertyChanged(nameof(ToggleProxyText));
            OnPropertyChanged(nameof(ProxyStatusLight));
            if (!IsProxyRunning)
                RouteSummary = IsLogMode ? "日志监控未启动" : "链路未启动";
            RefreshCertificateStatusText();
        }

        if (e.PropertyName == nameof(AppConfig.HotkeyTriggerMode))
            OnPropertyChanged(nameof(IsHoldMode));

        if (e.PropertyName == nameof(AppConfig.TimeoutAction))
            OnPropertyChanged(nameof(TimeoutActionText));

        _autoSaveTimer.Stop();
        _autoSaveTimer.Start();
    }

    private void AutoSaveConfig()
    {
        try
        {
            var err = Config.Validate();
            if (err is not null)
            {
                StatusText = "配置待完善：" + err;
                return;
            }

            _configService.TrySave(Config);
        }
        catch { }
    }

    // ---------------- 事件处理 ----------------
    private void OnLinkHealthChanged(object? sender, LinkHealthState state)
    {
        _dispatcher.BeginInvoke(() =>
        {
            LinkHealth = state;
            RouteSummary = _engine.RouteSummary;
        });
    }

    private void OnBypassAlert(object? sender, string message)
    {
        _dispatcher.BeginInvoke(() =>
        {
            StatusText = "⚠ 告警：检测到游戏直连绕过守卫！请切换「双擎混合模式」或调整加速器为路由模式";
            AppendTrafficLine($"[{DateTime.Now:HH:mm:ss}] [主动探针告警] {message.Replace('\n', ' ')}");
            try { SystemSounds.Hand.Play(); } catch { }
            TrayAlertRequested?.Invoke(this, message);
        });
    }

    private void OnTrafficObserved(object? sender, TrafficLogEntry entry)
    {
        if (entry.Category is not ("心跳" or "Bot生成" or "结算" or "其他" or "防火墙" or "进程管理" or "日志监控"))
            return;

        var line = entry.ToString();
        _dispatcher.BeginInvoke(() => AppendTrafficLine(line));
    }

    private void AppendTrafficLine(string line)
    {
        var sb = new System.Text.StringBuilder(TrafficText);
        if (sb.Length > 0 && sb[^1] != '\n')
            sb.Append('\n');

        sb.Append(line).Append('\n');

        if (sb.Length > MaxTrafficTextChars)
        {
            var text = sb.ToString();
            var cut = text.Length - MaxTrafficTextChars;
            var newlineAfterCut = text.IndexOf('\n', cut);
            TrafficText = newlineAfterCut >= 0 ? text[(newlineAfterCut + 1)..] : text[cut..];
        }
        else
        {
            TrafficText = sb.ToString();
        }
    }

    private void OnLogMonitorStatusChanged(object? sender, string status)
    {
        _dispatcher.BeginInvoke(() => LogMonitorStatus = status);
    }

    private void RefreshCertificateStatusText()
    {
        if (IsLogMode)
        {
            CertificateStatus = IsCertificateTrusted
                ? "当前为无证书日志模式（免装证书，现有根证书仍受信任）"
                : "当前为无证书日志模式（无需安装根证书）";
            return;
        }

        CertificateStatus = IsCertificateTrusted
            ? "已信任（可解密 HTTPS）"
            : "未信任（点击“修复证书”安装）";
    }

    private void OnStatusMessage(object? sender, string msg)
    {
        _dispatcher.BeginInvoke(() =>
        {
            StatusText = msg;
            RouteSummary = _engine.RouteSummary;
        });
    }

    private void OnEngineLog(object? sender, string msg)
    {
        _dispatcher.BeginInvoke(() =>
        {
            EngineLog = $"[{DateTime.Now:HH:mm:ss}] {msg}" + Environment.NewLine + EngineLog;
            if (EngineLog.Length > 8000)
                EngineLog = EngineLog[..8000];
        });
    }

    private void RefreshGameState()
    {
        try { IsGameRunning = _processManager.IsTargetRunning(); }
        catch { IsGameRunning = false; }
    }

    private void RaiseCommandsCanExecute()
    {
        (ToggleProxyCommand as RelayCommand)?.RaiseCanExecuteChanged();
        (SaveConfigCommand as RelayCommand)?.RaiseCanExecuteChanged();
        (KillGameCommand as RelayCommand)?.RaiseCanExecuteChanged();
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
