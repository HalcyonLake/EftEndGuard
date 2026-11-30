using System;
using System.Diagnostics;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using EftEndGuard.Services;
using EftEndGuard.ViewModels;
using EftEndGuard.Views;
using WinForms = System.Windows.Forms;
using Application = System.Windows.Application;
using MessageBox = System.Windows.MessageBox;

namespace EftEndGuard;

public partial class App : Application
{
    private SystemProxyGuard? _proxyGuard;
    private HostsRedirectGuard? _hostsGuard;
    private FirewallManager? _firewall;
    private ActiveLinkProbeService? _linkProbe;
    private SecureDnsResolver? _dnsResolver;
    private AppLogger? _logger;
    private ProxyEngineService? _engine;
    private ProcessManagerService? _processManager;
    private ConfigService? _configService;
    private UserConfirmService? _confirmService;
    private MainViewModel? _mainViewModel;
    private MainWindow? _mainWindow;
    private SingleInstanceGuard? _singleInstance;

    private WinForms.NotifyIcon? _trayIcon;
    private bool _shutdownCompleted;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // ---------- 管理员权限闸门（最高前置）----------
        if (!AdminElevationService.IsAdministrator())
        {
            MessageBox.Show(
                "请右击程序，选择 [以管理员身份运行]\n\n" +
                "程序需要管理员权限进行以下行为：\n" +
                "1. 生成并导入根证书\n" +
                "2. 接管/还原代理链路及清理防火墙规则\n\n" +
                "Please right-click the program and select [Run as administrator].",
                "需要权限 / Need permission",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);

            Shutdown();
            return;
        }

        // ---------- 单实例闸门 ----------
        _singleInstance = new SingleInstanceGuard();
        _singleInstance.ActivationRequested += () =>
        {
            Dispatcher.BeginInvoke(new Action(ShowMainWindow));
        };

        if (!_singleInstance.TryAcquire())
        {
            _singleInstance.Dispose();
            _singleInstance = null;
            Shutdown();
            return;
        }

        // ---------- 全局异常兜底 ----------
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

        // ---------- 退出/结束钩子：确保代理、Hosts 与防火墙还原 ----------
        SessionEnding += (_, _) => EmergencyCleanup();
        AppDomain.CurrentDomain.ProcessExit += (_, _) => EmergencyCleanup();
        try { SetConsoleCtrlHandler(CtrlHandler, add: true); } catch { }

        // ---------- 组装服务并执行启动残留清理 ----------
        BuildServices();

        // ---------- 托盘图标 ----------
        CreateTrayIcon();

        // ---------- 显示主窗口 ----------
        _mainWindow = new MainWindow(_mainViewModel!);
        InstallSingleInstanceHook(_mainWindow);
        ShowMainWindow();

        // ---------- 可选：自动启动代理 ----------
        if (_mainViewModel!.Config.AutoStartProxy)
        {
            _ = Dispatcher.BeginInvoke(new Action(() =>
            {
                if (_mainViewModel.ToggleProxyCommand.CanExecute(null))
                    _mainViewModel.ToggleProxyCommand.Execute(null);
            }), DispatcherPriority.ApplicationIdle);
        }
    }

    private void BuildServices()
    {
        _logger = new AppLogger();
        _proxyGuard = new SystemProxyGuard();
        _hostsGuard = new HostsRedirectGuard();
        _configService = new ConfigService();

        var initialConfig = _configService.Load();
        _firewall = new FirewallManager(initialConfig.FirewallRuleName);

        // 启动自检：清理可能由上次断电/崩溃遗留的临时 Hosts 条目与防火墙规则
        try { _hostsGuard.Cleanup(); } catch { }
        try { _firewall.RemoveAll(); } catch { }

        _proxyGuard.AttachFirewallManager(_firewall);
        _proxyGuard.AttachHostsGuard(_hostsGuard);

        _processManager = new ProcessManagerService(() => _configService!.Load().TargetProcessName);
        _linkProbe = new ActiveLinkProbeService(_processManager);
        _dnsResolver = new SecureDnsResolver();
        _confirmService = new UserConfirmService(Dispatcher);

        _engine = new ProxyEngineService(
            _confirmService,
            _processManager,
            _proxyGuard,
            _hostsGuard,
            _linkProbe,
            _dnsResolver,
            _logger,
            _firewall);

        _mainViewModel = new MainViewModel(
            _engine, _processManager, _configService, _proxyGuard, _logger, _confirmService);

        _mainViewModel.TrayAlertRequested += (_, msg) =>
        {
            try
            {
                _trayIcon?.ShowBalloonTip(
                    7000,
                    "EFT EndGuard · 流量绕过告警",
                    msg,
                    WinForms.ToolTipIcon.Warning);
            }
            catch { }
        };

        _logger.Info("==== EFT EndGuard 启动 ====");
    }

    // ============================================================
    // 托盘
    // ============================================================
    private Icon? _customTrayIcon;

    private static Icon? LoadCustomTrayIcon()
    {
        try
        {
            var info = GetResourceStream(new Uri("pack://application:,,,/Assets/app.ico"));
            if (info?.Stream is not null)
            {
                using var stream = info.Stream;
                return new Icon(stream, WinForms.SystemInformation.SmallIconSize);
            }
        }
        catch (Exception ex)
        {
            Trace.WriteLine("[App] Load tray icon failed: " + ex);
        }

        return null;
    }

    private void CreateTrayIcon()
    {
        var menu = new WinForms.ContextMenuStrip();

        var showItem = new WinForms.ToolStripMenuItem("显示主窗口");
        showItem.Click += (_, _) => ShowMainWindow();

        var toggleItem = new WinForms.ToolStripMenuItem("启动/停止代理");
        toggleItem.Click += (_, _) =>
        {
            if (_mainViewModel?.ToggleProxyCommand.CanExecute(null) == true)
                _mainViewModel.ToggleProxyCommand.Execute(null);
        };

        var exitItem = new WinForms.ToolStripMenuItem("退出（还原代理与路由）");
        exitItem.Click += (_, _) => ExitApplication();

        menu.Items.Add(showItem);
        menu.Items.Add(toggleItem);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(exitItem);

        _customTrayIcon = LoadCustomTrayIcon();
        _trayIcon = new WinForms.NotifyIcon
        {
            Text = "EFT EndGuard · 战局结算守卫",
            Icon = _customTrayIcon ?? SystemIcons.Shield,
            Visible = true,
            ContextMenuStrip = menu,
        };
        _trayIcon.DoubleClick += (_, _) => ShowMainWindow();
        _trayIcon.BalloonTipClicked += (_, _) => ShowMainWindow();
    }

    public void ShowMainWindow()
    {
        if (_mainWindow is null) return;

        if (!_mainWindow.IsVisible)
            _mainWindow.Show();

        if (_mainWindow.WindowState == WindowState.Minimized)
            _mainWindow.WindowState = WindowState.Normal;

        _mainWindow.Activate();

        try
        {
            var hwnd = new System.Windows.Interop.WindowInteropHelper(_mainWindow).Handle;
            SetForegroundWindow(hwnd);
        }
        catch { }
    }

    private void InstallSingleInstanceHook(Window window)
    {
        try
        {
            var helper = new System.Windows.Interop.WindowInteropHelper(window);
            var source = System.Windows.Interop.HwndSource.FromHwnd(helper.Handle);
            source?.AddHook(WndProc);
        }
        catch (Exception ex)
        {
            Trace.WriteLine("[App] install single-instance hook failed: " + ex);
        }
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg != 0 && msg == Views.MainWindow.ShowMainWindowMessage)
        {
            ShowMainWindow();
            handled = true;
        }
        return IntPtr.Zero;
    }

    // ============================================================
    // 退出流程
    // ============================================================
    public void ExitApplication()
    {
        if (_shutdownCompleted) return;

        try
        {
            _engine?.StopAsync().Wait(TimeSpan.FromSeconds(4));
        }
        catch (Exception ex)
        {
            Trace.WriteLine("[App] Stop engine on exit failed: " + ex);
        }

        EmergencyCleanup();

        try { _trayIcon?.Dispose(); } catch { }
        _trayIcon = null;
        try { _customTrayIcon?.Dispose(); } catch { }
        _customTrayIcon = null;

        try { _linkProbe?.Dispose(); } catch { }
        try { _engine?.Dispose(); } catch { }
        try { _dnsResolver?.Dispose(); } catch { }
        try { _proxyGuard?.Dispose(); } catch { }

        _shutdownCompleted = true;

        Dispatcher.Invoke(() =>
        {
            try { _mainWindow?.ForceClose(); } catch { }
            Shutdown();
        });
    }

    internal void EmergencyCleanup()
    {
        try { _hostsGuard?.Cleanup(); }
        catch (Exception ex) { Trace.WriteLine("[App] Hosts cleanup failed: " + ex); }

        try { _proxyGuard?.Restore(); }
        catch (Exception ex) { Trace.WriteLine("[App] Emergency cleanup failed: " + ex); }

        try { _firewall?.RemoveAll(); }
        catch (Exception ex) { Trace.WriteLine("[App] Firewall cleanup failed: " + ex); }
    }

    // ============================================================
    // 全局异常处理
    // ============================================================
    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Trace.WriteLine("[App] DispatcherUnhandledException: " + e.Exception);
        try { _logger?.Error("未处理异常(UI线程)", e.Exception); } catch { }
        EmergencyCleanup();

        MessageBox.Show(
            "程序发生未处理异常，为防断网已尝试还原系统代理与 Hosts 配置。\n\n" + e.Exception.Message,
            "EFT EndGuard", MessageBoxButton.OK, MessageBoxImage.Error);

        e.Handled = true;
        ExitApplication();
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        Trace.WriteLine("[App] DomainUnhandledException: " + e.ExceptionObject);
        try { _logger?.Error("未处理异常(域)", e.ExceptionObject as Exception); } catch { }
        EmergencyCleanup();
    }

    private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        Trace.WriteLine("[App] UnobservedTaskException: " + e.Exception);
        e.SetObserved();
    }

    private delegate bool ConsoleCtrlHandlerDel(uint ctrlType);

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern bool SetConsoleCtrlHandler(ConsoleCtrlHandlerDel handler, bool add);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    private static bool CtrlHandler(uint ctrlType)
    {
        (Current as App)?.EmergencyCleanup();
        return false;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _logger?.Info("==== EFT EndGuard 退出 ===="); } catch { }
        EmergencyCleanup();
        try { _trayIcon?.Dispose(); } catch { }

        try { _singleInstance?.Dispose(); } catch { }
        _singleInstance = null;

        base.OnExit(e);
    }
}
