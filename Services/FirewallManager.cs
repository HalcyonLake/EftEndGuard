using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;

namespace EftEndGuard.Services;

/// <summary>
/// 毫秒级防火墙临时出站阻断管理器（优先原生 Windows Firewall COM HNetCfg.FwPolicy2，兜底 netsh）。
///
/// 关键修复：
/// - Windows 防火墙按程序阻断必须传入完整绝对路径（如 D:\...\EscapeFromTarkov.exe），仅传文件名不会命中实际进程；
/// - 优先采用进程内 COM 接口直接操作防火墙规则表（耗时 ~2-5ms，无需拉起 netsh.exe 外部进程）；
/// - 规则带唯一名称前缀，在冷却结束、正常退出及异常崩溃兜底时调用 <see cref="RemoveAll"/> 全量清理。
/// </summary>
public sealed class FirewallManager
{
    private const int NET_FW_ACTION_BLOCK = 0;
    private const int NET_FW_RULE_DIR_OUT = 2;
    private const int NET_FW_PROFILE2_ALL = int.MaxValue;

    private readonly string _rulePrefix;
    private readonly object _gate = new();
    private readonly List<string> _activeRuleNames = new();

    public FirewallManager(string ruleNamePrefix)
    {
        _rulePrefix = string.IsNullOrWhiteSpace(ruleNamePrefix) ? "EftEndGuard_TempBlock" : ruleNamePrefix.Trim();
    }

    /// <summary>
    /// 针对目标游戏的一个或多个完整可执行文件路径添加毫秒级出站阻断规则。
    /// </summary>
    public bool AddBlockForPaths(IReadOnlyCollection<string> executableFullPaths)
    {
        if (executableFullPaths is null || executableFullPaths.Count == 0)
            return false;

        var validPaths = executableFullPaths
            .Where(p => !string.IsNullOrWhiteSpace(p) && Path.IsPathRooted(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (validPaths.Count == 0)
            return false;

        lock (_gate)
        {
            RemoveAllInternal();

            bool anySuccess = false;
            int idx = 0;
            foreach (var fullPath in validPaths)
            {
                var ruleName = $"{_rulePrefix}_{DateTime.Now:HHmmssfff}_{idx++}";
                if (TryAddRuleViaCom(ruleName, fullPath) || TryAddRuleViaNetsh(ruleName, fullPath))
                {
                    _activeRuleNames.Add(ruleName);
                    anySuccess = true;
                }
            }
            return anySuccess;
        }
    }

    /// <summary>删除当前活动规则。</summary>
    public void RemoveActive()
    {
        lock (_gate)
        {
            if (_activeRuleNames.Count == 0)
                return;

            try
            {
                if (!TryRemoveRulesByNamesViaCom(_activeRuleNames))
                {
                    foreach (var name in _activeRuleNames)
                        RunNetsh($"advfirewall firewall delete rule name=\"{name}\"");
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine("[FirewallManager] RemoveActive error: " + ex);
            }
            finally
            {
                _activeRuleNames.Clear();
            }
        }
    }

    /// <summary>删除所有以本工具前缀命名的残留规则（启动自检与退出兜底）。</summary>
    public void RemoveAll()
    {
        lock (_gate)
        {
            try { RemoveAllInternal(); }
            catch (Exception ex) { Debug.WriteLine("[FirewallManager] RemoveAll error: " + ex); }
            _activeRuleNames.Clear();
        }
    }

    private void RemoveAllInternal()
    {
        if (TryRemoveAllByPrefixViaCom(_rulePrefix))
        {
            _activeRuleNames.Clear();
            return;
        }

        // COM 不可用时回退 netsh 枚举清理
        var (ok, output) = RunNetsh("advfirewall firewall show rule name=all dir=out");
        if (ok && !string.IsNullOrEmpty(output))
        {
            foreach (var rawLine in output.Split('\n'))
            {
                var line = rawLine.Trim();
                string? ruleName = null;

                int idx = line.IndexOf("规则名称:", StringComparison.Ordinal);
                if (idx >= 0)
                    ruleName = line[(idx + "规则名称:".Length)..].Trim();
                else
                {
                    idx = line.IndexOf("Rule Name:", StringComparison.OrdinalIgnoreCase);
                    if (idx >= 0)
                        ruleName = line[(idx + "Rule Name:".Length)..].Trim();
                }

                if (!string.IsNullOrEmpty(ruleName)
                    && ruleName.StartsWith(_rulePrefix, StringComparison.OrdinalIgnoreCase))
                {
                    RunNetsh($"advfirewall firewall delete rule name=\"{ruleName}\"");
                }
            }
        }

        foreach (var active in _activeRuleNames)
            RunNetsh($"advfirewall firewall delete rule name=\"{active}\"");

        _activeRuleNames.Clear();
    }

    private static bool TryAddRuleViaCom(string ruleName, string fullExePath)
    {
        try
        {
            var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            var ruleType = Type.GetTypeFromProgID("HNetCfg.FwRule");
            if (policyType is null || ruleType is null)
                return false;

            dynamic? policy = Activator.CreateInstance(policyType);
            dynamic? rule = Activator.CreateInstance(ruleType);
            if (policy is null || rule is null)
                return false;

            rule.Name = ruleName;
            rule.Description = "EFT EndGuard temporary match-end outbound block";
            rule.ApplicationName = fullExePath;
            rule.Action = NET_FW_ACTION_BLOCK;
            rule.Direction = NET_FW_RULE_DIR_OUT;
            rule.Profiles = NET_FW_PROFILE2_ALL;
            rule.Enabled = true;

            policy.Rules.Add(rule);
            return true;
        }
        catch (Exception ex)
        {
            Debug.WriteLine("[FirewallManager] COM AddRule failed: " + ex.Message);
            return false;
        }
    }

    private static bool TryRemoveRulesByNamesViaCom(IReadOnlyCollection<string> names)
    {
        try
        {
            var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (policyType is null) return false;

            dynamic? policy = Activator.CreateInstance(policyType);
            if (policy is null) return false;

            dynamic rules = policy.Rules;
            foreach (var name in names)
            {
                try { rules.Remove(name); } catch { }
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryRemoveAllByPrefixViaCom(string prefix)
    {
        try
        {
            var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (policyType is null) return false;

            dynamic? policy = Activator.CreateInstance(policyType);
            if (policy is null) return false;

            dynamic rules = policy.Rules;
            var toDelete = new List<string>();

            foreach (dynamic rule in (IEnumerable)rules)
            {
                try
                {
                    string? rName = rule.Name as string;
                    if (!string.IsNullOrEmpty(rName) && rName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                        toDelete.Add(rName);
                }
                catch { }
            }

            foreach (var name in toDelete)
            {
                try { rules.Remove(name); } catch { }
            }
            return true;
        }
        catch (Exception ex)
        {
            Debug.WriteLine("[FirewallManager] COM RemoveAllByPrefix failed: " + ex.Message);
            return false;
        }
    }

    private static bool TryAddRuleViaNetsh(string ruleName, string fullExePath)
    {
        var args =
            $"advfirewall firewall add rule name=\"{ruleName}\" " +
            $"dir=out action=block program=\"{fullExePath}\" enable=yes profile=any";
        var (ok, _) = RunNetsh(args);
        return ok;
    }

    private static (bool ok, string output) RunNetsh(string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8,
                StandardErrorEncoding = System.Text.Encoding.UTF8,
                WindowStyle = ProcessWindowStyle.Hidden,
            };

            using var p = Process.Start(psi);
            if (p is null)
                return (false, "netsh 启动失败");

            var stdout = p.StandardOutput.ReadToEnd();
            var stderr = p.StandardError.ReadToEnd();
            if (!p.WaitForExit(3000))
            {
                try { p.Kill(); } catch { }
                return (false, "netsh 超时");
            }

            return (p.ExitCode == 0, stdout + stderr);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }
}
