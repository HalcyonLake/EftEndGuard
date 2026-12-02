namespace EftEndGuard.Models;

/// <summary>
/// 结算拦截工作模式。
/// </summary>
public enum GuardMode
{
    /// <summary>
    /// 无证书日志模式（默认推荐）：免安装/信任根证书，通过游戏进程自动定位 Logs 目录并高频读取 backend 日志，
    /// 配合非解密 TCP 隧道微缓冲与实时挂起机制精确拦截 local/end。
    /// </summary>
    CertificateLessLog = 0,

    /// <summary>
    /// HTTPS 解密代理模式：安装并信任本地根证书，直接解密目标域名 HTTPS 请求并在应用层卡包。
    /// </summary>
    HttpsDecryptProxy = 1
}
