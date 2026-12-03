#if defined(_WIN32)
#include <winsock2.h>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <QApplication>
#include <QLockFile>
#include <QMessageBox>
#include <QCoreApplication>
#include <QFile>
#include <QDir>
#include <QFileInfo>
#include <QHostInfo>
#include <QThread>

#include "gui/QtWidgetsClass.h"
#include "gui/agreement_dialog.h"
#include "platform/cfgstr.h"
#include "platform/ini_doc.h"
#include "Config.h"
#include "util/utf.h"
#include "logger.h"

#if !defined(_WIN32)
#include <csignal>
#include <cerrno>
#endif

#if defined(_DEBUG)
#include <crtdbg.h>
#include <cstdlib>
#include <cstring>
#endif

namespace {

// 判断锁文件里记录的 PID 是否还活着、且确实是我们自己（防 PID 复用）。
// 打不开进程时区分原因：ACCESS_DENIED 说明进程存在但权限更高，按"还活着"处理，
// 宁可误报"已在运行"，也不能误删真实例的锁把它踢成双开。
bool process_alive_with_name(qint64 pid, const QString& exe_name)
{
    if (pid <= 0)
    {
        return false;
    }
#if defined(_WIN32)
    HANDLE h = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                             static_cast<DWORD>(pid));
    if (h == nullptr)
    {
        return ::GetLastError() == ERROR_ACCESS_DENIED;
    }
    wchar_t buf[MAX_PATH] = { 0 };
    DWORD size = MAX_PATH;
    bool match = false;
    if (::QueryFullProcessImageNameW(h, 0, buf, &size) != 0)
    {
        const QString img = QString::fromWCharArray(buf, static_cast<int>(size));
        match = img.endsWith(exe_name, Qt::CaseInsensitive);
    }
    ::CloseHandle(h);
    return match;
#else
    (void)exe_name;
    if (::kill(static_cast<pid_t>(pid), 0) == 0)
    {
        return true;
    }
    return errno == EPERM;
#endif
}


// 结束锁文件里记录的进程（只在用户明确同意后调用）。
bool terminate_process(qint64 pid)
{
    if (pid <= 0)
    {
        return false;
    }
#if defined(_WIN32)
    HANDLE h = ::OpenProcess(PROCESS_TERMINATE, FALSE, static_cast<DWORD>(pid));
    if (h == nullptr)
    {
        return false;
    }
    const BOOL ok = ::TerminateProcess(h, 0);
    ::CloseHandle(h);
    return ok != 0;
#else
    return ::kill(static_cast<pid_t>(pid), SIGTERM) == 0;
#endif
}

} // namespace

int main(int argc, char* argv[])
{
#if defined(_DEBUG)
    if (const char* heapMode = std::getenv("SV_DEBUG_HEAP"))
    {
        int flags = _CrtSetDbgFlag(_CRTDBG_REPORT_FLAG);
        if (std::strcmp(heapMode, "always") == 0)
            flags |= _CRTDBG_CHECK_ALWAYS_DF;
        else if (std::strcmp(heapMode, "1024") == 0)
            flags |= _CRTDBG_CHECK_EVERY_1024_DF;
        _CrtSetDbgFlag(flags);
        std::printf("[DEBUG] 堆校验已开启: %s（会显著拖慢启动与加载）\n", heapMode);
    }
#endif
    QApplication a(argc, argv);

#if defined(_WIN32)
    ::SetConsoleOutputCP(CP_UTF8);
    ::SetConsoleCP(CP_UTF8);
#endif

    const QString qssPath = QCoreApplication::applicationDirPath() + "/style.qss";
    QFile qssFile(qssPath);
    if (qssFile.open(QIODevice::ReadOnly))
    {
        a.setStyleSheet(QString::fromUtf8(qssFile.readAll()));
    }

    // 单实例锁：对持锁进程做 PID + 进程名校验，残留锁自动清理。
    // 配置目录在全新安装时可能还不存在，QLockFile 建不出锁文件会直接失败，先建目录。
    const QString appDir = QString::fromStdString(narrow(cfg_app_dir()));
    QDir().mkpath(appDir);
    const QString lockPath = appDir + QStringLiteral("/scholarvpn.lock");
    QLockFile instanceLock(lockPath);
    instanceLock.setStaleLockTime(30000);

    if (!instanceLock.tryLock(0))
    {
        qint64 holderPid = 0;
        QString holderHost;
        QString holderApp;
        const bool infoOk = instanceLock.getLockInfo(&holderPid, &holderHost, &holderApp);
        const QString selfExe = QFileInfo(QCoreApplication::applicationFilePath()).fileName();
        const bool holderAlive =
            infoOk && holderHost == QHostInfo::localHostName() &&
            process_alive_with_name(holderPid, selfExe);

        if (!holderAlive)
        {
            // 持锁进程已不存在（崩溃/被杀/安装程序拉起后异常退出）→ 清掉残留锁继续
            instanceLock.removeStaleLockFile();
            if (!instanceLock.tryLock(0))
            {
                QMessageBox::warning(nullptr, QStringLiteral("ScholarVPN"),
                    QStringLiteral("启动失败：检测到残留的实例锁，但无法清理。\n\n"
                                   "请手动删除下面的文件后重试：\n%1").arg(lockPath));
                return 0;
            }
        }
        else
        {
            // 进程确实还活着。但用户报"找不到窗口"——那多半是上次异常退出后
            // 卡住的僵尸实例（无窗口、无托盘图标）。给一条活路，别让人只能去翻任务管理器。
            const auto ret = QMessageBox::question(nullptr, QStringLiteral("ScholarVPN"),
                QStringLiteral("检测到 ScholarVPN 进程（PID %1）仍在运行，但可能没有可见窗口。\n\n"
                               "是否结束该进程并重新启动？\n"
                               "（若你确认另一个窗口正在正常使用，请选「否」）").arg(holderPid),
                QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
            if (ret != QMessageBox::Yes)
            {
                return 0;
            }
            if (terminate_process(holderPid))
            {
                // 给系统一点时间回收句柄，然后清锁重试
                for (int i = 0; i < 20 && !instanceLock.tryLock(0); ++i)
                {
                    QThread::msleep(100);
                    instanceLock.removeStaleLockFile();
                }
            }
            if (!instanceLock.tryLock(0))
            {
                QMessageBox::warning(nullptr, QStringLiteral("ScholarVPN"),
                    QStringLiteral("无法结束旧进程或清理实例锁。\n\n"
                                   "请手动结束 PID %1 后重试；若仍失败，删除：\n%2")
                        .arg(holderPid).arg(lockPath));
                return 0;
            }
        }
    }

    Logger::Init();

    {
        const cfgstr agreeIni = cfg_path_join(cfg_app_dir(), CS("config.ini"));
        if (scholini::IniGetStr(agreeIni, CS("General"), CS("AgreementAccepted"), CS("0"))
            != CS("1"))
        {
            if (!show_user_agreement(nullptr))
            {
                LOG_ERR("[Agreement] 用户拒绝用户协议，退出");
                Logger::Shutdown();
                return 0;
            }
            scholini::IniSetStr(agreeIni, CS("General"), CS("AgreementAccepted"), CS("1"));
        }
    }

    QtWidgetsClass w;
    w.show();

    const int rc = a.exec();
    Logger::Shutdown();
    return rc;
}
