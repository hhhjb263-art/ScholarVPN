#include "core/Log.h"
#include "core/ServerApp.h"
#include "ui/ServerWindow.h"

#include <QApplication>
#include <QCoreApplication>
#include <QFile>
#include <QPixmap>
#include <QString>
#include <QTimer>

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace svpn;

namespace {

ServerApp* g_console_app = nullptr;

BOOL WINAPI console_ctrl(DWORD type)
{
    switch (type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        if (g_console_app != nullptr) {
            g_console_app->request_stop();
        }
        return TRUE;
    default:
        return FALSE;
    }
}

// 程序是 WINDOWS 子系统（双击不弹黑框），--console 模式下手动开一个控制台
void attach_console()
{
    // 只有「确实没有可用的标准输出」时才开新控制台。
    // 否则会把调用方（bash / CI）重定向到文件或管道的 stdout 抢回来，
    // 日志写进一个看不见的窗口里。
    const HANDLE out = ::GetStdHandle(STD_OUTPUT_HANDLE);
    const bool has_valid_stdout = (out != nullptr) && (out != INVALID_HANDLE_VALUE);
    if (!has_valid_stdout && ::GetConsoleWindow() == nullptr) {
        if (!::AllocConsole()) {
            return;
        }
        FILE* f = nullptr;
        freopen_s(&f, "CONOUT$", "w", stderr);
        freopen_s(&f, "CONOUT$", "w", stdout);
        ::SetConsoleOutputCP(CP_UTF8);
        ::SetConsoleCP(CP_UTF8);
    }
}

void usage(const char* prog)
{
    std::printf("用法: %s [--console] [选项]\n", prog);
    std::printf("  不带 --console 启动图形界面。\n\n");
    std::printf("  -l, --listen <ip>        监听地址（默认 0.0.0.0）\n");
    std::printf("  -p, --port <port>        监听端口（默认 51820，UDP/TCP 同端口）\n");
    std::printf("  -a, --addr <ip>          隧道网关地址（默认 10.8.0.1）\n");
    std::printf("      --prefix <n>         隧道网段前缀（默认 24）\n");
    std::printf("      --mtu <n>            TUN MTU（默认 1400）\n");
    std::printf("  -n, --name <name>        Wintun 网卡名（默认 ScholarVPNServer）\n");
    std::printf("      --transport <mode>   both|udp|tcp（默认 both）\n");
    std::printf("  -k, --keys <dir>         密钥与准入表目录（默认 exe 同目录 keys）\n");
    std::printf("      --max-clients <n>    最大并发会话（默认 64）\n");
    std::printf("      --workers <n>        IOCP worker 线程数（默认 = CPU 核数）\n");
    std::printf("      --no-tun             不创建 Wintun 网卡，只做握手鉴权（联调用）\n");
    std::printf("      --quiet              关闭数据包级日志\n");
    std::printf("  -h, --help               显示本帮助\n");
}

int run_console(int argc, char** argv)
{
    attach_console();

    ServerConfig cfg;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--console") {
            continue;
        }
        auto next = [&](const char* what) -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "缺少参数: %s %s\n", a.c_str(), what);
                std::exit(1);
            }
            return argv[++i];
        };

        if (a == "-h" || a == "--help") {
            usage(argv[0]);
            return 0;
        } else if (a == "-l" || a == "--listen") {
            cfg.listen_ip = next("ip");
        } else if (a == "-p" || a == "--port") {
            const long v = std::strtol(next("port"), nullptr, 10);
            if (v <= 0 || v > 65535) {
                std::fprintf(stderr, "端口非法\n");
                return 1;
            }
            cfg.port = static_cast<uint16_t>(v);
        } else if (a == "-a" || a == "--addr") {
            cfg.tun_ip = next("ip");
        } else if (a == "--prefix") {
            cfg.tun_prefix = std::atoi(next("n"));
        } else if (a == "--mtu") {
            cfg.tun_mtu = std::atoi(next("n"));
        } else if (a == "-n" || a == "--name") {
            cfg.tun_name = next("name");
        } else if (a == "--transport") {
            cfg.transport = next("mode");
            if (cfg.transport != "both" && cfg.transport != "udp" && cfg.transport != "tcp") {
                std::fprintf(stderr, "--transport 只接受 both|udp|tcp\n");
                return 1;
            }
        } else if (a == "-k" || a == "--keys") {
            cfg.keys_dir = next("dir");
        } else if (a == "--max-clients") {
            const long v = std::strtol(next("n"), nullptr, 10);
            if (v <= 0 || v > 10000) {
                std::fprintf(stderr, "--max-clients 必须在 1-10000\n");
                return 1;
            }
            cfg.max_clients = static_cast<size_t>(v);
        } else if (a == "--workers") {
            const long v = std::strtol(next("n"), nullptr, 10);
            cfg.workers = (v > 0 && v <= 256) ? static_cast<unsigned>(v) : 0;
        } else if (a == "--no-tun") {
            cfg.no_tun = true;
        } else if (a == "--quiet") {
            cfg.quiet = true;
        } else {
            std::fprintf(stderr, "未知选项: %s\n", a.c_str());
            usage(argv[0]);
            return 1;
        }
    }

    log_set_packet(!cfg.quiet);

    ServerApp app(cfg);
    g_console_app = &app;

    if (!::SetConsoleCtrlHandler(console_ctrl, TRUE)) {
        LOG_WARN("[MAIN] SetConsoleCtrlHandler 失败，Ctrl+C 可能无法优雅退出");
    }

    if (!app.init()) {
        LOG_ERR("[MAIN] 初始化失败，退出");
        g_console_app = nullptr;
        return 1;
    }

    LOG_INFO("[MAIN] 控制台模式运行中，按 Ctrl+C 停止");
    app.wait();

    g_console_app = nullptr;
    app.shutdown();
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--console") == 0) {
            return run_console(argc, argv);
        }
    }

    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("ScholarVPN Server"));
    app.setApplicationDisplayName(QStringLiteral("ScholarVPN 服务端"));

    const QString qss_path =
        QCoreApplication::applicationDirPath() + QStringLiteral("/style.qss");
    QFile qss(qss_path);
    if (qss.open(QIODevice::ReadOnly)) {
        app.setStyleSheet(QString::fromUtf8(qss.readAll()));
    }

    ServerWindow window;
    window.show();

    // 隐藏参数：渲染一张界面截图后退出，用于文档与布局自检
    QString shot_path;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--screenshot") == 0) {
            shot_path = QString::fromLocal8Bit(argv[i + 1]);
        }
    }
    if (!shot_path.isEmpty()) {
        QTimer::singleShot(1200, &window, [&window, shot_path]() {
            const bool ok = window.grab().save(shot_path);
            std::fprintf(stderr, "[UI] screenshot %s -> %s\n",
                         shot_path.toLocal8Bit().constData(), ok ? "ok" : "failed");
            QCoreApplication::quit();
        });
    }

    return app.exec();
}
