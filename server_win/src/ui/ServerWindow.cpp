#include "ServerWindow.h"

#include "auth/AuthService.h"
#include "core/Log.h"
#include "core/ServerApp.h"
#include "platform/NetConfig.h"
#include "auth/TokenStore.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFontDatabase>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>

namespace {

QFont mono_font()
{
    return QFontDatabase::systemFont(QFontDatabase::FixedFont);
}

bool parse_ipv4(const QString& s, quint32& out)
{
    const QStringList parts = s.split(QLatin1Char('.'));
    if (parts.size() != 4) {
        return false;
    }
    quint32 v = 0;
    for (const QString& p : parts) {
        bool ok = false;
        const int n = p.toInt(&ok);
        if (!ok || n < 0 || n > 255) {
            return false;
        }
        v = (v << 8) | static_cast<quint32>(n);
    }
    out = v;
    return true;
}

QString format_ipv4(quint32 v)
{
    return QStringLiteral("%1.%2.%3.%4")
        .arg((v >> 24) & 0xFFu).arg((v >> 16) & 0xFFu)
        .arg((v >> 8) & 0xFFu).arg(v & 0xFFu);
}

QLabel* field_label(const QString& text)
{
    auto* l = new QLabel(text);
    l->setStyleSheet(QStringLiteral("color:#5f6b7a;"));
    return l;
}

} // namespace

ServerWindow::ServerWindow(QWidget* parent)
    : QMainWindow(parent)
{
    setWindowTitle(QStringLiteral("ScholarVPN 服务端"));
    resize(1020, 780);

    auto* central = new QWidget(this);
    auto* root = new QVBoxLayout(central);
    root->setContentsMargins(16, 16, 16, 12);
    root->setSpacing(12);

    root->addWidget(build_param_panel());
    root->addWidget(build_net_panel());

    auto* mid = new QHBoxLayout();
    mid->setSpacing(12);
    mid->addWidget(build_identity_panel(), 1);
    mid->addWidget(build_token_panel(), 1);
    root->addLayout(mid);

    root->addWidget(build_log_panel(), 1);
    setCentralWidget(central);

    connect(this, &ServerWindow::logArrived, this, &ServerWindow::append_log);

    // 日志旁路：任意工作线程 -> 排队到 UI 线程
    svpn::log_set_sink([this](int level, const std::string& line) {
        emit logArrived(level, QString::fromStdString(line));
    });

    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, &ServerWindow::refresh_status);
    m_timer->start(1000);

    load_settings();
    refresh_public_key();
    refresh_tokens();
    set_running(false);
    refresh_status();
    refresh_net_status(false, false);

    append_log(0, QStringLiteral("界面已就绪 · 密钥目录 %1")
                      .arg(QDir::toNativeSeparators(keys_dir())));
}

ServerWindow::~ServerWindow()
{
    stop_server();
    svpn::log_set_sink(nullptr);
}

// ---------------------------------------------------------------- 界面构建

QWidget* ServerWindow::build_param_panel()
{
    auto* box = new QGroupBox(QStringLiteral("服务参数"));
    auto* g = new QGridLayout(box);
    g->setHorizontalSpacing(10);
    g->setVerticalSpacing(8);

    m_tun_ip = new QLineEdit(QStringLiteral("10.8.0.1"));
    m_tun_ip->setMinimumWidth(120);

    m_prefix = new QSpinBox();
    m_prefix->setButtonSymbols(QAbstractSpinBox::NoButtons);
    m_prefix->setRange(8, 30);
    m_prefix->setValue(24);
    m_prefix->setSuffix(QStringLiteral(" 位"));

    m_mtu = new QSpinBox();
    m_mtu->setButtonSymbols(QAbstractSpinBox::NoButtons);
    m_mtu->setRange(576, 1500);
    m_mtu->setValue(1400);

    m_max_clients = new QSpinBox();
    m_max_clients->setButtonSymbols(QAbstractSpinBox::NoButtons);
    m_max_clients->setRange(1, 10000);
    m_max_clients->setValue(64);

    m_listen = new QLineEdit(QStringLiteral("0.0.0.0"));
    m_listen->setMinimumWidth(120);

    m_port = new QSpinBox();
    m_port->setButtonSymbols(QAbstractSpinBox::NoButtons);
    m_port->setRange(1, 65535);
    m_port->setValue(51820);

    m_transport = new QComboBox();
    m_transport->addItem(QStringLiteral("UDP + TCP"), QStringLiteral("both"));
    m_transport->addItem(QStringLiteral("仅 UDP"), QStringLiteral("udp"));
    m_transport->addItem(QStringLiteral("仅 TCP"), QStringLiteral("tcp"));

    m_keys = new QLineEdit();
    m_keys->setPlaceholderText(QStringLiteral("留空 = exe 同目录下的 keys"));
    auto* browse = new QPushButton(QStringLiteral("浏览…"));
    browse->setFixedWidth(72);
    connect(browse, &QPushButton::clicked, this, &ServerWindow::on_browse_keys);

    auto* keys_row = new QHBoxLayout();
    keys_row->setSpacing(6);
    keys_row->addWidget(m_keys, 1);
    keys_row->addWidget(browse);

    g->addWidget(field_label(QStringLiteral("隧道网关")), 0, 0);
    g->addWidget(m_tun_ip, 0, 1);
    g->addWidget(field_label(QStringLiteral("掩码")), 0, 2);
    g->addWidget(m_prefix, 0, 3);
    g->addWidget(field_label(QStringLiteral("MTU")), 0, 4);
    g->addWidget(m_mtu, 0, 5);
    g->addWidget(field_label(QStringLiteral("最大会话")), 0, 6);
    g->addWidget(m_max_clients, 0, 7);

    g->addWidget(field_label(QStringLiteral("监听地址")), 1, 0);
    g->addWidget(m_listen, 1, 1);
    g->addWidget(field_label(QStringLiteral("端口")), 1, 2);
    g->addWidget(m_port, 1, 3);
    g->addWidget(field_label(QStringLiteral("传输")), 1, 4);
    g->addWidget(m_transport, 1, 5);
    g->addWidget(field_label(QStringLiteral("密钥目录")), 1, 6);
    g->addLayout(keys_row, 1, 7);

    m_btn_toggle = new QPushButton(QStringLiteral("启动服务端"));
    m_btn_toggle->setMinimumHeight(34);
    m_btn_toggle->setMinimumWidth(150);
    m_btn_toggle->setCursor(Qt::PointingHandCursor);
    connect(m_btn_toggle, &QPushButton::clicked, this, &ServerWindow::on_toggle_server);

    m_state = new QLabel();
    m_stat = new QLabel(QStringLiteral("—"));
    m_rate = new QLabel(QStringLiteral("下行 —  ·  上行 —"));
    m_rate->setFont(mono_font());
    m_rate->setStyleSheet(QStringLiteral("color:#2f74e0;"));

    auto* ctrl = new QHBoxLayout();
    ctrl->setSpacing(12);
    ctrl->addWidget(m_btn_toggle);
    ctrl->addWidget(m_state);
    ctrl->addStretch(1);
    ctrl->addWidget(m_rate);
    ctrl->addSpacing(16);
    ctrl->addWidget(m_stat);
    g->addLayout(ctrl, 2, 0, 1, 8);

    return box;
}

QWidget* ServerWindow::build_identity_panel()
{
    auto* box = new QGroupBox(QStringLiteral("服务器身份公钥"));
    auto* v = new QVBoxLayout(box);
    v->setSpacing(8);

    auto* hint = new QLabel(QStringLiteral(
        "必须把这段公钥填进客户端的「服务器公钥」，否则客户端连不上。\n"
        "留空时客户端用内置公钥——两边不一致会在验签阶段直接放弃，"
        "服务端表现为「已回复 ServerHello 后一直超时」。"));
    hint->setWordWrap(true);
    hint->setStyleSheet(QStringLiteral("color:#5f6b7a;"));

    m_pubkey = new QPlainTextEdit();
    m_pubkey->setReadOnly(true);
    m_pubkey->setFont(mono_font());
    m_pubkey->setMinimumHeight(150);

    m_fingerprint = new QLabel(QStringLiteral("指纹 —"));
    m_fingerprint->setFont(mono_font());
    m_fingerprint->setStyleSheet(QStringLiteral("color:#5f6b7a;"));
    m_fingerprint->setTextInteractionFlags(Qt::TextSelectableByMouse);

    auto* copy = new QPushButton(QStringLiteral("复制公钥"));
    copy->setFixedWidth(110);
    connect(copy, &QPushButton::clicked, this, &ServerWindow::on_copy_pubkey);

    auto* row = new QHBoxLayout();
    row->addWidget(copy);
    row->addStretch(1);

    v->addWidget(hint);
    v->addWidget(m_pubkey, 1);
    v->addWidget(m_fingerprint);
    v->addLayout(row);
    return box;
}

QWidget* ServerWindow::build_token_panel()
{
    auto* box = new QGroupBox(QStringLiteral("注册令牌"));
    auto* v = new QVBoxLayout(box);
    v->setSpacing(8);

    auto* hint = new QLabel(QStringLiteral(
        "一次性令牌：客户端首次连接时填入「RegisterToken」，注册成功后自动作废。"));
    hint->setWordWrap(true);
    hint->setStyleSheet(QStringLiteral("color:#5f6b7a;"));

    m_token_count = new QSpinBox();
    m_token_count->setButtonSymbols(QAbstractSpinBox::NoButtons);
    m_token_count->setRange(1, 100);
    m_token_count->setValue(1);

    auto* gen = new QPushButton(QStringLiteral("生成"));
    gen->setFixedWidth(76);
    connect(gen, &QPushButton::clicked, this, &ServerWindow::on_generate_tokens);

    auto* gen_row = new QHBoxLayout();
    gen_row->setSpacing(8);
    gen_row->addWidget(new QLabel(QStringLiteral("数量")));
    gen_row->addWidget(m_token_count);
    gen_row->addWidget(gen);
    gen_row->addStretch(1);

    m_token_hint = new QLabel();
    m_token_hint->setStyleSheet(QStringLiteral("color:#5f6b7a;"));

    m_tokens = new QListWidget();
    m_tokens->setFont(mono_font());
    m_tokens->setSelectionMode(QAbstractItemView::ExtendedSelection);
    // 令牌 64 字符，靠自动换行在 QListView 里不可靠：直接按 32+32 断行，
    // 完整值放 UserRole，复制/删除都用完整值
    m_tokens->setWordWrap(false);
    m_tokens->setTextElideMode(Qt::ElideNone);
    m_tokens->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_tokens->setUniformItemSizes(true);
    m_tokens->setMinimumHeight(150);

    auto* copy = new QPushButton(QStringLiteral("复制所选"));
    copy->setFixedWidth(96);
    connect(copy, &QPushButton::clicked, this, &ServerWindow::on_copy_tokens);

    auto* del = new QPushButton(QStringLiteral("删除所选"));
    del->setFixedWidth(96);
    connect(del, &QPushButton::clicked, this, &ServerWindow::on_delete_tokens);

    auto* row = new QHBoxLayout();
    row->setSpacing(8);
    row->addWidget(copy);
    row->addWidget(del);
    row->addStretch(1);

    v->addWidget(hint);
    v->addLayout(gen_row);
    v->addWidget(m_token_hint);
    v->addWidget(m_tokens, 1);
    v->addLayout(row);
    return box;
}

QWidget* ServerWindow::build_net_panel()
{
    auto* box = new QGroupBox(QStringLiteral("网络（转发 / NAT）"));
    auto* v = new QVBoxLayout(box);
    v->setSpacing(8);

    m_net_state = new QLabel(QStringLiteral("尚未检测"));
    m_net_hint = new QLabel(QStringLiteral(
        "点「检查」读取当前 IP 转发与 NAT 状态。两者缺一，客户端就会「连上了但打不开网页」。"));
    m_net_hint->setWordWrap(true);
    m_net_hint->setStyleSheet(QStringLiteral("color:#5f6b7a;"));

    auto* check = new QPushButton(QStringLiteral("检查"));
    check->setFixedWidth(76);
    connect(check, &QPushButton::clicked, this, &ServerWindow::on_check_net);

    auto* fwd = new QPushButton(QStringLiteral("启用转发"));
    fwd->setFixedWidth(96);
    connect(fwd, &QPushButton::clicked, this, &ServerWindow::on_enable_forwarding);

    auto* nat = new QPushButton(QStringLiteral("配置 NAT"));
    nat->setFixedWidth(96);
    connect(nat, &QPushButton::clicked, this, &ServerWindow::on_enable_nat);

    auto* rmnat = new QPushButton(QStringLiteral("移除 NAT"));
    rmnat->setFixedWidth(96);
    connect(rmnat, &QPushButton::clicked, this, &ServerWindow::on_remove_nat);

    auto* row = new QHBoxLayout();
    row->setSpacing(8);
    row->addWidget(m_net_state, 1);
    row->addWidget(check);
    row->addWidget(fwd);
    row->addWidget(nat);
    row->addWidget(rmnat);

    v->addLayout(row);
    v->addWidget(m_net_hint);
    return box;
}

QWidget* ServerWindow::build_log_panel()
{
    auto* box = new QGroupBox(QStringLiteral("日志"));
    auto* v = new QVBoxLayout(box);
    v->setSpacing(8);

    m_level = new QComboBox();
    m_level->addItem(QStringLiteral("全部"), 0);
    m_level->addItem(QStringLiteral("仅警告以上"), 1);
    m_level->addItem(QStringLiteral("仅错误"), 2);
    m_level->setFixedWidth(120);

    auto* clear = new QPushButton(QStringLiteral("清空"));
    clear->setFixedWidth(72);
    connect(clear, &QPushButton::clicked, this, [this]() { m_log->clear(); });

    auto* head = new QHBoxLayout();
    head->addWidget(new QLabel(QStringLiteral("级别")));
    head->addWidget(m_level);
    head->addStretch(1);
    head->addWidget(clear);

    m_log = new QPlainTextEdit();
    m_log->setReadOnly(true);
    m_log->setFont(mono_font());
    m_log->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    m_log->setMaximumBlockCount(5000);
    m_log->setMinimumHeight(200);

    v->addLayout(head);
    v->addWidget(m_log, 1);
    return box;
}

// ---------------------------------------------------------------- 状态与动作

void ServerWindow::append_log(int level, const QString& line)
{
    if (m_log == nullptr) {
        return;
    }
    const int threshold = m_level->currentData().toInt();
    if (level < threshold) {
        return;
    }
    const QString color = (level >= 2) ? QStringLiteral("#c0392b")
                        : (level == 1) ? QStringLiteral("#b7791f")
                                       : QStringLiteral("#2d3436");
    m_log->appendHtml(QStringLiteral("<span style=\"color:%1\">%2</span>")
                          .arg(color, line.toHtmlEscaped()));
}

namespace {

QString format_rate(double bytes_per_sec)
{
    if (bytes_per_sec < 1024.0) {
        return QStringLiteral("%1 B/s").arg(static_cast<int>(bytes_per_sec));
    }
    if (bytes_per_sec < 1024.0 * 1024.0) {
        return QStringLiteral("%1 KB/s").arg(bytes_per_sec / 1024.0, 0, 'f', 1);
    }
    return QStringLiteral("%1 MB/s").arg(bytes_per_sec / (1024.0 * 1024.0), 0, 'f', 2);
}

} // namespace

void ServerWindow::refresh_status()
{
    if (!m_app) {
        m_stat->setText(QStringLiteral("—"));
        m_rate->setText(QStringLiteral("下行 —  ·  上行 —"));
        m_last_ul = m_last_dl = 0;
        m_last_ms = 0;
        return;
    }

    // 实时速率：用两次采样差算，避免引入定时器抖动
    const uint64_t ul = m_app->ul_bytes();
    const uint64_t dl = m_app->dl_bytes();
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (m_last_ms > 0 && now > m_last_ms && ul >= m_last_ul && dl >= m_last_dl) {
        const double dt = static_cast<double>(now - m_last_ms) / 1000.0;
        const double dl_rate = static_cast<double>(dl - m_last_dl) / dt;
        const double ul_rate = static_cast<double>(ul - m_last_ul) / dt;
        m_rate->setText(QStringLiteral("下行 %1  ·  上行 %2")
                            .arg(format_rate(dl_rate), format_rate(ul_rate)));
    }
    m_last_ul = ul;
    m_last_dl = dl;
    m_last_ms = now;

    auto* auth = m_app->auth();
    m_stat->setText(QStringLiteral("会话 %1/%2 · VIP %3 · 令牌 %4 · 已注册 %5")
                        .arg(static_cast<qulonglong>(m_app->session_count()))
                        .arg(static_cast<qulonglong>(m_app->max_sessions()))
                        .arg(static_cast<qulonglong>(m_app->vip_used()))
                        .arg(static_cast<qulonglong>(auth ? auth->token_count() : 0))
                        .arg(static_cast<qulonglong>(auth ? auth->client_count() : 0)));
}

void ServerWindow::on_toggle_server()
{
    if (m_app) {
        stop_server();
    } else {
        start_server();
    }
}

bool ServerWindow::start_server()
{
    if (m_app) {
        return true;
    }

    svpn::ServerConfig cfg;
    cfg.tun_ip = m_tun_ip->text().trimmed().toStdString();
    cfg.tun_prefix = m_prefix->value();
    cfg.tun_mtu = m_mtu->value();
    cfg.listen_ip = m_listen->text().trimmed().toStdString();
    cfg.port = static_cast<uint16_t>(m_port->value());
    cfg.transport = m_transport->currentData().toString().toStdString();
    cfg.keys_dir = keys_dir().toStdString();
    cfg.max_clients = static_cast<size_t>(m_max_clients->value());

    if (cfg.tun_ip.empty() || cfg.listen_ip.empty()) {
        QMessageBox::warning(this, QStringLiteral("参数不完整"),
                             QStringLiteral("隧道网关与监听地址不能为空。"));
        return false;
    }

    QApplication::setOverrideCursor(Qt::WaitCursor);
    auto app = std::make_unique<svpn::ServerApp>(cfg);
    const bool ok = app->init();
    QApplication::restoreOverrideCursor();

    if (!ok) {
        QMessageBox::critical(
            this, QStringLiteral("启动失败"),
            QStringLiteral("初始化失败，具体原因见下方日志。\n\n"
                           "常见原因：\n"
                           "· wintun.dll 未与 exe 放在同一目录（错误码 126）\n"
                           "· 未以管理员身份运行（错误码 5）\n"
                           "· 端口被占用（10048）\n"
                           "· 密钥目录不可写"));
        return false;
    }

    m_app = std::move(app);
    m_worker = std::thread([this]() { m_app->wait(); });

    set_running(true);
    save_settings();
    refresh_public_key();
    refresh_tokens();
    // 启动后自动体检一次：连上了却上不了网，九成是这里没配
    QTimer::singleShot(600, this, &ServerWindow::check_net_and_warn);
    return true;
}

void ServerWindow::stop_server()
{
    if (!m_app) {
        return;
    }
    m_app->request_stop();
    if (m_worker.joinable()) {
        m_worker.join();
    }
    m_app.reset();   // 析构里做 shutdown：停 TUN / 关 socket / 停 worker
    set_running(false);
    refresh_status();
}

void ServerWindow::set_running(bool running)
{
    m_btn_toggle->setText(running ? QStringLiteral("停止服务端")
                                  : QStringLiteral("启动服务端"));
    m_state->setText(running ? QStringLiteral("● 运行中") : QStringLiteral("● 已停止"));
    m_state->setStyleSheet(running
        ? QStringLiteral("color:#1e8e3e; font-weight:600;")
        : QStringLiteral("color:#8a94a6; font-weight:600;"));

    const bool editable = !running;
    m_tun_ip->setEnabled(editable);
    m_prefix->setEnabled(editable);
    m_mtu->setEnabled(editable);
    m_listen->setEnabled(editable);
    m_port->setEnabled(editable);
    m_transport->setEnabled(editable);
    m_keys->setEnabled(editable);
    m_max_clients->setEnabled(editable);
}

// ---------------------------------------------------------------- 公钥 / 令牌

QString ServerWindow::keys_dir() const
{
    const QString text = m_keys->text().trimmed();
    if (text.isEmpty()) {
        return QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("keys"));
    }
    return QDir::cleanPath(text);
}

QString ServerWindow::token_file() const
{
    return QDir(keys_dir()).filePath(QStringLiteral("register_tokens.txt"));
}

void ServerWindow::refresh_public_key()
{
    QString pem;
    if (m_app && m_app->auth() != nullptr) {
        pem = QString::fromStdString(m_app->auth()->public_key_pem());
    }
    if (pem.isEmpty()) {
        const QString path = QDir(keys_dir()).filePath(QStringLiteral("server_sig.pub"));
        pem = QString::fromStdString(svpn::read_text_file(path.toStdString()));
    }

    if (pem.isEmpty()) {
        m_pubkey->setPlainText(QStringLiteral("（尚未生成）\n首次启动服务端时会在下面这个目录自动创建：\n%1")
                                   .arg(QDir::toNativeSeparators(keys_dir())));
        m_fingerprint->setText(QStringLiteral("指纹 —"));
        return;
    }
    m_pubkey->setPlainText(pem);
    const std::string fp = svpn::fingerprint_of_pem(pem.toStdString());
    m_fingerprint->setText(fp.empty() ? QStringLiteral("指纹 —")
                                      : QStringLiteral("指纹 %1").arg(QString::fromStdString(fp)));
}

void ServerWindow::refresh_tokens()
{
    const auto list = svpn::token_list(token_file().toStdString());
    m_tokens->clear();
    for (const auto& t : list) {
        const QString full = QString::fromStdString(t);
        auto* item = new QListWidgetItem(
            full.size() > 32 ? (full.left(32) + QLatin1Char('\n') + full.mid(32)) : full);
        item->setData(Qt::UserRole, full);
        item->setToolTip(full);
        m_tokens->addItem(item);
    }
    m_token_hint->setText(list.empty()
        ? QStringLiteral("当前没有可用令牌")
        : QStringLiteral("当前 %1 个可用令牌（一次性）").arg(static_cast<qulonglong>(list.size())));
}

void ServerWindow::on_generate_tokens()
{
    const int n = m_token_count->value();
    const auto made = svpn::token_generate(token_file().toStdString(), n);
    refresh_tokens();

    if (made.empty()) {
        QMessageBox::warning(this, QStringLiteral("生成失败"),
                             QStringLiteral("无法写入令牌文件，请检查密钥目录权限。"));
        return;
    }

    QStringList lines;
    for (const auto& t : made) {
        lines << QString::fromStdString(t);
    }
    QGuiApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));

    append_log(0, QStringLiteral("已生成 %1 个注册令牌，并复制到剪贴板").arg(made.size()));
    QMessageBox::information(
        this, QStringLiteral("已生成"),
        QStringLiteral("已生成 %1 个令牌，并复制到剪贴板。\n\n"
                       "令牌是一次性的：客户端注册成功后会自动作废并从列表移除。")
            .arg(made.size()));
}

void ServerWindow::on_copy_tokens()
{
    const auto items = m_tokens->selectedItems();
    if (items.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("没有选中"),
                                 QStringLiteral("先在列表里选中要复制的令牌。"));
        return;
    }
    QStringList lines;
    for (auto* it : items) {
        lines << it->data(Qt::UserRole).toString();
    }
    QGuiApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
    append_log(0, QStringLiteral("已复制 %1 个令牌到剪贴板").arg(lines.size()));
}

void ServerWindow::on_delete_tokens()
{
    const auto items = m_tokens->selectedItems();
    if (items.isEmpty()) {
        return;
    }
    const auto ret = QMessageBox::question(
        this, QStringLiteral("删除令牌"),
        QStringLiteral("确定删除选中的 %1 个令牌？删除后这些令牌立即失效。").arg(items.size()));
    if (ret != QMessageBox::Yes) {
        return;
    }
    int removed = 0;
    for (auto* it : items) {
        if (svpn::token_remove(token_file().toStdString(),
                               it->data(Qt::UserRole).toString().toStdString())) {
            ++removed;
        }
    }
    refresh_tokens();
    append_log(1, QStringLiteral("已删除 %1 个令牌").arg(removed));
}

void ServerWindow::on_copy_pubkey()
{
    QGuiApplication::clipboard()->setText(m_pubkey->toPlainText());
    append_log(0, QStringLiteral("服务器公钥已复制到剪贴板"));
}

void ServerWindow::on_browse_keys()
{
    const QString dir = QFileDialog::getExistingDirectory(
        this, QStringLiteral("选择密钥目录"), keys_dir());
    if (!dir.isEmpty()) {
        m_keys->setText(QDir::toNativeSeparators(dir));
        refresh_public_key();
        refresh_tokens();
    }
}

// ---------------------------------------------------------------- 网络

QString ServerWindow::tun_cidr() const
{
    const QString ip = m_tun_ip->text().trimmed();
    quint32 addr = 0;
    if (!parse_ipv4(ip, addr)) {
        return QString();
    }
    const int prefix = m_prefix->value();
    const quint32 mask = (prefix >= 32) ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - prefix));
    return QStringLiteral("%1/%2").arg(format_ipv4(addr & mask)).arg(prefix);
}

void ServerWindow::refresh_net_status(bool query_nat, bool warn_if_missing)
{
    if (query_nat) {
        QApplication::setOverrideCursor(Qt::WaitCursor);
    }
    const svpn::NetStatus st = svpn::probe_net(query_nat);
    if (query_nat) {
        QApplication::restoreOverrideCursor();
    }

    QStringList parts;
    if (st.forwarding_ifaces >= 0) {
        parts << (st.forwarding_ifaces > 0
                      ? QStringLiteral("转发 已开（%1 个网卡）").arg(st.forwarding_ifaces)
                      : QStringLiteral("转发 关闭"));
    }
    if (query_nat) {
        parts << (st.nat_present
                      ? QStringLiteral("NAT %1").arg(QString::fromStdString(st.nat_prefix))
                      : QStringLiteral("NAT 未配置"));
    }
    parts << QString::fromStdString(st.os_name);
    parts << (st.elevated ? QStringLiteral("管理员") : QStringLiteral("非管理员"));
    m_net_state->setText(parts.join(QStringLiteral("  ·  ")));

    if (!query_nat) {
        return;
    }

    if (!st.winnat_cmdlet) {
        m_net_hint->setText(QStringLiteral(
            "本机没有 WinNAT（NetNat），无法在这里做 SNAT。"
            "WinNAT 只在 Windows Server 提供——客户机系统请改用 Windows Server，"
            "或让上游设备（路由器 / 另一台 Linux）承担 NAT。"));
    } else if (!st.nat_present) {
        m_net_hint->setText(QStringLiteral(
            "未配置 NAT 时：客户端能连上、能 ping 通 %1，但打不开网页。"
            "点「配置 NAT」把 %2 转成出口地址即可。").arg(m_tun_ip->text()).arg(tun_cidr()));
    } else if (st.forwarding_ifaces == 0) {
        m_net_hint->setText(QStringLiteral(
            "NAT 已配置，但所有网卡的 IP 转发都是关闭的——流量转不出去。点「启用转发」。"));
    } else {
        m_net_hint->setText(QStringLiteral(
            "NAT 与转发都已就绪。若客户端仍不能上网，检查服务器自身能否访问外网、"
            "以及云厂商安全组是否放行 51820。"));
    }

    if (warn_if_missing && (!st.nat_present || st.forwarding_ifaces == 0)) {
        QMessageBox::warning(
            this, QStringLiteral("数据面可能不通"),
            QStringLiteral("服务已启动，但 %1\n\n"
                           "客户端会表现为「连上了但打不开网页」。")
                .arg(st.winnat_cmdlet && !st.nat_present
                         ? QStringLiteral("还没有配置 NAT")
                         : QStringLiteral("IP 转发未开启")));
    }
}

void ServerWindow::check_net_and_warn()
{
    refresh_net_status(true, true);
}

void ServerWindow::on_check_net()
{
    refresh_net_status(true, false);
    append_log(0, QStringLiteral("网络检查完成：%1").arg(m_net_state->text()));
}

void ServerWindow::on_enable_forwarding()
{
    std::string err;
    if (svpn::enable_forwarding(err)) {
        append_log(0, QStringLiteral("已启用 IPv4 转发"));
    } else {
        QMessageBox::warning(this, QStringLiteral("启用转发失败"),
                             QString::fromStdString(err));
    }
    refresh_net_status(true, false);
}

void ServerWindow::on_enable_nat()
{
    const QString cidr = tun_cidr();
    if (cidr.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("参数错误"),
                             QStringLiteral("隧道网关地址不合法，无法推导 NAT 网段。"));
        return;
    }
    std::string err;
    if (svpn::enable_nat(cidr.toStdString(), err)) {
        append_log(0, QStringLiteral("NAT 已就绪：%1").arg(cidr));
    } else {
        QMessageBox::warning(this, QStringLiteral("配置 NAT 失败"),
                             QString::fromStdString(err));
    }
    refresh_net_status(true, false);
}

void ServerWindow::on_remove_nat()
{
    std::string err;
    if (svpn::remove_nat(err)) {
        append_log(1, QStringLiteral("已移除 NAT"));
    } else {
        QMessageBox::warning(this, QStringLiteral("移除 NAT 失败"),
                             QString::fromStdString(err));
    }
    refresh_net_status(true, false);
}

// ---------------------------------------------------------------- 配置持久化

void ServerWindow::load_settings()
{
    const QString path = QDir(QCoreApplication::applicationDirPath())
                             .filePath(QStringLiteral("server_win.ini"));
    QSettings s(path, QSettings::IniFormat);

    m_tun_ip->setText(s.value(QStringLiteral("tun_ip"), QStringLiteral("10.8.0.1")).toString());
    m_prefix->setValue(s.value(QStringLiteral("prefix"), 24).toInt());
    m_mtu->setValue(s.value(QStringLiteral("mtu"), 1400).toInt());
    m_listen->setText(s.value(QStringLiteral("listen"), QStringLiteral("0.0.0.0")).toString());
    m_port->setValue(s.value(QStringLiteral("port"), 51820).toInt());
    m_max_clients->setValue(s.value(QStringLiteral("max_clients"), 64).toInt());
    m_keys->setText(s.value(QStringLiteral("keys_dir"), QString()).toString());

    const QString tr = s.value(QStringLiteral("transport"), QStringLiteral("both")).toString();
    for (int i = 0; i < m_transport->count(); ++i) {
        if (m_transport->itemData(i).toString() == tr) {
            m_transport->setCurrentIndex(i);
            break;
        }
    }
}

void ServerWindow::save_settings()
{
    const QString path = QDir(QCoreApplication::applicationDirPath())
                             .filePath(QStringLiteral("server_win.ini"));
    QSettings s(path, QSettings::IniFormat);

    s.setValue(QStringLiteral("tun_ip"), m_tun_ip->text().trimmed());
    s.setValue(QStringLiteral("prefix"), m_prefix->value());
    s.setValue(QStringLiteral("mtu"), m_mtu->value());
    s.setValue(QStringLiteral("listen"), m_listen->text().trimmed());
    s.setValue(QStringLiteral("port"), m_port->value());
    s.setValue(QStringLiteral("max_clients"), m_max_clients->value());
    s.setValue(QStringLiteral("keys_dir"), m_keys->text().trimmed());
    s.setValue(QStringLiteral("transport"), m_transport->currentData().toString());
}
