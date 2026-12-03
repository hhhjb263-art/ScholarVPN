#pragma once

#include <QMainWindow>

#include <memory>
#include <thread>

class QLabel;
class QLineEdit;
class QComboBox;
class QSpinBox;
class QPushButton;
class QPlainTextEdit;
class QListWidget;
class QTimer;

namespace svpn {
class ServerApp;
}

// 服务端控制面板：
//   隧道参数 / 启停 | 服务器身份公钥（含指纹、复制）| 注册令牌（生成/复制/删除）| 日志
class ServerWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit ServerWindow(QWidget* parent = nullptr);
    ~ServerWindow() override;

signals:
    // 日志旁路可能从任意工作线程触发，Qt 会自动排队到 UI 线程
    void logArrived(int level, const QString& line);

private slots:
    void on_toggle_server();
    void on_generate_tokens();
    void on_copy_tokens();
    void on_delete_tokens();
    void on_copy_pubkey();
    void on_browse_keys();
    void on_check_net();
    void on_enable_forwarding();
    void on_enable_nat();
    void on_remove_nat();
    void append_log(int level, const QString& line);
    void refresh_status();

private:
    QWidget* build_param_panel();
    QWidget* build_identity_panel();
    QWidget* build_token_panel();
    QWidget* build_net_panel();
    QWidget* build_log_panel();

    void load_settings();
    void save_settings();
    bool start_server();
    void stop_server();
    void set_running(bool running);

    QString keys_dir() const;
    QString token_file() const;
    void refresh_public_key();
    void refresh_tokens();
    void refresh_net_status(bool query_nat, bool warn_if_missing);
    void check_net_and_warn();
    QString tun_cidr() const;

    std::unique_ptr<svpn::ServerApp> m_app;
    std::thread m_worker;
    QTimer* m_timer{ nullptr };

    QLineEdit* m_tun_ip{ nullptr };
    QSpinBox* m_prefix{ nullptr };
    QSpinBox* m_mtu{ nullptr };
    QLineEdit* m_listen{ nullptr };
    QSpinBox* m_port{ nullptr };
    QComboBox* m_transport{ nullptr };
    QLineEdit* m_keys{ nullptr };
    QSpinBox* m_max_clients{ nullptr };
    QPushButton* m_btn_toggle{ nullptr };
    QLabel* m_state{ nullptr };

    QPlainTextEdit* m_pubkey{ nullptr };
    QLabel* m_fingerprint{ nullptr };

    QSpinBox* m_token_count{ nullptr };
    QListWidget* m_tokens{ nullptr };
    QLabel* m_token_hint{ nullptr };

    QLabel* m_net_state{ nullptr };
    QLabel* m_net_hint{ nullptr };

    QPlainTextEdit* m_log{ nullptr };
    QComboBox* m_level{ nullptr };
    QLabel* m_stat{ nullptr };
    QLabel* m_rate{ nullptr };
    uint64_t m_last_ul{ 0 };
    uint64_t m_last_dl{ 0 };
    qint64 m_last_ms{ 0 };
};
