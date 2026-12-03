// Developed with AI assistance (Claude, Anthropic); reviewed, tested and understood by team SecureTech.
#pragma once
// PortalWindow.h - fake "SecureBank" login page + attack simulator (DEMO ONLY).
// It never touches a network: every button just appends lines to live_log.txt.
#include <QtWidgets>
#include <QMap>
#include "Common.h"

struct Attempt {
    QString user;
    QString ip;
    bool ok;
    int hourOverride;      // -1 = real time, otherwise simulated hour (night-time demo)
};

class PortalWindow : public QWidget {
    Q_OBJECT
public:
    explicit PortalWindow(QWidget* parent = nullptr) : QWidget(parent) {
        setWindowTitle("SecureBank Online - Sign in (DEMO)");
        setMinimumSize(540, 660);
        accounts_["alice"] = "password123";
        accounts_["bob"] = "qwerty";
        accounts_["carol"] = "letmein";
        accounts_["dave"] = "hunter2";
        accounts_["admin"] = "Adm1n!2026";
        buildUi();
        connect(&timer_, &QTimer::timeout, this, &PortalWindow::step);
    }

public slots:
    void startScenario(int id) {
        if (timer_.isActive()) return;
        queue_.clear();
        const QString home = "192.168.1.15";
        switch (id) {
        case 0: name_ = "Legit login";
            queue_ << Attempt{"alice", home, true, -1}; break;
        case 1: name_ = "Wrong password";
            queue_ << Attempt{"alice", home, false, -1}; break;
        case 2: name_ = "Brute-force attack";
            for (int i = 0; i < 8; i++) queue_ << Attempt{i % 2 ? "admin" : "root", "45.33.32.156", false, -1};
            break;
        case 3: name_ = "Compromised account";
            for (int i = 0; i < 4; i++) queue_ << Attempt{"bob", "91.121.5.10", false, -1};
            queue_ << Attempt{"bob", "91.121.5.10", true, -1}; break;
        case 4: name_ = "Night-time login";
            queue_ << Attempt{"dave", "172.16.5.9", true, 2}; break;
        case 5: name_ = "Blacklisted IP";
            for (int i = 0; i < 2; i++) queue_ << Attempt{"admin", "203.0.113.50", false, -1};
            break;
        case 6: name_ = "Normal traffic";
            queue_ << Attempt{"alice", "192.168.1.15", true, -1} << Attempt{"bob", "192.168.1.20", true, -1}
                   << Attempt{"carol", "10.0.0.7", false, -1} << Attempt{"carol", "10.0.0.7", true, -1}
                   << Attempt{"dave", "192.168.1.31", true, -1};
            break;
        default: return;
        }
        pos_ = 0;
        setBusy(true);
        step();
        timer_.start(450);
    }

private slots:
    void step() {
        if (pos_ >= queue_.size()) {
            timer_.stop();
            setBusy(false);
            status_->setText("Scenario finished: " + name_);
            return;
        }
        const Attempt a = queue_[pos_++];
        writeLog(a);
        status_->setText(QString("%1 - step %2/%3:  %4 from %5 -> %6")
                             .arg(name_).arg(pos_).arg(queue_.size())
                             .arg(a.user, a.ip, QString(a.ok ? "success" : "FAILED")));
    }

    void signIn() {
        QString u = user_->text().trimmed(), p = pass_->text();
        bool ok = accounts_.contains(u) && accounts_[u] == p;
        writeLog(Attempt{u, ip_->currentData().toString(), ok, -1});
        result_->setStyleSheet(ok ? "color:#51cf66;font-weight:bold;" : "color:#ff6b6b;font-weight:bold;");
        result_->setText(ok ? "Welcome back, " + u + "!" : "Invalid username or password");
        pass_->clear();
    }

    void clearLog() {
        QFile f(liveLogPath());
        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) status_->setText("Log file cleared");
    }

private:
    QMap<QString, QString> accounts_;
    QLineEdit *user_ = nullptr, *pass_ = nullptr;
    QComboBox* ip_ = nullptr;
    QLabel *result_ = nullptr, *status_ = nullptr;
    QList<QPushButton*> buttons_;
    QTimer timer_;
    QList<Attempt> queue_;
    int pos_ = 0;
    QString name_;

    static QString cleanUser(QString u) {            // keep the log format safe: no spaces, never empty
        u = u.simplified().replace(' ', '_').left(32);
        return u.isEmpty() ? "unknown" : u;
    }

    void writeLog(const Attempt& a) {
        QDateTime now = QDateTime::currentDateTime();
        QString time = a.hourOverride >= 0
            ? QString("%1:%2").arg(a.hourOverride, 2, 10, QChar('0')).arg(now.toString("mm:ss"))
            : now.toString("HH:mm:ss");
        QString line = QString("%1 %2 %3 %4 %5\n").arg(now.toString("yyyy-MM-dd"), time, a.ip, cleanUser(a.user),
                                                       QString(a.ok ? "LOGIN_SUCCESS" : "LOGIN_FAILED"));
        QFile f(liveLogPath());
        if (f.open(QIODevice::Append | QIODevice::Text)) f.write(line.toUtf8());
    }

    void setBusy(bool busy) {
        for (int i = 0; i < buttons_.size(); i++) buttons_[i]->setEnabled(!busy);
    }

    QPushButton* scenarioButton(const QString& text, const QString& color, int id) {
        QPushButton* b = new QPushButton(text);
        b->setMinimumHeight(38);
        b->setStyleSheet(QString("QPushButton{background:%1;color:white;font-weight:bold;border-radius:6px;}"
                                 "QPushButton:disabled{background:#555;color:#999;}").arg(color));
        connect(b, &QPushButton::clicked, this, [this, id]() { startScenario(id); });
        buttons_ << b;
        return b;
    }

    void buildUi() {
        QHBoxLayout* root = new QHBoxLayout(this);

        // ----- left: the fake bank login page -----
        QFrame* card = new QFrame;
        card->setStyleSheet("QFrame#card{background:#2b303b;border-radius:10px;}");
        card->setObjectName("card");
        QVBoxLayout* c = new QVBoxLayout(card);
        QLabel* logo = new QLabel("SecureBank");
        logo->setStyleSheet("font-size:26px;font-weight:bold;color:#74c0fc;");
        QLabel* sub = new QLabel("Online Banking - Sign in");
        sub->setStyleSheet("color:#aab;");
        user_ = new QLineEdit; user_->setPlaceholderText("Username (try: alice)");
        pass_ = new QLineEdit; pass_->setPlaceholderText("Password"); pass_->setEchoMode(QLineEdit::Password);
        ip_ = new QComboBox;
        ip_->addItem("This device  (192.168.1.15)", "192.168.1.15");
        ip_->addItem("Office Wi-Fi  (10.0.0.7)", "10.0.0.7");
        ip_->addItem("Unknown host  (45.33.32.156)", "45.33.32.156");
        ip_->addItem("Blacklisted host  (203.0.113.50)", "203.0.113.50");
        QPushButton* signIn = new QPushButton("Sign in");
        signIn->setMinimumHeight(40);
        signIn->setStyleSheet("QPushButton{background:#1c7ed6;color:white;font-weight:bold;border-radius:6px;}");
        result_ = new QLabel(" ");
        QLabel* hint = new QLabel("Demo accounts: alice / password123,\nbob / qwerty, admin / Adm1n!2026");
        hint->setStyleSheet("color:#889;font-size:11px;");
        c->addWidget(logo); c->addWidget(sub); c->addSpacing(10);
        c->addWidget(new QLabel("Username")); c->addWidget(user_);
        c->addWidget(new QLabel("Password")); c->addWidget(pass_);
        c->addWidget(new QLabel("Simulated client IP")); c->addWidget(ip_);
        c->addSpacing(6); c->addWidget(signIn); c->addWidget(result_);
        c->addStretch(); c->addWidget(hint);
        connect(signIn, &QPushButton::clicked, this, &PortalWindow::signIn);
        connect(pass_, &QLineEdit::returnPressed, this, &PortalWindow::signIn);

        // ----- right: attack simulator -----
        QFrame* sim = new QFrame;
        sim->setStyleSheet("QFrame#sim{background:#2b303b;border-radius:10px;}");
        sim->setObjectName("sim");
        QVBoxLayout* s = new QVBoxLayout(sim);
        QLabel* st = new QLabel("Demo scenarios");
        st->setStyleSheet("font-size:20px;font-weight:bold;color:#ffd43b;");
        QLabel* note = new QLabel("Simulation only. Each button writes log lines to the log file; "
                                  "nothing is sent over any network. Watch the LogGuard monitor react.");
        note->setWordWrap(true);
        note->setStyleSheet("color:#aab;font-size:11px;");
        s->addWidget(st); s->addWidget(note); s->addSpacing(6);
        s->addWidget(scenarioButton("Legit login", "#2f9e44", 0));
        s->addWidget(scenarioButton("Wrong password (1 failure)", "#e8590c", 1));
        s->addWidget(scenarioButton("Normal traffic (mixed users)", "#2f9e44", 6));
        s->addWidget(scenarioButton("Brute-force attack (8 failures)", "#c92a2a", 2));
        s->addWidget(scenarioButton("Compromised account (fails, then success)", "#c92a2a", 3));
        s->addWidget(scenarioButton("Night-time login (02:xx)", "#e8590c", 4));
        s->addWidget(scenarioButton("Blacklisted IP attempt", "#c92a2a", 5));
        s->addSpacing(8);
        QPushButton* clear = new QPushButton("Clear log file");
        connect(clear, &QPushButton::clicked, this, &PortalWindow::clearLog);
        s->addWidget(clear);
        status_ = new QLabel("Ready. Log file: " + liveLogPath());
        status_->setWordWrap(true);
        status_->setStyleSheet("color:#74c0fc;font-size:11px;");
        s->addStretch(); s->addWidget(status_);

        root->addWidget(card, 1);
        root->addWidget(sim, 1);
    }
};
