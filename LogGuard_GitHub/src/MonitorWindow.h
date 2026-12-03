// Developed with AI assistance (Claude, Anthropic); reviewed, tested and understood by team SecureTech.
#pragma once
// MonitorWindow.h - LogGuard real-time monitor (the main window).
// Watches a log file, feeds new lines to the Analyzer (LogCore.h) and shows what the engine does.
#include <QtWidgets>
#include "Common.h"
#include "LogCore.h"

class MonitorWindow : public QMainWindow {
    Q_OBJECT
public:
    MonitorWindow() {
        setWindowTitle("LogGuard - Real-Time Security Log Monitor");
        if (!QFile::exists(blacklistPath())) {                      // first run: create a default blacklist
            QFile f(blacklistPath());
            if (f.open(QIODevice::WriteOnly | QIODevice::Text)) f.write("203.0.113.50\n198.51.100.23\n");
        }
        eng_.loadBlacklist(blacklistPath().toStdString());
        path_ = liveLogPath();
        buildUi();
        connect(&pollTimer_, &QTimer::timeout, this, &MonitorWindow::poll);
        connect(&stepTimer_, &QTimer::timeout, this, &MonitorWindow::tick);
        pollTimer_.start(250);
        applySpeed();
        refreshCounters();
        updateStatus();
    }
    void setPortal(QWidget* p) { portal_ = p; }

private slots:
    void poll() {                                                   // read lines appended to the file since last time
        QFile f(path_);
        if (!f.exists() || !f.open(QIODevice::ReadOnly)) return;
        if (f.size() < offset_) { clearAll(); offset_ = 0; }        // file was cleared or replaced
        f.seek(offset_);
        QByteArray data = f.readAll();
        int last = data.lastIndexOf('\n');
        if (last < 0) return;                                       // no complete line yet
        QByteArray complete = data.left(last + 1);
        offset_ += complete.size();
        QList<QByteArray> lines = complete.split('\n');
        for (int i = 0; i < lines.size(); i++)
            if (!lines[i].trimmed().isEmpty()) pending_ << QString::fromUtf8(lines[i]);
        updateStatus();
    }

    void tick() {                                                   // process one line (or one engine step in detailed mode)
        if (paused_) return;
        if (revealing_) {
            revealed_++;
            showSteps(revealed_);
            if (revealed_ >= (int)cur_.steps.size()) { apply(cur_); revealing_ = false; }
            return;
        }
        if (pending_.isEmpty()) return;
        QString line = pending_.takeFirst();
        cur_ = eng_.process(line.toStdString());
        if (detailed_) {
            revealing_ = true;
            revealed_ = 1;
            showSteps(1);
        } else {
            showSteps((int)cur_.steps.size());
            apply(cur_);
        }
        updateStatus();
    }

private:
    Analyzer eng_;
    QString path_;
    qint64 offset_ = 0;
    QStringList pending_;
    StepResult cur_;
    bool paused_ = false, detailed_ = false, revealing_ = false;
    int revealed_ = 0;
    QTimer pollTimer_, stepTimer_;
    QWidget* portal_ = nullptr;

    QLabel *status_ = nullptr, *lblEvents_ = nullptr, *lblFailed_ = nullptr, *lblSuccess_ = nullptr,
           *lblMalformed_ = nullptr, *lblAlerts_ = nullptr;
    QTableWidget *events_ = nullptr, *ips_ = nullptr;
    QTextEdit* engine_ = nullptr;
    QListWidget* alerts_ = nullptr;
    QComboBox* speed_ = nullptr;
    QPushButton* pauseBtn_ = nullptr;

    // ---------- UI updates ----------
    void applySpeed() {
        int idx = speed_ ? speed_->currentIndex() : 1;
        detailed_ = (idx == 0);
        int ms[3] = {260, 300, 40};
        stepTimer_.start(ms[idx]);
    }

    void updateStatus() {
        status_->setText(QString("%1   watching: %2   queue: %3")
                             .arg(paused_ ? "PAUSED" : "LIVE", path_).arg(pending_.size()));
        status_->setStyleSheet(paused_ ? "color:#ffa94d;font-weight:bold;" : "color:#51cf66;font-weight:bold;");
    }

    void refreshCounters() {
        lblEvents_->setText(QString::number(eng_.totalEntries));
        lblFailed_->setText(QString::number(eng_.totalFailed));
        lblSuccess_->setText(QString::number(eng_.totalSuccess));
        lblMalformed_->setText(QString::number(eng_.malformed));
        lblAlerts_->setText(QString::number(eng_.alertCount));
    }

    void showSteps(int n) {
        QString html = QString("<div style='color:#74c0fc;font-weight:bold;'>Line #%1</div>")
                           .arg(eng_.totalEntries + eng_.malformed);
        for (int i = 0; i < n && i < (int)cur_.steps.size(); i++) {
            QString t = QString::fromStdString(cur_.steps[i]).toHtmlEscaped().replace(" ", "&nbsp;");
            QString color = "#d0d7de";
            if (t.contains("REJECTED")) color = "#ff6b6b";
            else if (t.startsWith("7.") && t.contains("[")) color = "#ffa94d";
            else if (t.contains("YES")) color = "#ffd43b";
            html += QString("<div style='color:%1;'>%2</div>").arg(color, t);
        }
        engine_->setHtml("<div style='font-family:Consolas,monospace;font-size:12px;'>" + html + "</div>");
    }

    static QColor levelColor(const QString& l) {
        if (l == "HIGH") return QColor("#c92a2a");
        if (l == "MEDIUM") return QColor("#e8590c");
        if (l == "LOW") return QColor("#f59f00");
        return QColor("#2f9e44");
    }

    void apply(const StepResult& r) {
        events_->insertRow(0);
        if (r.valid) {
            QString ev = QString::fromStdString(r.entry.event);
            QColor c = ev == "LOGIN_FAILED" ? QColor("#ff6b6b") : QColor("#51cf66");
            QString vals[4] = {QString::fromStdString(r.entry.date + " " + r.entry.time), QString::fromStdString(r.entry.ip),
                               QString::fromStdString(r.entry.user), ev};
            for (int i = 0; i < 4; i++) {
                QTableWidgetItem* it = new QTableWidgetItem(vals[i]);
                it->setForeground(c);
                events_->setItem(0, i, it);
            }
        } else {
            QString vals[4] = {"REJECTED", "", "", QString::fromStdString(r.raw)};
            for (int i = 0; i < 4; i++) {
                QTableWidgetItem* it = new QTableWidgetItem(vals[i]);
                it->setForeground(QColor("#adb5bd"));
                events_->setItem(0, i, it);
            }
        }
        while (events_->rowCount() > 300) events_->removeRow(events_->rowCount() - 1);

        refreshIps(r.valid ? QString::fromStdString(r.entry.ip) : QString());
        for (size_t i = 0; i < r.alerts.size(); i++) {
            QString a = QString::fromStdString(r.alerts[i]);
            QListWidgetItem* it = new QListWidgetItem(QTime::currentTime().toString("HH:mm:ss") + "  " + a);
            it->setForeground(a.startsWith("[HIGH]") ? QColor("#ff6b6b") : QColor("#ffa94d"));
            alerts_->insertItem(0, it);
        }
        refreshCounters();
    }

    void refreshIps(const QString& hot) {
        vector<IpStats> v = eng_.ranked();
        ips_->setRowCount((int)v.size());
        for (int i = 0; i < (int)v.size(); i++) {
            const IpStats& s = v[i];
            QString level = QString::fromStdString(s.level);
            QString vals[6] = {QString::fromStdString(s.ip), QString::number(s.failed), QString::number(s.oddHour),
                               QString::number(s.score), level, QString::fromStdString(flagsOf(s)).trimmed()};
            for (int c = 0; c < 6; c++) {
                QTableWidgetItem* it = new QTableWidgetItem(vals[c]);
                if (c == 4) { it->setBackground(levelColor(level)); it->setForeground(Qt::white); }
                else if (QString::fromStdString(s.ip) == hot) it->setBackground(QColor("#3b4a63"));
                if (QString::fromStdString(s.ip) == hot) { QFont f = it->font(); f.setBold(true); it->setFont(f); }
                ips_->setItem(i, c, it);
            }
        }
    }

    void clearAll() {
        eng_.reset();
        events_->setRowCount(0);
        ips_->setRowCount(0);
        alerts_->clear();
        engine_->clear();
        pending_.clear();
        revealing_ = false;
        refreshCounters();
    }

    // ---------- UI construction ----------
    QFrame* makeCard(const QString& title, const QString& color, QLabel*& value) {
        QFrame* f = new QFrame;
        f->setStyleSheet(QString("QFrame{background:#2b303b;border-radius:8px;border-left:5px solid %1;}").arg(color));
        QVBoxLayout* l = new QVBoxLayout(f);
        QLabel* t = new QLabel(title);
        t->setStyleSheet("color:#aab;font-size:11px;border:none;");
        value = new QLabel("0");
        value->setStyleSheet(QString("color:%1;font-size:26px;font-weight:bold;border:none;").arg(color));
        l->addWidget(t);
        l->addWidget(value);
        return f;
    }

    QGroupBox* box(const QString& title, QWidget* inner) {
        QGroupBox* g = new QGroupBox(title);
        QVBoxLayout* l = new QVBoxLayout(g);
        l->addWidget(inner);
        return g;
    }

    QTableWidget* makeTable(const QStringList& headers) {
        QTableWidget* t = new QTableWidget(0, headers.size());
        t->setHorizontalHeaderLabels(headers);
        t->setEditTriggers(QAbstractItemView::NoEditTriggers);
        t->setSelectionBehavior(QAbstractItemView::SelectRows);
        t->verticalHeader()->setVisible(false);
        t->horizontalHeader()->setStretchLastSection(true);
        t->setAlternatingRowColors(true);
        return t;
    }

    void buildUi() {
        QWidget* central = new QWidget;
        QVBoxLayout* root = new QVBoxLayout(central);

        QHBoxLayout* top = new QHBoxLayout;
        QLabel* title = new QLabel("LogGuard");
        title->setStyleSheet("font-size:24px;font-weight:bold;color:#74c0fc;");
        status_ = new QLabel;
        top->addWidget(title);
        top->addSpacing(16);
        top->addWidget(status_);
        top->addStretch();

        speed_ = new QComboBox;
        speed_->addItems({"Detailed (step by step)", "Normal", "Fast"});
        speed_->setCurrentIndex(1);
        connect(speed_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) { applySpeed(); });
        pauseBtn_ = new QPushButton("Pause");
        connect(pauseBtn_, &QPushButton::clicked, this, [this]() {
            paused_ = !paused_;
            pauseBtn_->setText(paused_ ? "Resume" : "Pause");
            updateStatus();
        });
        QPushButton* portalBtn = new QPushButton("Open demo login page");
        connect(portalBtn, &QPushButton::clicked, this, [this]() { if (portal_) { portal_->show(); portal_->raise(); } });
        QPushButton* openBtn = new QPushButton("Open log file...");
        connect(openBtn, &QPushButton::clicked, this, [this]() {
            QString p = QFileDialog::getOpenFileName(this, "Open log file", dataDir(), "Log files (*.txt *.log);;All files (*)");
            if (p.isEmpty()) return;
            path_ = p; offset_ = 0; clearAll(); updateStatus();
        });
        QPushButton* liveBtn = new QPushButton("Watch live log");
        connect(liveBtn, &QPushButton::clicked, this, [this]() { path_ = liveLogPath(); offset_ = 0; clearAll(); updateStatus(); });
        QPushButton* exportBtn = new QPushButton("Export report");
        connect(exportBtn, &QPushButton::clicked, this, [this]() {
            QString p = QFileDialog::getSaveFileName(this, "Save report", dataDir() + "/alerts.txt", "Text files (*.txt)");
            if (p.isEmpty()) return;
            QFile f(p);
            if (f.open(QIODevice::WriteOnly | QIODevice::Text)) f.write(QByteArray::fromStdString(eng_.report()));
        });
        QPushButton* clearBtn = new QPushButton("Reset view");
        connect(clearBtn, &QPushButton::clicked, this, [this]() { clearAll(); });
        top->addWidget(new QLabel("Speed:"));
        top->addWidget(speed_);
        top->addWidget(pauseBtn_);
        top->addWidget(portalBtn);
        top->addWidget(liveBtn);
        top->addWidget(openBtn);
        top->addWidget(exportBtn);
        top->addWidget(clearBtn);
        root->addLayout(top);

        QHBoxLayout* cards = new QHBoxLayout;
        cards->addWidget(makeCard("EVENTS", "#74c0fc", lblEvents_));
        cards->addWidget(makeCard("FAILED LOGINS", "#ff6b6b", lblFailed_));
        cards->addWidget(makeCard("SUCCESSFUL LOGINS", "#51cf66", lblSuccess_));
        cards->addWidget(makeCard("REJECTED LINES", "#adb5bd", lblMalformed_));
        cards->addWidget(makeCard("ALERTS", "#ffa94d", lblAlerts_));
        root->addLayout(cards);

        events_ = makeTable({"Time", "IP", "User", "Event"});
        ips_ = makeTable({"IP", "Fails", "Night", "Score", "Level", "Flags"});
        events_->setColumnWidth(0, 160);
        events_->setColumnWidth(1, 120);
        events_->setColumnWidth(2, 80);
        ips_->setColumnWidth(0, 120);
        for (int c = 1; c <= 4; c++) ips_->setColumnWidth(c, 70);
        engine_ = new QTextEdit;
        engine_->setReadOnly(true);
        alerts_ = new QListWidget;

        QSplitter* upper = new QSplitter(Qt::Horizontal);
        upper->addWidget(box("Live events (newest first)", events_));
        upper->addWidget(box("IP risk ranking", ips_));
        upper->setSizes({500, 600});
        QSplitter* lower = new QSplitter(Qt::Horizontal);
        lower->addWidget(box("Engine: what the program is doing right now", engine_));
        lower->addWidget(box("Alerts", alerts_));
        lower->setSizes({650, 450});
        QSplitter* all = new QSplitter(Qt::Vertical);
        all->addWidget(upper);
        all->addWidget(lower);
        all->setSizes({420, 300});
        root->addWidget(all, 1);
        setCentralWidget(central);
    }
};
