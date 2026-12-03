// Developed with AI assistance (Claude, Anthropic); reviewed, tested and understood by team SecureTech.
// main.cpp - starts the LogGuard monitor and the demo login page side by side.
#include <QApplication>
#include <QScreen>
#include "MonitorWindow.h"
#include "PortalWindow.h"

static void darkTheme(QApplication& app) {
    app.setStyle("Fusion");
    QPalette p;
    p.setColor(QPalette::Window, QColor(30, 34, 42));
    p.setColor(QPalette::WindowText, QColor(220, 225, 232));
    p.setColor(QPalette::Base, QColor(22, 25, 31));
    p.setColor(QPalette::AlternateBase, QColor(30, 34, 42));
    p.setColor(QPalette::Text, QColor(220, 225, 232));
    p.setColor(QPalette::Button, QColor(52, 58, 70));
    p.setColor(QPalette::ButtonText, QColor(220, 225, 232));
    p.setColor(QPalette::Highlight, QColor(28, 126, 214));
    p.setColor(QPalette::HighlightedText, Qt::white);
    app.setPalette(p);
}

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    darkTheme(app);

    MonitorWindow monitor;
    PortalWindow portal;
    monitor.setPortal(&portal);

    QRect g = app.primaryScreen()->availableGeometry();
    int pw = qMax(560, int(g.width() * 0.34));
    monitor.setGeometry(g.x(), g.y() + 30, g.width() - pw - 10, g.height() - 60);
    portal.setGeometry(g.x() + g.width() - pw, g.y() + 30, pw, qMin(g.height() - 60, 700));
    monitor.show();
    portal.show();
    return app.exec();
}
