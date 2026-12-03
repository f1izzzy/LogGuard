// Developed with AI assistance (Claude, Anthropic); reviewed, tested and understood by team SecureTech.
#pragma once
// Common.h - shared file locations (Documents/LogGuard)
#include <QDir>
#include <QStandardPaths>
#include <QString>

inline QString dataDir() {
    QString d = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation) + "/LogGuard";
    QDir().mkpath(d);
    return d;
}
inline QString liveLogPath()   { return dataDir() + "/live_log.txt"; }   // written by the login portal, read by the monitor
inline QString blacklistPath() { return dataDir() + "/blacklist.txt"; }  // known bad IPs
