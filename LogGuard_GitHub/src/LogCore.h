// Developed with AI assistance (Claude, Anthropic); reviewed, tested and understood by team SecureTech.
#pragma once
// LogCore.h - LogGuard detection engine. Pure C++ (no Qt): this is the project's own logic.
//
// Log line format:  DATE TIME IP USER EVENT
// Example:          2026-10-08 09:14:02 192.168.1.15 alice LOGIN_FAILED

#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <algorithm>
using namespace std;

const int BRUTE_FORCE_LIMIT = 5;    // this many failed logins ...
const int WINDOW_SECONDS    = 60;   // ... inside this many seconds = brute force
const int SUSPICIOUS_FAILS  = 3;    // success after this many failures in a row = suspicious
const int NIGHT_END_HOUR    = 5;    // logins before 05:00 = odd hour

struct LogEntry {
    string date, time, ip, user, event;
    int hour = 0;
    long seconds = 0;               // timestamp as seconds, used for the time window
};

struct IpStats {
    string ip;
    int failed = 0, success = 0, oddHour = 0, runningFails = 0;
    vector<long> failTimes;         // timestamps of recent failures (for the window rule)
    bool blacklisted = false, bruteForce = false, suspiciousSuccess = false;
    int score = 0;
    string level = "CLEAN";
};

struct StepResult {                 // what happened when one line was processed
    bool valid = false;
    string raw;
    LogEntry entry;
    vector<string> steps;           // human-readable explanation of each engine step
    vector<string> alerts;          // new alerts raised by this line
};

// ---------- Validation ----------
inline bool isDigits(const string& s) {
    if (s.empty()) return false;
    for (size_t i = 0; i < s.size(); i++)
        if (s[i] < '0' || s[i] > '9') return false;
    return true;
}

inline bool validDate(const string& d) {
    if (d.size() != 10 || d[4] != '-' || d[7] != '-') return false;
    if (!isDigits(d.substr(0, 4)) || !isDigits(d.substr(5, 2)) || !isDigits(d.substr(8, 2))) return false;
    int m = stoi(d.substr(5, 2)), day = stoi(d.substr(8, 2));
    return m >= 1 && m <= 12 && day >= 1 && day <= 31;
}

inline bool validTime(const string& t) {
    if (t.size() != 8 || t[2] != ':' || t[5] != ':') return false;
    if (!isDigits(t.substr(0, 2)) || !isDigits(t.substr(3, 2)) || !isDigits(t.substr(6, 2))) return false;
    return stoi(t.substr(0, 2)) <= 23 && stoi(t.substr(3, 2)) <= 59 && stoi(t.substr(6, 2)) <= 59;
}

inline bool validIp(const string& ip) {
    int dots = 0;
    string part = "";
    for (size_t i = 0; i <= ip.size(); i++) {
        if (i == ip.size() || ip[i] == '.') {
            if (!isDigits(part) || part.size() > 3 || stoi(part) > 255) return false;
            part = "";
            if (i < ip.size()) dots++;
        } else part += ip[i];
    }
    return dots == 3;
}

inline long toSeconds(const LogEntry& e) {          // date + time -> seconds since 1970
    int y = stoi(e.date.substr(0, 4)), m = stoi(e.date.substr(5, 2)), d = stoi(e.date.substr(8, 2));
    y -= (m <= 2);
    long era = (y >= 0 ? y : y - 399) / 400;
    long yoe = y - era * 400;
    long doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long days = era * 146097 + doe - 719468;
    return days * 86400 + e.hour * 3600L + stoi(e.time.substr(3, 2)) * 60L + stoi(e.time.substr(6, 2));
}

inline bool parseLine(const string& line, LogEntry& e, string& why) {
    istringstream iss(line);
    string extra;
    if (!(iss >> e.date >> e.time >> e.ip >> e.user >> e.event) || (iss >> extra)) {
        why = "needs exactly 5 fields: DATE TIME IP USER EVENT"; return false;
    }
    if (!validDate(e.date)) { why = "bad date '" + e.date + "'"; return false; }
    if (!validTime(e.time)) { why = "bad time '" + e.time + "'"; return false; }
    if (!validIp(e.ip))     { why = "bad IP address '" + e.ip + "'"; return false; }
    if (e.event != "LOGIN_FAILED" && e.event != "LOGIN_SUCCESS") { why = "unknown event '" + e.event + "'"; return false; }
    e.hour = stoi(e.time.substr(0, 2));
    e.seconds = toSeconds(e);
    return true;
}

// ---------- Scoring ----------
inline string levelFor(int score) {
    if (score >= 15) return "HIGH";
    if (score >= 6)  return "MEDIUM";
    if (score >= 1)  return "LOW";
    return "CLEAN";
}

inline int computeScore(const IpStats& s) {
    return s.failed * 2 + s.oddHour + (s.bruteForce ? 5 : 0) + (s.suspiciousSuccess ? 5 : 0) + (s.blacklisted ? 10 : 0);
}

inline string flagsOf(const IpStats& s) {
    string f = "";
    if (s.bruteForce) f += "BRUTE-FORCE ";
    if (s.suspiciousSuccess) f += "SUCCESS-AFTER-FAILS ";
    if (s.oddHour > 0) f += "ODD-HOURS ";
    if (s.blacklisted) f += "BLACKLISTED";
    return f;
}

// ---------- The engine ----------
class Analyzer {
public:
    vector<IpStats> stats;
    vector<string> blacklist;
    int totalEntries = 0, totalFailed = 0, totalSuccess = 0, malformed = 0, alertCount = 0;

    void reset() {
        stats.clear();
        totalEntries = totalFailed = totalSuccess = malformed = alertCount = 0;
    }

    void loadBlacklist(const string& path) {
        ifstream in(path);
        string ip;
        blacklist.clear();
        while (in >> ip) blacklist.push_back(ip);
    }

    bool isBlacklisted(const string& ip) const {
        for (size_t i = 0; i < blacklist.size(); i++)
            if (blacklist[i] == ip) return true;
        return false;
    }

    int findIp(const string& ip) const {
        for (size_t i = 0; i < stats.size(); i++)
            if (stats[i].ip == ip) return (int)i;
        return -1;
    }

    // Process ONE log line and explain every step.
    StepResult process(string line) {
        StepResult r;
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        r.raw = line;
        auto addAlert = [&](const string& a) { r.alerts.push_back(a); alertCount++; };

        r.steps.push_back("1. READ      \"" + line + "\"");
        string why;
        if (!parseLine(line, r.entry, why)) {
            malformed++;
            r.steps.push_back("2. VALIDATE  REJECTED - " + why);
            r.steps.push_back("   -> line skipped and counted as malformed (the program keeps running)");
            return r;
        }
        const LogEntry& e = r.entry;
        r.valid = true;
        totalEntries++;
        r.steps.push_back("2. VALIDATE  OK - date, time, IP and event are valid");

        int idx = findIp(e.ip);
        if (idx == -1) {
            IpStats n;
            n.ip = e.ip;
            n.blacklisted = isBlacklisted(e.ip);
            stats.push_back(n);
            idx = (int)stats.size() - 1;
            r.steps.push_back("3. LOOKUP    new IP " + e.ip + " -> new record created");
            if (n.blacklisted) addAlert("[HIGH] BLACKLISTED IP: " + e.ip + " is on the blacklist");
        } else {
            r.steps.push_back("3. LOOKUP    IP " + e.ip + " already known -> record updated");
        }
        IpStats& s = stats[idx];
        bool wasBrute = s.bruteForce, wasSusp = s.suspiciousSuccess, hadOdd = s.oddHour > 0;

        int inWindow = 0;
        if (e.event == "LOGIN_FAILED") {
            totalFailed++;
            s.failed++;
            s.runningFails++;
            s.failTimes.push_back(e.seconds);
            vector<long> keep;                                   // drop failures older than the window
            for (size_t i = 0; i < s.failTimes.size(); i++)
                if (e.seconds - s.failTimes[i] <= WINDOW_SECONDS) keep.push_back(s.failTimes[i]);
            s.failTimes = keep;
            inWindow = (int)s.failTimes.size();
            if (inWindow >= BRUTE_FORCE_LIMIT) s.bruteForce = true;
            r.steps.push_back("4. COUNT     failed login #" + to_string(s.failed) + " from this IP; "
                              + to_string(inWindow) + " within the last " + to_string(WINDOW_SECONDS) + " s");
        } else {
            totalSuccess++;
            s.success++;
            if (s.runningFails >= SUSPICIOUS_FAILS) s.suspiciousSuccess = true;
            r.steps.push_back("4. COUNT     successful login; failures in a row before it: " + to_string(s.runningFails));
            s.runningFails = 0;
        }
        if (e.hour < NIGHT_END_HOUR) s.oddHour++;

        r.steps.push_back(string("5. RULES     brute-force (>=") + to_string(BRUTE_FORCE_LIMIT) + " fails in " + to_string(WINDOW_SECONDS)
                          + " s): " + (s.bruteForce ? "YES" : "no")
                          + " | success after failures: " + (s.suspiciousSuccess ? "YES" : "no")
                          + " | odd hour (<05:00): " + (e.hour < NIGHT_END_HOUR ? "YES" : "no")
                          + " | blacklist: " + (s.blacklisted ? "YES" : "no"));

        s.score = computeScore(s);
        s.level = levelFor(s.score);
        r.steps.push_back("6. SCORE     failures*2 + night + bonuses = " + to_string(s.score) + "  ->  " + s.level);

        if (!wasBrute && s.bruteForce)
            addAlert("[HIGH] BRUTE-FORCE: " + e.ip + " made " + to_string(inWindow) + " failed logins within " + to_string(WINDOW_SECONDS) + " s");
        if (!wasSusp && s.suspiciousSuccess)
            addAlert("[HIGH] SUSPICIOUS LOGIN: '" + e.user + "' signed in from " + e.ip + " right after repeated failures");
        if (!hadOdd && s.oddHour > 0)
            addAlert("[MEDIUM] ODD-HOUR LOGIN: " + e.ip + " active at " + e.time);

        if (r.alerts.empty()) r.steps.push_back("7. ALERT     no new alert");
        else for (size_t i = 0; i < r.alerts.size(); i++) r.steps.push_back("7. ALERT     " + r.alerts[i]);
        return r;
    }

    vector<IpStats> ranked() const {                             // highest score first
        vector<IpStats> v = stats;
        sort(v.begin(), v.end(), [](const IpStats& a, const IpStats& b) {
            return a.score != b.score ? a.score > b.score : a.failed > b.failed;
        });
        return v;
    }

    string report() const {
        ostringstream out;
        out << "=== LogGuard Alert Report ===\n";
        out << "Entries analyzed: " << totalEntries << "   Malformed lines skipped: " << malformed << "\n\n";
        out << left << setw(16) << "IP" << setw(7) << "Fails" << setw(9) << "Night"
            << setw(7) << "Score" << setw(9) << "Level" << "Flags\n" << string(75, '-') << "\n";
        vector<IpStats> v = ranked();
        int shown = 0;
        for (size_t i = 0; i < v.size(); i++) {
            if (v[i].score == 0) continue;
            out << left << setw(16) << v[i].ip << setw(7) << v[i].failed << setw(9) << v[i].oddHour
                << setw(7) << v[i].score << setw(9) << v[i].level << flagsOf(v[i]) << "\n";
            shown++;
        }
        if (shown == 0) out << "No suspicious activity found.\n";
        return out.str();
    }
};
