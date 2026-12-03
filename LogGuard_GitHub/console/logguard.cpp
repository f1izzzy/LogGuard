// Developed with AI assistance (Claude, Anthropic); reviewed, tested and understood by team SecureTech.
// LogGuard - Security Log Analyzer (C++)
// Reads a login log, detects suspicious activity, ranks IPs by risk score
// and saves an alert report. Standard library only.
//
// Log line format:  DATE TIME IP USER EVENT
// Example:          2026-10-08 09:14:02 192.168.1.15 alice LOGIN_FAILED
// EVENT is LOGIN_FAILED or LOGIN_SUCCESS.

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <iomanip>
using namespace std;

const int BRUTE_FORCE_LIMIT = 5;   // failed logins from one IP = brute force
const int SUSPICIOUS_FAILS  = 3;   // success after this many failures = suspicious
const int NIGHT_END_HOUR    = 5;   // logins before 05:00 are "odd hour"
const string BLACKLIST_FILE = "blacklist.txt";
const string REPORT_FILE    = "alerts.txt";

struct LogEntry {
    string date, time, ip, user, event;
    int hour;
};

struct IpStats {
    string ip;
    int failed = 0, success = 0, oddHour = 0, runningFails = 0;
    bool blacklisted = false, bruteForce = false, suspiciousSuccess = false;
    int score = 0;
    string level = "CLEAN";
};

// ---------- Validation helpers ----------
bool isDigits(const string& s) {
    if (s.empty()) return false;
    for (size_t i = 0; i < s.size(); i++)
        if (s[i] < '0' || s[i] > '9') return false;
    return true;
}

bool validDate(const string& d) {
    return d.size() == 10 && d[4] == '-' && d[7] == '-' &&
           isDigits(d.substr(0, 4)) && isDigits(d.substr(5, 2)) && isDigits(d.substr(8, 2));
}

bool validTime(const string& t) {
    if (t.size() != 8 || t[2] != ':' || t[5] != ':') return false;
    if (!isDigits(t.substr(0, 2)) || !isDigits(t.substr(3, 2)) || !isDigits(t.substr(6, 2))) return false;
    int h = (t[0] - '0') * 10 + (t[1] - '0');
    int m = (t[3] - '0') * 10 + (t[4] - '0');
    int s = (t[6] - '0') * 10 + (t[7] - '0');
    return h <= 23 && m <= 59 && s <= 59;
}

bool validIp(const string& ip) {
    int dots = 0;
    string part = "";
    for (size_t i = 0; i <= ip.size(); i++) {
        if (i == ip.size() || ip[i] == '.') {
            if (!isDigits(part) || part.size() > 3 || (part.size() > 0 && stoi(part) > 255)) return false;
            part = "";
            if (i < ip.size()) dots++;
        } else part += ip[i];
    }
    return dots == 3;
}

bool parseLine(const string& line, LogEntry& e) {
    istringstream iss(line);
    string extra;
    if (!(iss >> e.date >> e.time >> e.ip >> e.user >> e.event)) return false;
    if (iss >> extra) return false;                       // too many fields
    if (!validDate(e.date) || !validTime(e.time) || !validIp(e.ip)) return false;
    if (e.event != "LOGIN_FAILED" && e.event != "LOGIN_SUCCESS") return false;
    e.hour = (e.time[0] - '0') * 10 + (e.time[1] - '0');
    return true;
}

// ---------- Input ----------
string readLine(const string& prompt) {
    string s;
    cout << prompt;
    getline(cin, s);
    return s;
}

int readMenuChoice() {
    string s = readLine("Choose an option: ");
    if (s.size() == 1 && s[0] >= '0' && s[0] <= '4') return s[0] - '0';
    return -1;                                            // invalid
}

// ---------- File handling ----------
bool loadLog(vector<LogEntry>& logs, int& badLines) {
    string name = readLine("Enter log file name (e.g. sample_log.txt): ");
    ifstream in(name);
    if (!in) {
        cout << "Error: cannot open '" << name << "'.\n";
        return false;
    }
    logs.clear();
    badLines = 0;
    string line;
    while (getline(in, line)) {
        if (line.empty()) continue;
        LogEntry e;
        if (parseLine(line, e)) logs.push_back(e);
        else badLines++;
    }
    cout << "Loaded " << logs.size() << " valid entries, skipped " << badLines << " malformed lines.\n";
    return !logs.empty();
}

void loadBlacklist(vector<string>& list) {
    ifstream in(BLACKLIST_FILE);
    string ip;
    list.clear();
    if (!in) {
        cout << "Note: " << BLACKLIST_FILE << " not found, blacklist is empty.\n";
        return;
    }
    while (in >> ip) list.push_back(ip);
    cout << "Blacklist loaded: " << list.size() << " IPs.\n";
}

// ---------- Analysis ----------
int findIp(const vector<IpStats>& stats, const string& ip) {
    for (size_t i = 0; i < stats.size(); i++)
        if (stats[i].ip == ip) return (int)i;
    return -1;
}

bool inBlacklist(const vector<string>& list, const string& ip) {
    for (size_t i = 0; i < list.size(); i++)
        if (list[i] == ip) return true;
    return false;
}

string levelFor(int score) {
    if (score >= 15) return "HIGH";
    if (score >= 6)  return "MEDIUM";
    if (score >= 1)  return "LOW";
    return "CLEAN";
}

void sortByScore(vector<IpStats>& s) {                    // selection sort, highest first
    for (size_t i = 0; i < s.size(); i++) {
        size_t best = i;
        for (size_t j = i + 1; j < s.size(); j++)
            if (s[j].score > s[best].score) best = j;
        if (best != i) { IpStats tmp = s[i]; s[i] = s[best]; s[best] = tmp; }
    }
}

void analyze(const vector<LogEntry>& logs, const vector<string>& blacklist, vector<IpStats>& stats) {
    stats.clear();
    for (size_t i = 0; i < logs.size(); i++) {
        const LogEntry& e = logs[i];
        int idx = findIp(stats, e.ip);
        if (idx == -1) {
            IpStats s;
            s.ip = e.ip;
            stats.push_back(s);
            idx = (int)stats.size() - 1;
        }
        IpStats& s = stats[idx];
        if (e.event == "LOGIN_FAILED") {
            s.failed++;
            s.runningFails++;
        } else {
            s.success++;
            if (s.runningFails >= SUSPICIOUS_FAILS) s.suspiciousSuccess = true;
            s.runningFails = 0;
        }
        if (e.hour < NIGHT_END_HOUR) s.oddHour++;
    }
    for (size_t i = 0; i < stats.size(); i++) {
        IpStats& s = stats[i];
        s.blacklisted = inBlacklist(blacklist, s.ip);
        s.bruteForce = s.failed >= BRUTE_FORCE_LIMIT;
        s.score = s.failed * 2 + s.oddHour
                  + (s.bruteForce ? 5 : 0)
                  + (s.suspiciousSuccess ? 5 : 0)
                  + (s.blacklisted ? 10 : 0);
        s.level = levelFor(s.score);
    }
    sortByScore(stats);
}

// ---------- Output (works for screen and file) ----------
void printAlerts(const vector<IpStats>& stats, ostream& out) {
    out << left << setw(16) << "IP" << setw(7) << "Fails" << setw(9) << "Night"
        << setw(7) << "Score" << setw(9) << "Level" << "Flags\n";
    out << string(75, '-') << "\n";
    int shown = 0;
    for (size_t i = 0; i < stats.size(); i++) {
        const IpStats& s = stats[i];
        if (s.score == 0) continue;
        string flags = "";
        if (s.bruteForce) flags += "BRUTE-FORCE ";
        if (s.suspiciousSuccess) flags += "SUCCESS-AFTER-FAILS ";
        if (s.oddHour > 0) flags += "ODD-HOURS ";
        if (s.blacklisted) flags += "BLACKLISTED";
        out << left << setw(16) << s.ip << setw(7) << s.failed << setw(9) << s.oddHour
            << setw(7) << s.score << setw(9) << s.level << flags << "\n";
        shown++;
    }
    if (shown == 0) out << "No suspicious activity found.\n";
}

bool saveReport(const vector<IpStats>& stats, size_t total, int bad) {
    ofstream out(REPORT_FILE);
    if (!out) {
        cout << "Error: cannot write " << REPORT_FILE << ".\n";
        return false;
    }
    out << "=== LogGuard Alert Report ===\n";
    out << "Entries analyzed: " << total << "   Malformed lines skipped: " << bad << "\n\n";
    printAlerts(stats, out);
    cout << "Report saved to " << REPORT_FILE << ".\n";
    return true;
}

void searchLogs(const vector<LogEntry>& logs) {
    string term = readLine("Search by IP or username: ");
    if (term.empty()) { cout << "Search term cannot be empty.\n"; return; }
    int found = 0;
    for (size_t i = 0; i < logs.size(); i++) {
        const LogEntry& e = logs[i];
        if (e.ip.find(term) != string::npos || e.user.find(term) != string::npos) {
            cout << e.date << " " << e.time << "  " << e.ip << "  " << e.user << "  " << e.event << "\n";
            found++;
        }
    }
    cout << found << " matching entries.\n";
}

void showMenu() {
    cout << "\n===== LogGuard =====\n"
         << "1. Load log file\n"
         << "2. Run analysis\n"
         << "3. View alerts\n"
         << "4. Search by IP or user\n"
         << "0. Save and exit\n";
}

int main() {
    vector<LogEntry> logs;
    vector<IpStats> stats;
    vector<string> blacklist;
    int badLines = 0;
    bool analyzed = false;

    loadBlacklist(blacklist);

    int choice = -1;
    while (choice != 0) {
        showMenu();
        choice = readMenuChoice();
        if (choice == -1) {
            cout << "Invalid choice. Enter a number from 0 to 4.\n";
        } else if (choice == 1) {
            analyzed = false;
            loadLog(logs, badLines);
        } else if (choice == 2) {
            if (logs.empty()) cout << "Load a log file first (option 1).\n";
            else {
                analyze(logs, blacklist, stats);
                analyzed = true;
                printAlerts(stats, cout);
                saveReport(stats, logs.size(), badLines);
            }
        } else if (choice == 3) {
            if (!analyzed) cout << "Run the analysis first (option 2).\n";
            else printAlerts(stats, cout);
        } else if (choice == 4) {
            if (logs.empty()) cout << "Load a log file first (option 1).\n";
            else searchLogs(logs);
        } else if (choice == 0) {
            if (analyzed) saveReport(stats, logs.size(), badLines);
            cout << "Goodbye.\n";
        }
    }
    return 0;
}
