# LogGuard: Real-Time Security Log Monitor in C++

**Team SecureTech** | Computer Programming (4-CPR-10-386), Central Asian University

| Member                    | Student ID | Area                                              |
| ------------------------- | ---------- | ------------------------------------------------- |
| Xabibullox Shafkatullayev | 260865     | Log parsing, validation, file handling, interface |
| Yuldash Allaberganov      | 260846     | Detection rules, risk score, reports, testing     |

LogGuard watches a login log in real time, detects suspicious behavior (brute force, suspicious logins, odd-hour logins, blacklisted IPs) and ranks IP addresses by a risk score. The detection engine is our own pure C++ code (`src/LogCore.h`); Qt is used only for the windows.

![LogGuard monitor](docs/screenshots/monitor.png)

## Features

- **Real-time monitor:** live events table, IP risk ranking (CLEAN / LOW / MEDIUM / HIGH), alert feed, counters.
- **Engine view:** shows what the program does for every line (READ, VALIDATE, LOOKUP, COUNT, RULES, SCORE, ALERT). Speed modes: Detailed, Normal, Fast.
- **Demo login page (SecureBank):** a fake login form with scenario buttons (legit login, wrong password, brute force, compromised account, night-time login, blacklisted IP, normal traffic). It only writes lines to a log file; nothing is sent over a network.
- **Input validation:** malformed lines are rejected with a reason and counted; the program never crashes.
- **Report export** and a **console version** of the analyzer.

## Detection rules

| Rule             | Condition                                             |
| ---------------- | ----------------------------------------------------- |
| Brute force      | 5 or more failed logins from one IP within 60 seconds |
| Suspicious login | A success after 3 or more failures in a row           |
| Odd hour         | Login before 05:00                                    |
| Blacklist        | IP is listed in `blacklist.txt`                       |

Risk score = failures x 2 + night logins + 5 (brute force) + 5 (suspicious login) + 10 (blacklisted). Levels: LOW (1+), MEDIUM (6+), HIGH (15+).

## Log format

`DATE TIME IP USER EVENT`, for example:

```
2026-12-03 09:14:02 192.168.1.15 alice LOGIN_FAILED
```

`EVENT` is `LOGIN_FAILED` or `LOGIN_SUCCESS`.

## Project structure

```
LogGuard/
  CMakeLists.txt        build file for the desktop app
  src/
    LogCore.h           detection engine (pure C++, no Qt)
    Common.h            file locations
    PortalWindow.h      demo login page and scenarios
    MonitorWindow.h     real-time dashboard
    main.cpp            application start-up
  console/logguard.cpp  console version (menu based)
  tests/engine_tests.cpp  automatic tests of the engine (15 tests)
  samples/              sample_log.txt, test_log.txt, blacklist.txt
  docs/screenshots/     screenshots
```

## How to build and run

### Desktop app (Windows, Linux, macOS)

Requirements: Qt 6 (Widgets), CMake 3.16+, a C++17 compiler (MinGW on Windows).

1. Install Qt with Qt Creator (MinGW 64-bit kit on Windows).
2. Open `CMakeLists.txt` in Qt Creator, choose the kit, press **Run**.

Command line alternative:

```
cmake -S . -B build
cmake --build build
```

For a standalone Windows app, run `windeployqt LogGuard.exe` in the folder with the executable.

Files are stored in `Documents/LogGuard/` (`live_log.txt`, `blacklist.txt`, exported reports).

### Console version

```
g++ -std=c++11 -o logguard console/logguard.cpp
./logguard
```

Copy `samples/sample_log.txt` and `samples/blacklist.txt` next to the program, choose option 1 and enter `sample_log.txt`, then option 2.

### Run the engine tests

```
g++ -std=c++17 -o tests tests/engine_tests.cpp
./tests
```

Every line should end with `PASS`.

## Sample inputs

- `samples/sample_log.txt`: normal traffic plus attacks and 3 malformed lines.
- `samples/test_log.txt`: all test cases (malformed lines, time-window check, suspicious login, odd hour, blacklist). In the desktop app use **Open log file...** and select it.

Expected result for `samples/test_log.txt`: 19 valid entries, 7 rejected lines; `77.88.55.61` HIGH (brute force, 5 failures in 4 s), `77.88.55.60` MEDIUM and **no** brute-force alert (5 failures spread over 8 minutes).

## Demo scenarios (2 minutes)

1. Set **Speed** to Detailed. Click **Legit login**: the IP stays CLEAN.
2. **Brute-force attack:** the 5th failure raises a HIGH alert.
3. **Compromised account:** failures followed by a success raise a suspicious login alert.
4. **Blacklisted IP attempt:** instant HIGH alert.
5. Add `hello world` to `live_log.txt`: it is rejected and the program keeps running.
6. Click **Export report**.

## C++ concepts used

Structures (`LogEntry`, `IpStats`, `StepResult`), classes (`Analyzer`), vectors, strings and string streams, functions, references, loops and conditionals, sorting with a lambda, file handling (`ifstream`, `ofstream`), header files.

## Limitations and future work

- Date check does not validate the number of days in each month.
- Statistics are kept in memory; only the exported report is saved.
- IP lookup is a linear search (a `map` would scale better).
- Future: real server logs (Linux `auth.log`, Windows events), email alerts, charts over time, automatic blocking.

## Academic integrity

This project was developed with AI assistance (Claude by Anthropic). All code was reviewed, tested and is understood by both team members. The date-to-seconds conversion in `toSeconds` uses the well-known "days from civil" algorithm.
