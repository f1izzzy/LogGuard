// Automatic tests of the LogGuard detection engine (tests T1-T15 of the report).
// Developed with AI assistance (Claude, Anthropic); reviewed, tested and understood by team SecureTech.
// Build: g++ -std=c++17 -o tests tests/engine_tests.cpp   Run: ./tests (every line should end with PASS)
#include "../src/LogCore.h"
#include <iostream>
using namespace std;
// prints: id | actual result | pass(1/0)
static string alertsOf(const StepResult& r){ string s; for(auto&a:r.alerts) s+=a+"; "; return s.empty()?"no alert":s; }
int main(){
  Analyzer a; a.blacklist={"203.0.113.50"};
  auto P=[&](const string&id,const string&actual,bool pass){ cout<<id<<" | "<<actual<<" | "<<(pass?"PASS":"FAIL")<<"\n"; };
  StepResult r;
  // T1 valid success
  r=a.process("2026-12-03 09:00:00 192.168.1.15 alice LOGIN_SUCCESS");
  P("T1","accepted="+to_string(r.valid)+" level="+a.stats[a.findIp("192.168.1.15")].level+" score="+to_string(a.stats[a.findIp("192.168.1.15")].score)+" "+alertsOf(r), r.valid&&a.stats[a.findIp("192.168.1.15")].level=="CLEAN");
  // T2 single failure
  r=a.process("2026-12-03 09:01:00 192.168.1.20 bob LOGIN_FAILED");
  {auto&s=a.stats[a.findIp("192.168.1.20")]; P("T2","level="+s.level+" score="+to_string(s.score)+" "+alertsOf(r), s.level=="LOW"&&s.score==2&&r.alerts.empty());}
  // T3 brute force 5 in 4s
  string last; for(int i=0;i<5;i++){ r=a.process("2026-12-03 10:10:0"+to_string(i)+" 77.88.55.61 root LOGIN_FAILED"); if(i<4 && !r.alerts.empty()) last="early"; }
  {auto&s=a.stats[a.findIp("77.88.55.61")]; P("T3","level="+s.level+" score="+to_string(s.score)+" alert on 5th: "+alertsOf(r), s.level=="HIGH"&&s.score==15&&r.alerts.size()==1&&last!="early");}
  // T4 spread out
  for(int i=0;i<5;i++){ r=a.process("2026-12-03 10:0"+to_string(i*2)+":00 77.88.55.60 root LOGIN_FAILED"); }
  {auto&s=a.stats[a.findIp("77.88.55.60")]; P("T4","level="+s.level+" score="+to_string(s.score)+" bruteForce="+to_string(s.bruteForce)+" "+alertsOf(r), !s.bruteForce&&s.level=="MEDIUM"&&s.score==10);}
  // T5 success after failures
  for(int i=0;i<3;i++) a.process("2026-12-03 10:30:0"+to_string(i*4)+" 91.121.5.10 carol LOGIN_FAILED");
  r=a.process("2026-12-03 10:30:14 91.121.5.10 carol LOGIN_SUCCESS");
  {auto&s=a.stats[a.findIp("91.121.5.10")]; P("T5","level="+s.level+" score="+to_string(s.score)+" "+alertsOf(r), s.suspiciousSuccess&&s.score==11&&r.alerts.size()==1);}
  // T6 blacklisted
  r=a.process("2026-12-03 12:00:00 203.0.113.50 admin LOGIN_FAILED");
  {auto&s=a.stats[a.findIp("203.0.113.50")]; P("T6","level="+s.level+" score="+to_string(s.score)+" "+alertsOf(r), s.blacklisted&&s.score==12&&r.alerts.size()==1);}
  // T7 night login
  r=a.process("2026-12-03 03:15:00 172.16.5.9 dave LOGIN_SUCCESS");
  {auto&s=a.stats[a.findIp("172.16.5.9")]; P("T7","level="+s.level+" score="+to_string(s.score)+" "+alertsOf(r), s.oddHour==1&&s.score==1&&r.alerts.size()==1);}
  const char* bad[][2]={{"hello world","T8"},{"2026-13-40 10:00:00 1.2.3.4 bob LOGIN_FAILED","T9"},{"2026-12-03 25:61:00 1.2.3.4 bob LOGIN_FAILED","T10"},{"2026-12-03 10:00:00 999.1.1.1 bob LOGIN_FAILED","T11"},{"2026-12-03 10:00:00 1.2.3.4 bob LOGIN_HACKED","T12"},{"2026-12-03 10:00:00 1.2.3.4 bob LOGIN_FAILED extra","T13"}};
  for(auto&b:bad){ r=a.process(b[0]); string why=r.steps.size()>1?r.steps[1]:""; P(b[1], why, !r.valid); }
  // T14 missing blacklist file
  Analyzer c; c.loadBlacklist("/nonexistent/blacklist.txt"); r=c.process("2026-12-03 09:00:00 1.1.1.1 x LOGIN_FAILED");
  P("T14","blacklist size="+to_string(c.blacklist.size())+" line processed="+to_string(r.valid), c.blacklist.empty()&&r.valid);
  // T15 Windows line ending
  r=a.process("2026-12-03 09:00:00 8.8.8.8 x LOGIN_FAILED\r"); P("T15","accepted="+to_string(r.valid), r.valid);
  cout<<"counters: entries="<<a.totalEntries<<" malformed="<<a.malformed<<"\n";
}
