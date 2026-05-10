#!/usr/bin/env python3
"""
AuthLog Analyzer - Parse authentication logs for failed login attempts
Maps findings to MITRE ATT&CK T1110 (Brute Force)

Author: Abdul Muqeet Tabraiz
GitHub: https://github.com/JuttSahib1999
Copyright (c) 2026 Abdul Muqeet Tabraiz
License: MIT
Version: 1.0.0
Last Updated: May 10, 2026

This tool parses Windows Event Logs and Linux auth logs to extract
failed login attempts, timestamps, and IP addresses. Results can be
exported in JSON and CSV formats with MITRE ATT&CK framework mapping.
"""

import argparse
import json
import csv
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional
from dataclasses import dataclass, asdict
from abc import ABC, abstractmethod

__author__ = "Abdul Muqeet Tabraiz"
__github__ = "https://github.com/JuttSahib1999"
__copyright__ = "Copyright (c) 2026 Abdul Muqeet Tabraiz"
__license__ = "MIT"
__version__ = "1.0.0"

# MITRE ATT&CK mapping
MITRE_ATTACK_MAPPING = {
    "T1110": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "sub_techniques": {
            "T1110.001": "Password Guessing",
            "T1110.002": "Password Cracking",
            "T1110.003": "Password Spraying",
            "T1110.004": "Credential Stuffing"
        },
        "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.",
        "detection_recommendations": [
            "Monitor authentication logs for systematic failed login attempts",
            "Set up alerts for multiple failed logins from same source IP",
            "Implement account lockout policies",
            "Use MFA wherever possible"
        ]
    }
}

@dataclass
class FailedLogin:
    """Data class for failed login attempts"""
    timestamp: str
    username: str
    source_ip: str
    source_host: Optional[str]
    service: str
    log_source: str
    raw_log: str
    mitre_technique: str = "T1110"
    mitre_tactic: str = "Credential Access"
    risk_score: int = 1

class LogParser(ABC):
    """Abstract base class for log parsers"""
    
    @abstractmethod
    def parse_line(self, line: str) -> Optional[FailedLogin]:
        pass
    
    @abstractmethod
    def get_log_files(self) -> List[Path]:
        pass

class LinuxAuthLogParser(LogParser):
    """Parser for Linux auth.log"""
    
    def __init__(self):
        self.patterns = [
            re.compile(
                r'(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+'
                r'(?P<hostname>\S+)\s+sshd\[\d+\]:\s+Failed password for\s+'
                r'(invalid user\s+)?(?P<username>\S+)\s+from\s+'
                r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port\s+\d+\s+\S+'
            ),
            re.compile(
                r'(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+'
                r'\S+\s+sshd\[\d+\]:\s+authentication failure;\s+'
                r'.*rhost=(?P<host>\S+)\s+.*user=(?P<username>\S+)'
            ),
            re.compile(
                r'(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+'
                r'\S+\s+su\[\d+\]:\s+FAILED SU\s+\(\S+\)\s+'
                r'(?P<username>\S+)'
            ),
        ]
    
    def get_log_files(self) -> List[Path]:
        log_files = []
        auth_log_paths = ['/var/log/auth.log', '/var/log/secure']
        for path in auth_log_paths:
            p = Path(path)
            if p.exists():
                log_files.append(p)
        return log_files
    
    def parse_line(self, line: str) -> Optional[FailedLogin]:
        if not line.strip():
            return None
        
        if not any(keyword in line.lower() for keyword in ['sshd', 'failed password', 'authentication failure', 'failed su']):
            return None
        
        for pattern in self.patterns:
            match = pattern.search(line)
            if match:
                groups = match.groupdict()
                timestamp_str = groups.get('timestamp', '')
                try:
                    current_year = datetime.now().year
                    timestamp = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
                    timestamp_iso = timestamp.isoformat()
                except ValueError:
                    timestamp_iso = timestamp_str
                
                return FailedLogin(
                    timestamp=timestamp_iso,
                    username=groups.get('username', 'unknown'),
                    source_ip=groups.get('ip', '0.0.0.0'),
                    source_host=groups.get('host', ''),
                    service='ssh' if 'sshd' in line else 'auth',
                    log_source='linux_auth',
                    raw_log=line.strip(),
                    risk_score=self._calculate_risk_score(groups, line)
                )
        return None
    
    def _calculate_risk_score(self, groups: Dict, line: str) -> int:
        score = 1
        if groups.get('username') == 'root':
            score += 3
        if 'invalid user' in line.lower():
            score += 2
        return score

class WindowsEventLogParser(LogParser):
    """Parser for Windows Event Logs"""
    
    def __init__(self):
        self.patterns = [
            re.compile(
                r'EventID[=:]\s*4625.*?'
                r'Account Name:\s*(?P<username>\S+).*?'
                r'Source Network Address:\s*(?P<ip>\d+\.\d+\.\d+\.\d+)',
                re.IGNORECASE | re.DOTALL
            ),
        ]
    
    def get_log_files(self) -> List[Path]:
        log_files = []
        search_paths = [Path.cwd(), Path.home() / 'Documents']
        for search_path in search_paths:
            if search_path.exists():
                for ext in ['*4625*.txt', '*security*.txt']:
                    log_files.extend(search_path.glob(ext))
        return log_files
    
    def parse_line(self, line: str) -> Optional[FailedLogin]:
        if not line.strip():
            return None
        
        if '4625' not in line:
            return None
        
        for pattern in self.patterns:
            match = pattern.search(line)
            if match:
                groups = match.groupdict()
                timestamp_match = re.search(r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', line)
                timestamp_iso = timestamp_match.group(1) if timestamp_match else 'Unknown'
                
                return FailedLogin(
                    timestamp=timestamp_iso,
                    username=groups.get('username', 'unknown'),
                    source_ip=groups.get('ip', '0.0.0.0'),
                    source_host='',
                    service='windows',
                    log_source='windows_event',
                    raw_log=line.strip(),
                    risk_score=2
                )
        return None

class AuthLogAnalyzer:
    """Main analyzer class for authentication log analysis"""
    
    def __init__(self, start_date=None, end_date=None):
        self.start_date = start_date
        self.end_date = end_date
        self.failed_logins = []
    
    def analyze_logs(self, custom_log_files=None):
        if custom_log_files:
            log_files = [Path(f) for f in custom_log_files if Path(f).exists()]
        else:
            log_files = []
        
        if not log_files:
            print("No log files found!")
            return
        
        print(f"Found {len(log_files)} log file(s):")
        for log_file in log_files:
            print(f"   - {log_file}")
        print()
        
        windows_parser = WindowsEventLogParser()
        linux_parser = LinuxAuthLogParser()
        
        for log_file in log_files:
            self._process_file_with_parsers(log_file, windows_parser, linux_parser)
        
        if self.start_date or self.end_date:
            self._filter_by_date()
        
        self._calculate_aggregate_risks()
        print(f"Analysis complete. Found {len(self.failed_logins)} failed login attempts.")
    
    def _process_file_with_parsers(self, log_file, windows_parser, linux_parser):
        try:
            with open(log_file, 'r', encoding='utf-8-sig', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
                
                windows_found = False
                for line in lines:
                    entry = windows_parser.parse_line(line)
                    if entry:
                        self.failed_logins.append(entry)
                        windows_found = True
                
                if not windows_found:
                    for line in lines:
                        entry = linux_parser.parse_line(line)
                        if entry:
                            self.failed_logins.append(entry)
        except Exception as e:
            print(f"Error processing {log_file}: {e}")
    
    def _filter_by_date(self):
        filtered = []
        for login in self.failed_logins:
            try:
                login_date = datetime.fromisoformat(login.timestamp)
                if self.start_date and login_date < self.start_date:
                    continue
                if self.end_date and login_date > self.end_date:
                    continue
                filtered.append(login)
            except (ValueError, TypeError):
                filtered.append(login)
        self.failed_logins = filtered
    
    def _calculate_aggregate_risks(self):
        ip_attempts = {}
        for login in self.failed_logins:
            if login.source_ip:
                ip_attempts[login.source_ip] = ip_attempts.get(login.source_ip, 0) + 1
        
        for login in self.failed_logins:
            if login.source_ip in ip_attempts:
                count = ip_attempts[login.source_ip]
                if count > 50:
                    login.risk_score += 10
                elif count > 20:
                    login.risk_score += 5
                elif count > 10:
                    login.risk_score += 3
                elif count > 5:
                    login.risk_score += 2
    
    def export_json(self, output_file):
        output = {
            "analysis_metadata": {
                "analysis_date": datetime.now().isoformat(),
                "total_failed_attempts": len(self.failed_logins),
                "mitre_technique": "T1110 - Brute Force",
                "mitre_tactic": "Credential Access",
                "tool_version": __version__,
                "author": __author__
            },
            "mitre_attack_mapping": MITRE_ATTACK_MAPPING,
            "failed_logins": [asdict(login) for login in self.failed_logins],
            "ip_summary": self._generate_ip_summary(),
            "username_summary": self._generate_username_summary()
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, default=str, ensure_ascii=False)
        print(f"📄 JSON output saved to: {output_file}")
    
    def export_csv(self, output_file):
        if not self.failed_logins:
            print("⚠️  No data to export")
            return
        
        with open(output_file, 'w', newline='', encoding='utf-8-sig') as f:
            writer = csv.DictWriter(f, fieldnames=asdict(self.failed_logins[0]).keys())
            writer.writeheader()
            for login in self.failed_logins:
                writer.writerow(asdict(login))
        print(f"📊 CSV output saved to: {output_file}")
    
    def _generate_ip_summary(self):
        ip_stats = {}
        for login in self.failed_logins:
            if login.source_ip and login.source_ip != '0.0.0.0':
                if login.source_ip not in ip_stats:
                    ip_stats[login.source_ip] = {
                        'attempt_count': 0,
                        'unique_users': [],
                        'first_seen': login.timestamp,
                        'last_seen': login.timestamp,
                        'max_risk_score': 0
                    }
                stats = ip_stats[login.source_ip]
                stats['attempt_count'] += 1
                if login.username not in stats['unique_users']:
                    stats['unique_users'].append(login.username)
                stats['last_seen'] = login.timestamp
                stats['max_risk_score'] = max(stats['max_risk_score'], login.risk_score)
        return ip_stats
    
    def _generate_username_summary(self):
        user_stats = {}
        for login in self.failed_logins:
            if login.username not in user_stats:
                user_stats[login.username] = {
                    'attempt_count': 0,
                    'unique_ips': [],
                    'first_seen': login.timestamp,
                    'last_seen': login.timestamp
                }
            stats = user_stats[login.username]
            stats['attempt_count'] += 1
            if login.source_ip and login.source_ip not in stats['unique_ips']:
                stats['unique_ips'].append(login.source_ip)
            stats['last_seen'] = login.timestamp
        return user_stats
    
    def print_summary(self):
        if not self.failed_logins:
            print("\n🔒 No failed login attempts found.")
            return
        
        print("\n" + "="*70)
        print("🔍 AUTHENTICATION LOG ANALYSIS REPORT")
        print("="*70)
        
        unique_ips = set(login.source_ip for login in self.failed_logins if login.source_ip != '0.0.0.0')
        unique_users = set(login.username for login in self.failed_logins)
        
        print(f"\n📊 General Statistics:")
        print(f"   Total Failed Attempts: {len(self.failed_logins)}")
        print(f"   Unique Source IPs: {len(unique_ips)}")
        print(f"   Unique Usernames: {len(unique_users)}")
        
        if unique_ips:
            ip_counts = {}
            for login in self.failed_logins:
                if login.source_ip != '0.0.0.0':
                    ip_counts[login.source_ip] = ip_counts.get(login.source_ip, 0) + 1
            
            print(f"\n🚨 Top Attacking IPs:")
            for ip, count in sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
                print(f"   {ip}: {count} attempts")
        
        if unique_users:
            user_counts = {}
            for login in self.failed_logins:
                user_counts[login.username] = user_counts.get(login.username, 0) + 1
            
            print(f"\n👤 Most Targeted Users:")
            for user, count in sorted(user_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
                print(f"   {user}: {count} attempts")
        
        print(f"\n🎯 MITRE ATT&CK Mapping:")
        print(f"   Technique: {MITRE_ATTACK_MAPPING['T1110']['technique_id']} - {MITRE_ATTACK_MAPPING['T1110']['technique_name']}")
        print(f"   Tactic: {MITRE_ATTACK_MAPPING['T1110']['tactic']}")
        print("="*70)

def main():
    parser = argparse.ArgumentParser(
        description='🔍 AuthLog Analyzer - Parse authentication logs for failed login attempts',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Author: {__author__}
GitHub: {__github__}
Version: {__version__}
License: {__license__}

Examples:
  python authlog_analyzer.py -f /var/log/auth.log -j -c
  python authlog_analyzer.py -f security.txt -s 2026-05-01 -e 2026-05-10
        """
    )
    
    parser.add_argument('-f', '--files', nargs='+', help='Custom log files to analyze')
    parser.add_argument('-s', '--start-date', help='Start date for filtering (YYYY-MM-DD)')
    parser.add_argument('-e', '--end-date', help='End date for filtering (YYYY-MM-DD)')
    parser.add_argument('-o', '--output', default='auth_analysis', help='Output file prefix (default: auth_analysis)')
    parser.add_argument('-j', '--json', action='store_true', help='Export results to JSON')
    parser.add_argument('-c', '--csv', action='store_true', help='Export results to CSV')
    parser.add_argument('--version', action='version', version=f'AuthLog Analyzer {__version__}')
    
    args = parser.parse_args()
    
    start_date = None
    end_date = None
    
    if args.start_date:
        try:
            start_date = datetime.strptime(args.start_date, '%Y-%m-%d')
        except ValueError:
            print(f"❌ Invalid start date format: {args.start_date}", file=sys.stderr)
            sys.exit(1)
    
    if args.end_date:
        try:
            end_date = datetime.strptime(args.end_date, '%Y-%m-%d')
            end_date = end_date.replace(hour=23, minute=59, second=59)
        except ValueError:
            print(f"❌ Invalid end date format: {args.end_date}", file=sys.stderr)
            sys.exit(1)
    
    print("="*70)
    print("🔍 AUTHLOG ANALYZER - Authentication Log Analysis Tool")
    print("="*70)
    print(f"Version: {__version__}")
    print(f"Author: {__author__}")
    print(f"GitHub: {__github__}")
    print(f"Analysis Date: {datetime.now().strftime('%B %d, %Y')}")
    print()
    
    analyzer = AuthLogAnalyzer(start_date, end_date)
    analyzer.analyze_logs(args.files)
    analyzer.print_summary()
    
    if args.json:
        analyzer.export_json(f"{args.output}.json")
    if args.csv:
        analyzer.export_csv(f"{args.output}.csv")
    
    if not args.json and not args.csv:
        print("\n💡 Tip: Use -j and -c flags to export results to JSON and CSV")

if __name__ == "__main__":
    main()