import re
import json
import argparse
from collections import defaultdict, Counter
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import List, Optional


MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
}


@dataclass
class LogEvent:
    timestamp: str
    hostname: str
    process: str
    pid: Optional[int]
    raw_message: str
    event_type: str
    username: Optional[str] = None
    source_ip: Optional[str] = None
    port: Optional[int] = None
    severity: str = "info"


@dataclass
class Finding:
    finding_type: str
    severity: str
    summary: str
    details: dict


class SecurityLogAnalyser:
    SYSLOG_PATTERN = re.compile(
        r"^(?P<month>\w{3})\s+"
        r"(?P<day>\d{1,2})\s+"
        r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host>\S+)\s+"
        r"(?P<process>[^\[:]+)"
        r"(?:\[(?P<pid>\d+)\])?:\s+"
        r"(?P<message>.+)$"
    )

    FAILED_SSH_PATTERN = re.compile(
        r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
    )

    ACCEPTED_SSH_PATTERN = re.compile(
        r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
    )

    INVALID_USER_PATTERN = re.compile(
        r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"
    )

    SUDO_PATTERN = re.compile(
        r"sudo:.*?USER=(?P<target_user>\S+).*?COMMAND=(?P<command>.+)"
    )

    def __init__(self):
        self.events: List[LogEvent] = []
        self.findings: List[Finding] = []

    def parse_timestamp(self, month: str, day: str, time_str: str) -> str:
        now_year = datetime.now().year
        month_num = MONTHS.get(month, 1)
        parsed = datetime.strptime(
            f"{now_year}-{month_num:02d}-{int(day):02d} {time_str}",
            "%Y-%m-%d %H:%M:%S"
        )
        return parsed.isoformat()

    def classify_event(self, process: str, message: str, hostname: str, pid: Optional[int], timestamp: str) -> LogEvent:
        failed_match = self.FAILED_SSH_PATTERN.search(message)
        if failed_match:
            return LogEvent(
                timestamp=timestamp,
                hostname=hostname,
                process=process,
                pid=pid,
                raw_message=message,
                event_type="failed_ssh_login",
                username=failed_match.group("user"),
                source_ip=failed_match.group("ip"),
                port=int(failed_match.group("port")),
                severity="medium"
            )

        accepted_match = self.ACCEPTED_SSH_PATTERN.search(message)
        if accepted_match:
            return LogEvent(
                timestamp=timestamp,
                hostname=hostname,
                process=process,
                pid=pid,
                raw_message=message,
                event_type="successful_ssh_login",
                username=accepted_match.group("user"),
                source_ip=accepted_match.group("ip"),
                port=int(accepted_match.group("port")),
                severity="medium"
            )

        invalid_user_match = self.INVALID_USER_PATTERN.search(message)
        if invalid_user_match:
            return LogEvent(
                timestamp=timestamp,
                hostname=hostname,
                process=process,
                pid=pid,
                raw_message=message,
                event_type="invalid_user_attempt",
                username=invalid_user_match.group("user"),
                source_ip=invalid_user_match.group("ip"),
                severity="medium"
            )

        sudo_match = self.SUDO_PATTERN.search(message)
        if sudo_match:
            return LogEvent(
                timestamp=timestamp,
                hostname=hostname,
                process=process,
                pid=pid,
                raw_message=message,
                event_type="sudo_command",
                username=sudo_match.group("target_user"),
                severity="high"
            )

        return LogEvent(
            timestamp=timestamp,
            hostname=hostname,
            process=process,
            pid=pid,
            raw_message=message,
            event_type="other",
            severity="info"
        )

    def parse_line(self, line: str) -> Optional[LogEvent]:
        match = self.SYSLOG_PATTERN.match(line.strip())
        if not match:
            return None

        month = match.group("month")
        day = match.group("day")
        time_str = match.group("time")
        hostname = match.group("host")
        process = match.group("process")
        pid = int(match.group("pid")) if match.group("pid") else None
        message = match.group("message")
        timestamp = self.parse_timestamp(month, day, time_str)

        return self.classify_event(process, message, hostname, pid, timestamp)

    def load_log_file(self, filepath: str) -> None:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as file:
            for line in file:
                event = self.parse_line(line)
                if event:
                    self.events.append(event)

    def detect_bruteforce(self, threshold: int = 5) -> None:
        failures_by_ip = Counter()
        failures_by_user_ip = Counter()

        for event in self.events:
            if event.event_type == "failed_ssh_login" and event.source_ip:
                failures_by_ip[event.source_ip] += 1
                if event.username:
                    failures_by_user_ip[(event.username, event.source_ip)] += 1

        for ip, count in failures_by_ip.items():
            if count >= threshold:
                self.findings.append(Finding(
                    finding_type="brute_force_suspected",
                    severity="high",
                    summary=f"Potential brute-force activity from IP {ip}",
                    details={
                        "source_ip": ip,
                        "failed_attempts": count,
                        "threshold": threshold
                    }
                ))

        for (user, ip), count in failures_by_user_ip.items():
            if count >= threshold:
                self.findings.append(Finding(
                    finding_type="targeted_account_attack",
                    severity="high",
                    summary=f"User '{user}' targeted by repeated failed logins from {ip}",
                    details={
                        "username": user,
                        "source_ip": ip,
                        "failed_attempts": count,
                        "threshold": threshold
                    }
                ))

    def detect_password_spraying(self, threshold_users: int = 4) -> None:
        users_seen_per_ip = defaultdict(set)

        for event in self.events:
            if event.event_type in {"failed_ssh_login", "invalid_user_attempt"} and event.source_ip and event.username:
                users_seen_per_ip[event.source_ip].add(event.username)

        for ip, users in users_seen_per_ip.items():
            if len(users) >= threshold_users:
                self.findings.append(Finding(
                    finding_type="password_spraying_suspected",
                    severity="high",
                    summary=f"Potential password spraying from IP {ip}",
                    details={
                        "source_ip": ip,
                        "distinct_usernames_targeted": len(users),
                        "usernames": sorted(users)
                    }
                ))

    def detect_success_after_failures(self, min_failures: int = 3) -> None:
        failures = defaultdict(int)

        for event in self.events:
            if event.event_type == "failed_ssh_login" and event.source_ip and event.username:
                failures[(event.username, event.source_ip)] += 1

        for event in self.events:
            if event.event_type == "successful_ssh_login" and event.source_ip and event.username:
                fail_count = failures.get((event.username, event.source_ip), 0)
                if fail_count >= min_failures:
                    self.findings.append(Finding(
                        finding_type="successful_login_after_failures",
                        severity="critical",
                        summary=f"Successful SSH login for '{event.username}' after repeated failures from {event.source_ip}",
                        details={
                            "username": event.username,
                            "source_ip": event.source_ip,
                            "prior_failed_attempts": fail_count,
                            "success_timestamp": event.timestamp
                        }
                    ))

    def detect_privilege_escalation_activity(self) -> None:
        for event in self.events:
            if event.event_type == "sudo_command":
                self.findings.append(Finding(
                    finding_type="privileged_command_execution",
                    severity="medium",
                    summary="Privilege escalation or administrative command execution detected",
                    details={
                        "timestamp": event.timestamp,
                        "raw_message": event.raw_message
                    }
                ))

    def build_summary(self) -> dict:
        event_counts = Counter(event.event_type for event in self.events)
        severity_counts = Counter(finding.severity for finding in self.findings)

        suspicious_ips = sorted({
            finding.details.get("source_ip")
            for finding in self.findings
            if finding.details.get("source_ip")
        })

        return {
            "total_events_parsed": len(self.events),
            "event_type_counts": dict(event_counts),
            "total_findings": len(self.findings),
            "finding_severity_counts": dict(severity_counts),
            "suspicious_ips": suspicious_ips
        }

    def run_all_detections(self) -> None:
        self.detect_bruteforce()
        self.detect_password_spraying()
        self.detect_success_after_failures()
        self.detect_privilege_escalation_activity()

    def export_json(self, output_file: str) -> None:
        report = {
            "summary": self.build_summary(),
            "findings": [asdict(finding) for finding in self.findings],
            "parsed_events": [asdict(event) for event in self.events]
        }

        with open(output_file, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=2)

    def print_report(self) -> None:
        summary = self.build_summary()

        print("=" * 70)
        print("Security Log Analysis Report")
        print("=" * 70)
        print(f"Total events parsed: {summary['total_events_parsed']}")
        print(f"Total findings: {summary['total_findings']}")
        print(f"Suspicious IPs: {', '.join(summary['suspicious_ips']) if summary['suspicious_ips'] else 'None'}")
        print("\nEvent counts:")
        for event_type, count in summary["event_type_counts"].items():
            print(f"  - {event_type}: {count}")

        print("\nFindings:")
        if not self.findings:
            print("  No suspicious findings detected.")
            return

        for i, finding in enumerate(self.findings, start=1):
            print(f"\n[{i}] {finding.finding_type.upper()}")
            print(f"Severity : {finding.severity}")
            print(f"Summary  : {finding.summary}")
            print("Details  :")
            for key, value in finding.details.items():
                print(f"  - {key}: {value}")


def main():
    parser = argparse.ArgumentParser(description="Analyse Linux auth logs for suspicious activity.")
    parser.add_argument("logfile", help="Path to the log file to analyse")
    parser.add_argument("--json-out", help="Optional path to save JSON report")
    args = parser.parse_args()

    analyser = SecurityLogAnalyser()
    analyser.load_log_file(args.logfile)
    analyser.run_all_detections()
    analyser.print_report()

    if args.json_out:
        analyser.export_json(args.json_out)
        print(f"\nJSON report written to: {args.json_out}")


if __name__ == "__main__":
    main()
