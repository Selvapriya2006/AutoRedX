from datetime import datetime


class ReportAgent:
    def generate(self, target, findings, score, scan_results=None):
        scan_results = scan_results or []
        severity = "Low" if score < 5 else "Medium" if score < 10 else "High"

        lines = [
            "AUTOREDX SECURITY ASSESSMENT REPORT",
            "=" * 42,
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Target: {target}",
            f"Risk score: {score}/100",
            f"Severity: {severity}",
            "",
            "DISCOVERED SERVICES",
            "-" * 42,
        ]

        open_ports = [item for item in scan_results if item.get("state") == "open"]
        if open_ports:
            for item in open_ports:
                lines.append(
                    f"- Port {item['port']}/{item.get('protocol', 'tcp')} "
                    f"({item.get('service', 'unknown')}) - open"
                )
        else:
            lines.append("- No open ports discovered.")

        lines.extend(["", "FINDINGS", "-" * 42])
        if findings:
            lines.extend(f"- {finding}" for finding in findings)
        else:
            lines.append("- No high-risk findings were identified.")

        lines.extend([
            "",
            "RECOMMENDATIONS",
            "-" * 42,
            "- Close or restrict unnecessary exposed ports.",
            "- Restrict management services with firewall and VPN controls.",
            "- Apply vendor security updates and remove insecure protocols.",
            "- Use least-privilege access and strong authentication.",
            "- Repeat the assessment after remediation.",
            "",
            "Use only against systems you are authorized to assess.",
        ])
        return "\n".join(lines)
