class AnalysisAgent:
    PORT_RISKS = {
        21: ("FTP service exposed", 2),
        23: ("Telnet service exposed", 5),
        25: ("SMTP service exposed", 1),
        445: ("SMB service exposed", 3),
        3389: ("RDP service exposed", 3),
        8080: ("Alternate HTTP service exposed", 1),
    }

    def analyze(self, scan_results):
        findings = []
        risk_score = 0

        for item in scan_results:
            if "port" not in item or item.get("state") != "open":
                continue

            port = item["port"]
            if port in self.PORT_RISKS:
                finding, points = self.PORT_RISKS[port]
                findings.append(f"Port {port}: {finding}")
                risk_score += points

        risk_score = min(risk_score, 100)
        return findings, risk_score