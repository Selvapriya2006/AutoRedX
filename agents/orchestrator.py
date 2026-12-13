from agents.recon_agent import ReconAgent
from agents.analysis_agent import AnalysisAgent
from agents.report_agent import ReportAgent


class Orchestrator:
    def run(self, target):
        scan_results = ReconAgent().scan(target)
        findings, score = AnalysisAgent().analyze(scan_results)
        report = ReportAgent().generate(
            target,
            findings,
            score,
            scan_results,
        )
        return scan_results, findings, score, report
