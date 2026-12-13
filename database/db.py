import sqlite3


class ScanDatabase:
    def __init__(self, database_path):
        self.database_path = str(database_path)
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self):
        with self._connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    findings TEXT NOT NULL,
                    scan_results TEXT NOT NULL,
                    report TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)

    def save_scan(self, target, risk_score, findings, scan_results, report):
        import json

        with self._connect() as connection:
            cursor = connection.execute("""
                INSERT INTO scans
                    (target, risk_score, findings, scan_results, report)
                VALUES (?, ?, ?, ?, ?)
            """, (
                target,
                risk_score,
                json.dumps(findings),
                json.dumps(scan_results),
                report,
            ))
            return cursor.lastrowid

    def recent_scans(self, limit=10):
        with self._connect() as connection:
            rows = connection.execute("""
                SELECT id, target, risk_score, findings, created_at
                FROM scans
                ORDER BY id DESC
                LIMIT ?
            """, (limit,)).fetchall()
            return [dict(row) for row in rows]
