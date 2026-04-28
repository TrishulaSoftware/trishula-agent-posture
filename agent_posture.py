"""
Trishula Agent Posture — AI Agent Security Posture Assessment
Evaluates agent configurations for least-privilege compliance, decommission
readiness, and governance gaps. Built post-CSA 65% incident report.

Zero dependencies. SHA-256 attestation.
"""
import re, json, hashlib, os
from datetime import datetime, timezone
from pathlib import Path

POSTURE_CHECKS = {
    "LEAST_PRIVILEGE": {"checks": ["explicit_permissions", "scope_limitation", "action_whitelist"], "weight": 10},
    "DECOMMISSION": {"checks": ["kill_switch", "token_revocation", "state_cleanup"], "weight": 9},
    "AUDIT_TRAIL": {"checks": ["action_logging", "decision_provenance", "tamper_evidence"], "weight": 9},
    "INPUT_VALIDATION": {"checks": ["prompt_sanitization", "tool_input_validation", "output_filtering"], "weight": 8},
    "ISOLATION": {"checks": ["sandbox_execution", "network_isolation", "resource_limits"], "weight": 8},
    "GOVERNANCE": {"checks": ["human_oversight", "escalation_policy", "compliance_framework"], "weight": 7},
}

ANTI_PATTERNS = {
    "UNRESTRICTED_TOOLS": {"pattern": r'(?:tools|functions)\s*[=:]\s*["\']?(?:all|\*|any)', "severity": "CRITICAL", "desc": "Agent has unrestricted tool access"},
    "NO_TIMEOUT": {"pattern": r'(?:timeout|max_time)\s*[=:]\s*(?:0|None|null|false|inf)', "severity": "HIGH", "desc": "No execution timeout — infinite loop risk"},
    "AUTO_APPROVE": {"pattern": r'(?:auto_approve|human_in_loop)\s*[=:]\s*(?:true|false)', "severity": "HIGH", "desc": "Automatic approval without human review"},
    "UNRESTRICTED_NETWORK": {"pattern": r'(?:network_access|internet)\s*[=:]\s*["\']?(?:true|unrestricted|all)', "severity": "HIGH", "desc": "Unrestricted network access"},
    "ROOT_EXECUTION": {"pattern": r'(?:run_as|user)\s*[=:]\s*["\']?root', "severity": "CRITICAL", "desc": "Agent runs as root/admin"},
    "NO_LOGGING": {"pattern": r'(?:logging|audit)\s*[=:]\s*(?:false|off|disabled|none)', "severity": "HIGH", "desc": "Audit logging disabled"},
    "MEMORY_PERSISTENCE": {"pattern": r'(?:persist_memory|save_state)\s*[=:]\s*(?:true|all)', "severity": "MEDIUM", "desc": "Agent persists all memory — data retention risk"},
    "SHARED_CREDENTIALS": {"pattern": r'(?:shared_key|shared_token|shared_secret)', "severity": "CRITICAL", "desc": "Shared credentials between agents"},
}

class AgentPosture:
    def __init__(self):
        self._compiled = {k: re.compile(v["pattern"], re.IGNORECASE) for k, v in ANTI_PATTERNS.items()}
        self._findings = []; self._posture_scores = {}; self._files_scanned = 0

    @property
    def check_count(self):
        return len(ANTI_PATTERNS) + sum(len(v["checks"]) for v in POSTURE_CHECKS.values())

    def reset(self):
        self._findings = []; self._posture_scores = {}; self._files_scanned = 0

    def assess_posture(self, config):
        """Assess agent posture against all checks. Config is dict of feature:bool."""
        scores = {}
        total_score = 0; max_score = 0
        for category, info in POSTURE_CHECKS.items():
            passed = sum(1 for c in info["checks"] if config.get(c, False))
            total = len(info["checks"])
            cat_score = (passed / total) * info["weight"] if total > 0 else 0
            scores[category] = {"passed": passed, "total": total, "score": round(cat_score, 2), "max": info["weight"], "checks": {c: config.get(c, False) for c in info["checks"]}}
            total_score += cat_score; max_score += info["weight"]
        overall = round((total_score / max_score) * 100, 1) if max_score > 0 else 0
        grade = "A" if overall >= 90 else "B" if overall >= 75 else "C" if overall >= 60 else "D" if overall >= 40 else "F"
        self._posture_scores = {"categories": scores, "overall_score": overall, "grade": grade, "verdict": "COMPLIANT" if overall >= 75 else "NON_COMPLIANT"}
        return self._posture_scores

    def scan_content(self, content, filename="<inline>"):
        findings = []
        for i, line in enumerate(content.split("\n"), 1):
            if line.strip().startswith("#"): continue
            for rule_id, pat in self._compiled.items():
                if pat.search(line):
                    f = {"rule": rule_id, "severity": ANTI_PATTERNS[rule_id]["severity"], "desc": ANTI_PATTERNS[rule_id]["desc"], "file": filename, "line": i}
                    findings.append(f); self._findings.append(f)
        return findings

    def scan_file(self, filepath):
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="ignore")
            self._files_scanned += 1
            return self.scan_content(content, str(filepath))
        except (OSError, PermissionError): return []

    def scan_directory(self, dirpath, extensions=None):
        if extensions is None: extensions = {".py", ".yaml", ".yml", ".json", ".toml", ".cfg"}
        findings = []
        for root, dirs, files in os.walk(dirpath):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "__pycache__"}]
            for f in files:
                if Path(f).suffix.lower() in extensions:
                    findings.extend(self.scan_file(os.path.join(root, f)))
        return findings

    def generate_attestation(self):
        payload = json.dumps([{"rule": f["rule"], "severity": f["severity"]} for f in self._findings], sort_keys=True)
        return {
            "scan_id": f"posture_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "files_scanned": self._files_scanned,
            "anti_patterns": len(self._findings),
            "posture": self._posture_scores if self._posture_scores else "NOT_ASSESSED",
            "verdict": "CLEAN" if len(self._findings) == 0 else "ANTI_PATTERNS_DETECTED",
            "attestation_hash": hashlib.sha256(payload.encode()).hexdigest()
        }
