"""Backend verdict validation and explainable risk assessment rules."""

from __future__ import annotations

from dataclasses import dataclass

from .sandbox.virustotal import FileSandboxReport, UrlSandboxReport

VERDICT_LIKELY_LEGITIMATE = "Likely legitimate"
VERDICT_LIKELY_SCAM = "Likely scam"
VERDICT_CONFIRMED_THREAT = "Confirmed threat"
VERDICT_COULDNT_VERIFY = "Couldn't verify"

VALID_VERDICTS = frozenset(
    {
        VERDICT_LIKELY_LEGITIMATE,
        VERDICT_LIKELY_SCAM,
        VERDICT_CONFIRMED_THREAT,
        VERDICT_COULDNT_VERIFY,
    }
)


@dataclass(frozen=True)
class ValidatedAssessment:
    verdict: str
    risk_level: str  # low | medium | high | critical | unknown
    summary: str
    recommended_action: str
    investigation_coverage: str
    sandbox_execution_status: str
    policy_downgraded: bool = False


def validate_verdict(
    *,
    proposed_verdict: str,
    proposed_risk_level: str,
    proposed_summary: str,
    proposed_action: str,
    url_report: UrlSandboxReport | None,
    file_report: FileSandboxReport | None,
) -> ValidatedAssessment:
    """Independently validates the AI verdict against corroborated sandbox evidence."""
    verdict = (
        proposed_verdict
        if proposed_verdict in VALID_VERDICTS
        else VERDICT_COULDNT_VERIFY
    )
    risk_level = (
        proposed_risk_level.lower()
        if proposed_risk_level.lower() in {"low", "medium", "high", "critical", "unknown"}
        else "unknown"
    )
    policy_downgraded = False

    has_corroborated_threat = bool(
        (url_report and url_report.corroborated_malicious)
        or (file_report and file_report.corroborated_malicious)
    )

    incomplete_reasons: list[str] = []
    sandbox_statuses: list[str] = []

    if url_report is not None:
        sandbox_statuses.append(f"URL: {url_report.status}")
        if url_report.status != "analyzed":
            incomplete_reasons.append(
                url_report.error_detail or f"URL sandbox status: {url_report.status}"
            )

    if file_report is not None:
        sandbox_statuses.append(f"File: {file_report.execution_status}")
        if file_report.execution_status in {
            "unsupported",
            "encrypted_or_inaccessible",
            "failed_or_timed_out",
        }:
            incomplete_reasons.append(
                file_report.error_detail
                or f"File sandbox status: {file_report.execution_status}"
            )

    # Rule 1: Confirmed threat requires corroborated sandbox evidence.
    if verdict == VERDICT_CONFIRMED_THREAT and not has_corroborated_threat:
        verdict = VERDICT_LIKELY_SCAM if risk_level in {"high", "critical"} else VERDICT_COULDNT_VERIFY
        policy_downgraded = True

    # Rule 2: Corroborated sandbox findings upgrade to Confirmed threat.
    if has_corroborated_threat:
        verdict = VERDICT_CONFIRMED_THREAT
        if risk_level in {"low", "medium", "unknown"}:
            risk_level = "critical"

    # Rule 3: Never present an incomplete/unsuccessful scan as Likely legitimate.
    if verdict == VERDICT_LIKELY_LEGITIMATE and incomplete_reasons:
        verdict = VERDICT_COULDNT_VERIFY
        risk_level = "unknown"
        policy_downgraded = True

    if incomplete_reasons:
        coverage = "Partial / Incomplete: " + "; ".join(incomplete_reasons)
    elif sandbox_statuses:
        coverage = "Complete (" + ", ".join(sandbox_statuses) + ")"
    else:
        coverage = "Text-only analysis (no URL or file sandbox required)"

    sandbox_status_summary = ", ".join(sandbox_statuses) if sandbox_statuses else "not_applicable"

    summary = proposed_summary.strip() or _default_summary(verdict, incomplete_reasons)
    action = proposed_action.strip() or _default_action(verdict)

    return ValidatedAssessment(
        verdict=verdict,
        risk_level=risk_level,
        summary=summary,
        recommended_action=action,
        investigation_coverage=coverage,
        sandbox_execution_status=sandbox_status_summary,
        policy_downgraded=policy_downgraded,
    )


def _default_summary(verdict: str, incomplete_reasons: list[str]) -> str:
    if verdict == VERDICT_CONFIRMED_THREAT:
        return "Confirmed threat — Corroborated malicious findings were detected by the private sandbox."
    if verdict == VERDICT_LIKELY_SCAM:
        return "Likely scam — Multiple social-engineering or phishing indicators were detected."
    if verdict == VERDICT_COULDNT_VERIFY:
        if incomplete_reasons:
            return f"Couldn't verify — {incomplete_reasons[0]}"
        return "Couldn't verify — Insufficient evidence to reach a reliable conclusion."
    return "Likely legitimate — No significant suspicious indicators were identified in the available analysis."


def _default_action(verdict: str) -> str:
    if verdict in {VERDICT_CONFIRMED_THREAT, VERDICT_LIKELY_SCAM}:
        return "Do not click links, open attachments, transfer funds, or share verification codes."
    if verdict == VERDICT_COULDNT_VERIFY:
        return "Treat with caution; verification could not be completed."
    return "Stay cautious if anyone asks for urgent action, money, or sensitive codes."
