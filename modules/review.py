def generate_review_warnings(report, threshold=0.45):

    warnings = []

    detection_result = report["detection"]
    localization_result = report["localization"]
    detected_categories = report["detected_categories"]

    # 1. ML detection and localization disagreement
    if (
        not detection_result["is_vulnerable"]
        and not localization_result.empty
        and localization_result["vulnerability_probability"].max() >= threshold
    ):
        warnings.append(
            "ML detection and line localization disagree. "
            "Manual security review is recommended."
        )

    # 2. Slither findings
    static_analysis = report.get("static_analysis", {})

    if not static_analysis.get("available", False):
        warnings.append(
            "Slither static analysis is unavailable. "
            "The contract was not checked by Slither."
        )

    elif static_analysis.get("success", False):

        for finding in static_analysis.get("findings", []):

            impact = finding.get("impact", "").lower()
            check = finding.get("check", "unknown")

            if impact in ["high", "medium"]:
                warnings.append(
                    f"Slither reported a {impact.upper()}-impact finding: "
                    f"{check}. Manual verification is required. "
                    f"Relevant lines: {finding.get('lines', [])}."
                )

    # 3. Classification warning
    if not detected_categories:
        warnings.append(
            "No vulnerability category crossed the classification "
            "threshold. This does not guarantee that the contract is safe."
        )

    # 4. Localization warning
    if not localization_result.empty:
        high_score_lines = localization_result[
            localization_result["vulnerability_probability"] >= threshold
        ]

        if len(high_score_lines) > 0:
            warnings.append(
                f"{len(high_score_lines)} displayed lines have localization "
                f"scores at or above {threshold:.2f}."
            )

    # 5. Default caution
    if not warnings:
        warnings.append(
            "No review warning was triggered. "
            "This does not certify the contract as secure."
        )

    return warnings
