
def generate_review_warnings(report, threshold=0.45):

    warnings = []

    detection_result = report["detection"]
    localization_result = report["localization"]
    detected_categories = report["detected_categories"]

    if (
        not detection_result["is_vulnerable"]
        and not localization_result.empty
        and localization_result[
            "vulnerability_probability"
        ].max() >= threshold
    ):

        warnings.append(
            "Detection and localization results disagree. "
            "Manual security review is recommended."
        )

    if not detected_categories:

        warnings.append(
            "No vulnerability category crossed the classification threshold. "
            "This does not guarantee that the contract is safe."
        )

    if not localization_result.empty:

        high_score_lines = localization_result[
            localization_result["vulnerability_probability"] >= threshold
        ]

        if len(high_score_lines) > 0:

            warnings.append(
                f"{len(high_score_lines)} displayed lines have "
                f"localization scores at or above {threshold:.2f}."
            )

    if not warnings:

        warnings.append(
            "No review warning was triggered. "
            "This does not certify the contract as secure."
        )

    return warnings
