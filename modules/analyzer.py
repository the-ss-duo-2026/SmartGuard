from modules.detection import detect_vulnerability
from modules.classification import classify_vulnerabilities
from modules.localization import localize_vulnerable_lines
from modules.security_features import extract_security_features
from modules.rag import retrieve_security_guidance
from modules.review import generate_review_warnings
from modules.reentrancy_analysis import analyze_reentrancy_patterns
from modules.static_analysis import run_slither_analysis


def analyze_smart_contract(solidity_code, components, top_n=10):

    # 1. ML Vulnerability Detection
    detection = detect_vulnerability(
        solidity_code,
        components["detection_model"],
        components["detection_vectorizer"]
    )

    # 2. ML Vulnerability Classification
    classification = classify_vulnerabilities(
        solidity_code,
        components["classification_model"],
        components["classification_vectorizer"]
    )

    detected_categories = [
        item["category"]
        for item in classification
        if item["detected"]
    ]

    # 3. Vulnerable Line Localization
    localization = localize_vulnerable_lines(
        solidity_code,
        components["cavloc_model"],
        components["cavloc_current_vectorizer"],
        components["cavloc_context_vectorizer"],
        extract_security_features,
        top_n=top_n
    )

    # 4. Reentrancy Pattern Analysis
    reentrancy_findings = analyze_reentrancy_patterns(
        solidity_code
    )

    # 5. Slither Static Analysis
    static_analysis = run_slither_analysis(solidity_code)

    # 6. RAG Recommendations
    rag_recommendations = []

    for category in detected_categories:
        guidance = retrieve_security_guidance(
            category.replace("_", " ") + " smart contract security",
            components["knowledge_base"],
            components["rag_vectorizer"],
            components["rag_matrix"],
            top_k=1
        )

        if guidance and guidance[0]["similarity"] >= 0.05:
            rag_recommendations.extend(guidance)

    # 7. Combine Results
    report = {
        "detection": detection,
        "classification": classification,
        "detected_categories": detected_categories,
        "localization": localization,
        "reentrancy_findings": reentrancy_findings,
        "static_analysis": static_analysis,
        "rag_recommendations": rag_recommendations
    }

    # 8. Review Warnings
    report["review_warnings"] = generate_review_warnings(report)

    return report
