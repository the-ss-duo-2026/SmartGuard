
VULNERABILITY_CATEGORIES = [
    "access_control",
    "arithmetic",
    "bad_randomness",
    "denial_service",
    "front_running",
    "reentrancy",
    "time_manipulation",
    "unchecked_low_calls"
]


def classify_vulnerabilities(solidity_code, model, vectorizer):

    code_vector = vectorizer.transform([solidity_code])

    probabilities = model.predict_proba(code_vector)[0]

    results = []

    for category, probability in zip(
        VULNERABILITY_CATEGORIES, probabilities
    ):

        results.append({
            "category": category,
            "probability": float(probability),
            "detected": bool(probability >= 0.5)
        })

    return results
