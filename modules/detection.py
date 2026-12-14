
def detect_vulnerability(solidity_code, model, vectorizer):

    code_vector = vectorizer.transform([solidity_code])

    prediction = model.predict(code_vector)[0]

    probabilities = model.predict_proba(code_vector)[0]

    vulnerable_probability = float(probabilities[1])

    result = {
        "is_vulnerable": bool(prediction == 1),
        "vulnerability_probability": vulnerable_probability,
        "prediction": (
            "VULNERABLE" if prediction == 1
            else "NOT VULNERABLE"
        )
    }

    return result
