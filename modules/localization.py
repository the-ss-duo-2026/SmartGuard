
import pandas as pd
from scipy.sparse import hstack

def localize_vulnerable_lines(
    solidity_code,
    model,
    current_vectorizer,
    context_vectorizer,
    extract_security_features,
    top_n=10
):

    lines = solidity_code.splitlines()

    current_texts = []
    context_texts = []
    security_features = []
    line_numbers = []
    code_lines = []

    for index, line in enumerate(lines):

        if not line.strip():
            continue

        previous_line = lines[index - 1] if index > 0 else ""
        next_line = lines[index + 1] if index < len(lines) - 1 else ""

        context = previous_line + " " + next_line

        current_texts.append(line)
        context_texts.append(context)
        security_features.append(
            list(extract_security_features(line).values())
        )

        line_numbers.append(index + 1)
        code_lines.append(line)

    current_matrix = current_vectorizer.transform(current_texts)
    context_matrix = context_vectorizer.transform(context_texts)

    security_matrix = pd.DataFrame(
        security_features
    ).values

    combined_matrix = hstack([
        current_matrix,
        context_matrix,
        security_matrix
    ]).tocsr()

    probabilities = model.predict_proba(combined_matrix)[:, 1]

    results = pd.DataFrame({
        "line_number": line_numbers,
        "code": code_lines,
        "vulnerability_probability": probabilities
    })

    results = results.sort_values(
        "vulnerability_probability",
        ascending=False
    )

    return results.head(top_n).reset_index(drop=True)
