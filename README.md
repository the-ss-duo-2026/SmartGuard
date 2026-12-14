# SmartGuard
### Explainable ML-Based Smart Contract Vulnerability Localization and Security-Gas Aware Analysis

SmartGuard is an academic machine-learning research prototype for analyzing Solidity smart contracts.

## Key Features

1. Vulnerability Detection
2. Eight-Category Multi-label Vulnerability Classification
3. CAV-Loc Context-Aware Suspicious-Line Localization
4. Explainability and Suspicious Code Evidence
5. Offline RAG-Based Solidity Security Guidance Retrieval
6. Local EVM Gas Analysis

## Vulnerability Categories

- Access Control
- Arithmetic
- Bad Randomness
- Denial of Service
- Front Running
- Reentrancy
- Time Manipulation
- Unchecked Low-Level Calls

## Technology Stack

- Python
- Streamlit
- Scikit-learn
- TF-IDF
- Logistic Regression
- One-vs-Rest Classification
- SGDClassifier
- Web3.py
- py-solc-x
- eth-tester
- Py-EVM

## Project Structure

- app.py
- requirements.txt
- models/
- modules/
- knowledge_base/
- README.md

## Model Evaluation

### Vulnerability Detection

| Metric | Validation Result |
|---|---:|
| Accuracy | 85.62% |
| Precision | 86.98% |
| Recall | 84.30% |
| F1-score | 85.62% |

### Multi-label Classification

| Metric | Validation Result |
|---|---:|
| Micro Precision | 56.77% |
| Micro Recall | 85.03% |
| Micro F1-score | 68.08% |
| Macro F1-score | 63.34% |

### CAV-Loc Localization

| Metric | Baseline | CAV-Loc |
|---|---:|---:|
| Precision | 37.04% | 42.20% |
| Recall | 76.54% | 70.09% |
| F1-score | 49.92% | 52.68% |
| PR-AUC | 44.87% | 49.29% |
| Accuracy | 54.32% | 62.55% |

These are experimental results on the project's dataset splits. They do not guarantee performance on unseen real-world contracts.

## Installation

Clone the repository:

    git clone YOUR_GITHUB_REPOSITORY_URL
    cd SmartGuard

Install dependencies:

    pip install -r requirements.txt

Run the application:

    streamlit run app.py

## Gas Analysis

SmartGuard uses Solidity compiler 0.8.20 and a local Ethereum test environment.

Gas measurements depend on compiler settings, transaction inputs, contract state, and execution environment. The current prototype automatically tests only supported no-argument, state-changing functions. Some functions may be skipped when required inputs or state are unavailable.

## Important Limitations

- Models use TF-IDF and classical machine-learning algorithms, not CodeBERT or GraphCodeBERT.
- CAV-Loc is a context-aware localization prototype, not a new foundational ML algorithm.
- Explainability scores show model associations, not causal proof.
- Unannotated dataset lines are not necessarily safe.
- RAG uses offline lexical retrieval and does not use an LLM.
- Automatic code rewriting is not implemented.
- Suggested remediation requires manual review and validation.
- Local gas measurements do not guarantee equivalent Ethereum mainnet costs.

## Research Objective

SmartGuard integrates vulnerability detection, classification, suspicious-line localization, explainability, security-guidance retrieval, and gas measurement into a unified smart-contract analysis workflow.

## Disclaimer

SmartGuard is an academic research prototype for educational and experimental use. It does not replace professional smart-contract audits or formal verification.
