
import json
import joblib

from pathlib import Path

from modules.rag import build_rag_retriever


PROJECT_DIR = Path(__file__).resolve().parent.parent


def load_smartguard_components():

    model_path = PROJECT_DIR / "models" / "smartguard_models_bundle.pkl"

    knowledge_path = (
        PROJECT_DIR
        / "knowledge_base"
        / "solidity_security_patterns.json"
    )

    # Load trained ML models and vectorizers
    bundle = joblib.load(model_path)

    # Load RAG knowledge base
    with open(knowledge_path, "r", encoding="utf-8") as file:
        knowledge_base = json.load(file)

    # Build offline RAG retriever
    rag_vectorizer, rag_matrix, rag_documents = (
        build_rag_retriever(knowledge_base)
    )

    components = {
        **bundle,
        "knowledge_base": knowledge_base,
        "rag_vectorizer": rag_vectorizer,
        "rag_matrix": rag_matrix,
        "rag_documents": rag_documents
    }

    return components
