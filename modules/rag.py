
import json
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


def load_rag_knowledge_base(file_path):

    with open(file_path, "r", encoding="utf-8") as file:
        knowledge_base = json.load(file)

    return knowledge_base


def build_rag_retriever(knowledge_base):

    documents = []

    for item in knowledge_base:

        document = " ".join([
            item["category"],
            item["title"],
            item["description"],
            " ".join(item["warning_signs"]),
            item["secure_pattern"],
            item["remediation"],
            item["example"]
        ])

        documents.append(document)

    vectorizer = TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        ngram_range=(1, 2)
    )

    document_matrix = vectorizer.fit_transform(documents)

    return vectorizer, document_matrix, documents


def retrieve_security_guidance(
    query,
    knowledge_base,
    vectorizer,
    document_matrix,
    top_k=3
):

    query_vector = vectorizer.transform([query])

    scores = cosine_similarity(
        query_vector,
        document_matrix
    )[0]

    ranked_indices = scores.argsort()[::-1][:top_k]

    results = []

    for index in ranked_indices:

        item = knowledge_base[index]

        results.append({
            "category": item["category"],
            "title": item["title"],
            "similarity": float(scores[index]),
            "secure_pattern": item["secure_pattern"],
            "remediation": item["remediation"]
        })

    return results
