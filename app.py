
import streamlit as st

from modules.loader import load_smartguard_components
from modules.analyzer import analyze_smart_contract
from modules.gas_analysis import analyze_gas
from modules.reentrancy_analysis import analyze_reentrancy_patterns


# Page configuration
st.set_page_config(
    page_title="SmartGuard | Smart Contract Security",
    page_icon="🛡️",
    layout="wide"
)


# Application heading
st.title("🛡️ SmartGuard")

st.subheader(
    "Explainable ML-Based Smart Contract Vulnerability Analysis"
)

st.write(
    "Upload a Solidity smart contract or paste your code "
    "to analyze potential security vulnerabilities."
)


# Load models and knowledge base
@st.cache_resource
def load_components():
    return load_smartguard_components()


try:
    components = load_components()
    st.success("SmartGuard models and RAG knowledge base loaded successfully.")

except Exception as error:
    st.error(f"Unable to load SmartGuard components: {error}")
    st.stop()


# File upload
uploaded_file = st.file_uploader(
    "Upload Solidity Contract",
    type=["sol"]
)


# Code input
default_code = ""

if uploaded_file is not None:
    default_code = uploaded_file.getvalue().decode(
        "utf-8",
        errors="replace"
    )


solidity_code = st.text_area(
    "Or paste Solidity code here",
    value=default_code,
    height=350,
    placeholder="Paste your Solidity smart contract..."
)


# Analysis button
if st.button("🔍 Analyze Contract", type="primary"):

    if not solidity_code.strip():
        st.warning("Please upload a Solidity file or paste some code.")

    else:
        with st.spinner("Analyzing your smart contract..."):

            try:
                report = analyze_smart_contract(
                    solidity_code,
                    components,
                    top_n=10
                )

                # Ensure reentrancy findings are calculated for this submission
                report["reentrancy_findings"] = analyze_reentrancy_patterns(
                    solidity_code
                )

                # Store the exact source used for this analysis
                st.session_state["smartguard_analyzed_code"] = solidity_code
                st.session_state["smartguard_report"] = report

                # Clear gas results from any previously analyzed contract
                st.session_state.pop("smartguard_gas_report", None)

                st.success("Analysis completed!")

            except Exception as error:
                st.error(f"Analysis failed: {error}")


# Display results
if "smartguard_report" in st.session_state:

    report = st.session_state["smartguard_report"]

    st.divider()

    st.header("📊 Analysis Results")

    # 1. Vulnerability Detection
    st.subheader("1. Vulnerability Detection")

    detection = report["detection"]

    st.write("Prediction:", detection["prediction"])

    st.metric(
        "Vulnerability Probability",
        f"{detection['vulnerability_probability']:.2%}"
    )

    # 2. Vulnerability Classification
    st.subheader("2. Vulnerability Classification")

    st.dataframe(
        report["classification"],
        use_container_width=True
    )

    # 3. Vulnerable Line Localization
    st.subheader("3. Vulnerable Line Localization")

    st.dataframe(
        report["localization"],
        use_container_width=True
    )

    # 4. Reentrancy Pattern Analysis
    st.subheader("4. Reentrancy Pattern Analysis")

    reentrancy_findings = report.get("reentrancy_findings", [])

    if reentrancy_findings:

        st.warning(
            "Suspicious external-call and state-update ordering detected. "
            "Manual security review is recommended."
        )

        for finding in reentrancy_findings:

            with st.expander(
                f"⚠️ {finding['function']} — "
                f"Call at line {finding['call_line']}"
            ):

                st.write("Severity:", finding["severity"])

                st.write("Function:", finding["function"])

                st.write("External call line:", finding["call_line"])

                st.code(finding["call_code"], language="solidity")

                st.write("Later state updates:")

                for line_number, code in finding["later_state_updates"]:
                    st.write(f"Line {line_number}:")
                    st.code(code, language="solidity")

                st.info(finding["message"])

    else:

        st.success(
            "No suspicious external-call-before-state-update "
            "pattern was identified by the reentrancy heuristic."
        )

    st.caption(
        "This is a heuristic pattern check, not proof that a contract "
        "is vulnerable or secure. It does not cover every form of reentrancy."
    )

    # 5. RAG Security Recommendations
    st.subheader("5. RAG Security Recommendations")

    if report["rag_recommendations"]:

        for recommendation in report["rag_recommendations"]:

            with st.expander(recommendation["title"]):

                st.write("Category:", recommendation["category"])

                st.write(
                    "Similarity:",
                    f"{recommendation['similarity']:.3f}"
                )

                st.write(
                    "Secure Pattern:",
                    recommendation["secure_pattern"]
                )

                st.write(
                    "Remediation:",
                    recommendation["remediation"]
                )

    else:

        st.info("No RAG recommendations were retrieved.")

    # 6. Review Warnings
    st.subheader("6. Review Warnings")

    for warning in report["review_warnings"]:
        st.warning(warning)

    st.caption(
        "SmartGuard provides ML-based screening assistance. "
        "Predictions are not a security certification. "
        "Manual review, compilation and testing are recommended."
    )


# SMARTGUARD GAS ANALYSIS SECTION

st.divider()

st.subheader("7. Smart Contract Gas Analysis")

st.write(
    "Compile and deploy your Solidity contract on a local test blockchain "
    "to measure deployment gas and eligible function execution gas."
)

if st.button("⛽ Analyze Gas Consumption"):

    if not solidity_code.strip():
        st.warning("Please provide Solidity code first.")

    else:
        with st.spinner("Compiling, deploying and measuring gas..."):

            try:
                gas_reports = analyze_gas(solidity_code)

                st.session_state["smartguard_gas_report"] = gas_reports

                st.success("Gas analysis completed!")

            except Exception as error:
                st.error(f"Gas analysis failed: {error}")


if "smartguard_gas_report" in st.session_state:

    st.subheader("Gas Analysis Results")

    for contract_report in st.session_state["smartguard_gas_report"]:

        st.markdown(
            f"**Contract: {contract_report['contract_name']}**"
        )

        st.metric(
            "Deployment Gas",
            f"{contract_report['deployment_gas']:,}"
        )

        st.write(
            "Deployment Status:",
            contract_report["deployment_status"]
        )

        st.write(
            "Contract Address:",
            contract_report["contract_address"]
        )

        st.write("**Function Execution Gas**")

        function_results = contract_report["function_results"]

        if function_results:

            st.dataframe(
                function_results,
                use_container_width=True
            )

        else:

            st.info("No eligible functions were measured.")

        st.caption(
            f"Solidity {contract_report['compiler_version']} | "
            f"Optimizer: {contract_report['optimizer_enabled']} | "
            f"Runs: {contract_report['optimizer_runs']}"
        )

    st.warning(
        "Gas figures are measured on a local test blockchain. "
        "Only zero-argument, state-changing functions are currently "
        "tested automatically. Functions requiring specific state, "
        "arguments or ETH may be skipped or fail."
    )
