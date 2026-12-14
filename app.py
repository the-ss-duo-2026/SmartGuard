
import streamlit as st

from modules.loader import load_smartguard_components
from modules.analyzer import analyze_smart_contract
from modules.gas_analysis import analyze_gas
from modules.reentrancy_analysis import analyze_reentrancy_patterns
from modules.ui import apply_smartguard_theme


# Page configuration
st.set_page_config(
    page_title="SmartGuard | Smart Contract Security",
    page_icon="🛡️",
    layout="wide"
)

apply_smartguard_theme()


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
        width="stretch"
    )

    # 3. Vulnerable Line Localization
    st.subheader("3. Vulnerable Line Localization")

    st.dataframe(
        report["localization"],
        width="stretch"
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

    # 5. Slither Static Analysis
    st.subheader("5. Slither Static Analysis")

    static_analysis = report.get("static_analysis", {})

    if not static_analysis.get("available", False):

        st.warning(
            "Slither is unavailable. Static analysis could not be performed."
        )

        for error in static_analysis.get("errors", []):
            st.caption(error)

    elif not static_analysis.get("success", False):

        st.error("Slither analysis could not be completed.")

        for error in static_analysis.get("errors", []):
            st.caption(error)

    else:

        st.success("Slither analysis completed successfully.")

        summary = static_analysis.get("summary", {})
        findings = static_analysis.get("findings", [])

        high_findings = [
            finding for finding in findings
            if finding.get("impact", "").lower() == "high"
        ]

        medium_findings = [
            finding for finding in findings
            if finding.get("impact", "").lower() == "medium"
        ]

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Total Findings",
            summary.get("total_findings", len(findings))
        )

        col2.metric("High-Impact Findings", len(high_findings))

        col3.metric("Medium-Impact Findings", len(medium_findings))

        if findings:

            for finding in findings:

                impact = finding.get("impact", "Unknown")
                check = finding.get("check", "Unknown")

                with st.expander(
                    f"{impact.upper()} — {check}"
                ):

                    st.write("Detector:", check)
                    st.write("Impact:", impact)
                    st.write(
                        "Confidence:",
                        finding.get("confidence", "Unknown")
                    )

                    st.write(
                        "Relevant Solidity Lines:",
                        finding.get("lines", [])
                    )

                    st.write("Description:")
                    st.write(
                        finding.get(
                            "description",
                            "No description available."
                        )
                    )

                    if impact.lower() in ["high", "medium"]:
                        st.warning(
                            "Potential security risk. Manual verification "
                            "is required before treating this as a vulnerability."
                        )

        else:

            st.info("Slither did not report any findings.")

        for error in static_analysis.get("errors", []):
            st.caption(error)

    st.caption(
        "Slither is a static analysis tool. Its findings require "
        "manual verification and do not automatically prove exploitability."
    )


    # 6. RAG Security Recommendations
    st.subheader("6. RAG Security Recommendations")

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
    st.subheader("7. Review Warnings")

    for warning in report["review_warnings"]:
        st.warning(warning)

    st.caption(
        "SmartGuard provides ML-based screening assistance. "
        "Predictions are not a security certification. "
        "Manual review, compilation and testing are recommended."
    )



else:
    st.divider()
    st.header("📊 Analysis Results")
    st.info(
        "Upload a Solidity contract or paste your code above, "
        "then click Analyze Contract to populate these sections."
    )

    placeholder_sections = [
        "1. Vulnerability Detection",
        "2. Vulnerability Classification",
        "3. Vulnerable Line Localization",
        "4. Reentrancy Pattern Analysis",
        "5. Slither Static Analysis",
        "6. RAG Security Recommendations",
        "7. Review Warnings"
    ]

    for section in placeholder_sections:
        st.subheader(section)
        st.caption("Analysis results will appear here after you analyze a contract.")

# SMARTGUARD GAS ANALYSIS SECTION

st.divider()

st.subheader("8. Smart Contract Gas Analysis")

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
                width="stretch"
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


# ============================================================
# 9. BEFORE VS AFTER SECURITY AND GAS COMPARISON
# ============================================================

st.divider()
st.subheader("9. Before vs After Comparison")

st.write(
    "Compare an original Solidity contract with its corrected version "
    "to evaluate changes in security findings and gas consumption."
)

before_code = st.text_area(
    "Original / Before Solidity Contract",
    height=250,
    key="comparison_before_code",
    placeholder="Paste the original Solidity contract here..."
)

after_code = st.text_area(
    "Corrected / After Solidity Contract",
    height=250,
    key="comparison_after_code",
    placeholder="Paste the corrected Solidity contract here..."
)

if st.button("Compare Before vs After", type="primary"):

    if not before_code.strip() or not after_code.strip():
        st.warning("Please provide both Solidity contracts.")

    else:
        try:
            with st.spinner("Analyzing both contracts..."):

                before_report = analyze_smart_contract(
                    before_code, components, top_n=10
                )

                after_report = analyze_smart_contract(
                    after_code, components, top_n=10
                )

                before_gas = analyze_gas(before_code)
                after_gas = analyze_gas(after_code)

                st.session_state["comparison_results"] = {
                    "before_report": before_report,
                    "after_report": after_report,
                    "before_gas": before_gas,
                    "after_gas": after_gas
                }

            st.success("Before vs After comparison completed!")

        except Exception as error:
            st.error(f"Comparison failed: {error}")


if "comparison_results" in st.session_state:

    results = st.session_state["comparison_results"]

    before_report = results["before_report"]
    after_report = results["after_report"]
    before_gas = results["before_gas"]
    after_gas = results["after_gas"]

    st.markdown("### Security Comparison")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("#### Before")
        st.write(
            "Prediction:",
            before_report["detection"].get("prediction", "See full report")
        )
        st.write(
            "Detected categories:",
            before_report["detected_categories"]
        )
        st.write(
            "Reentrancy findings:",
            len(before_report.get("reentrancy_findings", []))
        )

    with col2:
        st.markdown("#### After")
        st.write(
            "Prediction:",
            after_report["detection"].get("prediction", "See full report")
        )
        st.write(
            "Detected categories:",
            after_report["detected_categories"]
        )
        st.write(
            "Reentrancy findings:",
            len(after_report.get("reentrancy_findings", []))
        )

    st.markdown("### Gas Comparison")

    for index, before_item in enumerate(before_gas):

        matching_after = next(
            (
                item for item in after_gas
                if item["contract_name"] == before_item["contract_name"]
            ),
            None
        )

        if matching_after is None:
            st.info(
                f"No matching contract found for {before_item['contract_name']}."
            )
            continue

        st.markdown(f"#### Contract: {before_item['contract_name']}")

        before_deployment = before_item["deployment_gas"]
        after_deployment = matching_after["deployment_gas"]

        col1, col2, col3 = st.columns(3)

        col1.metric("Before Deployment Gas", f"{before_deployment:,}")
        col2.metric("After Deployment Gas", f"{after_deployment:,}")

        deployment_change = before_deployment - after_deployment

        col3.metric(
            "Deployment Gas Saved",
            f"{deployment_change:,}",
            delta=f"{deployment_change:,}"
        )

        before_functions = {
            item["function"]: item
            for item in before_item["function_results"]
        }

        after_functions = {
            item["function"]: item
            for item in matching_after["function_results"]
        }

        function_comparison = []

        for function_name in sorted(
            set(before_functions) & set(after_functions)
        ):

            old = before_functions[function_name]
            new = after_functions[function_name]

            if old["gas_used"] is None or new["gas_used"] is None:
                continue

            saved = old["gas_used"] - new["gas_used"]

            function_comparison.append({
                "Function": function_name,
                "Before Gas": old["gas_used"],
                "After Gas": new["gas_used"],
                "Gas Saved": saved
            })

        if function_comparison:
            st.dataframe(
                function_comparison,
                width="stretch"
            )
        else:
            st.info(
                "No matching successful function measurements available."
            )

    st.warning(
        "Comparison is experimental. A lower ML prediction or fewer findings "
        "does not prove that a contract is secure. Gas comparisons are valid "
        "only when compiler settings, inputs, state and execution conditions "
        "are equivalent. Review skipped functions and manually audit both "
        "contracts."
    )
