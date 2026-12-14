
import solcx
from web3 import Web3
from eth_tester import EthereumTester
from web3.providers.eth_tester import EthereumTesterProvider


SOLC_VERSION = "0.8.20"


def ensure_solidity_compiler():
    installed_versions = [
        str(version) for version in solcx.get_installed_solc_versions()
    ]

    if SOLC_VERSION not in installed_versions:
        print("Installing Solidity compiler", SOLC_VERSION)
        solcx.install_solc(SOLC_VERSION)

    solcx.set_solc_version(SOLC_VERSION)

    return SOLC_VERSION


def create_local_blockchain():
    tester = EthereumTester()
    w3 = Web3(EthereumTesterProvider(tester))
    return w3


def compile_solidity_code(solidity_code):
    ensure_solidity_compiler()
    compiled = solcx.compile_source(
        solidity_code,
        output_values=["abi", "bin"],
        solc_version=SOLC_VERSION,
        optimize=True,
        optimize_runs=200
    )

    contracts = []

    for contract_name, contract_data in compiled.items():
        contracts.append({
            "contract_name": contract_name.split(":")[-1],
            "abi": contract_data["abi"],
            "bytecode": contract_data["bin"]
        })

    return contracts


def deploy_contract(w3, contract_data):
    contract_factory = w3.eth.contract(
        abi=contract_data["abi"],
        bytecode=contract_data["bytecode"]
    )

    account = w3.eth.accounts[0]

    transaction = contract_factory.constructor().transact({
        "from": account
    })

    receipt = w3.eth.wait_for_transaction_receipt(transaction)

    if receipt.status != 1:
        raise RuntimeError("Contract deployment failed.")

    deployed_contract = w3.eth.contract(
        address=receipt.contractAddress,
        abi=contract_data["abi"]
    )

    return deployed_contract, receipt



def measure_function_gas(w3, contract):
    account = w3.eth.accounts[0]
    results = []

    functions = [
        item for item in contract.abi
        if item.get("type") == "function"
        and not item.get("inputs", [])
        and item.get("stateMutability") not in ["view", "pure"]
    ]

    # Phase 1: Prepare contract state using payable functions.
    # This allows functions such as withdraw() to have funds available.
    for item in functions:
        if item.get("stateMutability") == "payable":
            try:
                function = getattr(
                    contract.functions, item["name"]
                )()

                function.transact({
                    "from": account,
                    "value": w3.to_wei(1, "ether")
                })

            except Exception:
                pass

    # Phase 2: Measure function execution gas.
    for item in functions:
        name = item["name"]
        mutability = item.get("stateMutability", "")

        try:
            function = getattr(contract.functions, name)()

            transaction_params = {"from": account}

            if mutability == "payable":
                transaction_params["value"] = w3.to_wei(1, "ether")

            transaction = function.transact(transaction_params)

            receipt = w3.eth.wait_for_transaction_receipt(transaction)

            results.append({
                "function": name,
                "gas_used": receipt.gasUsed,
                "status": "SUCCESS"
            })

        except Exception as error:
            results.append({
                "function": name,
                "gas_used": None,
                "status": "SKIPPED",
                "reason": str(error)[:150]
            })

    return results


def analyze_gas(solidity_code):
    w3 = create_local_blockchain()
    compiled_contracts = compile_solidity_code(solidity_code)

    reports = []

    for contract_data in compiled_contracts:
        contract, receipt = deploy_contract(w3, contract_data)

        function_results = measure_function_gas(w3, contract)

        reports.append({
            "contract_name": contract_data["contract_name"],
            "contract_address": contract.address,
            "deployment_gas": receipt.gasUsed,
            "deployment_status": "SUCCESS",
            "function_results": function_results,
            "compiler_version": "0.8.20",
            "optimizer_enabled": True,
            "optimizer_runs": 200
        })

    return reports
