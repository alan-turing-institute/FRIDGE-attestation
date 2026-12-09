"""
guest_verification_app.py - Verify a JWT from its signature
Takes in a token from a file or a string in CLI.
Verifies against a rego policy
"""

import argparse
import logging
import pathlib
import sys

import kubernetes

from verification_app import cluster, verification

logger = logging.getLogger(__name__)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s %(levelname)s %(filename)s %(funcName)s "%(message)s"',
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    args = parse_args()
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    args.func(args)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "-p", "--policy", type=pathlib.Path, required=True, help="Rego policy file to compare to attestation"
    )
    parser.add_argument(
        "-s",
        "--signature",
        default=True,
        action=argparse.BooleanOptionalAction,
        help="Run, or skip, signature verification",
    )
    parser.add_argument("-v", "--verbose", action="store_true")

    subparsers = parser.add_subparsers(help="Attestation report appraisal")

    parser_appraise = subparsers.add_parser("appraise", help="Appraise an attestation report JWT")
    parser_appraise.add_argument("-t", "--token", help="A JWT string input")
    parser_appraise.add_argument("-f", "--token-file", type=pathlib.Path, help="A file with a b64 coded JWT")
    parser_appraise.set_defaults(func=appraise)

    parser_k8s = subparsers.add_parser("k8s", help="Appraise attestation reports from a K8s cluster")
    parser_k8s.set_defaults(func=appraise_k8s)

    return parser.parse_args()


def appraise(args) -> None:
    # Get the token
    token = ""
    if not bool(args.token) ^ bool(args.token_file):
        logger.critical("Please provide a JWT as one of a file or a string")
        sys.exit(1)

    if args.token:
        token = args.token
    elif args.token_file:
        token = read_token_from_file(args.token_file)

    # Verify the token from signature
    if args.signature and not verification.verify_signature(token):
        logger.warning("Token failed to verify. Exiting")
        sys.exit(1)

    interpreter = verification.setup_interpeter(args.policy)
    result = verification.get_rego_policy_result(token, interpreter)

    if result.allow:
        logger.info("Token passes policy")
    else:
        logger.info("Token fails policy with the following violations")
        logger.info("\n".join(result.violations))
        sys.exit(1)


def read_token_from_file(filename) -> str:
    ### Reads a JWT from filename
    with open(filename) as f:
        return f.read()


def appraise_k8s(args) -> None:
    kubernetes.config.load_kube_config()

    with kubernetes.client.CoreV1Api() as client:
        # Appraise nodes running guest attest pods
        pods = cluster.get_guest_attest_pods(client)
        reports = cluster.fetch_reports(client, pods)

        logger.info("Appraising attestation reports")
        for pod, report in zip(pods.items, reports, strict=True):
            node = pod.spec.node_name
            logger.info("Considering report from node: %s", node)

            token = report.strip()

            if args.signature and not verification.verify_signature(token):
                logger.warning("Token failed to verify")
                cluster.taint(client, node)
                continue

            interpreter = verification.setup_interpeter(args.policy)
            result = verification.get_rego_policy_result(token, interpreter)
            if result.allow:
                logger.info("Token passes policy")
                cluster.remove_taint(client, node)
            else:
                logger.info("Token fails policies with the following violations")
                logger.info("\n".join(result.violations))
                cluster.taint(client, node)

        # Handle any CVM nodes not running guest attest
        cvm_nodes = cluster.get_cvm_nodes(client)
        guest_attest_nodes = [pod.spec.node_name for pod in pods.items]
        logger.info("Checking for CVM nodes with no attestation client")
        for node in cvm_nodes.items:
            if node.metadata.name not in guest_attest_nodes:
                logger.info("CVM node %s is not running guest attest")
                cluster.taint(client, node)


if __name__ == "__main__":
    main()
