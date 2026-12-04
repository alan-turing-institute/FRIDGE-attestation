"""
guest_verification_app.py - Verify a JWT from its signature
Right now, take in a token from a file or a string in CLI,
Could add ability to call the AttestationClient directly to acquire own token.
Token can be checked against a yaml policy file using the -p option pointing to the file.
This file can contain mandatory policies that *must* be present and correct in the token,
and *optional* policies, that if present must be correct.
Space is left to add information to node.
"""

import argparse
import logging
import pathlib
import sys

from verification_app import fetch, verification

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
    parser.add_argument("-p", "--policy", type=pathlib.Path, help="Rego policy file to compare to attestation")
    parser.add_argument(
        "-s",
        "--signature",
        type=bool,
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

    if not (result.allow):
        logger.info("Token fails policies with the following violations")
        logger.info("\n".join(result.violations))
        sys.exit(1)


def read_token_from_file(filename) -> str:
    ### Reads a JWT from filename
    with open(filename) as f:
        return f.read()


def appraise_k8s(args) -> None:
    reports = fetch.fetch_reports()
    # print(reports)
    token = reports[0].strip()

    if args.signature and not verification.verify_signature(token):
        logger.warning("Token failed to verify. Exiting")
        sys.exit(1)

    interpreter = verification.setup_interpeter(args.policy)
    result = verification.get_rego_policy_result(token, interpreter)

    if not (result.allow):
        logger.info("Token fails policies with the following violations")
        logger.info("\n".join(result.violations))
        sys.exit(1)


if __name__ == "__main__":
    main()
