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
import sys

from verification_app import verification

logger = logging.getLogger(__name__)


def main():
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s %(levelname)s %(filename)s %(funcName)s "%(message)s"',
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    args = parse_args()
    # Get the token
    token = ""
    if args.string:
        token = args.string
    elif args.file:
        token = read_token_from_file(args.file)
    else:
        logger.error("Please provide a JWT either from file (-f) or with a string (-s)")
        sys.exit(1)

    # Verify the token from signature
    if args.verify_signature and not verification.verify_signature(token):
        logger.info("Token failed to verify. Exiting")
        sys.exit(1)

    # Compare token to policy here.
    if args.policy:
        policies = verification.read_policies_from_file(args.policy)
        if not verification.check_policies(token, policies):
            logger.info("Token fails policies!")
            sys.exit(1)

    if args.rego_policy:
        interpreter = verification.setup_interpeter(args.rego_policy)
        policy_results = verification.get_rego_policy_result(token, interpreter)
        if not (verification.policy_met(policy_results)):
            logger.info("Token fails policies with the following violations")
            logger.info("\n".join(verification.get_violations(policy_results)))
            sys.exit(1)

    # Then add to the node information?


def parse_args():
    args = argparse.ArgumentParser(description="Run the guest's verification app")
    args.add_argument("-f", "--file", default="", help="A file with a b64 coded JWT")
    args.add_argument("-s", "--string", default="", help="A JWT string input")
    args.add_argument(
        "-v", "--verify_signature", default=True, action="store_false", help="Use this flag to skip verification step"
    )
    args.add_argument("-p", "--policy", default="", help="Policy file to compare to attestation")
    args.add_argument("-r", "--rego_policy", default="", help="Rego policy file to compare to attestation")
    return args.parse_args()


def read_token_from_file(filename) -> str:
    ### Reads a JWT from filename
    with open(filename) as f:
        return f.read()


if __name__ == "__main__":
    main()
