"""Library containing methods for signature and rego policy verification for JWTs."""

import json
import logging
from dataclasses import dataclass
from typing import Any

import jwt
from regopy import Interpreter

logger = logging.getLogger(__name__)


@dataclass
class Result:
    allow: bool
    violations: list[str]


def verify_signature(token) -> bool:
    ### Verify the JWT's signature using the issuing authority

    # Get the address of the signing authority and encryption algorithm used.
    # Don't verify yet.
    try:
        algo = jwt.get_unverified_header(token)["alg"]
        iss = jwt.decode(token, algorithms=[algo], options={"verify_signature": False})["iss"]

    except jwt.exceptions.DecodeError as err:
        error_msg = "Did not receive a valid token"
        raise TypeError(error_msg) from err

    # Get the associated key from the issuing authority
    key = jwt.PyJWKClient(f"{iss}/certs").get_signing_key_from_jwt(token)

    # Now we can verify the token
    # Decoding with the key throws an exception if verification fails
    try:
        jwt.decode(token, key.key, algorithms=[algo])
    except jwt.exceptions.InvalidTokenError as e:
        # Catch the exception when the token cannot be verified
        logger.warning("Warning, the token could not be verified for the following reason: %s", e)
        return False
    return True


def retrieve_claims_from_token(token) -> dict[Any, Any]:
    ### Get the token claims without verification
    return jwt.decode(token, options={"verify_signature": False})


def setup_interpeter(policy_file) -> Interpreter:
    ### Make a rego interpreter from a policy file

    interpreter = Interpreter()
    with open(policy_file) as f:
        interpreter.add_module("policy", f.read())

    return interpreter


def get_rego_policy_result(token, interpreter, policy_package_name="attestation") -> dict[Any, Any]:
    ### Get the results from a rego policy applied to our token

    # Collect claims from JWT
    claims = retrieve_claims_from_token(token)
    logger.debug("Token claims: %s", claims)
    # Set claims as Rego input
    interpreter.set_input_term(json.dumps(claims))

    # Compare the attestation report to policy
    out = interpreter.query(f"data.{policy_package_name}.result")
    logger.debug("Rego query output: %s", out)

    # Process results
    result_node = out.expressions()[0]
    allow = result_node["allow"].value
    if allow:
        violations = []
    else:
        violation_count = result_node["violation_count"].value
        # Collect violations in a list
        violations = [
            # Strip "" from violation strings
            result_node["violations"][i].value.strip('"')
            for i in range(violation_count)
        ]
        logger.debug("Violations: %s", violations)

    return Result(allow=allow, violations=violations)
