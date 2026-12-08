"""Library containing methods for signature and rego policy verification for JWTs."""

import json
import logging
from typing import Any

import jwt
import yaml
from regopy import Interpreter

logger = logging.getLogger(__name__)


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


def read_policies_from_file(policy_file) -> dict[Any, Any]:
    ### Extract policy from yaml file
    with open(policy_file) as f:
        policy_dict = yaml.safe_load(f)  # , Loader=yaml.FullLoader)
    if not isinstance(policy_dict, dict):
        error_msg = f"({policy_file} did not contain valid YAML"
        raise TypeError(error_msg)
    if "mandatory" not in policy_dict:
        error_msg = "Missing mandatory policies"
        raise ValueError(error_msg)
    return policy_dict


def setup_interpeter(policy_file) -> Interpreter:
    ### Make a rego interpreter from a policy file

    interpreter = Interpreter()
    with open(policy_file) as f:
        interpreter.add_module("policy", f.read())

    return interpreter


def get_rego_policy_result(token, interpreter, policy_package_name="attestation") -> dict[Any, Any]:
    ### Get the results from a rego policy applied to our token

    # Convert the claims into the format required by rego
    interpreter.set_input_term(json.dumps(retrieve_claims_from_token(token)))

    # Run the policy
    out = interpreter.query(f"data.{policy_package_name}.result")

    # Large conversion to python dict because I can't find a better way to use the output
    return json.loads(out.node().json())["expressions"][0]


def policy_met(results_dict) -> bool:
    ### Return True if the token passed the policy, and False otherwise

    return results_dict["allow"]


def get_violations(results_dict) -> list[str]:
    ### Return violations in a policy as a list

    return results_dict["violations"]


def check_policies(token, policy_dict) -> bool:
    ### Check the token against our desired policies

    if not isinstance(policy_dict, dict):
        error_msg = "Policies must be passed as a dictionary"
        raise TypeError(error_msg)
    if "mandatory" not in policy_dict:
        error_msg = "Policies are missing a mandatory set of rules"
        raise AttributeError(error_msg)

    # Split policies into mandatory and optional
    mandatory_policies = policy_dict["mandatory"]
    optional_policies = policy_dict.get("optional", {})

    claims = retrieve_claims_from_token(token)

    # Check all values of the policy are equivalent in the claim
    passes_mandatory = all(claims.get(key) == val for key, val in mandatory_policies.items())
    passes_optional = all(claims.get(key) == val for key, val in optional_policies.items() if key in claims)
    return passes_mandatory and passes_optional
