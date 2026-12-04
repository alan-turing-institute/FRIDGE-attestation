package attestation

default allow := false

violation_count := count(violations)

allow if {
    violation_count == 0
}

# Test mandatory string case
violations contains msg0 if {
    # Check the mandatory option exists
    not _ = input["x-ms-attestation-type"]
    msg0 := "Missing attestation type"
}
{
    # Check the input is correct
    not input["x-ms-attestation-type"] == "azurevm"
    msg0 := sprintf("Test0: Incorrect attestation type: %v", [input["x-ms-attestation-type"]])
}

# Test nested case
violations contains msg1 if {
    not input["x-ms-azurevm-attested-pcr-values"].pcr0 == "NyvzQ0NFA5YioAl4S1BKSI79JqTS1VHRLjnTrH3iMts="
    msg1 := sprintf("Test1: PCR0 value is incorrect: %v",  [input["x-ms-azurevm-attested-pcr-values"].pcr0])
}


# Optional criteria
violations contains msg2 if {
    not input.optional == "pass"
    msg2 := sprintf("Test2: Optional argument is incorrent: %v", [input.optional])
}

result := {
    "allow": allow,
    "violation_count": violation_count,
    # Cast violations set to a list
    "violations": [value | value := violations[_]]
}
