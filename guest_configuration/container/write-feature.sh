#!/usr/bin/env bash
# Extract JWT Token from guest-attest output and write to file
cat result | grep Token | sed 's/Token.*:\s\(.*\)$/\1/' > result.jwt
