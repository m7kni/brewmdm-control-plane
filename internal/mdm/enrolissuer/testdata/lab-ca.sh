#!/bin/bash
# A throwaway SCEP certificate authority. It runs inside the step-ca image, for
# the test beside this file and for docs/runbooks/external-ca-proof.md.
# It makes a new RSA root, issuing CA and challenge each time it starts, prints
# none of them, and keeps them only in the container's /home/step.
set -euo pipefail
umask 077
cd /home/step

step certificate create "BrewMDM lab root" root.crt root.key \
  --profile root-ca --kty RSA --size 2048 --not-after 2160h --no-password --insecure
step certificate create "BrewMDM lab issuing CA" issuing.crt issuing.key \
  --profile intermediate-ca --ca root.crt --ca-key root.key \
  --kty RSA --size 2048 --not-after 2159h --no-password --insecure
rm root.key
cat root.crt issuing.crt >chain.pem
printf '%s' "$(head -c 32 /dev/urandom | sha256sum | cut -c1-64)" >challenge

# BrewMDM refuses an identity with less than 30 days left. 31 days is the
# shortest whole number that passes, so a renewal comes due soonest.
jq -n --rawfile challenge challenge '{
  root: "/home/step/root.crt", crt: "/home/step/issuing.crt", key: "/home/step/issuing.key",
  address: ":9000", insecureAddress: ":8080", dnsNames: ["localhost"], logger: {format: "text"},
  authority: {provisioners: [{
    type: "SCEP", name: "devices", challenge: $challenge,
    minimumPublicKeyLength: 2048, encryptionAlgorithmIdentifier: 1,
    claims: {minTLSCertDuration: "744h", defaultTLSCertDuration: "744h", maxTLSCertDuration: "744h"}
  }]}
}' >ca.json
exec step-ca ca.json
