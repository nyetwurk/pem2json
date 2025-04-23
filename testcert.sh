#!/bin/bash

if [ "$#" -lt 1 ]; then
    echo "usage: $0 host [servername]" 2>&1
    exit 1
fi

if [ "$#" -gt 1 ]; then
    servername=$2
else
    servername=$1
fi

# Use MacOS LibreSSL for now, ignore homebrew ssl
#if [[ -x /opt/homebrew/opt/openssl/bin/openssl ]]; then
#  PATH=/opt/homebrew/opt/openssl/bin:$PATH
#fi

cafile=$(mktemp)
pemfile=$(mktemp)
trap "{ rm -f $cafile $pemfile; }" EXIT

port=443
echo openssl s_client -showcerts -connect $1:$port -servername $servername
res=$((echo | timeout 5 openssl s_client -showcerts -connect $1:$port -servername $servername > $pemfile) 2>&1)
if [ $? -ne 0 ]; then
  echo "FAIL: $res" 2>&1
  exit 1
fi

dir=$(dirname $0)
# Call pem2json once and store output
json_output=$(${dir}/pem2json.py $pemfile)
# Check if pem2json.py succeeded (e.g., output is valid JSON)
if ! echo "$json_output" | jq -e . > /dev/null 2>&1; then
    echo "FAIL: pem2json.py produced invalid output or failed." 2>&1
    # Optionally print the output for debugging: echo "$json_output" >&2
    exit 1
fi


# Extract fields using jq from the stored JSON
cn=$(echo "$json_output" | jq -r '.[0].subject.commonName // "N/A"')
san=$(echo "$json_output" | jq -r '.[0].subjectAltName.DNS | join(" ") // ""')
na=$(echo "$json_output" | jq -r '.[0].notAfter // "N/A"')
expires_in=$(echo "$json_output" | jq -r '.[0].expiresIn // "N/A"') # Extract expiresIn


if [[ ! "$cn $san" =~ "$servername" ]]; then
  echo "$servername is not '$cn' and not in SANs '$san'" 2>&1
fi

# [SRE-1033] Use jq to get root issuer CN from the stored JSON
root_issuer_cn=$(echo "$json_output" | jq -r '.[-1].issuer.commonName // "N/A"')
if [[ $root_issuer_cn = "DST Root CA X3" ]]; then
  # hack to strip bad expired cert from LE chain
  ${dir}/pem2json.py --strip-last-cert $pemfile > $cafile
else
  cp $pemfile $cafile
fi

res=$(openssl verify -untrusted $cafile $pemfile 2>&1)
if [ $? -ne 0 ]; then
  echo "$res" 2>&1
  exit 1
fi

# stupid MacOS openssl does not return non-zero on expiration
if echo $res | grep "expired"; then
  echo "EXPIRED: $res" 2>&1
  exit 1
fi

# Include expiresIn in the success message
echo "$1 ($servername) OK! Expires: $na in $expires_in"
exit 0
