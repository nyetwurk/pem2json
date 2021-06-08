#!/bin/bash

if [ "$#" -lt 1 ]; then
    echo "usage: $0 host [servername]" 2>&1
    exit 1
fi

if [ "$#" -gt 1 ]; then
    servername="-servername $2"
fi

pemfile=$(mktemp); trap "{ rm -f $pemfile; }" EXIT

echo openssl s_client -showcerts -connect $1:443 $servername
res=$((echo | timeout 5 openssl s_client -showcerts -connect $1:443 $servername > $pemfile) 2>&1)
if [ $? -ne 0 ]; then
  echo "FAIL: $res" 2>&1
  exit 1
fi

dir=$(dirname $0)
cn=$(${dir}/pem2json.py $pemfile | jq -r '.[0].subject.commonName')
san=$(${dir}/pem2json.py $pemfile | jq -r '.[0].subjectAltName.DNS | join(" ")')
na=$(${dir}/pem2json.py $pemfile | jq -r '.[0].notAfter')
if [[ ! "$cn $san" =~ "$1" ]]; then
  echo "$1 is not '$cn' and not in SANs '$san'" 2>&1
fi

res=$(openssl verify -CAfile $pemfile $pemfile 2>&1)
if [ $? -ne 0 ]; then
  echo "$res" 2>&1
  exit 1
fi

# stupid MacOS openssl does not return non-zero on expiration
if echo $res | grep "expired"; then
  echo "EXPIRED: $res" 2>&1
  exit 1
fi

echo "$1 OK! ($na)"
exit 0
