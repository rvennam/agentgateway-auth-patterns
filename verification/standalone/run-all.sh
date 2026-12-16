#!/bin/bash
# Run every standalone test on the OSS and Enterprise binaries. Infra must be up (./setup.sh).
cd "$(dirname "$0")/tests"
for t in 0*.sh 1*.sh; do
  case $t in 08-*|11*|12-*) flavors=ent ;; *) flavors="oss ent" ;; esac   # Enterprise STS / issuer only
  for f in $flavors; do AGW_FLAVOR=$f ./$t >/dev/null 2>&1; done
done
grep -h '^== .*PASS=' ../results/*.txt | sort
