#!/usr/bin/env python3

import os, sys
import tempfile
import json
import jq
from datetime import datetime, timezone, timedelta

import argparse
import pem
import ssl

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('pemfile', nargs='?', type=argparse.FileType('rb'), default=sys.stdin.buffer)
    group_strip = parser.add_mutually_exclusive_group()
    group_strip.add_argument('--strip-last-cert', help='strip last cert', action='store_true')
    group_json = parser.add_mutually_exclusive_group()
    group_json.add_argument('--cn', help='show CN (subject.commonNames)', action='store_true')
    group_json.add_argument('--exp', help='show expiration (notAfter)', action='store_true')
    args = parser.parse_args()
    script = []

    try:
        pems = pem.parse(args.pemfile.read())
    except Exception as e:
        print(f"Error decoding pem: {e}\n", file=sys.stderr)
        sys.exit(1)

    if args.strip_last_cert:
        if len(pems)>1:
            for p in pems[:-1]:
                print(p)
        else:
            for p in pems:
                print(p)
        sys.exit(0)

    if args.cn:
        script.append('"subject": {"commonName": .subject.commonName}')

    if args.exp:
        script.append('"notAfter": .notAfter')

    script = f"{{ {','.join(script)} }}" if len(script)>0 else None

    print(output(pems, script))

def decode(pem_obj):
    f = tempfile.NamedTemporaryFile(mode='w', delete=False)
    f_name = f.name
    f.write(pem_obj.as_text())
    f.close()

    cert = None
    try:
        cert = ssl._ssl._test_decode_cert(f_name)
    except Exception as e:
        print(f"Error decoding certificate: {e}\n", file=sys.stderr)
    finally:
        try:
            os.unlink(f_name)
        except OSError as e:
            print(f"Error removing temporary file {f_name}: {e}", file=sys.stderr)

    if cert is None:
        return None

    # remap array mess in subject and issuer into dicts
    for item in ['subject', 'issuer']:
        if item in cert:
            item_dict = {}
            for s in cert[item]:
                for i in s:
                    if i[0] not in item_dict:
                        item_dict[i[0]] = []
                    item_dict[i[0]].append(i[1])
            # collapse single item arrays into scalars
            for k,v in item_dict.items():
                if len(v) == 1:
                    item_dict[k] = v[0]
            cert[item] = item_dict

    # remap array mess in subjectAltName into a dict
    if 'subjectAltName' in cert:
        item = 'subjectAltName'
        san_dict = {}
        for i in cert[item]:
            if i[0] not in san_dict:
                san_dict[i[0]] = []
            san_dict[i[0]].append(i[1])
        cert[item] = san_dict

    # Add human-readable time until expiration
    if 'notAfter' in cert:
        not_after_str = cert['notAfter']
        try:
            # Assuming format like 'Sep 18 12:00:00 2024 GMT'
            # Parse and make timezone-aware (UTC)
            not_after_dt = datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y GMT').replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            delta = not_after_dt - now

            if delta.total_seconds() < 0:
                # Calculate absolute difference for past expiration
                past_delta = -delta
                days = past_delta.days
                hours = past_delta.seconds // 3600
                minutes = (past_delta.seconds % 3600) // 60
                cert['expiresIn'] = f"Expired {days}d {hours}h {minutes}m ago"
            else:
                days = delta.days
                hours = delta.seconds // 3600
                minutes = (delta.seconds % 3600) // 60
                cert['expiresIn'] = f"{days}d {hours}h {minutes}m"
        except ValueError:
            cert['expiresIn'] = "Invalid date format"
        except Exception as e:
             cert['expiresIn'] = f"Error calculating expiry: {e}"

    return cert

def output(pems, script=None):
    res = []
    for p in pems:
        cert = decode(p)
        if cert:
            if script:
                try:
                    filtered_cert = jq.first(script, value=cert)
                    if filtered_cert is not None:
                         res.append(filtered_cert)
                except Exception as e:
                    print(f"jq filter error: {e}", file=sys.stderr)
                    res.append({"error": "jq filter failed", "details": str(e)})
            else:
                res.append(cert)
    if not res:
        return json.dumps([], indent=2)

    return json.dumps(res, indent=2)

if __name__ == "__main__":
    main()

# vim: sw=4:expandtab
