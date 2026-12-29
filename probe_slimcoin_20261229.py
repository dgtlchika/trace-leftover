#!/usr/bin/env python3
import sys
sys.path.insert(0, "/home/ubuntu/trace-leftover-work")
import trace_leftover
content = b"rpcuser=example\nrpcpassword=dummy-slimcoin-probe-value\n"
hits = trace_leftover.scan_bytes(content, "/home/example/.slimcoin/slimcoin.conf")
print([(h.pattern if hasattr(h, 'pattern') else h) for h in hits])
print("grep slimcoin in trace_leftover.py:", open("/home/ubuntu/trace-leftover-work/trace_leftover.py").read().count("slimcoin"))
