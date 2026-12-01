#!/usr/bin/env bash
# Saved wrapper of the bounded local command recorded in the experiment.
# This file was assembled for submission and was not itself the executed file.
set -euo pipefail
exec sudo timeout --signal=INT 8s hping3 --flood --udp -p 14550 127.0.0.1
