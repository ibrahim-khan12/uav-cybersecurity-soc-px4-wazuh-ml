#!/usr/bin/env bash
# Packaging-time launcher for the documented existing PX4 installation.
# Reproduces the launch configuration; it is not an original exported guest file.
set -euo pipefail
cd "${PX4_PROJECT:-$HOME/PX4-Autopilot}"
export PX4_GZ_SIM_RENDER_ENGINE=ogre
export HEADLESS="${HEADLESS:-1}"
exec make -j1 px4_sitl gz_x500
