#!/usr/bin/env bash
# Phase 0 hardware inventory (spec section 100).
# Run this ON YOUR MAC. It only READS system info; it changes nothing.
# Paste the output back so local-model selection can be grounded in reality
# instead of guesses.
set -euo pipefail

echo "=================================================="
echo " bugbounty_ai :: Phase 0 hardware inventory"
echo " date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "=================================================="

echo
echo "## macOS host"
if command -v system_profiler >/dev/null 2>&1; then
  system_profiler SPHardwareDataType 2>/dev/null || true
else
  echo "(system_profiler not found -- are you on macOS?)"
fi

echo
echo "### memory (bytes)"
sysctl -n hw.memsize 2>/dev/null || echo "(hw.memsize unavailable)"

echo
echo "### OS version"
sw_vers 2>/dev/null || echo "(sw_vers unavailable)"

echo
echo "### disk (root)"
df -h / 2>/dev/null || true

echo
echo "### CPU / cores"
sysctl -n machdep.cpu.brand_string 2>/dev/null || true
echo "physical cores: $(sysctl -n hw.physicalcpu 2>/dev/null || echo '?')"
echo "logical cores:  $(sysctl -n hw.logicalcpu 2>/dev/null || echo '?')"

echo
echo "=================================================="
echo " Inside the Kali VM run, and paste back:"
echo "   uname -m ; lscpu ; free -h ; df -h"
echo " In VMware Fusion note the VM's CPU / RAM / disk allocation."
echo "=================================================="
