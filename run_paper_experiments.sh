#!/usr/bin/env bash

set -euo pipefail

# Run from the repository directory
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Experimental output and cryptographic calibration
BASE="results/paper_experiments_mutual_auth"
COSTS="results/phase2_mutual_auth/summary.csv"

MODE="${1:-help}"


# ============================================================
# Help
# ============================================================

show_help() {
    echo "PQSess-IoMT Experiment Runner"
    echo
    echo "Usage:"
    echo "  bash run_paper_experiments.sh MODE"
    echo
    echo "Available modes:"
    echo "  main          Main authentication experiment"
    echo "  sensitivity   Alert sensitivity experiment"
    echo "  false-alert   False-alert probability experiment"
    echo "  scalability   Extended gateway scalability"
    echo "  all           Run all experiments"
    echo "  help          Show this message"
}


# ============================================================
# Verify cryptographic calibration
# ============================================================

check_calibration() {

    if [[ ! -f "$COSTS" ]]; then
        echo "ERROR: Cryptographic calibration not found."
        echo
        echo "Expected file:"
        echo "  $COSTS"
        echo
        echo "Run the Phase 2 benchmark first:"
        echo
        echo "python -m pqc_iomt.phase2 \\"
        echo "  --repeats 100 \\"
        echo "  --warmup 3 \\"
        echo "  --output results/phase2_mutual_auth"
        echo

        exit 1
    fi
}


# ============================================================
# Main authentication experiment
# ============================================================

run_main() {

    echo "=== MAIN AUTHENTICATION EXPERIMENT ==="

    python -m pqc_iomt.phase12 \
      --devices 100 500 \
      --repeats 100 \
      --sessions 20 \
      --interval 5 \
      --workers 4 8 16 \
      --sensitivity 0.8 \
      --false-alert-rate 0.02 \
      --attack-rate 0.15 \
      --lifetime 120 \
      --max-renewals 8 \
      --max-age 60 \
      --summary-csv "$COSTS" \
      --protocol-checks \
      --output "$BASE/main"
}


# ============================================================
# Alert sensitivity experiment
# ============================================================

run_sensitivity() {

    echo "=== ALERT SENSITIVITY EXPERIMENT ==="

    for SENS in 0.6 0.7 0.8 0.9; do

        echo "Sensitivity: $SENS"

        python -m pqc_iomt.phase12 \
          --devices 500 \
          --repeats 30 \
          --sessions 20 \
          --interval 5 \
          --workers 8 \
          --sensitivity "$SENS" \
          --false-alert-rate 0.02 \
          --attack-rate 0.15 \
          --lifetime 120 \
          --max-renewals 8 \
          --max-age 60 \
          --summary-csv "$COSTS" \
          --output "$BASE/sensitivity_$SENS"

    done
}


# ============================================================
# False-alert probability experiment
# ============================================================

run_false_alert() {

    echo "=== FALSE-ALERT PROBABILITY EXPERIMENT ==="

    for FAR in 0.00 0.02 0.05 0.10; do

        echo "False-alert probability: $FAR"

        python -m pqc_iomt.phase12 \
          --devices 500 \
          --repeats 30 \
          --sessions 20 \
          --interval 5 \
          --workers 8 \
          --sensitivity 0.8 \
          --false-alert-rate "$FAR" \
          --attack-rate 0.15 \
          --lifetime 120 \
          --max-renewals 8 \
          --max-age 60 \
          --summary-csv "$COSTS" \
          --output "$BASE/false_alert_$FAR"

    done
}


# ============================================================
# Extended scalability experiment
# ============================================================

run_scalability() {

    echo "=== EXTENDED GATEWAY SCALABILITY ==="

    for DEVICES in 750 1000; do

        echo "Devices: $DEVICES"

        python -m pqc_iomt.phase12 \
          --devices "$DEVICES" \
          --repeats 30 \
          --sessions 20 \
          --interval 5 \
          --workers 4 8 16 \
          --sensitivity 0.8 \
          --false-alert-rate 0.02 \
          --attack-rate 0.15 \
          --lifetime 120 \
          --max-renewals 8 \
          --max-age 60 \
          --summary-csv "$COSTS" \
          --output "$BASE/scalability_$DEVICES"

    done
}


# ============================================================
# Select experiment
# ============================================================

case "$MODE" in

    help|--help|-h)
        show_help
        exit 0
        ;;

    main|sensitivity|false-alert|scalability|all)
        check_calibration
        mkdir -p "$BASE"
        ;;

    *)
        echo "ERROR: Unknown mode '$MODE'"
        echo
        show_help
        exit 1
        ;;

esac


# ============================================================
# Execute selected experiment
# ============================================================

case "$MODE" in

    main)
        run_main
        ;;

    sensitivity)
        run_sensitivity
        ;;

    false-alert)
        run_false_alert
        ;;

    scalability)
        run_scalability
        ;;

    all)
        run_main
        run_sensitivity
        run_false_alert
        run_scalability
        ;;

esac

echo
echo "Selected experiment completed successfully."
