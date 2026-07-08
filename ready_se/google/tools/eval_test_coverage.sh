#!/usr/bin/env bash
#
# eval_test_coverage.sh
# Automates local test coverage calculation for ready_se (KeyMint & Weaver)
# using in-tree Android tools.
#
set -e

# Ensure we are at the root of the Android workspace
if [ -z "$ANDROID_BUILD_TOP" ]; then
    echo "Error: ANDROID_BUILD_TOP not set."
    echo "Please run 'source build/envsetup.sh && lunch <target>' first."
    exit 1
fi
cd "$ANDROID_BUILD_TOP"

# -----------------------------------------------------------------------------
# Configuration & Argument Parsing
# -----------------------------------------------------------------------------
FORMAT="${FORMAT:-html}"
while [[ "$#" -gt 0 ]]; do
    case $1 in
        --format)
            FORMAT="$2"
            shift 2
            ;;
        *)
            echo "Unknown parameter: $1."
            echo "Supported options: --format <html|xml|csv|all>"
            exit 1
            ;;
    esac
done

SRC_ROOT="$ANDROID_BUILD_TOP/external/libese/ready_se/google"
ANDROID_OUT_DIR="${OUT_DIR:-out}"
ANDROID_TESTCASES_DIR="$ANDROID_OUT_DIR/host/linux-x86/testcases"
COVERAGE_OUT_DIR="$ANDROID_OUT_DIR/ready_se"

TEST_TARGET="keymint_applet_tests"
TEST_JAR="$ANDROID_TESTCASES_DIR/$TEST_TARGET/$TEST_TARGET.jar"
JACOCO_AGENT="$ANDROID_OUT_DIR/host/linux-x86/framework/jacocoagent.jar"
JACOCO_CLI="$ANDROID_OUT_DIR/host/linux-x86/framework/jacoco-cli.jar"

# EXEC_FILE: Stores raw executable dumped by JaCoCo agent on JVM exit.
# This file is read later by jacoco-cli to map probe hits to line numbers.
EXEC_FILE="$COVERAGE_OUT_DIR/jacoco.exec"
FILTERED_CLASSES_DIR="$COVERAGE_OUT_DIR/filtered_classes"
REPORT_DIR="$COVERAGE_OUT_DIR/coverage_report"

echo "=== 1. Building test targets and JaCoCo tools ==="
if ! build/soong/soong_ui.bash --make-mode \
    "$TEST_TARGET" jacocoagent jacoco-cli; then
    echo ""
    echo "===================================================================="
    echo "BUILD FAILURE"
    echo "===================================================================="
    echo "If the build failed because '$TEST_TARGET' was not found, and you"
    echo "are developing on a public AOSP branch, please verify that you have"
    echo "configured simulator prebuilts following the instructions in:"
    echo "  $SRC_ROOT/strongbox_cf_ci/README.md"
    echo "===================================================================="
    exit 1
fi

echo "=== 2. Dynamically discovering test classes ==="
# Exclude abstract Base test classes from command-line invocation to prevent
# JUnit from throwing 'No runnable methods' errors. Inherited helper methods
# from base classes are still executed and recorded without loss of coverage.
TEST_CLASSES=$(jar tf "$TEST_JAR" \
    | grep -E 'Test\.class$' \
    | grep -E 'com/android/(javacard|weaver)' \
    | grep -vE 'Base.*Test\.class$' \
    | sed 's/\.class$//; s/\//./g')

echo "Found runnable test classes:"
echo "$TEST_CLASSES" | sed 's/^/  - /'

echo "=== 3. Extracting applet classes for report filtering ==="
rm -rf "$FILTERED_CLASSES_DIR"
# Only extract com/android/javacard/* and com/android/weaver/* to filter out
# test framework & simulator noise. Use -x to ignore test classes.
unzip -q -o "$TEST_JAR" \
    'com/android/javacard/*' \
    'com/android/weaver/*' \
    -x '*Test.class' '*Test$*.class' \
    -d "$FILTERED_CLASSES_DIR" || true

echo "=== 4. Running host JUnit tests with JaCoCo instrumentation ==="
rm -f "$EXEC_FILE"

# Scope instrumentation to com.android.javacard.* and com.android.weaver.*
# Use output=file,dumponexit=true to reliably flush EXEC_FILE on JVM exit.
JACOCO_OPTS="destfile=$EXEC_FILE"
JACOCO_OPTS="$JACOCO_OPTS,includes=com.android.javacard.*:com.android.weaver.*"
JACOCO_OPTS="$JACOCO_OPTS,output=file,dumponexit=true"

java -javaagent:"$JACOCO_AGENT=$JACOCO_OPTS" \
  -cp "$TEST_JAR" \
  org.junit.runner.JUnitCore \
  $TEST_CLASSES

echo "=== 5. Dynamically discovering source directories ==="
# Why needed: JaCoCo requires original .java source code to render line-by-line
# red/green highlighting in reports. Because ready_se is modularized into many
# sub-libraries, we dynamically locate all 'src' folders.
SOURCE_ARGS=""
for dir in $(find "$SRC_ROOT" -name "src" -type d); do
    SOURCE_ARGS="$SOURCE_ARGS --sourcefiles $dir"
done

echo "=== 6. Generating $FORMAT coverage report ==="
rm -rf "$REPORT_DIR"
mkdir -p "$REPORT_DIR"

case "$FORMAT" in
    html)
        REPORT_FLAGS="--html $REPORT_DIR/html"
        ;;
    xml)
        REPORT_FLAGS="--xml $REPORT_DIR/report.xml"
        ;;
    csv)
        REPORT_FLAGS="--csv $REPORT_DIR/report.csv"
        ;;
    all)
        REPORT_FLAGS="--html $REPORT_DIR/html"
        REPORT_FLAGS="$REPORT_FLAGS --xml $REPORT_DIR/report.xml"
        REPORT_FLAGS="$REPORT_FLAGS --csv $REPORT_DIR/report.csv"
        ;;
    *)
        echo "Error: unsupported format '$FORMAT'. Use html, xml, csv, or all."
        exit 1
        ;;
esac

# shellcheck disable=SC2086 # want word splitting on SOURCE_ARGS & REPORT_FLAGS
java -jar "$JACOCO_CLI" report "$EXEC_FILE" \
  --classfiles "$FILTERED_CLASSES_DIR" \
  $SOURCE_ARGS \
  $REPORT_FLAGS

echo "=== SUCCESS! Report(s) generated in: $REPORT_DIR ==="
