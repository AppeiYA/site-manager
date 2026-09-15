"""
run_tests.py
------------
Automated test runner script for Site Monitor.
Executes pytest across the test suite and verifies all APIs, database calls,
PDF generation, and error handling.

Usage:
    python run_tests.py
"""

import os
import sys
import pytest

def main():
    os.environ.setdefault("DATABASE_URL", "sqlite:///data/monitor.db")
    print("🧪 Running Site Monitor Automated Test Suite...\n")
    retcode = pytest.main(["-v", "tests/"])
    if retcode == 0:
        print("\n✅ All tests passed successfully!")
    else:
        print(f"\n❌ Test suite failed with code {retcode}")
    sys.exit(retcode)

if __name__ == "__main__":
    main()
