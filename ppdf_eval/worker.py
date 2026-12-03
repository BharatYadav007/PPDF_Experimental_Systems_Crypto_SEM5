"""One clean interpreter per experiment; stdout is a single JSON result."""
import json
import sys
from .benchmark import execute_job

if __name__ == '__main__':
    print(json.dumps(execute_job(json.load(sys.stdin))))
