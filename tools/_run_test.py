#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run specific failing tests and capture output."""

import sys
import traceback

sys.path.insert(0, '.')

import tests.test_ci_and_packaging as test_module
import unittest

# Run specific test
loader = unittest.TestLoader()
suite = unittest.TestSuite()
suite.addTest(test_module.TestSmartwanMakefile('test_dependency_names_verified'))

runner = unittest.TextTestRunner(verbosity=2, stream=sys.stdout)
result = runner.run(unittest.TestSuite([test_module.TestSmartwanMakefile('test_dependency_names_verified')]))

print(f'\nTests run: {result.testsRun}')
print(f'Failures: {len(result.failures)}')
print(f'Errors: {len(result.errors)}')

for test, trace in result.failures:
    print(f'FAIL: {test}')
    print(trace)
for test, trace in result.errors:
    print(f'ERROR: {test}')
    print(trace)
