#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run specific failing tests to debug them."""
import sys
sys.path.insert(0, '.')

import tests.test_ci_and_packaging as test_module
import unittest

suite = unittest.TestSuite()
suite.addTest(__import__('tests.test_ci_and_packaging', fromlist=['TestSmartwanMakefile']).TestSmartwanMakefile('test_dependency_names_verified'))
runner = unittest.TextTestRunner(verbosity=2)
result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([
    __import__('tests.test_ci_and_packaging', fromlist=['TestSmartwanMakefile']).TestSmartwanMakefile('test_dependency_names_verified')
]))
print('Tests run:', 1, 'Failures:', len(result.failures), 'Errors:', len(result.errors))
for f in result.failures:
    print('FAIL:', f[0])
    print(f[1])
for e in result.errors:
    print('ERROR:', e[0])
    print(e[1])
