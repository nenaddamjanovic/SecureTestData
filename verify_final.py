"""Pokreće regresiju funkcija i bezbednosnih kontrola, bez dugih evaluacionih eksperimenata."""

import unittest

# Postojeće testove ne menjamo; biramo proveru pipeline-a, biblioteka i web kontrola.
TARGETS = [
    'test_security', 'test_pipeline', 'test_web', 'test_advanced', 'test_key_protection',
    'test_completion.GenericTests',
    'test_completion.CompleteWebTests.test_lab_all_domains_ff1_and_strict_validate_and_recover',
    'test_completion.CompleteWebTests.test_tester_cannot_start_jobs_lab_or_recover',
    'test_completion.CompleteWebTests.test_unknown_job_paths_and_invalid_selections_rejected',
    'test_completion.CompleteWebTests.test_locked_key_blocks_lab_and_evaluation_start',
    'test_completion.CompleteWebTests.test_evaluation_launch_passes_key_via_pipe_not_arguments_and_prevents_duplicates',
    'test_final_requirements',
]

if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromNames(TARGETS)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
