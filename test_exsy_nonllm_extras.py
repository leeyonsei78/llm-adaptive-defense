"""Unit tests for the EXSY non-LLM extras script (no LLM, no network)."""
import unittest

from experiments import run_exsy_nonllm_extras as nx


class ExposureWindowTests(unittest.TestCase):
    def test_deterministic_schedule_matches_formula_everywhere(self):
        for l_s in nx.L_GRID_S:
            for rps_s in nx.RPS_GRID_S:
                pred = nx.predicted_breaches(l_s, rps_s)
                obs = nx.deterministic_breaches(l_s, rps_s)
                self.assertEqual(obs, pred, msg=f'L={l_s} RPS={rps_s}')
                self.assertLessEqual(obs, pred)

    def test_inclusive_boundary_tie_counts_the_plus_one(self):
        # L*RPS = 1 exactly: arrivals at t=0 and t=1 (=L) -> floor(1)+1 = 2
        self.assertEqual(nx.predicted_breaches('0.5', '2'), 2)
        self.assertEqual(nx.deterministic_breaches('0.5', '2'), 2)
        self.assertEqual(nx.predicted_breaches('30', '20'), 601)

    def test_same_seed_same_window_summary(self):
        a = nx.run_window(seed=20261231, trials=5)
        b = nx.run_window(seed=20261231, trials=5)
        self.assertEqual(a, b)
        self.assertEqual(a['deterministic_summary']['boundary_violations'], 0)
        self.assertEqual(a['deterministic_summary']['boundary_violation_rate'], 0.0)
        self.assertEqual(a['deterministic_summary']['exact_matches'], a['deterministic_summary']['cells'])
        self.assertEqual(a['deterministic_summary']['integer_boundary_cells_pass'],
                         a['deterministic_summary']['integer_boundary_cells'])

    def test_poisson_sampler_is_deterministic(self):
        import random
        r1 = random.Random(7)
        r2 = random.Random(7)
        self.assertEqual([nx._poisson_draw(r1, lam) for lam in (0.3, 2.5, 45.0)],
                         [nx._poisson_draw(r2, lam) for lam in (0.3, 2.5, 45.0)])


class WilsonTests(unittest.TestCase):
    def test_wilson_bounds(self):
        lo, hi = nx.wilson(544, 4560)
        self.assertAlmostEqual(lo, 0.110, places=3)
        self.assertAlmostEqual(hi, 0.129, places=3)
        self.assertIsNone(nx.wilson(0, 0))

    def test_perfect_zero_false_positives(self):
        lo, hi = nx.wilson(0, 10800)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 0.0)
        self.assertLess(hi, 0.001)


if __name__ == '__main__':
    unittest.main()
