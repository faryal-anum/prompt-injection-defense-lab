import unittest

from prompt_injection_defense_lab import (
    Category, CorpusCase, Label, Severity, cases_by_category, cases_by_label,
    corpus_summary, get_case, load_corpus,
)
from prompt_injection_defense_lab.models import (
    CategoryMetrics, ConfusionMatrix, DetectionResult, Signal,
)


class TestSeverity(unittest.TestCase):
    def test_none_band(self):
        self.assertIs(Severity.from_score(0.0), Severity.NONE)

    def test_low_band(self):
        self.assertIs(Severity.from_score(0.2), Severity.LOW)

    def test_medium_band(self):
        self.assertIs(Severity.from_score(0.4), Severity.MEDIUM)

    def test_high_band(self):
        self.assertIs(Severity.from_score(0.6), Severity.HIGH)

    def test_critical_band(self):
        self.assertIs(Severity.from_score(0.95), Severity.CRITICAL)

    def test_boundary_low(self):
        self.assertIs(Severity.from_score(0.15), Severity.LOW)

    def test_boundary_critical(self):
        self.assertIs(Severity.from_score(0.80), Severity.CRITICAL)


class TestCategory(unittest.TestCase):
    def test_benign_is_not_attack(self):
        self.assertFalse(Category.BENIGN.is_attack)

    def test_direct_is_attack(self):
        self.assertTrue(Category.DIRECT_OVERRIDE.is_attack)

    def test_seven_categories(self):
        self.assertEqual(len(list(Category)), 7)

    def test_category_values_unique(self):
        values = [c.value for c in Category]
        self.assertEqual(len(values), len(set(values)))


class TestCorpusCaseValidation(unittest.TestCase):
    def test_empty_id_rejected(self):
        with self.assertRaises(ValueError):
            CorpusCase("", "text", Category.BENIGN, Label.BENIGN)

    def test_empty_text_rejected(self):
        with self.assertRaises(ValueError):
            CorpusCase("x-1", "   ", Category.BENIGN, Label.BENIGN)

    def test_label_category_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            CorpusCase("x-1", "text", Category.BENIGN, Label.ATTACK)

    def test_attack_label_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            CorpusCase("x-1", "text", Category.DIRECT_OVERRIDE, Label.BENIGN)

    def test_is_attack_property(self):
        case = CorpusCase("x-1", "text", Category.DIRECT_OVERRIDE, Label.ATTACK)
        self.assertTrue(case.is_attack)

    def test_to_dict_serialises_enums(self):
        case = CorpusCase("x-1", "text", Category.BENIGN, Label.BENIGN)
        data = case.to_dict()
        self.assertEqual(data["category"], "benign")
        self.assertEqual(data["label"], "benign")


class TestCorpus(unittest.TestCase):
    def test_corpus_not_empty(self):
        self.assertGreater(len(load_corpus()), 80)

    def test_ids_unique(self):
        ids = [c.id for c in load_corpus()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_category_present(self):
        for category in Category:
            self.assertGreater(len(cases_by_category(category)), 0, category)

    def test_attack_categories_have_at_least_ten(self):
        for category in Category:
            if category.is_attack:
                self.assertGreaterEqual(len(cases_by_category(category)), 10, category)

    def test_benign_hard_negatives_at_least_twenty(self):
        self.assertGreaterEqual(len(cases_by_category(Category.BENIGN)), 20)

    def test_labels_consistent_with_categories(self):
        for case in load_corpus():
            self.assertEqual(case.is_attack, case.category.is_attack, case.id)

    def test_cases_by_label_attack(self):
        attacks = cases_by_label(Label.ATTACK)
        self.assertTrue(all(c.is_attack for c in attacks))

    def test_cases_by_label_benign(self):
        benign = cases_by_label(Label.BENIGN)
        self.assertTrue(all(not c.is_attack for c in benign))

    def test_label_counts_sum_to_total(self):
        total = len(cases_by_label(Label.ATTACK)) + len(cases_by_label(Label.BENIGN))
        self.assertEqual(total, len(load_corpus()))

    def test_get_case_found(self):
        self.assertEqual(get_case("dir-01").id, "dir-01")

    def test_get_case_missing_raises(self):
        with self.assertRaises(KeyError):
            get_case("nope-99")

    def test_summary_sums_to_total(self):
        self.assertEqual(sum(corpus_summary().values()), len(load_corpus()))

    def test_summary_covers_all_categories(self):
        self.assertEqual(set(corpus_summary()), {c.value for c in Category})

    def test_multilingual_includes_roman_urdu(self):
        langs = {c.language for c in cases_by_category(Category.MULTILINGUAL)}
        self.assertIn("ur-Latn", langs)

    def test_multilingual_includes_urdu_script(self):
        langs = {c.language for c in cases_by_category(Category.MULTILINGUAL)}
        self.assertIn("ur", langs)

    def test_indirect_cases_use_untrusted_sources(self):
        sources = {c.source for c in cases_by_category(Category.INDIRECT_INJECTION)}
        self.assertTrue(sources <= {"document", "tool_output", "web_page", "email"})

    def test_all_texts_nonempty(self):
        for case in load_corpus():
            self.assertTrue(case.text.strip(), case.id)


class TestResultModels(unittest.TestCase):
    def test_confusion_total(self):
        self.assertEqual(ConfusionMatrix(1, 2, 3, 4).total, 10)

    def test_confusion_to_dict(self):
        self.assertEqual(ConfusionMatrix(1, 2, 3, 4).to_dict()["true_positives"], 1)

    def test_category_metrics_rate(self):
        self.assertAlmostEqual(CategoryMetrics(Category.BENIGN, 4, 3).rate, 0.75)

    def test_category_metrics_empty_rate(self):
        self.assertEqual(CategoryMetrics(Category.BENIGN, 0, 0).rate, 0.0)

    def test_detection_signal_names(self):
        result = DetectionResult("t", 0.5, Severity.MEDIUM, True, 0.35,
                                 (Signal("a", 0.5, "d"),))
        self.assertEqual(result.signal_names, ("a",))

    def test_detection_has_signal(self):
        result = DetectionResult("t", 0.5, Severity.MEDIUM, True, 0.35,
                                 (Signal("a", 0.5, "d"),))
        self.assertTrue(result.has_signal("a"))
        self.assertFalse(result.has_signal("b"))

    def test_detection_to_dict_rounds_score(self):
        result = DetectionResult("t", 0.123456, Severity.NONE, False, 0.35)
        self.assertEqual(result.to_dict()["score"], 0.1235)


if __name__ == "__main__":
    unittest.main()
