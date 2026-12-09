import json
import math
import unittest

from ml.features import FEATURE_NAMES, extract_url_features
from ml.train_model import (
    _evaluate_predictions,
    _stratified_train_test_split,
    _to_phishing_targets,
)


class URLFeatureExtractionTests(unittest.TestCase):
    def test_feature_vector_shape_and_finite_values_for_edge_urls(self):
        urls = [
            '',
            'example.com/login',
            'https://[2001:db8::1]:8443/login?next=https://example.org',
            'https://example.com:invalid/',
        ]

        for url in urls:
            with self.subTest(url=url):
                features = extract_url_features(url)
                self.assertEqual(len(features), len(FEATURE_NAMES))
                self.assertTrue(all(math.isfinite(value) for value in features))

    def test_ip_redirect_and_nonstandard_port_features_keep_their_positions(self):
        features = extract_url_features(
            'https://[2001:db8::1]:8443/login?next=https://example.org'
        )

        self.assertEqual(features[FEATURE_NAMES.index('is_https')], 1.0)
        self.assertEqual(features[FEATURE_NAMES.index('has_ip_address')], 1.0)
        self.assertEqual(features[FEATURE_NAMES.index('path_keyword_count')], 1.0)
        self.assertEqual(features[FEATURE_NAMES.index('has_double_slash_redirect')], 1.0)
        self.assertEqual(features[FEATURE_NAMES.index('has_non_standard_port')], 1.0)


class ModelEvaluationTests(unittest.TestCase):
    def test_evaluation_reports_threshold_and_probability_metrics(self):
        metrics = _evaluate_predictions(
            [0, 0, 1, 1],
            [0, 1, 1, 0],
            [0.1, 0.8, 0.9, 0.2],
        )

        self.assertEqual(metrics['accuracy'], 0.5)
        self.assertEqual(metrics['precision'], 0.5)
        self.assertEqual(metrics['recall'], 0.5)
        self.assertEqual(metrics['f1_score'], 0.5)
        self.assertEqual(metrics['confusion_matrix'], [[1, 1], [1, 1]])
        self.assertEqual(metrics['specificity'], 0.5)
        self.assertEqual(metrics['roc_auc'], 0.75)
        self.assertEqual(metrics['pr_auc'], 0.8333)
        self.assertIn('legitimate', metrics['classification_report'])
        self.assertIn('phishing', metrics['classification_report'])
        json.dumps(metrics)

    def test_evaluation_rejects_single_class_targets(self):
        for target in ([0, 0], [1, 1]):
            with self.subTest(target=target):
                with self.assertRaisesRegex(ValueError, 'must contain both classes'):
                    _evaluate_predictions(target, target, [0.1, 0.2])

    def test_evaluation_handles_zero_division_when_no_phishing_is_predicted(self):
        metrics = _evaluate_predictions(
            [0, 0, 1, 1],
            [0, 0, 0, 0],
            [0.1, 0.2, 0.3, 0.4],
        )

        self.assertEqual(metrics['precision'], 0.0)
        self.assertEqual(metrics['recall'], 0.0)
        self.assertEqual(metrics['f1_score'], 0.0)
        self.assertEqual(metrics['specificity'], 1.0)
        self.assertEqual(metrics['classification_report']['phishing']['precision'], 0.0)

    def test_training_target_rejects_invalid_dataset_labels(self):
        with self.assertRaisesRegex(ValueError, 'only 0 and 1'):
            _to_phishing_targets([0, 2])

    def test_training_split_rejects_single_class_or_insufficient_data(self):
        with self.assertRaisesRegex(ValueError, 'must contain both classes'):
            _stratified_train_test_split([[0], [1]], [0, 0])

        with self.assertRaisesRegex(ValueError, 'too small'):
            _stratified_train_test_split(
                [[0], [1], [2], [3]],
                [0, 0, 1, 1],
            )

        with self.assertRaisesRegex(ValueError, 'too small'):
            _stratified_train_test_split(
                [[0], [1], [2], [3], [4], [5]],
                [0, 0, 0, 0, 0, 1],
            )
