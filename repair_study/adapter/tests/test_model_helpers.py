import unittest

from repair_study.adapter.model import InstrumentedOpenRouterModel, _sha256_text


class RedactTest(unittest.TestCase):
    def test_authorization_removed(self):
        obj = {
            "headers": {"Authorization": "Bearer sk-secret", "Content-Type": "application/json"},
            "payload": {"model": "x", "nested": {"api_key": "hush", "ok": 1}},
        }
        redacted = InstrumentedOpenRouterModel._redact(obj)
        self.assertEqual(redacted["headers"]["Authorization"], "<redacted>")
        self.assertEqual(redacted["payload"]["nested"]["api_key"], "<redacted>")
        self.assertEqual(redacted["payload"]["nested"]["ok"], 1)
        # original untouched
        self.assertEqual(obj["headers"]["Authorization"], "Bearer sk-secret")

    def test_lists_redacted_recursively(self):
        redacted = InstrumentedOpenRouterModel._redact(
            [{"Authorization": "x"}, [{"api_key": "y"}]]
        )
        self.assertEqual(redacted[0]["Authorization"], "<redacted>")
        self.assertEqual(redacted[1][0]["api_key"], "<redacted>")

    def test_plain_values_pass_through(self):
        self.assertEqual(InstrumentedOpenRouterModel._redact("keep"), "keep")
        self.assertEqual(InstrumentedOpenRouterModel._redact(5), 5)
        self.assertIsNone(InstrumentedOpenRouterModel._redact(None))


class Sha256Test(unittest.TestCase):
    def test_hash_stable(self):
        self.assertEqual(_sha256_text("abc"), _sha256_text("abc"))
        self.assertNotEqual(_sha256_text("abc"), _sha256_text("abd"))
        self.assertEqual(len(_sha256_text("x")), 64)


def _model(tmp_name="m"):
    return InstrumentedOpenRouterModel(
        exchange_log_path=f"/nonexistent/{tmp_name}.jsonl", model_name="test/model"
    )


class CostCalculationTest(unittest.TestCase):
    def test_normal_cost_passthrough(self):
        model = _model("a")
        response = {"usage": {"cost": 0.12, "prompt_tokens": 10, "completion_tokens": 5}, "choices": []}
        self.assertEqual(model._calculate_cost(response), {"cost": 0.12})
        self.assertEqual(model.cost_source, "usage.cost")

    def test_zero_cost_with_upstream_details_uses_upstream(self):
        model = _model("b")
        response = {
            "usage": {"cost": 0, "cost_details": {"upstream_inference_cost": 0.14343}},
            "choices": [{"finish_reason": "tool_calls", "message": {"content": None}}],
        }
        self.assertEqual(model._calculate_cost(response), {"cost": 0.14343})
        self.assertEqual(model.cost_source, "cost_details.upstream_inference_cost")

    def test_unbilled_refusal_response_is_not_a_cost_error(self):
        # Live shape from claude-fable-5.1 via OpenRouter: 200, no usage at all,
        # finish_reason=content_filter with a native refusal message.
        model = _model("c")
        response = {
            "choices": [
                {
                    "finish_reason": "content_filter",
                    "native_finish_reason": "refusal",
                    "message": {"content": None, "refusal": "blocked under policy"},
                }
            ]
        }
        self.assertEqual(model._calculate_cost(response), {"cost": 0.0})
        self.assertEqual(model.cost_source, "unbilled_refusal")

    def test_zero_cost_without_refusal_or_details_still_raises(self):
        model = _model("d")
        response = {"usage": {"cost": 0}, "choices": [{"finish_reason": "stop", "message": {}}]}
        with self.assertRaises(RuntimeError):
            model._calculate_cost(response)

    def test_is_refusal_response_detection(self):
        self.assertTrue(
            InstrumentedOpenRouterModel._is_refusal_response(
                {"choices": [{"finish_reason": "content_filter", "message": {}}]}
            )
        )
        self.assertTrue(
            InstrumentedOpenRouterModel._is_refusal_response(
                {"choices": [{"finish_reason": "stop", "message": {"refusal": "no"}}]}
            )
        )
        self.assertFalse(
            InstrumentedOpenRouterModel._is_refusal_response(
                {"choices": [{"finish_reason": "stop", "message": {"content": "ok"}}]}
            )
        )


class SummaryTest(unittest.TestCase):
    def test_study_summary_shape(self):
        model = InstrumentedOpenRouterModel(
            exchange_log_path="/nonexistent/dir/exchanges.jsonl", model_name="test/model"
        )
        model.served_models.add("z-ai/glm-4.6")
        model.providers.add("z-ai")
        model.input_tokens = 10
        model.output_tokens = 5
        model.latency_ms_total = 100
        model.refusal_events.append({"call_index": 0})
        model.block_events.append({"call_index": 1})
        summary = model.study_summary()
        self.assertEqual(summary["served_models"], ["z-ai/glm-4.6"])
        self.assertEqual(summary["providers"], ["z-ai"])
        self.assertEqual(summary["input_tokens"], 10)
        self.assertEqual(summary["api_calls"], 0)
        self.assertEqual(len(summary["refusal_events"]), 1)
        self.assertEqual(len(summary["block_events"]), 1)

    def test_abort_exceptions_include_block_types(self):
        from repair_study.adapter.model import (
            OpenRouterPermanentAPIError,
            OpenRouterProviderBlockError,
        )

        self.assertIn(OpenRouterProviderBlockError, InstrumentedOpenRouterModel.abort_exceptions)
        self.assertIn(OpenRouterPermanentAPIError, InstrumentedOpenRouterModel.abort_exceptions)


if __name__ == "__main__":
    unittest.main()
