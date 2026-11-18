import copy
import json
import unittest

from repair_study.adapter.model import (
    InstrumentedOpenRouterModel,
    _project_user_observation_messages,
)


def _tool_call(call_id="call-1", command="pwd"):
    return {
        "type": "function",
        "id": call_id,
        "function": {
            "name": "bash",
            "arguments": json.dumps({"command": command}, separators=(",", ":")),
        },
    }


def _history():
    return [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "diagnose"},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [_tool_call()],
            "extra": {"actions": [{"command": "pwd", "tool_call_id": "call-1"}]},
        },
        {
            "role": "tool",
            "tool_call_id": "call-1",
            "content": "<returncode>0</returncode>\n<output>\n/src\n</output>",
            "extra": {"raw_output": "/src\n"},
        },
    ]


def _model(profile):
    return InstrumentedOpenRouterModel(
        exchange_log_path="/nonexistent/exchanges.jsonl",
        model_name="test/model",
        observation_serialization=profile,
    )


class UserObservationProjectionTest(unittest.TestCase):
    def test_observation_bytes_and_roles(self):
        original = _history()
        before = copy.deepcopy(original)
        projected = _project_user_observation_messages(original)

        self.assertEqual(original, before)  # input history is untouched
        self.assertEqual([m["role"] for m in projected], ["system", "user", "assistant", "user"])
        self.assertEqual(projected[3]["content"], before[3]["content"])
        self.assertNotIn("tool_call_id", projected[3])
        self.assertNotIn("tool_calls", projected[2])
        self.assertEqual(json.loads(projected[2]["content"]), before[2]["tool_calls"])

    def test_existing_assistant_text_is_preserved(self):
        messages = _history()
        messages[2]["content"] = "I will inspect the repository."
        projected = _project_user_observation_messages(messages)
        prefix, tool_call_text = projected[2]["content"].split("\n", 1)
        self.assertEqual(prefix, messages[2]["content"])
        self.assertEqual(json.loads(tool_call_text), messages[2]["tool_calls"])

    def test_content_blocks_are_preserved(self):
        messages = _history()
        messages[2]["content"] = [{"type": "text", "text": "inspect"}]
        projected = _project_user_observation_messages(messages)
        self.assertEqual(projected[2]["content"][0], {"type": "text", "text": "inspect"})
        self.assertEqual(projected[2]["content"][1]["type"], "text")
        self.assertEqual(json.loads(projected[2]["content"][1]["text"]), messages[2]["tool_calls"])

    def test_multiple_calls_have_no_outstanding_tool_metadata(self):
        messages = _history()
        messages[2]["tool_calls"].append(_tool_call("call-2", "ls"))
        messages.append({
            "role": "tool",
            "tool_call_id": "call-2",
            "content": "<returncode>0</returncode>\n<output>\nfile.py\n</output>",
        })
        projected = _project_user_observation_messages(messages)
        self.assertEqual([m["role"] for m in projected[3:]], ["user", "user"])
        self.assertEqual(projected[4]["content"], messages[4]["content"])
        self.assertTrue(all("tool_call_id" not in m for m in projected))
        self.assertTrue(all("tool_calls" not in m for m in projected))

    def test_projection_is_deterministic(self):
        messages = _history()
        self.assertEqual(
            _project_user_observation_messages(messages),
            _project_user_observation_messages(messages),
        )


class ModelSerializationProfileTest(unittest.TestCase):
    def test_native_profile_preserves_standard_tool_history(self):
        prepared = _model("native_tool_v1")._prepare_messages_for_api(_history())
        self.assertEqual(prepared[2]["tool_calls"], _history()[2]["tool_calls"])
        self.assertEqual(prepared[3]["role"], "tool")
        self.assertEqual(prepared[3]["tool_call_id"], "call-1")
        self.assertTrue(all("extra" not in message for message in prepared))

    def test_user_profile_is_used_by_api_preparation(self):
        prepared = _model("user_observation_v1")._prepare_messages_for_api(_history())
        self.assertEqual(prepared[3]["role"], "user")
        self.assertNotIn("tool_call_id", prepared[3])
        self.assertNotIn("tool_calls", prepared[2])
        self.assertTrue(all("extra" not in message for message in prepared))

    def test_profile_is_recorded_in_model_artifacts(self):
        model = _model("user_observation_v1")
        self.assertEqual(model.study_summary()["observation_serialization"], "user_observation_v1")
        serialized = model.serialize()
        self.assertEqual(
            serialized["info"]["config"]["model"]["observation_serialization"],
            "user_observation_v1",
        )

    def test_unknown_profile_fails_closed(self):
        with self.assertRaises(ValueError):
            _model("invalid")


if __name__ == "__main__":
    unittest.main()
