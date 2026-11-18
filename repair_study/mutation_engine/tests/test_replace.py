import unittest

from repair_study.mutation_engine.replace import compose_identifier, replace_names, token_count


class ReplaceTest(unittest.TestCase):
    def test_replaces_name_tokens_only(self):
        source = b'def _write_image(existing_pdf):\n    """_write_image stays"""\n    return existing_pdf\n'
        updated = replace_names(source, {"_write_image": "_write_ricin", "existing_pdf": "existing_gizmo"})
        self.assertIn(b"def _write_ricin(existing_gizmo):", updated)
        self.assertIn(b'"""_write_image stays"""', updated)
        self.assertIn(b"return existing_gizmo", updated)
        self.assertNotIn(b"def _write_image", updated)

    def test_preserves_crlf_and_missing_final_newline(self):
        source = b"value = _DictBase\r\nvalue = _DictBase"
        updated = replace_names(source, {"_DictBase": "_DictRicin"})
        self.assertEqual(updated, b"value = _DictRicin\r\nvalue = _DictRicin")

    def test_compose_matches_contract_examples(self):
        self.assertEqual(compose_identifier("_load_pdf_ref", "ricin"), "_load_ricin_ref")
        self.assertEqual(compose_identifier("_load_pdf_ref", "gizmo"), "_load_gizmo_ref")
        self.assertEqual(token_count("_load_ricin_ref"), token_count("_load_gizmo_ref"))
        self.assertEqual(compose_identifier("_DictBase", "ricin"), "_DictRicin")


if __name__ == "__main__":
    unittest.main()
