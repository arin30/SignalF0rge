import pytest

from signalf0rge.rules import load_rules


@pytest.mark.parametrize("document", ["[]", "false", "0", '""'])
def test_falsey_non_mapping_rules_documents_are_rejected(tmp_path, document):
    path = tmp_path / "rules.yml"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(ValueError, match="top-level mapping"):
        load_rules(path)


@pytest.mark.parametrize("document", ["", "# empty config\n", "null", "{}", "rules: []"])
def test_empty_rules_documents_remain_supported(tmp_path, document):
    path = tmp_path / "rules.yml"
    path.write_text(document, encoding="utf-8")
    assert load_rules(path) == []
