from cti_mcp.sources.mitre_attack import _record


def test_record_extracts_mitre_external_id_and_url():
    obj = {
        "id": "attack-pattern--example",
        "name": "Example Technique",
        "description": "A test record",
        "external_references": [
            {
                "source_name": "mitre-attack",
                "external_id": "T9999",
                "url": "https://attack.mitre.org/techniques/T9999/",
            }
        ],
    }
    record = _record(obj)
    assert record["external_id"] == "T9999"
    assert record["url"].endswith("/T9999/")
    assert record["name"] == "Example Technique"


def test_record_marks_revoked_and_deprecated():
    record = _record({"id": "x", "revoked": True, "x_mitre_deprecated": True})
    assert record["revoked"] is True
    assert record["deprecated"] is True
