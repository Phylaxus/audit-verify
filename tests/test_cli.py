import json

from audit_verify.cli import EXIT_FAILED, EXIT_INPUT, EXIT_OK, main


def test_verified_bundle_exits_zero(bundle, keys, capsys):
    code = main([str(bundle.path), "--log-key", keys["log_public_key"], "--require-witness"])

    assert code == EXIT_OK
    assert capsys.readouterr().out.startswith(f"VERIFIED  {keys['origin']}")


def test_json_report(bundle, capsys):
    assert main([str(bundle.path), "--json"]) == EXIT_OK

    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert report["size"] == 11


def test_failed_check_exits_one_and_names_the_entry(bundle, capsys):
    bundle.edit_entry(3, lambda e: e.replace(b'"seq":3', b'"seq": 3'))

    assert main([str(bundle.path), "--json"]) == EXIT_FAILED

    result = json.loads(capsys.readouterr().out)
    assert result == {
        "ok": False,
        "error": "entry_not_canonical",
        "detail": "entry 3 is not in canonical form",
        "seq": 3,
    }


def test_unreadable_input_exits_two(tmp_path, capsys):
    assert main([str(tmp_path / "absent")]) == EXIT_INPUT
    assert "does not exist" in capsys.readouterr().err
