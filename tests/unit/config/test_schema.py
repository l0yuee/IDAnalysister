from idanalysister.config.schema import build_from_config
from idanalysister.conventions.templates import FASTCALL


def test_convention_by_name():
    convention, num_args, arg_types = build_from_config(
        {"convention": "fastcall", "num_args": 2, "arg_types": {"1": {"type": "c_string"}}}
    )
    assert convention is FASTCALL and num_args == 2 and set(arg_types) == {1}


def test_null_means_unspecified():
    # What `convention:` with nothing after it loads as, in YAML or JSON.
    assert build_from_config({"convention": None, "num_args": 1, "arg_types": None}) == (None, 1, {})
    assert build_from_config({}) == (None, None, {})
