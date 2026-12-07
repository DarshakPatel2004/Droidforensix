"""ollama_model_installed reads /api/tags; the HTTP call is mocked, no Ollama needed."""

import io
import json
import urllib.error
from unittest.mock import patch

import pytest

from droidforensix_llm import ollama_model_installed


def _fake_tags(names):
    payload = json.dumps({"models": [{"name": name} for name in names]}).encode()
    return io.BytesIO(payload)


@pytest.mark.parametrize(
    "installed_names, wanted, expected",
    [
        (["qwen2.5:7b-instruct"], "qwen2.5:7b-instruct", True),
        (["mistral:7b-instruct-q4_K_M"], "qwen2.5:7b-instruct", False),
        (["llama3:latest"], "llama3", True),
        (["llama3:8b"], "llama3", False),
        ([], "qwen2.5:7b-instruct", False),
    ],
)
def test_model_presence(installed_names, wanted, expected):
    with patch("urllib.request.urlopen", return_value=_fake_tags(installed_names)) as opened:
        assert ollama_model_installed("http://127.0.0.1:11434", wanted) is expected
    requested_url = opened.call_args.args[0]
    assert requested_url == "http://127.0.0.1:11434/api/tags"


def test_unreachable_ollama_raises_instead_of_reporting_missing():
    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("refused")):
        with pytest.raises(OSError):
            ollama_model_installed("http://127.0.0.1:11434", "qwen2.5:7b-instruct")
