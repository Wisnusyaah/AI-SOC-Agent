"""An error from the model gateway says what the gateway said, not only the status code."""

import httpx

from src.llm.openai_compatible import llm_error_message

URL = "http://localhost:20128/v1/chat/completions"


def error(status, **body):
    request = httpx.Request("POST", URL)
    response = httpx.Response(status, request=request, **body)
    return httpx.HTTPStatusError(f"Server error '{status}' for url '{URL}'\nFor more information check: https://x", request=request, response=response)


def test_the_gateway_message_is_shown():
    body = {"error": {"message": '[antigravity/gemini-3.8-flash] [404]: {\n "message": "Requested entity was not found."\n} (reset after 2m)'}}
    message = llm_error_message(error(503, json=body), 60)
    assert message.startswith("HTTP 503 from " + URL + ": ")
    assert "gemini-3.8-flash" in message and "Requested entity was not found." in message
    assert "developer.mozilla.org" not in message and "https://x" not in message and "\n" not in message


def test_other_error_shapes_and_plain_text_are_shown_too():
    assert "model overloaded" in llm_error_message(error(500, json={"error": "model overloaded"}), 60)
    assert "quota used up" in llm_error_message(error(429, json={"message": "quota used up"}), 60)
    assert "Bad Gateway page" in llm_error_message(error(502, text="Bad Gateway page"), 60)


def test_an_empty_body_still_gives_the_status():
    assert llm_error_message(error(503, text=""), 60) == f"HTTP 503 from {URL}"


def test_a_long_body_is_cut():
    assert len(llm_error_message(error(500, text="x" * 5000), 60)) < 600


def test_keys_echoed_by_a_gateway_are_hidden():
    body = {"error": {"message": "Incorrect API key sk-proj-abcdef1234567890 (Authorization: Bearer abc.def.ghi)"}}
    message = llm_error_message(error(401, json=body), 60)
    assert "abcdef1234567890" not in message and "abc.def.ghi" not in message and "Incorrect API key" in message


def test_a_streamed_response_that_was_not_read_does_not_break_the_message():
    request = httpx.Request("POST", URL)
    response = httpx.Response(503, request=request, stream=httpx.ByteStream(b"body"))
    exc = httpx.HTTPStatusError("x", request=request, response=response)
    assert llm_error_message(exc, 60).startswith("HTTP 503 from ")


def test_a_timeout_is_still_explained():
    assert llm_error_message(httpx.ReadTimeout(""), 60) == "The model did not respond within 60s"
