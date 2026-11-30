"""JavaScript pack: endpoints, params, secrets and chunk candidates.

Fixture bundles are written to look like real minified output — quoted API paths,
`fetch`/`axios` calls with query strings, object literals carrying parameters, a
webpack runtime with a publicPath and inlined asset names, and credential-shaped
strings that must be reported by location without being copied into the report.
"""

from __future__ import annotations

import pytest

from vayavya.capabilities.js import chunk_candidates, extract_files, extract_text, redact

BUNDLE = r"""
(function(){
  var API_BASE="/api/v2", CDN="https://cdn.example.com/assets/app.js";
  function f(e){return fetch("/api/v2/events?expand=attendees&page=2")}
  axios.get('/api/v2/users/42/profile');
  axios.post("/api/v2/orders",{data:{quantity:3,coupon:"X"}});
  var cfg={params:{ownerId:"1",includeDeleted:false}};
  var key="AKIAIOSFODNN7EXAMPLE";
  var bearer="Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456";
  var tok="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
  __webpack_require__.p="/static/";
  __webpack_require__.u=function(e){return "static/chunks/"+e+"."+{1:"a1b2",2:"c3d4"}[e]+".js"};
})();
"""


def test_absolute_and_relative_endpoints_are_found_with_line_numbers():
    result = extract_text(BUNDLE, filename="app.js")
    values = {hit.value for hit in result.endpoints}
    assert "/api/v2/events?expand=attendees&page=2" in values
    assert "/api/v2/users/42/profile" in values
    assert "https://cdn.example.com/assets/app.js" in values
    assert all(hit.file == "app.js" for hit in result.endpoints)
    assert all(hit.line > 0 for hit in result.endpoints)


def test_query_parameters_are_extracted():
    result = extract_text(BUNDLE)
    names = {hit.value for hit in result.params}
    assert {"expand", "page"} <= names


def test_object_literal_keys_become_parameters():
    result = extract_text(BUNDLE)
    names = {hit.value for hit in result.params}
    assert {"ownerId", "includeDeleted"} <= names


def test_secrets_are_detected_and_never_reported_in_clear():
    result = extract_text(BUNDLE, filename="app.js")
    patterns = {hit.extra.get("pattern") for hit in result.secrets}
    assert {"aws_access_key_id", "jwt"} <= patterns

    for hit in result.secrets:
        assert "AKIAIOSFODNN7EXAMPLE" not in hit.value
        assert "eyJhbGciOiJIUzI1NiJ9" not in hit.value
        assert hit.line > 0
        assert hit.extra.get("length", "").isdigit()


def test_a_private_key_block_is_detected():
    result = extract_text('var k = "-----BEGIN RSA PRIVATE KEY-----";')
    assert result.secrets and result.secrets[0].extra["pattern"] == "private_key_block"


def test_chunk_candidates_use_public_path_and_inlined_assets():
    urls, public_paths = chunk_candidates(BUNDLE, base_url="https://example.com/app/")
    assert public_paths == ["/static/"]
    assert any(url.endswith(".js") for url in urls)
    assert all(url.startswith("https://example.com/") for url in urls)
    # The public directory must not be applied twice when the chunk name already
    # carries it: `/static/static/chunks/...` is a guaranteed 404.
    assert not any("/static/static/" in url for url in urls)


def test_chunk_candidates_without_a_base_url_produce_nothing():
    urls, _ = chunk_candidates(BUNDLE, base_url="")
    assert urls == []


def test_vite_manifest_assets_are_picked_up():
    text = 'const __vite__mapDeps=["assets/index-abc123.js","assets/vendor-def456.js"];'
    urls, _ = chunk_candidates(text, base_url="https://app.example.com/")
    assert any("index-abc123.js" in url for url in urls)


def test_duplicate_endpoints_across_files_are_collapsed(tmp_path):
    first = tmp_path / "a.js"
    first.write_text('fetch("/api/v1/items?page=1")', encoding="utf-8")
    second = tmp_path / "b.js"
    second.write_text('fetch("/api/v1/items?page=1"); get("/api/v1/other")', encoding="utf-8")

    result = extract_files([first, second])
    values = [hit.value for hit in result.endpoints]
    assert values.count("/api/v1/items?page=1") == 1
    assert result.files_scanned == 2


def test_unreadable_file_is_skipped_not_fatal(tmp_path):
    missing = tmp_path / "nope.js"
    assert extract_files([missing]).files_scanned == 0


def test_empty_and_binary_ish_input_is_safe(tmp_path):
    junk = tmp_path / "junk.js"
    junk.write_bytes(b"\x00\x01\x02 not really javascript \xff")
    result = extract_files([junk])
    assert result.files_scanned == 1


def test_redaction_keeps_shape_not_value():
    masked = redact("supersecretvalue123")
    assert "supersecret" not in masked
    assert masked.startswith("supe")
    assert "19 chars" in masked
    assert redact("short") == "sh…"


@pytest.mark.parametrize(
    "line,expected",
    [
        ('fetch("/api/x")', "/api/x"),
        ("axios.delete('/api/y')", "/api/y"),
        ('fetch(`/api/z`)', "/api/z"),
    ],
)
def test_path_forms(line, expected):
    assert expected in {hit.value for hit in extract_text(line).endpoints}
