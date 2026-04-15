import hunt


def test_run_js_analysis_writes_config_and_source_map_artifacts(tmp_path, monkeypatch):
    recon_dir = tmp_path / "recon"
    js_dir = recon_dir / "js"
    urls_dir = recon_dir / "urls"
    js_dir.mkdir(parents=True, exist_ok=True)
    urls_dir.mkdir(parents=True, exist_ok=True)
    (urls_dir / "all.txt").write_text("https://example.com/static/app.js\n", encoding="utf-8")
    (js_dir / "app.js").write_text(
        'const api="/api/orders";'
        'const gql="/graphql";'
        'const cfg="https://example.com/config/app.json";'
        'const sm="/static/app.js.map";'
        'const amp="Amplitude apiKey: test-key-12345678901234567890";',
        encoding="utf-8",
    )

    monkeypatch.setattr(hunt, "_resolve_recon_dir", lambda domain: str(recon_dir))

    result = hunt.run_js_analysis("example.com")

    assert result["state"] == "success"
    assert result["config_urls"] >= 1
    assert result["source_maps"] >= 1
    assert result["config_hits"] >= 1
    assert (js_dir / "config_urls.txt").read_text(encoding="utf-8")
    assert (js_dir / "source_map_urls.txt").read_text(encoding="utf-8")
    assert (js_dir / "client_config_hits.txt").read_text(encoding="utf-8")
