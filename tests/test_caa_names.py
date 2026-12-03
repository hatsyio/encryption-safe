from encryption_safe.probes.caa import caa_lookup_names


def test_climbs_to_registrable_parent_without_tld() -> None:
    assert caa_lookup_names("sede.seg-social.gob.es") == [
        "sede.seg-social.gob.es",
        "seg-social.gob.es",
        "gob.es",
    ]
    assert caa_lookup_names("bbva.es") == ["bbva.es"]
