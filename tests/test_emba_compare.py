from scripts.emba_compare import drift_diff, opkg_inventory, score


def test_opkg_inventory_reads_only_opkg_entries():
    sbom = {"components": [{"purl": "pkg:opkg/openwrt/busybox@1.36.1-1"}, {"purl": "pkg:binary/openssl@3.0"}, {}]}
    assert opkg_inventory(sbom) == {"busybox": "1.36.1-1"}


def test_drift_diff_and_score():
    found = drift_diff({"a": "1", "b": "1"}, {"a": "2", "c": "1"})
    assert found == {("C02", "a"), ("C01", "b"), ("C03", "c")}
    assert score(found, {("C02", "a"), ("C03", "z")}) == {"tp": 1, "fp": 2, "fn": 1}
