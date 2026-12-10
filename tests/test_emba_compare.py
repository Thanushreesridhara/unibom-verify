from scripts.emba_compare import drift_diff, opkg_inventory, repair_purls, score


def test_opkg_inventory_reads_only_opkg_entries():
    sbom = {"components": [{"purl": "pkg:opkg/openwrt/busybox@1.36.1-1"}, {"purl": "pkg:binary/openssl@3.0"}, {}]}
    assert opkg_inventory(sbom) == {"busybox": "1.36.1-1"}


def test_drift_diff_and_score():
    found = drift_diff({"a": "1", "b": "1"}, {"a": "2", "c": "1"})
    assert found == {("C02", "a"), ("C01", "b"), ("C03", "c")}
    assert score(found, {("C02", "a"), ("C03", "z")}) == {"tp": 1, "fp": 2, "fn": 1}


def test_qualifiers_without_a_question_mark_are_not_part_of_the_version():
    sbom = {"components": [{"purl": "pkg:opkg/openwrt/libc@1.2.4-4&distro=openwrt-23.05.5"}]}
    assert opkg_inventory(repair_purls(sbom)) == {"libc": "1.2.4-4"}
