"""Tests for Shannon entropy and sliding-window feature extraction."""

import os
from sentinel_agent.entropy import compute_file_entropy, shannon_entropy
from sentinel_agent.features import SlidingWindowExtractor, did_extension_change, is_ransom_note_filename


def test_shannon_entropy_bounds():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 1024) == 0.0
    text_ent = shannon_entropy(b"Quarterly revenue report for Acme Corp 2026. " * 20)
    assert 3.0 < text_ent < 5.5
    random_ent = shannon_entropy(os.urandom(4096))
    assert random_ent > 7.5


def test_compute_file_entropy(tmp_path):
    f = tmp_path / "sample.bin"
    f.write_bytes(os.urandom(2048))
    ent = compute_file_entropy(f)
    assert ent is not None and ent > 7.4
    assert compute_file_entropy(tmp_path / "missing.txt") is None


def test_sliding_window_extraction_and_pruning():
    extractor = SlidingWindowExtractor(window_seconds=5.0)
    base = 1000.0

    # Stale event (outside 5s window relative to base + 6.0)
    extractor.add_event("created", "a.txt", entropy=4.0, timestamp=base)

    # Active burst inside [base + 2.0, base + 6.0]
    for i in range(10):
        extractor.add_event(
            "moved",
            f"doc_{i}.txt",
            dest_path=f"doc_{i}.txt.locked",
            entropy=7.8,
            timestamp=base + 2.0 + i * 0.2,
        )
    extractor.add_event("created", "README_DECRYPT.txt", entropy=4.5, timestamp=base + 5.0)

    feats = extractor.extract(now=base + 6.0)
    assert feats.total_events == 11
    assert feats.events_per_sec == 11 / 5.0
    assert feats.renames_per_sec == 10 / 5.0
    assert feats.extension_change_rate == 10 / 5.0
    assert feats.new_file_rate == 1 / 5.0
    assert 7.4 < feats.avg_entropy < 7.7
    assert did_extension_change("a.txt", "a.txt.locked") is True
    assert did_extension_change("a.txt", "a.txt.encrypted") is True
    assert did_extension_change("a.txt", "b.txt") is False


def test_ransom_note_filename_patterns_and_encrypted_renames():
    for fname in (
        "README.txt",
        "HOW_TO_DECRYPT.txt",
        "DECRYPT_INSTRUCTIONS.html",
        "RECOVER_FILES.txt",
    ):
        assert is_ransom_note_filename(f"sandbox/sub/{fname}") is True

    assert is_ransom_note_filename("sandbox/quarterly_report.csv") is False

    ext = SlidingWindowExtractor(window_seconds=5.0)
    base = 5000.0
    for i in range(6):
        ext.add_event(
            "moved",
            f"file_{i}.docx",
            dest_path=f"file_{i}.docx.encrypted" if i % 2 else f"file_{i}.docx.locked",
            entropy=7.9,
            timestamp=base + i * 0.2,
        )
    ext.add_event("created", "DECRYPT_INSTRUCTIONS.txt", entropy=4.5, timestamp=base + 1.5)
    feats = ext.extract(now=base + 2.0)
    assert feats.renames_per_sec == 6 / 5.0
    assert feats.extension_change_rate == 6 / 5.0
    assert feats.new_file_rate == 1 / 5.0
    assert feats.ransom_note_count == 1
