import logging

import pytest

from feistelcipher import FeistelCipher, FeistelEncodeError


def test_capacity_thresholds_select_warning_and_error_levels(
    capacity_cipher: FeistelCipher, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        capacity_cipher.encode(8, 12, encoding_length=4)

    assert [record.levelno for record in caplog.records] == [
        logging.WARNING,
        logging.ERROR,
    ]


def test_capacity_reports_show_percentages(
    capacity_cipher: FeistelCipher, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        capacity_cipher.encode(8, 12, encoding_length=4)

    assert [
        record.message.split(" uses ", maxsplit=1)[1].split(" of ", maxsplit=1)[0]
        for record in caplog.records
    ] == ["50.00%", "75.00%"]


def test_capacity_reports_recommend_a_wider_format(
    capacity_cipher: FeistelCipher, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        capacity_cipher.encode(8, 12, encoding_length=4)

    assert all(
        "add a wider format for new identifiers" in record.message
        and "keeping this format unchanged" in record.message
        for record in caplog.records
    )


def test_capacity_reports_include_description_but_not_secret(
    capacity_cipher: FeistelCipher, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        capacity_cipher.encode(8, 12, encoding_length=4)

    assert all("capacity test" in record.message for record in caplog.records)
    assert all("capacity secret" not in record.message for record in caplog.records)


def test_capacity_report_precedes_out_of_range_failure(
    capacity_cipher: FeistelCipher, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING), pytest.raises(FeistelEncodeError):
        capacity_cipher.encode(16, 0, encoding_length=4)

    assert len(caplog.records) == 1
    assert caplog.records[0].levelno == logging.ERROR
    assert "100.00%" in caplog.records[0].message
    assert "chunk 0" in caplog.records[0].message


def test_maximum_54_bit_chunk_is_quiet_at_default_thresholds(
    maximum_width_cipher: FeistelCipher, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        maximum_width_cipher.encode((1 << 54) - 1, encoding_length=14)

    assert caplog.records == []
