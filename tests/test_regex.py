"""Tests for the regex detection engine."""

from shieldprompt.detector.regex_engine import RegexDetector
from shieldprompt.entities import EntityType


def test_email_detection():
    detector = RegexDetector(entities={EntityType.EMAIL_ADDRESS})
    text = "Contact me at john.doe@company.com for details."
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.EMAIL_ADDRESS
    assert dets[0].value == "john.doe@company.com"


def test_phone_detection():
    detector = RegexDetector(entities={EntityType.PHONE_NUMBER})
    text = "Call me at (555) 123-4567 or +1 555.987.6543"
    dets = detector.detect(text)
    assert len(dets) == 2


def test_credit_card_detection():
    detector = RegexDetector(entities={EntityType.CREDIT_CARD})
    # Valid Luhn number
    text = "My card is 4111 1111 1111 1111"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.CREDIT_CARD


def test_credit_card_invalid_luhn():
    detector = RegexDetector(entities={EntityType.CREDIT_CARD})
    text = "Not a card: 1234 5678 9012 3456"
    dets = detector.detect(text)
    assert len(dets) == 0


def test_ssn_detection():
    detector = RegexDetector(entities={EntityType.SSN})
    text = "SSN: 123-45-6789"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].value == "123-45-6789"


def test_ip_detection():
    detector = RegexDetector(entities={EntityType.IP_ADDRESS})
    text = "Server at 192.168.1.100 and 10.0.0.1"
    dets = detector.detect(text)
    assert len(dets) == 2


def test_url_detection():
    detector = RegexDetector(entities={EntityType.URL})
    text = "Visit https://example.com/path?q=1 for more."
    dets = detector.detect(text)
    assert len(dets) == 1


def test_aws_key_detection():
    detector = RegexDetector(entities={EntityType.AWS_KEY})
    text = "Key: AKIAIOSFODNN7EXAMPLE"
    dets = detector.detect(text)
    assert len(dets) == 1


def test_api_key_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    text = "Token: sk-abcdefghijklmnopqrstuvwxyz"
    dets = detector.detect(text)
    assert len(dets) == 1


# Fake keys below are built by concatenation so secret scanners do not
# flag the test fixtures as real credentials.
def test_stripe_key_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    for key in (
        "sk_" + "live_51H7exampleFakeKey1234567890abcd",
        "rk_" + "live_51H7exampleFakeKey1234567890abcd",
        "sk_" + "test_51H7exampleFakeKey1234567890abcd",
    ):
        dets = detector.detect(f"Key: {key}")
        assert len(dets) == 1
        assert dets[0].value == key


def test_slack_token_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    for key in (
        "xox" + "b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
        "xox" + "p-123456789012-123456789012-1234567890123-abcdef0123456789abcdef0123456789",
        "xox" + "a-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
        "xox" + "s-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
        "xapp" + "-1-A0123456789-1234567890123-abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    ):
        dets = detector.detect(f"Token: {key}")
        assert len(dets) == 1
        assert dets[0].value == key


def test_google_api_key_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    key = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
    dets = detector.detect(f"Key: {key}")
    assert len(dets) == 1
    assert dets[0].value == key


def test_hugging_face_token_detection():
    detector = RegexDetector(entities={EntityType.API_KEY})
    key = "hf_" + "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"
    dets = detector.detect(f"Token: {key}")
    assert len(dets) == 1
    assert dets[0].value == key


def test_short_key_lookalikes_not_detected():
    detector = RegexDetector(entities={EntityType.API_KEY})
    text = "sk_live_short xoxb-short xapp-short AIzaTooShort hf_short"
    assert detector.detect(text) == []


def test_no_false_positives_on_clean_text():
    detector = RegexDetector()
    text = "The weather is nice today."
    dets = detector.detect(text)
    assert len(dets) == 0


def test_multiple_entities():
    detector = RegexDetector()
    text = "Email alice@test.com, IP 10.0.0.1, SSN 123-45-6789"
    dets = detector.detect(text)
    types = {d.entity_type for d in dets}
    assert EntityType.EMAIL_ADDRESS in types
    assert EntityType.IP_ADDRESS in types
    assert EntityType.SSN in types


def test_entity_filtering():
    detector = RegexDetector(entities={EntityType.EMAIL_ADDRESS})
    text = "Email alice@test.com, IP 10.0.0.1"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.EMAIL_ADDRESS


def test_pan_detection():
    detector = RegexDetector(entities={EntityType.PAN})
    text = "PAN: ABCDE1234F"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.PAN
    assert dets[0].value == "ABCDE1234F"


def test_pan_no_match_on_short_or_lowercase():
    detector = RegexDetector(entities={EntityType.PAN})
    assert len(detector.detect("Code ABCD1234F here")) == 0
    assert len(detector.detect("Code abcde1234f here")) == 0


def test_aadhaar_detection():
    detector = RegexDetector(entities={EntityType.AADHAAR})
    # Synthetic number with a valid Verhoeff check digit.
    text = "Aadhaar: 2345 6789 0124"
    dets = detector.detect(text)
    assert len(dets) == 1
    assert dets[0].entity_type == EntityType.AADHAAR
    assert dets[0].value == "2345 6789 0124"


def test_aadhaar_detection_without_separators():
    detector = RegexDetector(entities={EntityType.AADHAAR})
    dets = detector.detect("Aadhaar: 234567890124")
    assert len(dets) == 1
    assert dets[0].value == "234567890124"


def test_aadhaar_invalid_check_digit():
    detector = RegexDetector(entities={EntityType.AADHAAR})
    # Same digits with the check digit changed: not a valid Aadhaar.
    assert len(detector.detect("Number: 2345 6789 0123")) == 0
    assert len(detector.detect("Number: 234567890123")) == 0
