from blindproof import char_count, word_count


def test_word_count_counts_whitespace_separated_tokens():
    assert word_count("hello world") == 2


def test_word_count_handles_multiple_whitespace():
    assert word_count("one\ttwo\n\nthree   four") == 4


def test_word_count_empty_string_is_zero():
    assert word_count("") == 0


def test_char_count_counts_characters():
    assert char_count("hello") == 5


def test_char_count_empty_string_is_zero():
    assert char_count("") == 0
