//! Memorable passphrases through the public `generate_password` API.
//! Included from `lib.rs` with `#[path]`.

use std::collections::HashSet;

use crate::{generate_password, GeneratorPolicy};

const LIST: &str = include_str!("../wordlists/bip39-english.txt");

fn memorable(word_count: u32) -> String {
    generate_password(&GeneratorPolicy {
        memorable: true,
        word_count,
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn word_file_is_one_word_per_line_with_one_trailing_newline() {
    // A checkout with converted line endings is accepted.
    let text = LIST.replace("\r\n", "\n");
    assert!(text.ends_with("zoo\n") && !text.ends_with("\n\n"));
    assert!(text.starts_with("abandon\n"));
    let lines: Vec<_> = text.strip_suffix('\n').unwrap().split('\n').collect();
    assert_eq!(lines.len(), 2048);
    assert!(lines
        .iter()
        .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_lowercase())));
}

#[test]
fn words_and_digits_cover_their_ranges() {
    let list: HashSet<&str> = LIST.lines().collect();
    let mut words = HashSet::new();
    let mut digits = HashSet::new();
    // 4800 draws: the chance of missing a digit is below 1e-200.
    for _ in 0..400 {
        for part in memorable(12).split('-') {
            let (word, digit) = part.split_at(part.len() - 1);
            assert!(list.contains(word), "{part}");
            words.insert(word.to_string());
            digits.insert(digit.parse::<u8>().unwrap());
        }
    }
    assert_eq!(digits.len(), 10);
    // About 1850 distinct words are expected.
    assert!(words.len() > 1500, "{}", words.len());
}

#[test]
fn passphrases_can_be_generated_from_several_threads() {
    let threads: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(|| memorable(5)))
        .collect();
    let all: HashSet<String> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(all.len(), 8);
}

#[test]
fn default_policy_memorable_has_five_words() {
    let p = GeneratorPolicy {
        memorable: true,
        ..Default::default()
    };
    assert_eq!(generate_password(&p).unwrap().split('-').count(), 5);
}

#[test]
fn word_count_does_not_affect_character_passwords() {
    for word_count in [0, 5, u32::MAX] {
        let p = GeneratorPolicy {
            length: 32,
            memorable: false,
            word_count,
            ..Default::default()
        };
        assert_eq!(generate_password(&p).unwrap().len(), 32);
    }
}
