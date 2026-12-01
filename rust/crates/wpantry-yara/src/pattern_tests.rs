// SPDX-FileCopyrightText: Waffuru AI, Inc.
// SPDX-License-Identifier: MIT
use super::*;

fn set(bytes: &[u8]) -> Node {
    let mut s = ByteSet::default();
    for b in bytes {
        s.insert(*b);
    }
    Node::Set(s)
}

#[test]
fn byteset_basics() {
    let s = ByteSet::range(b'a', b'c');
    assert_eq!(s.len(), 3);
    assert!(s.contains(b'b') && !s.contains(b'd'));
    assert_eq!(s.case_fold().len(), 6);
    assert_eq!(s.complement().len(), 253);
    assert!(ByteSet::default().is_empty());
    assert_eq!(ByteSet::masked(0x4A, 0x0F).len(), 16);
    assert!(ByteSet::masked(0x4A, 0x0F).contains(0x7A));
}

#[test]
fn hex_strings_parse_to_sets_jumps_and_alternatives() {
    let n = parse_hex("4D 5A ?? ?F [2-4] ( 01 | 02 03 ) ~00 [3] [5-]", 1).unwrap_err();
    assert!(n.to_string().contains("end with a jump"));
    let n = parse_hex("4D ?? [2-4] ( 01 | 02 03 ) ~00", 1).unwrap();
    let Node::Seq(items) = n else { panic!() };
    assert_eq!(items[0], set(&[0x4D]));
    assert_eq!(items[1], Node::Set(ByteSet::FULL));
    assert_eq!(
        items[2],
        Node::Repeat { node: Box::new(Node::Set(ByteSet::FULL)), min: 2, max: Some(4), greedy: false }
    );
    assert!(matches!(&items[3], Node::Alt(b) if b.len() == 2));
    let Node::Set(not0) = items[4] else { panic!() };
    assert_eq!(not0.len(), 255);
}

#[test]
fn hex_jump_forms() {
    assert_eq!(hex_jump("4"), Some((4, Some(4))));
    assert_eq!(hex_jump("2-"), Some((2, None)));
    assert_eq!(hex_jump("-"), Some((0, None)));
    assert_eq!(hex_jump("0x10-0o20"), Some((16, Some(16))));
    assert_eq!(hex_jump("5-2"), None);
    assert_eq!(hex_jump("x"), None);
}

#[test]
fn hex_errors() {
    for bad in ["4", "4G", "( 01", "01 | 02", "( )", "[2-4] 01", "01 [2", "01 )"] {
        assert!(parse_hex(bad, 1).is_err(), "{bad}");
    }
}

#[test]
fn regexes_parse_classes_repeats_and_escapes() {
    let n = parse_regex(br"ab+[c-e\d]{2,3}?\x41.\b", false, false, Syntax::Strict, 1).unwrap();
    let Node::Seq(items) = n else { panic!() };
    assert_eq!(items[0], set(b"a"));
    assert!(matches!(&items[1], Node::Repeat { min: 1, max: None, greedy: true, .. }));
    assert!(matches!(&items[2], Node::Repeat { min: 2, max: Some(3), greedy: false, .. }));
    assert_eq!(items[3], set(b"A"));
    let Node::Set(dot) = items[4] else { panic!() };
    assert!(!dot.contains(b'\n'));
    assert_eq!(items[5], Node::Assert(Assert::WordBoundary));
}

#[test]
fn regex_flags() {
    assert_eq!(parse_regex(b"a", true, false, Syntax::Strict, 1).unwrap(), set(b"aA"));
    let Node::Set(dot) = parse_regex(b".", false, true, Syntax::Strict, 1).unwrap() else { panic!() };
    assert_eq!(dot, ByteSet::FULL);
    assert!(matches!(parse_regex(b"a|b", false, false, Syntax::Strict, 1).unwrap(), Node::Alt(_)));
    assert!(matches!(parse_regex(b"(?:a)", false, false, Syntax::Strict, 1).unwrap(), Node::Set(_)));
}

#[test]
fn strict_and_relaxed_differ_on_braces_and_escapes() {
    assert!(parse_regex(b"a{x", false, false, Syntax::Strict, 1).is_err());
    assert!(parse_regex(b"a{x", false, false, Syntax::Relaxed, 1).is_ok());
    assert!(parse_regex(br"\g", false, false, Syntax::Strict, 1).is_err());
    assert_eq!(parse_regex(br"\g", false, false, Syntax::Relaxed, 1).unwrap(), set(b"g"));
    // A brace that is a repeat is fine in both.
    assert!(parse_regex(b"a{2}", false, false, Syntax::Strict, 1).is_ok());
}

#[test]
fn classes() {
    assert_eq!(
        parse_regex(b"[^a]", false, false, Syntax::Strict, 1).unwrap(),
        Node::Set(ByteSet::one(b'a').complement())
    );
    assert_eq!(parse_regex(b"[]a]", false, false, Syntax::Strict, 1).unwrap(), set(b"]a"));
    assert_eq!(parse_regex(b"[a-]", false, false, Syntax::Strict, 1).unwrap(), set(b"a-"));
    let Node::Set(w) = parse_regex(br"[\w.]", false, false, Syntax::Strict, 1).unwrap() else { panic!() };
    assert_eq!(w.len(), 64);
    assert_eq!(parse_regex(br"[\b]", false, false, Syntax::Strict, 1).unwrap(), set(&[8]));
    for bad in ["[a", "[z-a]", r"[\B]", "a)", "(a", "*a", r"\", r"\xZ", "^*"] {
        assert!(parse_regex(bad.as_bytes(), false, false, Syntax::Strict, 1).is_err(), "{bad}");
    }
}

#[test]
fn reversed_widened_and_folded() {
    let n = parse_regex(b"ab", false, false, Syntax::Strict, 1).unwrap();
    assert_eq!(n.reversed(), Node::Seq(vec![set(b"b"), set(b"a")]));
    assert_eq!(n.widened().flatten(), Node::Seq(vec![set(b"a"), set(&[0]), set(b"b"), set(&[0])]));
    assert_eq!(n.case_folded(), Node::Seq(vec![set(b"aA"), set(b"bB")]));
}

#[test]
fn capturing_parse_numbers_groups_and_plain_parse_drops_them() {
    let (node, groups) = parse_regex_groups(b"(a)(?:b)(c(d))", false, false, Syntax::Strict).unwrap();
    assert_eq!(groups, 3);
    let mut seen = Vec::new();
    fn walk(n: &Node, out: &mut Vec<u32>) {
        match n {
            Node::Group(i, inner) => {
                out.push(*i);
                walk(inner, out);
            }
            Node::Seq(items) | Node::Alt(items) => items.iter().for_each(|i| walk(i, out)),
            Node::Repeat { node, .. } => walk(node, out),
            Node::Set(_) | Node::Assert(_) | Node::Lit(_) => {}
        }
    }
    walk(&node, &mut seen);
    assert_eq!(seen, vec![1, 2, 3]);
    let plain = parse_regex(b"(a)(?:b)(c(d))", false, false, Syntax::Strict, 1).unwrap();
    let mut none = Vec::new();
    walk(&plain, &mut none);
    assert!(none.is_empty());
    assert_eq!(plain, parse_regex(b"abcd", false, false, Syntax::Strict, 1).unwrap());
}

#[test]
fn capturing_parse_folds_case_inside_groups() {
    let (node, _) = parse_regex_groups(b"(a)", true, false, Syntax::Strict).unwrap();
    assert_eq!(node, Node::Group(1, Box::new(Node::Set(ByteSet::one(b'a').case_fold()))));
}

/// A compacted pattern matches exactly what it did: the same ends from
/// every start, forwards and backwards (reversed, as prefixes are kept),
/// plain, wide and case-folded.
#[test]
fn compacting_a_pattern_never_changes_what_it_matches() {
    let hex = ["4D 5A [2-4] ( 90 | 0? 00 ) ?? 50 45", "61 62 63 ~64 [0-2] 65 66", "( 61 62 | 63 64 65 ) 66 67"];
    let regex: [&[u8]; 4] = [br"ab(c|de)f+g?", br"xy[0-9]{2,3}zz\bq", br"(?:pool)+\.com", br"a.{0,4}bcd"];
    let mut nodes: Vec<Node> = hex.iter().map(|h| parse_hex(h, 1).unwrap()).collect();
    nodes.extend(regex.iter().map(|r| parse_regex(r, false, false, Syntax::Relaxed, 1).unwrap()));
    let more: Vec<Node> = nodes.iter().flat_map(|n| [n.widened(), n.case_folded(), n.reversed()]).collect();
    nodes.extend(more);
    let wide = |s: &[u8]| s.iter().flat_map(|b| [*b, 0]).collect::<Vec<u8>>();
    let data: Vec<Vec<u8>> = vec![
        b"..MZ\x01\x02\x90PE..MZ\x01\x02\x03\x00\x00PE".to_vec(),
        b"abcxeef abcdef abccdef cdefg abfg".to_vec(),
        b"abcdeffg ABCDEFF xy12zz q xy123zzq poolpool.com a..bcd".to_vec(),
        wide(b"abcdeffg xy12zz q pool.com"),
    ];
    for n in &nodes {
        let mut c = n.clone().flatten();
        let flat = c.clone();
        c.compact();
        for d in &data {
            for forward in [true, false] {
                for start in 0..=d.len() {
                    let ends = |p: &Node| crate::matcher::Matcher::new(d, start, forward, 64).all(p, start);
                    assert_eq!(ends(&c), ends(&flat), "{n:?} from {start}, forward {forward}");
                }
            }
        }
    }
    // And it does fold runs: `61 62 63` is one literal.
    let mut n = parse_hex("61 62 63 ?? 64", 1).unwrap().flatten();
    n.compact();
    assert!(matches!(&n, Node::Seq(items) if matches!(&items[0], Node::Lit(b) if &**b == b"abc")), "{n:?}");
}
