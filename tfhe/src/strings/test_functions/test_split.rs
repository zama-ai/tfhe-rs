use crate::integer::keycache::KEY_CACHE;
use crate::integer::{BooleanBlock, ServerKey as IntegerServerKey};
use crate::shortint::parameters::{
    AtomicPatternParameters, PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use crate::strings::ciphertext::{
    ClearString, FheString, GenericPattern, GenericPatternRef, UIntArg,
};
use crate::strings::client_key::ClientKey;
use crate::strings::server_key::{FheStringIterator, ServerKey};
use std::iter::once;

const TEST_CASES_SPLIT: [(&str, &str); 21] = [
    ("", ""),
    ("a", ""),
    ("abcd", ""),
    ("", "a"),
    ("a", "a"),
    ("a", "A"),
    ("aa", "a"),
    ("ab", "a"),
    ("ba", "a"),
    ("bb", "a"),
    ("aaa", "a"),
    ("aab", "a"),
    ("aba", "a"),
    ("baa", "a"),
    ("abb", "a"),
    ("bab", "a"),
    ("bba", "a"),
    ("", "ab"),
    ("ab", "ab"),
    ("abab", "ab"),
    ("baba", "ab"),
];

#[test]
fn split_once_test_parameterized() {
    split_once_test(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
}

#[allow(clippy::needless_pass_by_value)]
fn split_once_test<P>(param: P)
where
    P: Into<AtomicPatternParameters>,
{
    #[allow(clippy::type_complexity)]
    let ops: [(
        for<'a> fn(&'a str, &'a str) -> Option<(&'a str, &'a str)>,
        fn(
            &ServerKey<&IntegerServerKey>,
            &FheString,
            GenericPatternRef<'_>,
        ) -> (FheString, FheString, BooleanBlock),
    ); 2] = [
        (
            |lhs: &str, rhs: &str| lhs.split_once(rhs),
            |sk, str, pat| sk.split_once(str, pat),
        ),
        (
            |lhs: &str, rhs: &str| lhs.rsplit_once(rhs),
            |sk, str, pat| sk.rsplit_once(str, pat),
        ),
    ];

    let param = param.into();

    for (clear_op, encrypted_op) in ops {
        split_once_test_impl(param, encrypted_op, clear_op);
    }
}

fn split_once_test_impl<P>(
    param: P,
    split_once_op: impl Fn(
        &ServerKey<&IntegerServerKey>,
        &FheString,
        GenericPatternRef<'_>,
    ) -> (FheString, FheString, BooleanBlock),
    clear_function: for<'a> fn(&'a str, &'a str) -> Option<(&'a str, &'a str)>,
) where
    P: Into<AtomicPatternParameters>,
{
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let sk = ServerKey::new(&sks);

    let cks = ClientKey::new(cks);

    // trivial
    for str_pad in 0..2 {
        for pat_pad in 0..2 {
            for (str, pat) in TEST_CASES_SPLIT {
                let expected = clear_function(str, pat);

                let enc_lhs = FheString::new_trivial(&cks, str, Some(str_pad));
                let enc_rhs = GenericPattern::Enc(FheString::new_trivial(&cks, pat, Some(pat_pad)));
                let clear_rhs = GenericPattern::Clear(ClearString::new(pat.to_string()));

                for rhs in [enc_rhs, clear_rhs] {
                    let (split1, split2, is_some) = split_once_op(&sk, &enc_lhs, rhs.as_ref());

                    let dec_split1 = cks.decrypt_ascii(&split1);

                    let dec_split2 = cks.decrypt_ascii(&split2);

                    let dec_is_some = cks.inner().decrypt_bool(&is_some);

                    let dec = dec_is_some.then_some((dec_split1.as_str(), dec_split2.as_str()));

                    assert_eq!(expected, dec)
                }
            }
        }
    }
    // encrypted
    {
        let str = "aba";
        let str_pad = 1;
        let rhs_pad = 1;

        for rhs in ["a", "c"] {
            let expected = clear_function(str, rhs);

            let enc_lhs = FheString::new(&cks, str, Some(str_pad));
            let enc_rhs = GenericPattern::Enc(FheString::new(&cks, rhs, Some(rhs_pad)));
            let clear_rhs = GenericPattern::Clear(ClearString::new(rhs.to_string()));

            for rhs in [enc_rhs, clear_rhs] {
                let (split1, split2, is_some) = split_once_op(&sk, &enc_lhs, rhs.as_ref());

                let dec_split1 = cks.decrypt_ascii(&split1);

                let dec_split2 = cks.decrypt_ascii(&split2);

                let dec_is_some = cks.inner().decrypt_bool(&is_some);

                let dec = dec_is_some.then_some((dec_split1.as_str(), dec_split2.as_str()));

                assert_eq!(expected, dec)
            }
        }
    }
}

#[test]
fn split_test_parameterized() {
    split_test(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
}

#[allow(clippy::needless_pass_by_value)]
fn split_test<P>(param: P)
where
    P: Into<AtomicPatternParameters>,
{
    #[allow(clippy::type_complexity)]
    let ops: [(
        for<'a> fn(&'a str, &'a str) -> Box<dyn Iterator<Item = &'a str> + 'a>,
        fn(
            &ServerKey<&IntegerServerKey>,
            &FheString,
            GenericPatternRef<'_>,
        ) -> Box<dyn for<'a> FheStringIterator<&'a IntegerServerKey>>,
    ); 5] = [
        (
            |lhs: &str, rhs: &str| Box::new(lhs.split(rhs)),
            |sk, str, pat| Box::new(sk.split(str, pat)),
        ),
        (
            |lhs: &str, rhs: &str| Box::new(lhs.rsplit(rhs)),
            |sk, str, pat| Box::new(sk.rsplit(str, pat)),
        ),
        (
            |lhs: &str, rhs: &str| Box::new(lhs.split_terminator(rhs)),
            |sk, str, pat| Box::new(sk.split_terminator(str, pat)),
        ),
        (
            |lhs: &str, rhs: &str| Box::new(lhs.rsplit_terminator(rhs)),
            |sk, str, pat| Box::new(sk.rsplit_terminator(str, pat)),
        ),
        (
            |lhs: &str, rhs: &str| Box::new(lhs.split_inclusive(rhs)),
            |sk, str, pat| Box::new(sk.split_inclusive(str, pat)),
        ),
    ];

    let param = param.into();

    for (clear_op, encrypted_op) in ops {
        split_test_impl(param, encrypted_op, clear_op);
    }
}

fn split_test_impl<P>(
    param: P,
    split_op: impl Fn(
        &ServerKey<&IntegerServerKey>,
        &FheString,
        GenericPatternRef<'_>,
    ) -> Box<dyn for<'b> FheStringIterator<&'b IntegerServerKey>>,
    clear_function: for<'a> fn(&'a str, &'a str) -> Box<dyn Iterator<Item = &'a str> + 'a>,
) where
    P: Into<AtomicPatternParameters>,
{
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let sk = ServerKey::new(&sks);

    let cks = ClientKey::new(cks);

    // trivial
    for str_pad in 0..2 {
        for pat_pad in 0..2 {
            for (str, pat) in TEST_CASES_SPLIT {
                let expected: Vec<_> = clear_function(str, pat)
                    .map(Some)
                    .chain(once(None))
                    .collect();

                let enc_lhs = FheString::new_trivial(&cks, str, Some(str_pad));
                let enc_rhs = GenericPattern::Enc(FheString::new_trivial(&cks, pat, Some(pat_pad)));
                let clear_rhs = GenericPattern::Clear(ClearString::new(pat.to_string()));

                for rhs in [enc_rhs, clear_rhs] {
                    let mut iterator = split_op(&sk, &enc_lhs, rhs.as_ref());

                    for expected in &expected {
                        let (split, is_some) = iterator.next(&sk);

                        let dec_split = cks.decrypt_ascii(&split);
                        let dec_is_some = cks.inner().decrypt_bool(&is_some);

                        let dec = dec_is_some.then_some(dec_split);

                        assert_eq!(expected, &dec.as_deref())
                    }
                }
            }
        }
    }
    // encrypted
    {
        let str = "aba";
        let str_pad = 1;
        let rhs_pad = 1;

        for rhs in ["a", "c"] {
            let expected: Vec<_> = clear_function(str, rhs)
                .map(Some)
                .chain(once(None))
                .collect();

            let enc_lhs = FheString::new(&cks, str, Some(str_pad));
            let enc_rhs = GenericPattern::Enc(FheString::new(&cks, rhs, Some(rhs_pad)));
            let clear_rhs = GenericPattern::Clear(ClearString::new(rhs.to_string()));

            for rhs in [enc_rhs, clear_rhs] {
                let mut iterator = split_op(&sk, &enc_lhs, rhs.as_ref());

                for expected in &expected {
                    let (split, is_some) = iterator.next(&sk);

                    let dec_split = cks.decrypt_ascii(&split);
                    let dec_is_some = cks.inner().decrypt_bool(&is_some);

                    let dec = dec_is_some.then_some(dec_split);

                    assert_eq!(expected, &dec.as_deref());
                }
            }
        }
    }
}

#[test]
fn splitn_test_parameterized() {
    splitn_test(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
}

#[allow(clippy::needless_pass_by_value)]
fn splitn_test<P>(param: P)
where
    P: Into<AtomicPatternParameters>,
{
    #[allow(clippy::type_complexity)]
    let ops: [(
        for<'a> fn(&'a str, &'a str, u16) -> Box<dyn Iterator<Item = &'a str> + 'a>,
        fn(
            &ServerKey<&IntegerServerKey>,
            &FheString,
            GenericPatternRef<'_>,
            UIntArg,
        ) -> Box<dyn for<'a> FheStringIterator<&'a IntegerServerKey>>,
    ); 2] = [
        (
            |lhs: &str, rhs: &str, n: u16| Box::new(lhs.splitn(n as usize, rhs)),
            |sk, str, pat, n| Box::new(sk.splitn(str, pat, n)),
        ),
        (
            |lhs: &str, rhs: &str, n: u16| Box::new(lhs.rsplitn(n as usize, rhs)),
            |sk, str, pat, n| Box::new(sk.rsplitn(str, pat, n)),
        ),
    ];

    let param = param.into();

    for (clear_op, encrypted_op) in ops {
        splitn_test_impl(param, encrypted_op, clear_op);
    }
}

fn splitn_test_impl<P>(
    param: P,
    splitn_op: impl Fn(
        &ServerKey<&IntegerServerKey>,
        &FheString,
        GenericPatternRef<'_>,
        UIntArg,
    ) -> Box<dyn for<'b> FheStringIterator<&'b IntegerServerKey>>,
    clear_function: for<'a> fn(&'a str, &'a str, u16) -> Box<dyn Iterator<Item = &'a str> + 'a>,
) where
    P: Into<AtomicPatternParameters>,
{
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let sk = ServerKey::new(&sks);

    let cks = ClientKey::new(cks);

    // trivial
    for str_pad in 0..2 {
        for pat_pad in 0..2 {
            for (str, pat) in TEST_CASES_SPLIT {
                for n in 0..3 {
                    for max in n..n + 2 {
                        let expected: Vec<_> = clear_function(str, pat, n)
                            .map(Some)
                            .chain(once(None))
                            .collect();

                        let enc_lhs = FheString::new_trivial(&cks, str, Some(str_pad));
                        let enc_rhs =
                            GenericPattern::Enc(FheString::new_trivial(&cks, pat, Some(pat_pad)));
                        let clear_rhs = GenericPattern::Clear(ClearString::new(pat.to_string()));

                        let clear_n = UIntArg::Clear(n);
                        let enc_n = UIntArg::Enc(cks.trivial_encrypt_u16(n, Some(max)));

                        for rhs in [enc_rhs, clear_rhs] {
                            for n in [clear_n.clone(), enc_n.clone()] {
                                let mut iterator = splitn_op(&sk, &enc_lhs, rhs.as_ref(), n);

                                for expected in &expected {
                                    let (split, is_some) = iterator.next(&sk);

                                    let dec_split = cks.decrypt_ascii(&split);
                                    let dec_is_some = cks.inner().decrypt_bool(&is_some);

                                    let dec = dec_is_some.then_some(dec_split);

                                    assert_eq!(expected, &dec.as_deref())
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // encrypted
    {
        let str = "aba";
        let str_pad = 1;
        let rhs_pad = 1;
        let n = 1;
        let max = 2;

        for rhs in ["a", "c"] {
            let expected: Vec<_> = clear_function(str, rhs, n)
                .map(Some)
                .chain(once(None))
                .collect();

            let enc_lhs = FheString::new(&cks, str, Some(str_pad));
            let enc_rhs = GenericPattern::Enc(FheString::new(&cks, rhs, Some(rhs_pad)));
            let clear_rhs = GenericPattern::Clear(ClearString::new(rhs.to_string()));

            let enc_n = UIntArg::Enc(cks.encrypt_u16(n, Some(max)));

            for rhs in [enc_rhs, clear_rhs] {
                let mut iterator = splitn_op(&sk, &enc_lhs, rhs.as_ref(), enc_n.clone());

                for expected in &expected {
                    let (split, is_some) = iterator.next(&sk);

                    let dec_split = cks.decrypt_ascii(&split);
                    let dec_is_some = cks.inner().decrypt_bool(&is_some);

                    let dec = dec_is_some.then_some(dec_split);

                    assert_eq!(expected, &dec.as_deref());
                }
            }
        }
    }
}
