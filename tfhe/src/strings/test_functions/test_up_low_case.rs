use crate::integer::keycache::KEY_CACHE;
use crate::integer::ServerKey as IntegerServerKey;
use crate::shortint::parameters::{
    AtomicPatternParameters, PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use crate::strings::ciphertext::{ClearString, FheString, GenericPattern};
use crate::strings::client_key::ClientKey;
use crate::strings::server_key::ServerKey;

const UP_LOW_CASE: [&str; 21] = [
    "",  //
    "@", // just before 'A'
    "A", "Z", //
    "[", "\\", "]", "^", "_", "`", // chars between 'Z' and 'a'
    "a", "z", //
    "{", // just after 'z'
    "a ", " a", "A ", " A", "aA", " aA", "aA ", "a A",
];

#[test]
fn to_lower_upper_case_test_parameterized() {
    to_lower_upper_case_test(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
}

#[allow(clippy::needless_pass_by_value)]
fn to_lower_upper_case_test<P>(param: P)
where
    P: Into<AtomicPatternParameters>,
{
    #[allow(clippy::type_complexity)]
    let ops: [(
        for<'a> fn(&'a str) -> String,
        fn(&ServerKey<&IntegerServerKey>, &FheString) -> FheString,
    ); 2] = [
        (|lhs| lhs.to_lowercase(), |sk, str| sk.to_lowercase(str)),
        (|lhs| lhs.to_uppercase(), |sk, str| sk.to_uppercase(str)),
    ];

    let param = param.into();

    for (clear_op, encrypted_op) in ops {
        to_lower_upper_case_test_impl(param, encrypted_op, clear_op);
    }
}

fn to_lower_upper_case_test_impl<P>(
    param: P,
    to_lower_upper_case_op: impl Fn(&ServerKey<&IntegerServerKey>, &FheString) -> FheString,
    clear_function: for<'a> fn(&'a str) -> String,
) where
    P: Into<AtomicPatternParameters>,
{
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let sk = ServerKey::new(&sks);

    let cks = ClientKey::new(cks);

    // trivial
    for str_pad in 0..2 {
        for str in UP_LOW_CASE {
            let expected_result = clear_function(str);

            let enc_str = FheString::new(&cks, str, Some(str_pad));

            let result = to_lower_upper_case_op(&sk, &enc_str);

            assert_eq!(expected_result, cks.decrypt_ascii(&result));
        }
    }
    // encrypted
    {
        let str_pad = 1;

        for str in ["ab", "AB"] {
            let expected_result = clear_function(str);

            let enc_str = FheString::new(&cks, str, Some(str_pad));

            let result = to_lower_upper_case_op(&sk, &enc_str);

            assert_eq!(expected_result, cks.decrypt_ascii(&result));
        }
    }
}

#[test]
fn eq_ignore_case_test_parameterized() {
    eq_ignore_case_test(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
}

#[allow(clippy::needless_pass_by_value)]
fn eq_ignore_case_test<P>(param: P)
where
    P: Into<AtomicPatternParameters>,
{
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let sk = ServerKey::new(&sks);

    let cks = ClientKey::new(cks);

    // trivial
    for str_pad in 0..2 {
        for rhs_pad in 0..2 {
            for str in UP_LOW_CASE {
                for rhs in UP_LOW_CASE {
                    let expected_result = str.eq_ignore_ascii_case(rhs);

                    let enc_str = FheString::new(&cks, str, Some(str_pad));

                    let enc_rhs =
                        GenericPattern::Enc(FheString::new_trivial(&cks, rhs, Some(rhs_pad)));
                    let clear_rhs = GenericPattern::Clear(ClearString::new(rhs.to_string()));

                    for rhs in [enc_rhs, clear_rhs] {
                        let result = sk.eq_ignore_case(&enc_str, rhs.as_ref());

                        assert_eq!(expected_result, cks.inner().decrypt_bool(&result));
                    }
                }
            }
        }
    }
    // encrypted
    {
        let str = "aB";
        let str_pad = 1;
        let rhs_pad = 1;

        for rhs in ["Ab", "Ac"] {
            let expected_result = str.eq_ignore_ascii_case(rhs);

            let enc_str = FheString::new(&cks, str, Some(str_pad));
            let enc_rhs = GenericPattern::Enc(FheString::new_trivial(&cks, rhs, Some(rhs_pad)));
            let clear_rhs = GenericPattern::Clear(ClearString::new(rhs.to_string()));

            for rhs in [enc_rhs, clear_rhs] {
                let result = sk.eq_ignore_case(&enc_str, rhs.as_ref());

                assert_eq!(expected_result, cks.inner().decrypt_bool(&result));
            }
        }
    }
}
